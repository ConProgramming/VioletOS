//! The network bridge's answers (proto.rs): the Open Runtime's requests
//! for its apps' sockets, applied to the pages Radio serves (net.rs) and
//! the resolver's table (names.rs).
//!
//! Every request about a slot names its owner, and is refused (EBADF)
//! unless that owner holds the slot: whatever the Open Runtime asks, one
//! app's calls reach only the sockets opened for it, and a slot closed or
//! taken by another owner since is never touched again under the old one.
//! An accept takes a connection only from a listener of the same owner.
use super::names::Live;
use super::net::{self, Net};
use super::proto::*;
use super::Message;
use alloc::vec::Vec;

pub struct Server {
    pub net: Net,
    /// Requests answered and refused since start.
    pub served: u32,
    pub refused: u32,
    vpn: net::vpn_mailbox::Service,
}

/// The slot a request names, if its owner holds it.
fn held(m: &Message) -> Result<usize, i32> {
    let slot = m.value as usize;
    if slot < net::SLOTS && net::owner(slot) == Some(m.key) { Ok(slot) } else { Err(EBADF) }
}
fn put(window: &mut [u8], bytes: &[u8]) -> u32 {
    let n = bytes.len().min(window.len());
    window[..n].copy_from_slice(&bytes[..n]);
    n as u32
}

/// The answer to the request the bridge was serving when it faulted, sent
/// first when the supervisor has started it again (process.rs).
pub fn after_fault() -> Message {
    answer(Err(EIO))
}

impl Server {
    /// A bridge whose resolver has taken all the room it will ever need
    /// (names.rs `reserve_all`): the rest of its heap is for one request at a time.
    pub fn new() -> Server {
        let mut net = Net::new(true);
        net.names.reserve_all();
        Server { net, served: 0, refused: 0, vpn: net::vpn_mailbox::Service::new() }
    }
    /// The bridge started again after a fault (process.rs): an empty
    /// resolver that never hands out an address a socket still holds.
    pub fn after_fault() -> Server {
        let mut s = Server::new();
        s.net.names.after_restart();
        s.vpn = net::vpn_mailbox::Service::after_fault();
        s
    }

    pub fn handle(&mut self, m: &Message, window: &mut [u8]) -> Message {
        let r = self.answer(m, window);
        if r.op == 0 {
            self.served = self.served.wrapping_add(1);
        } else {
            self.refused = self.refused.wrapping_add(1);
        }
        r
    }

    fn answer(&mut self, m: &Message, window: &mut [u8]) -> Message {
        let owner = m.key;
        let len = (m.arg as usize).min(WINDOW).min(window.len());
        match m.op {
            ONLINE => answer(Ok(self.net.online())),
            VPN_OPEN => answer(self.vpn.open(owner)),
            VPN_WRITE => answer(self.vpn.write(owner, m.value, &window[..len])),
            VPN_READ => answer(self.vpn.read(owner, m.value, &mut window[..len])),
            VPN_POLL => answer(self.vpn.poll(owner, m.value)),
            VPN_CLOSE => answer(self.vpn.close(owner, m.value)),
            VPN_STATUS if owner == 0 => answer(Ok(self.vpn.status())),
            VPN_STOP if owner == 0 => answer(self.vpn.stop()),
            VPN_RELEASE => {
                self.vpn.release(owner);
                answer(Ok(0))
            },
            OPEN => {
                let (apps, ip, port) = (m.arg as usize, word(m, 0), word(m, 2) as u16);
                let slot = match m.value {
                    net::CMD_CONNECT => self.net.connect_for(owner, apps, ip, port),
                    net::CMD_UDP => self.net.udp_bind_for(owner, apps, port),
                    net::CMD_LISTEN => self.net.listen_for(owner, apps, port, word(m, 1)),
                    net::CMD_ACCEPT => {
                        let listener = word(m, 1) as usize;
                        if listener >= net::SLOTS || net::owner(listener) != Some(owner) {
                            Err(EBADF)
                        } else {
                            self.net.accept_for(owner, apps, listener)
                        }
                    }
                    _ => Err(EINVAL),
                };
                answer(slot.map(|s| s as u32))
            }
            STATUS => match held(m) {
                Ok(slot) => {
                    let (state, error) = self.net.state(slot);
                    let local = self.net.local(slot);
                    let w = [state, error as u32, self.net.tx_space(slot), self.net.rx_ready(slot), self.net.waiting(slot), local.0, u32::from(local.1), self.net.send_closed(slot) as u32];
                    with_words(answer(Ok(0)), &w)
                }
                Err(e) => answer(Err(e)),
            },
            SEND => answer(held(m).map(|slot| self.net.send(slot, &window[..len]) as u32)),
            // Bytes go between the rings and the window directly: no request
            // allocates more than a few hundred bytes (process.rs, the heap).
            RECV => answer(held(m).map(|slot| self.net.recv_into(slot, &mut window[..len]) as u32)),
            SEND_DATAGRAM => match held(m) {
                Ok(slot) => answer(self.net.send_datagram(slot, word(m, 2), word(m, 0), word(m, 1) as u16, &window[..len]).map(u32::from)),
                Err(e) => answer(Err(e)),
            },
            RECV_DATAGRAM => match held(m).and_then(|slot| self.net.recv_datagram_into(slot, window).ok_or(EAGAIN)) {
                Ok(((ip, port), n)) => with_words(answer(Ok(n as u32)), &[ip, u32::from(port)]),
                Err(e) => answer(Err(e)),
            },
            SHUTDOWN => answer(held(m).map(|slot| {
                self.net.shutdown_send(slot);
                0
            })),
            CLOSE => answer(held(m).map(|slot| {
                net::close(slot);
                net::lingers() as u32
            })),
            TICK => {
                net::linger_tick(super::sys::now_ns());
                answer(Ok(net::lingers() as u32))
            }
            SLOT => {
                let slot = m.value as usize;
                match net::owner(slot) {
                    Some(o) => with_words(answer(Ok(1)), &[o]),
                    None => answer(Ok(0)),
                }
            }
            DNS => {
                let count = (m.value as usize).min(LIVE_MAX);
                // No room for the list: every address counts as held (fails closed).
                let mut addresses = Vec::new();
                let all = word(m, 0) != 0 || addresses.try_reserve_exact(count).is_err();
                if !all {
                    addresses.extend(window[QUERY_MAX..QUERY_MAX + 4 * count].chunks_exact(4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])));
                }
                let live = Live { addresses, all };
                match self.net.answer_dns(owner, &window[..len.min(QUERY_MAX)], &live) {
                    Some(a) => answer(Ok(put(window, &a))),
                    None => answer(Ok(0)),
                }
            }
            RESOLVE => match core::str::from_utf8(&window[..len.min(super::names::MAX_NAME)]) {
                Ok(name) => answer(Ok(self.net.address_for(name))),
                Err(_) => answer(Ok(0)),
            },
            HOST_OF => match self.net.host_of(owner, word(m, 0)) {
                Some(h) => answer(Ok(1)).with_arg(put(window, h.as_bytes())),
                None => answer(Ok(0)),
            },
            FORGET => {
                self.net.forget(owner);
                answer(Ok(0))
            }
            RELEASE => {
                net::release(owner);
                answer(Ok(0))
            }
            #[cfg(net_fault_probe)]
            PROBE_FAULT => panic!("network bridge fault probe"),
            _ => answer(Err(EINVAL)),
        }
    }
}

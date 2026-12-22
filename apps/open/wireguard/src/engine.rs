//! Persistent WireGuard peer with Violet's packet-mode device contract.
use std::{
    collections::VecDeque,
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

use boringtun::noise::{Tunn, TunnResult, errors::WireGuardError};

use crate::config::{Config, Policy};

pub const INNER: u8 = 1;
pub const OUTER: u8 = 2;
pub const MAX_OUTER: usize = 1472;
pub const MAX_FRAME: usize = MAX_OUTER + 1;
const QUEUE_LIMIT: usize = 64;
const WORK_LIMIT: usize = 32;
const TIMER_INTERVAL: Duration = Duration::from_millis(100);
const IDLE_SLEEP: Duration = Duration::from_millis(10);
pub const CARRIER_RETRY: Duration = Duration::from_millis(100);

/// Each transfer is exactly one kind-prefixed packet. Reads and writes are
/// nonblocking and return WouldBlock while the device or queue is unavailable.
/// EOF or partial transfer is a device failure, never a stream fragment.
pub trait PacketPort {
    fn receive(&mut self, bytes: &mut [u8]) -> io::Result<usize>;
    fn send(&mut self, bytes: &[u8]) -> io::Result<usize>;
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Stats {
    pub sent_inner: u64,
    pub received_inner: u64,
    pub sent_outer: u64,
    pub received_outer: u64,
    pub rejected: u64,
    pub queue_drops: u64,
}

pub struct Engine<P> {
    port: P,
    policy: Policy,
    tunnel: Tunn,
    queue: VecDeque<Vec<u8>>,
    next_timer: Instant,
    next_reconnect: Instant,
    first_tick: bool,
    draining: bool,
    carrier_down: bool,
    resumed_at: Option<Instant>,
    stats: Stats,
}

// Both endpoints of the raw IP packet matter: outbound packets must use the
// assigned tunnel address and inbound packets must be destined for it.
fn packet_addresses(packet: &[u8], mtu: usize) -> Option<(IpAddr, IpAddr)> {
    if packet.len() < 20 || packet.len() > mtu || packet[0] >> 4 != 4 { return None; }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if header_len < 20 || header_len > packet.len() || total_len != packet.len() { return None; }
    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if source.is_unspecified() || source.is_multicast() || source.is_broadcast()
        || destination.is_unspecified() || destination.is_multicast() || destination.is_broadcast() {
        return None;
    }
    // IPv4 fragment offsets are supported. Validate the header checksum for
    // each fragment before either encryption or delivery to Radio's IP stack.
    let sum = packet[..header_len].chunks_exact(2)
        .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]]))).sum::<u32>();
    let sum = (sum & 0xffff) + (sum >> 16);
    if (sum & 0xffff) + (sum >> 16) != 0xffff { return None; }
    Some((source.into(), destination.into()))
}

pub fn allows_outbound(policy: &Policy, packet: &[u8]) -> bool {
    packet_addresses(packet, policy.mtu).is_some_and(|(source, destination)| {
        policy.local_contains(source) && policy.peer_contains(destination)
    })
}

pub fn allows_inbound(policy: &Policy, packet: &[u8]) -> bool {
    packet_addresses(packet, policy.mtu).is_some_and(|(source, destination)| {
        policy.peer_contains(source) && policy.local_contains(destination)
    })
}

impl<P: PacketPort> Engine<P> {
    pub fn new(config: Config, port: P) -> io::Result<Self> {
        config.policy.resolved_endpoint()?;
        let mut random = [0u8; 4];
        getrandom::getrandom(&mut random).map_err(|_| io::Error::other("WireGuard entropy unavailable"))?;
        let index = u32::from_le_bytes(random) & 0x00ff_ffff;
        let tunnel = Tunn::new(config.private, config.peer_public, config.psk.map(|key| *key), config.keepalive, index, None);
        Ok(Self {
            port,
            policy: config.policy,
            tunnel,
            queue: VecDeque::with_capacity(QUEUE_LIMIT),
            next_timer: Instant::now(),
            next_reconnect: Instant::now(),
            first_tick: true,
            draining: false,
            carrier_down: false,
            resumed_at: None,
            stats: Stats::default(),
        })
    }

    pub fn stats(&self) -> Stats { self.stats }

    pub fn handshake_age(&self) -> Option<Duration> {
        if self.carrier_down { return None; }
        self.tunnel.time_since_last_handshake().filter(|age| {
            self.resumed_at.is_none_or(|resumed| *age <= resumed.elapsed())
        })
    }

    pub fn carrier_down(&self) -> bool { self.carrier_down }

    fn enqueue(&mut self, kind: u8, packet: &[u8]) {
        if packet.len() > MAX_OUTER || self.queue.len() >= QUEUE_LIMIT {
            self.stats.queue_drops += 1;
            return;
        }
        let mut frame = Vec::with_capacity(packet.len() + 1);
        frame.push(kind);
        frame.extend_from_slice(packet);
        self.queue.push_back(frame);
    }

    fn handle(&mut self, result: TunnResult<'_>) {
        match result {
            TunnResult::Done => {}
            TunnResult::WriteToNetwork(packet) => self.enqueue(OUTER, packet),
            TunnResult::WriteToTunnelV4(packet, _) if allows_inbound(&self.policy, packet) => {
                self.stats.received_inner += 1;
                self.enqueue(INNER, packet);
            }
            TunnResult::Err(WireGuardError::ConnectionExpired) => {
                // BoringTun clears expired sessions and retries queued traffic
                // on the next demand or persistent keepalive. Radio stays locked.
            }
            _ => self.stats.rejected += 1,
        }
    }

    fn flush(&mut self) -> io::Result<bool> {
        let mut moved = false;
        for _ in 0..WORK_LIMIT {
            let Some(frame) = self.queue.front() else { break; };
            match self.port.send(frame) {
                Ok(n) if n == frame.len() => {
                    if frame[0] == OUTER { self.stats.sent_outer += 1; }
                    self.queue.pop_front();
                    moved = true;
                }
                Ok(_) => return Err(io::Error::new(ErrorKind::WriteZero, "short VPN device packet write")),
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(moved)
    }

    fn tick(&mut self, scratch: &mut [u8]) {
        let now = Instant::now();
        if now < self.next_timer { return; }
        self.next_timer = now + TIMER_INTERVAL;
        if self.first_tick {
            self.first_tick = false;
            let result = self.tunnel.format_handshake_initiation(scratch, self.resumed_at.is_some());
            self.handle(result);
        }
        let result = self.tunnel.update_timers(scratch);
        let expired = matches!(result, TunnResult::Err(WireGuardError::ConnectionExpired));
        self.handle(result);
        if expired && now >= self.next_reconnect {
            self.next_reconnect = now + Duration::from_secs(5);
            let result = self.tunnel.format_handshake_initiation(scratch, false);
            self.handle(result);
        }
    }

    fn receive_frame(&mut self, frame: &[u8], scratch: &mut [u8]) {
        let packet = &frame[1..];
        match frame[0] {
            INNER if allows_outbound(&self.policy, packet) => {
                self.stats.sent_inner += 1;
                let result = self.tunnel.encapsulate(packet, scratch);
                self.handle(result);
            }
            OUTER if !packet.is_empty() => {
                self.stats.received_outer += 1;
                // The resolved IPv4 address is fixed for this session; Radio
                // pins the source endpoint and BoringTun authenticates it.
                let endpoint = self.policy.resolved_endpoint().expect("engine has a resolved endpoint");
                let result = self.tunnel.decapsulate(Some((*endpoint.ip()).into()), packet, scratch);
                self.draining = matches!(result, TunnResult::WriteToNetwork(_));
                self.handle(result);
            }
            _ => self.stats.rejected += 1,
        }
    }

    fn step_inner(&mut self) -> io::Result<bool> {
        let mut scratch = [0u8; MAX_OUTER + 32];
        let mut frame = [0u8; MAX_FRAME];
        // During a carrier loss, keep the same exclusive descriptor and its
        // heartbeat alive. Probe it without trying to publish a stale frame.
        let mut moved = false;
        if self.carrier_down {
            let length = match self.port.receive(&mut frame) {
                Ok(0) => return Err(io::Error::new(ErrorKind::UnexpectedEof, "VPN device revoked")),
                Ok(length) if length <= frame.len() => Some(length),
                Ok(_) => return Err(io::Error::new(ErrorKind::InvalidData, "oversized VPN device packet")),
                Err(error) if error.kind() == ErrorKind::WouldBlock => None,
                Err(error) if error.kind() == ErrorKind::Interrupted => return Ok(false),
                Err(error) => return Err(error),
            };
            self.carrier_down = false;
            self.resumed_at = Some(Instant::now());
            self.first_tick = true;
            self.next_timer = Instant::now();
            if let Some(length) = length {
                self.receive_frame(&frame[..length], &mut scratch);
                moved = true;
            }
        }
        self.tick(&mut scratch);
        moved |= self.flush()?;

        for _ in 0..WORK_LIMIT {
            // The crypto queue is drained after receiving a handshake or other
            // WriteToNetwork result. Do not fill our bounded output queue while
            // Radio is applying backpressure.
            if self.queue.len() >= QUEUE_LIMIT - 1 { break; }
            if self.draining {
                let result = self.tunnel.decapsulate(None, &[], &mut scratch);
                self.draining = matches!(result, TunnResult::WriteToNetwork(_));
                self.handle(result);
                if self.draining { continue; }
            }
            let length = match self.port.receive(&mut frame) {
                Ok(0) => return Err(io::Error::new(ErrorKind::UnexpectedEof, "VPN device revoked")),
                Ok(length) if length <= frame.len() => length,
                Ok(_) => return Err(io::Error::new(ErrorKind::InvalidData, "oversized VPN device packet")),
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            moved = true;
            self.receive_frame(&frame[..length], &mut scratch);
        }
        Ok(self.flush()? || moved)
    }

    pub fn step(&mut self) -> io::Result<bool> {
        match self.step_inner() {
            Err(error) if error.raw_os_error() == Some(libc::ENETDOWN) => {
                self.carrier_down = true;
                self.stats.queue_drops += self.queue.len() as u64;
                self.queue.clear();
                self.draining = false;
                Ok(false)
            }
            result => result,
        }
    }

    /// Carrier loss keeps the handle alive and protection engaged. Revocation
    /// or another device error remains terminal and the kernel retains the lock.
    pub fn run(&mut self) -> io::Result<()> {
        let mut was_up = false;
        loop {
            let moved = self.step()?;
            let up = self.handshake_age().is_some();
            if up != was_up {
                println!("wireguard: {}", if up { "authenticated session established" } else { "session expired; traffic remains tunneled" });
                was_up = up;
            }
            if !moved { std::thread::sleep(if self.carrier_down { CARRIER_RETRY } else { IDLE_SLEEP }); }
        }
    }
}

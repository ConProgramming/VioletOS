//! The network bridge (component 28, services/net): open apps' sockets and
//! the resolver out of the Open Runtime, on AArch64. The shipped bridge
//! (server.rs over net.rs) and the shipped Open Runtime side (netlink.rs)
//! through an in-memory link, a stand-in Radio on the socket pages.
//!
//! What the split is for: the Open Runtime maps no socket page and keeps no
//! resolver table; whatever it asks, a request about a slot is served only
//! for the owner the slot was opened for, so one app's calls are confined
//! to its own sockets; and the sockets and names work as they did.
use crate::kernel::clock;
use crate::netbridge::{ask, bridge, names, net, netlink, proto, radio, server};

const A: u32 = 101;
const B: u32 = 102;

/// A DNS question for `name`'s A record.
fn question(name: &str) -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}
fn address_of(answer: &[u8]) -> u32 {
    u32::from_be_bytes(answer[answer.len() - 4..].try_into().unwrap())
}
fn none() -> names::Live {
    names::Live { addresses: vec![], all: false }
}

#[test]
fn a_name_resolved_connected_and_echoed_through_the_bridge() {
    let _b = bridge(1, 32);
    let mut n = netlink::Net::new(true);
    assert_eq!(n.online(), 1);
    // The question goes to the bridge's resolver: a stand-in address.
    let answer = n.answer_dns(A, &question("example.com"), &none()).expect("an answer");
    let ip = address_of(&answer);
    assert!(names::is_stand_in(ip));
    assert_eq!(n.host_of(A, ip).as_deref(), Some("example.com"));
    // Another app has no name behind that address.
    assert_eq!(n.host_of(B, ip), None);
    // A connect to it hands Radio the name, under the app's pid.
    let s = n.connect_for(A, 12, ip, 443).expect("a slot");
    assert!(netlink::in_use(s) && netlink::owner(s) == Some(A));
    assert_eq!(n.state(s).0, net::CONNECTING, "nothing is open before Radio takes the command");
    radio::pass();
    netlink::linger_tick(clock::now_ns()); // the next pass of the runtime's loop
    assert_eq!((radio::name(s), radio::owner(s), radio::command(s)), ("example.com".to_string(), A, net::CMD_CONNECT));
    assert_eq!(n.state(s).0, net::OPEN);
    assert_eq!(n.send(s, b"hello bridge"), 12);
    radio::pass();
    netlink::linger_tick(clock::now_ns());
    assert_eq!(n.rx_ready(s), 12);
    assert_eq!(n.recv(s, 64), b"hello bridge");
    // Closed with nothing left to send: the slot is free at once.
    netlink::close(s);
    assert!(!netlink::in_use(s) && !net::in_use(s));
    radio::pass();
    assert_eq!(radio::command(s), net::CMD_CLOSE);
}

#[test]
fn streaming_reads_preserve_byte_order_across_receive_ring_wraps() {
    let _b = bridge(1, 32);
    let mut n = netlink::Net::new(true);
    let slot = n.connect_for(A, 12, 0x0a00_0001, 80).unwrap();
    radio::pass();
    for pass in 0..21 {
        let sent: Vec<u8> = (0..4087).map(|i| ((i + pass) % 251) as u8).collect();
        assert_eq!(n.send(slot, &sent), sent.len());
        radio::pass();
        assert_eq!(n.recv(slot, 7), sent[..7]);
        assert_eq!(n.recv(slot, sent.len()), sent[7..]);
    }
}

#[test]
fn a_request_about_a_slot_is_served_only_for_its_owner() {
    let _b = bridge(1, 32);
    let mut n = netlink::Net::new(true);
    let a = n.connect_for(A, 12, 0x0a00_0001, 80).unwrap();
    let b = n.connect_for(B, 12, 0x0a00_0002, 80).unwrap();
    let listener = n.listen_for(B, 12, 8080, 4).unwrap();
    radio::pass();
    // An Open Runtime that names app A as the owner of B's slots, as a bug
    // in its descriptor tables could: every request is refused.
    for (op, arg) in [(proto::STATUS, 0), (proto::SEND, 4), (proto::RECV, 64), (proto::SEND_DATAGRAM, 4), (proto::RECV_DATAGRAM, 0), (proto::SHUTDOWN, 0), (proto::CLOSE, 0)] {
        let r = ask(op, A, b as u32, arg, &[0x0a00_0002, 80, A]);
        assert_eq!(r.op as i32, proto::EBADF, "request {op} about B's slot as A");
    }
    // Nor may A take a connection waiting on B's listener.
    let r = ask(proto::OPEN, A, net::CMD_ACCEPT, 12, &[0, listener as u32, 0]);
    assert_eq!(r.op as i32, proto::EBADF);
    // A slot past the table, or one nobody holds, is no one's.
    assert_eq!(ask(proto::STATUS, A, 40, 0, &[]).op as i32, proto::EBADF);
    assert_eq!(ask(proto::SEND, A, 31, 4, &[]).op as i32, proto::EBADF);
    assert!(net::in_use(b) && net::owner(b) == Some(B), "B's slot was touched");
    // A's own slot answers, and RELEASE ends A's slots only.
    assert_eq!(ask(proto::STATUS, A, a as u32, 0, &[]).op, 0);
    assert_eq!(ask(proto::RELEASE, A, 0, 0, &[]).op, 0);
    assert!(!net::in_use(a));
    assert!(net::in_use(b) && net::in_use(listener));
    // A closed slot is not served again under its old owner, nor once
    // another owner has it.
    netlink::close(b);
    radio::pass();
    assert!(!net::in_use(b));
    assert_eq!(ask(proto::STATUS, B, b as u32, 0, &[]).op as i32, proto::EBADF);
    let reused = (0..3).map(|k| n.connect_for(A, 12, 0x0a00_0010 + k, 80).unwrap()).find(|&s| s == b);
    assert_eq!(reused, Some(b), "the slot was not taken again");
    assert_eq!(ask(proto::STATUS, B, b as u32, 0, &[]).op as i32, proto::EBADF);
    assert_eq!(ask(proto::CLOSE, B, b as u32, 0, &[]).op as i32, proto::EBADF);
    assert!(net::owner(b) == Some(A));
}

#[test]
fn the_resolver_never_gives_a_live_address_to_another_name() {
    let _b = bridge(1, 32);
    let mut n = netlink::Net::new(true);
    let first = address_of(&n.answer_dns(A, &question("one.example"), &none()).unwrap());
    // Fill A's share of names while `first` is held by a socket: it is
    // never evicted or handed to another name.
    let live = names::Live { addresses: vec![first], all: false };
    for k in 0..names::PER_OWNER + 8 {
        let ip = address_of(&n.answer_dns(A, &question(&format!("n{k}.example")), &live).unwrap());
        assert_ne!(ip, first, "a live address went to n{k}.example");
    }
    assert_eq!(n.host_of(A, first).as_deref(), Some("one.example"));
    // With every address counted live (a socket the runtime could not look
    // at), a full table refuses instead of evicting.
    let all = names::Live { addresses: vec![], all: true };
    let refused = n.answer_dns(A, &question("more.example"), &all).unwrap();
    assert_eq!(refused[3] & 0xf, names::SERVFAIL);
    // The app ends: its names go.
    n.forget(A);
    assert_eq!(n.host_of(A, first), None);
}

#[test]
fn a_close_with_bytes_unsent_lingers_in_the_bridge_until_they_go() {
    let _b = bridge(1, 32);
    let mut n = netlink::Net::new(true);
    let s = n.connect_for(A, 12, 0x0a00_0001, 80).unwrap();
    radio::pass();
    netlink::linger_tick(clock::now_ns());
    assert_eq!(n.send(s, b"last words"), 10);
    netlink::close(s);
    // The runtime's descriptor is gone; the bridge keeps the slot to deliver.
    assert!(!netlink::in_use(s));
    assert!(net::in_use(s), "a close dropped bytes the app had sent");
    radio::pass(); // Radio sends them
    netlink::linger_tick(clock::now_ns()); // the loop's next pass asks the bridge to finish
    assert!(!net::in_use(s));
    radio::pass();
    assert_eq!(radio::command(s), net::CMD_CLOSE);
}

#[test]
fn closing_after_peer_eof_waits_for_ack_or_the_existing_linger_deadline() {
    let _b = bridge(1, 32);
    let mut n = netlink::Net::new(true);
    for acknowledged in [true, false] {
        let s = n.connect_for(A, 12, 0x0a00_0001, 80).unwrap();
        radio::pass();
        unsafe { net::host::word(s, 3).write_volatile(net::PEER_CLOSED); }
        assert_eq!(n.send(s, b"received"), 8);
        netlink::close(s);
        assert!(net::in_use(s));
        unsafe {
            // Radio moved the final bytes from the app ring into lwIP.
            net::host::word(s, 80).write_volatile(1);
            net::host::word(s, 8).write_volatile(8);
        }
        net::release(A); // exit after close must retain the delivery deadline
        net::linger_tick(clock::now_ns());
        assert!(net::in_use(s));
        if acknowledged {
            unsafe { net::host::word(s, 80).write_volatile(0); }
            net::linger_tick(clock::now_ns());
        } else {
            net::linger_tick(clock::now_ns() + 6_000_000_000);
        }
        assert!(!net::in_use(s));
        radio::pass();
    }
}

#[test]
fn the_open_runtime_maps_no_socket_page_on_aarch64() {
    // Its sockets go to the bridge: on AArch64 net is netlink.rs, which
    // names no page of the socket window, and the supervisor maps the
    // window to the bridge whenever it runs, Bluetooth pages aside.
    let runtime = include_str!("../../../runtime/open/mod.rs");
    assert!(runtime.contains("#[cfg_attr(target_arch = \"aarch64\", path = \"netlink.rs\")]\npub mod net;"));
    let link = include_str!("../../../runtime/open/netlink.rs");
    assert!(!link.contains("0x0940") && !link.contains("Names::new"), "netlink.rs reaches the socket pages or keeps a resolver");
    let supervisor = include_str!("../../../system/supervisor/supervisor.c");
    assert!(supervisor.contains("map_shared(frame, net_task(t), 0x09400000 + off, seL4_AllRights);"));
    assert!(supervisor.contains("if (d.id == OPEN_RT && net_page(d.va)) t = net_task(t);"));
    assert!(supervisor.contains("if (VM_AARCH64 && found[OPEN_RT] && !found[NET])"));
}

/// A number in C or Rust source: `NAME = 0x...` or `NAME: usize = 0x...`.
fn constant(source: &str, name: &str) -> usize {
    let at = source.find(name).unwrap_or_else(|| panic!("{name} is not in the source"));
    let rest = &source[at + name.len()..];
    let value = rest.split('=').nth(1).unwrap().trim_start();
    let digits: String = value.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').filter(|c| *c != '_').collect();
    usize::from_str_radix(digits.trim_start_matches("0x"), if digits.starts_with("0x") { 16 } else { 10 }).unwrap()
}

#[test]
fn the_bridge_fits_its_heap_whatever_its_apps_ask() {
    // The heap the supervisor maps the bridge, and the one it hands its allocator.
    let heap = constant(include_str!("../../../services/net/process.rs"), "const HEAP_BYTES: usize");
    assert_eq!(heap, constant(include_str!("../../../system/supervisor/supervisor.c"), "NET_HEAP_BYTES"));
    net::host::serve(1, 32);
    let mut window = vec![0u8; proto::WINDOW];
    crate::heapcount::reset();
    // Counted from here: only what the bridge itself allocates.
    let mut s = server::Server::new();
    let table = crate::heapcount::live();
    assert!(table >= names::BYTES && s.net.names.capacity() == names::CAP, "the resolver did not take its room at start");
    // Every owner the table can hold asks for its whole share of the
    // longest names, each question carrying the most live addresses a
    // request can (none of them stand-ins, so nothing is refused).
    let longest = |owner: u32, k: usize| format!("{}.{}.{}.{:0>61}", "a".repeat(63), "b".repeat(63), "c".repeat(63), format!("{owner}x{k}"));
    let mut ask_dns = |s: &mut server::Server, window: &mut Vec<u8>, owner: u32, name: &str| {
        let q = question(name);
        window[..q.len()].copy_from_slice(&q);
        for k in 0..proto::LIVE_MAX {
            window[proto::QUERY_MAX + 4 * k..][..4].copy_from_slice(&(0x0a00_0000 + k as u32).to_le_bytes());
        }
        let r = s.handle(&proto::request(proto::DNS, owner, proto::LIVE_MAX as u32, q.len() as u32, &[0]), window);
        assert!(r.op == 0 && r.value > 0, "no answer");
        window[3] & 0xf
    };
    assert_eq!(longest(1, 1).len(), names::MAX_NAME);
    let owners = (names::CAP / names::PER_OWNER) as u32;
    for owner in 1..=owners {
        for k in 0..names::PER_OWNER {
            assert_eq!(ask_dns(&mut s, &mut window, owner, &longest(owner, k)), 0, "owner {owner} name {k} refused");
        }
    }
    assert_eq!(s.net.names.len(), names::CAP);
    // A full table evicts for the next owner; it never grows.
    assert_eq!(ask_dns(&mut s, &mut window, owners + 1, &longest(owners + 1, 0)), 0);
    assert_eq!(s.net.names.len(), names::CAP);
    // The largest reads and writes a request can make, on sockets of
    // owner 1's: a stream with a full ring to read, and a datagram socket.
    let open = |s: &mut server::Server, window: &mut Vec<u8>, cmd: u32| {
        let r = s.handle(&proto::request(proto::OPEN, 1, cmd, 12, &[0x0a00_0001, 0, 7]), window);
        assert_eq!(r.op, 0);
        r.value
    };
    let stream = open(&mut s, &mut window, net::CMD_CONNECT);
    let datagrams = open(&mut s, &mut window, net::CMD_UDP);
    radio::pass();
    assert_eq!(s.handle(&proto::request(proto::SEND, 1, stream, proto::WINDOW as u32, &[]), &mut window).value, 8192);
    radio::pass(); // echoed into the receive ring
    for (op, slot, arg, w) in [
        (proto::RECV, stream, proto::WINDOW as u32, [0u32; 3]),
        (proto::SEND_DATAGRAM, datagrams, proto::WINDOW as u32, [0x0a00_0001, 53, 1]),
        (proto::RECV_DATAGRAM, datagrams, 0, [0; 3]),
        (proto::HOST_OF, 0, 0, [names::BASE + 1, 0, 0]),
        (proto::RESOLVE, 0, names::MAX_NAME as u32, [0; 3]),
    ] {
        s.handle(&proto::request(op, 1, slot, arg, &w), &mut window);
    }
    assert_eq!(crate::heapcount::live(), table, "a request left memory behind in the bridge");
    let peak = crate::heapcount::peak();
    assert!(peak <= heap, "the bridge took {peak} bytes of its {heap}-byte heap");
}

#[test]
fn a_fault_in_the_bridge_fails_one_request_and_keeps_the_sockets() {
    let b = bridge(1, 32);
    let mut n = netlink::Net::new(true);
    let ip = address_of(&n.answer_dns(A, &question("kept.example"), &none()).unwrap());
    let s = n.connect_for(A, 12, ip, 443).unwrap();
    radio::pass();
    netlink::linger_tick(clock::now_ns());
    assert_eq!(n.state(s).0, net::OPEN);
    // The bridge faults while it serves a send: the supervisor starts it
    // again (supervisor.c net_warm_restart) and it answers that send EIO.
    b.borrow_mut().fault_next = true;
    assert_eq!(n.send(s, b"lost"), 0);
    assert_eq!(netlink::restarts(), 1);
    assert!(crate::kernel::serial::lines().iter().any(|l| l.contains("net: the network bridge faulted and was started again (1 since boot)")));
    // The socket goes on: its slot was kept, under its owner.
    assert!(net::in_use(s) && net::owner(s) == Some(A));
    assert_eq!(n.state(s).0, net::OPEN);
    assert_eq!(n.send(s, b"again"), 5);
    radio::pass();
    netlink::linger_tick(clock::now_ns());
    assert_eq!(n.recv(s, 64), b"again");
    // The resolver started empty: the old address names nothing now, and
    // asking again never hands out the address the socket still holds.
    assert_eq!(n.host_of(A, ip), None);
    let live = names::Live { addresses: vec![ip], all: false };
    let again = address_of(&n.answer_dns(A, &question("kept.example"), &live).unwrap());
    assert_ne!(again, ip);
    assert_eq!(n.host_of(A, again).as_deref(), Some("kept.example"));
    // What the phone runs: the bridge answers EIO first when started again,
    // with a fresh heap; the supervisor restarts it alone, before any
    // other fault handling, within open_recover.h's limits.
    let process = include_str!("../../../services/net/process.rs");
    let order = ["heap::HEAP.reset();", "heap::HEAP.add(HEAP, HEAP_BYTES)", "server::after_fault().reply();", "server::Server::after_fault()"];
    let at: Vec<usize> = order.iter().map(|o| process.find(o).unwrap_or_else(|| panic!("process.rs lacks {o}"))).collect();
    assert!(at.windows(2).all(|w| w[0] < w[1]), "process.rs starts again in the wrong order");
    let supervisor = include_str!("../../../system/supervisor/supervisor.c");
    assert!(supervisor.contains("if (badge == 16 + NET && net_warm_restart()) continue;"));
    assert!(supervisor.contains("open_warm_allowed(&net_warm,"));
}

#[test]
fn vpn_packet_bridge_claims_are_exclusive_and_fail_closed() {
    use net::vpn_mailbox::host as vpn_radio;
    let b = bridge(1, 32);
    assert_eq!(netlink::vpn_open(A), Err(-19), "old Radio has no packet service");
    vpn_radio::support();
    assert_eq!(netlink::vpn_status(), 1);
    let claim = netlink::vpn_open(A).unwrap();
    assert_eq!(netlink::vpn_open(B), Err(-16));
    assert_eq!(netlink::vpn_write(B, claim, b"VPN1"), Err(proto::EBADF));
    assert_eq!(netlink::vpn_write(A, claim, b"VPN1"), Err(proto::EINVAL));
    assert_eq!(netlink::vpn_status(), 1);
    let mut config = b"VPN1".to_vec();
    config.extend_from_slice(&[10, 8, 0, 2, 192, 0, 2, 1, 10, 8, 0, 1]);
    config.extend_from_slice(&51820u16.to_be_bytes());
    config.extend_from_slice(&1420u16.to_be_bytes());
    assert_eq!(netlink::vpn_write(A, claim, &config), Ok(20));
    assert_eq!(vpn_radio::command_mode(), 1);
    assert_eq!(vpn_radio::settings(), [0x0a080002, 0xc0000201, 0x0a080001, 51820, 1420]);
    assert_eq!(netlink::vpn_status(), 2);
    assert_eq!(netlink::vpn_poll(A, claim), 0);
    assert_eq!(netlink::vpn_write(A, claim, &[2, 42]), Err(proto::EAGAIN));
    vpn_radio::acknowledge(2);
    assert_eq!(netlink::vpn_status(), 3);
    assert_eq!(netlink::vpn_write(A, claim, &[2, 42]), Ok(2));
    assert_eq!(netlink::vpn_write(A, claim, &[2, 43]), Err(proto::EAGAIN));
    let mut cipher = [0; 1472];
    assert_eq!(vpn_radio::receive(&mut cipher), Some((2, 1)));
    assert_eq!(cipher[0], 42);
    let mut ip = vec![0; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&20u16.to_be_bytes());
    ip[12..16].copy_from_slice(&[10, 8, 0, 2]);
    ip[16..20].copy_from_slice(&[198, 51, 100, 1]);
    assert!(vpn_radio::send(1, &ip));
    assert!(!vpn_radio::send(1, &ip), "one full packet, no overwrite");
    assert_eq!(netlink::vpn_poll(A, claim), 5);
    assert_eq!(netlink::vpn_read(B, claim, 1473), Err(proto::EBADF));
    assert_eq!(netlink::vpn_read(A, claim, 20), Err(-90));
    let frame = netlink::vpn_read(A, claim, 1473).unwrap();
    assert_eq!(frame[0], 1);
    assert_eq!(&frame[1..], &ip);
    assert_eq!(netlink::vpn_write(A, claim, &frame), Err(proto::EINVAL), "reject foreign destination");
    ip[16..20].copy_from_slice(&[10, 8, 0, 2]);
    let mut frame = vec![1];
    frame.extend_from_slice(&ip);
    assert_eq!(netlink::vpn_write(A, claim, &frame), Ok(21));
    assert_eq!(vpn_radio::receive(&mut cipher), Some((1, 20)));

    // A bridge restart closes the active packet session without allowing
    // cleartext, even if an old descriptor or packet remains in an app.
    b.borrow_mut().fault_next = true;
    assert_eq!(netlink::vpn_read(A, claim, 1473), Err(proto::EIO));
    assert_eq!(vpn_radio::command_mode(), 3);
    vpn_radio::acknowledge(1);
    assert_eq!(netlink::vpn_status(), 4);
    let next = netlink::vpn_open(A).unwrap();
    assert_ne!(next, claim);
    netlink::vpn_close(A, claim);
    assert_eq!(netlink::vpn_write(A, next, &config), Ok(20));
    vpn_radio::acknowledge(2);
    netlink::vpn_release(A);
    assert_eq!(vpn_radio::command_mode(), 3);
    assert_eq!(netlink::vpn_read(A, next, 1473), Err(proto::EBADF));
    assert_eq!(ask(proto::VPN_STOP, B, 0, 0, &[]).op as i32, proto::EINVAL);
    assert_eq!(netlink::vpn_stop(), Ok(0));
    assert_eq!(vpn_radio::command_mode(), 2);
    vpn_radio::acknowledge(0);
    assert_eq!(netlink::vpn_status(), 1);
}

#[test]
fn vpn_endpoint_lookup_is_claim_bound_and_only_available_before_protection() {
    use net::vpn_mailbox::host as vpn_radio;
    let _b = bridge(1, 32);
    vpn_radio::support();
    let owner = netlink::vpn_open(A).unwrap();
    let query = b"VPNRpeer.synthetic.invalid";
    assert_eq!(netlink::vpn_write(B, owner, query), Err(proto::EBADF));
    assert_eq!(netlink::vpn_write(A, owner, b"VPNRbad..name"), Err(proto::EINVAL));
    assert_eq!(netlink::vpn_write(A, owner, b"VPNR10.0x02"), Err(proto::EINVAL));
    assert_eq!(netlink::vpn_write(A, owner, query), Ok(query.len() as u32));
    let (first, claim, name) = vpn_radio::lookup_request();
    assert_eq!((claim, name.as_slice()), (owner, &query[4..]));
    assert_eq!(netlink::vpn_status(), 1);
    assert_eq!(netlink::vpn_read(A, owner, 4), Err(proto::EAGAIN));
    vpn_radio::lookup_reply(first, 0xc6120001); // never a runtime stand-in
    assert_eq!(netlink::vpn_read(A, owner, 4), Err(-113));

    assert_eq!(netlink::vpn_write(A, owner, query), Ok(query.len() as u32));
    let (second, _, _) = vpn_radio::lookup_request();
    assert_ne!(first, second);
    vpn_radio::lookup_reply(first, 0xc0000205);
    assert_eq!(netlink::vpn_read(A, owner, 4), Err(proto::EAGAIN));
    vpn_radio::lookup_reply(second, 0xc0000206);
    assert_eq!(netlink::vpn_read(B, owner, 4), Err(proto::EBADF));
    assert_eq!(netlink::vpn_read(A, owner, 3), Err(-90));
    assert_eq!(netlink::vpn_read(A, owner, 4), Ok(vec![192, 0, 2, 6]));

    assert_eq!(netlink::vpn_write(A, owner, query), Ok(query.len() as u32));
    let (third, _, _) = vpn_radio::lookup_request();
    netlink::vpn_stop().unwrap();
    vpn_radio::lookup_reply(third, 0xc0000207);
    assert_eq!(netlink::vpn_read(A, owner, 4), Err(proto::EBADF));
    let next = netlink::vpn_open(A).unwrap();
    assert_eq!(netlink::vpn_write(A, next, query), Err(-100), "pending STOP is still protected");
    vpn_radio::acknowledge(0);
    let mut config = b"VPN1".to_vec();
    config.extend_from_slice(&[10, 8, 0, 2, 192, 0, 2, 6, 10, 8, 0, 1]);
    config.extend_from_slice(&51820u16.to_be_bytes());
    config.extend_from_slice(&1420u16.to_be_bytes());
    assert_eq!(netlink::vpn_write(A, next, &config), Ok(20));
    vpn_radio::acknowledge(2);
    vpn_radio::acknowledge(3); // temporary carrier loss, same claim
    assert_eq!(netlink::vpn_read(A, next, 4), Err(-100));
    assert_eq!(netlink::vpn_write(A, next, &[2, 42]), Err(-100));
    assert_eq!(netlink::vpn_open(B), Err(-16));
    assert_eq!(netlink::vpn_status(), 4);
    vpn_radio::acknowledge(2);
    assert_eq!(netlink::vpn_write(A, next, &[2, 42]), Ok(2));
    vpn_radio::acknowledge(4); // Radio restarted or the claim expired
    assert_eq!(netlink::vpn_read(A, next, 4), Err(proto::EBADF));
    assert_eq!(netlink::vpn_status(), 4);
    netlink::vpn_close(A, next);
    vpn_radio::acknowledge(1);
    let locked = netlink::vpn_open(A).unwrap();
    assert_eq!(netlink::vpn_write(A, locked, query), Err(-100));
    assert_eq!(netlink::vpn_status(), 4);
}

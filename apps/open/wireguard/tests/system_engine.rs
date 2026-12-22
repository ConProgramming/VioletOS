use base64::{Engine as _, engine::general_purpose::STANDARD};
use boringtun::{noise::{Tunn, TunnResult}, x25519::{PublicKey, StaticSecret}};
use std::{
    cell::RefCell,
    collections::VecDeque,
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    rc::Rc,
    time::{Duration, Instant},
};
use wireguard_violet::{config::{Config, Endpoint}, engine::{Engine, INNER, MAX_FRAME, OUTER, PacketPort}};
use zeroize::Zeroizing;

const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const REMOTE_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 8);

fn secret() -> [u8; 32] {
    let mut result = [0u8; 32];
    getrandom::getrandom(&mut result).unwrap();
    result
}

fn configuration(private: &[u8; 32], public: &PublicKey, psk: &[u8; 32], endpoint: SocketAddr) -> Zeroizing<String> {
    Zeroizing::new(format!("[Interface]\nPrivateKey = {}\nAddress = {CLIENT_IP}/32\nDNS = 10.77.0.1\nMTU = 1420\n\n[Peer]\nPublicKey = {}\nPresharedKey = {}\nEndpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n",
        STANDARD.encode(private), STANDARD.encode(public.as_bytes()), STANDARD.encode(psk)))
}

fn packet(source: Ipv4Addr, destination: Ipv4Addr, size: usize, fill: u8) -> Vec<u8> {
    let mut bytes = vec![0; size];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&(size as u16).to_be_bytes());
    bytes[6] = 0x40;
    bytes[8] = 64;
    bytes[9] = 17;
    bytes[12..16].copy_from_slice(&source.octets());
    bytes[16..20].copy_from_slice(&destination.octets());
    let sum = bytes[..20].chunks_exact(2).map(|word| u32::from(u16::from_be_bytes([word[0], word[1]]))).sum::<u32>();
    let sum = (sum & 0xffff) + (sum >> 16);
    let checksum = !(((sum & 0xffff) + (sum >> 16)) as u16);
    bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
    bytes[20..22].copy_from_slice(&4050u16.to_be_bytes());
    bytes[22..24].copy_from_slice(&5050u16.to_be_bytes());
    bytes[24..26].copy_from_slice(&((size - 20) as u16).to_be_bytes());
    // A zero UDP checksum is legal in IPv4.
    bytes[28..].fill(fill);
    bytes
}

#[derive(Default)]
struct State {
    outbound: VecDeque<Vec<u8>>,
    inbound: Vec<Vec<u8>>,
    sent_datagrams: Vec<Vec<u8>>,
    blocked: bool,
    down: bool,
    revoked: bool,
}

struct MockPort {
    udp: UdpSocket,
    state: Rc<RefCell<State>>,
}

impl PacketPort for MockPort {
    fn receive(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let mut state = self.state.borrow_mut();
        if state.revoked { return Ok(0); }
        if state.down { return Err(io::Error::from_raw_os_error(libc::ENETDOWN)); }
        match self.udp.recv(&mut bytes[1..]) {
            Ok(n) => { bytes[0] = OUTER; return Ok(n + 1); }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        if let Some(packet) = state.outbound.pop_front() {
            bytes[0] = INNER;
            bytes[1..packet.len() + 1].copy_from_slice(&packet);
            return Ok(packet.len() + 1);
        }
        Err(ErrorKind::WouldBlock.into())
    }

    fn send(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut state = self.state.borrow_mut();
        if state.down { return Err(io::Error::from_raw_os_error(libc::ENETDOWN)); }
        if state.blocked { return Err(ErrorKind::WouldBlock.into()); }
        match bytes[0] {
            OUTER => {
                assert_eq!(self.udp.send(&bytes[1..])?, bytes.len() - 1);
                state.sent_datagrams.push(bytes[1..].to_vec());
            }
            INNER => state.inbound.push(bytes[1..].to_vec()),
            _ => panic!("unexpected device packet kind"),
        }
        Ok(bytes.len())
    }
}

struct ReferencePeer {
    udp: UdpSocket,
    tunnel: Tunn,
    received: Vec<Vec<u8>>,
    datagram_sizes: Vec<usize>,
}

impl ReferencePeer {
    fn step(&mut self) {
        let mut input = [0u8; MAX_FRAME];
        let mut output = [0u8; 2048];
        while let Ok(n) = self.udp.recv(&mut input) {
            self.datagram_sizes.push(n);
            let result = self.tunnel.decapsulate(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), &input[..n], &mut output);
            match result {
                TunnResult::WriteToNetwork(wire) => { assert_eq!(self.udp.send(wire).unwrap(), wire.len()); }
                TunnResult::WriteToTunnelV4(packet, _) => self.received.push(packet.to_vec()),
                TunnResult::Done => {}
                other => panic!("independent WireGuard peer rejected packet: {other:?}"),
            }
        }
    }

    fn encrypt(&mut self, packet: &[u8]) -> Vec<u8> {
        let mut output = [0u8; 2048];
        match self.tunnel.encapsulate(packet, &mut output) {
            TunnResult::WriteToNetwork(wire) => wire.to_vec(),
            _ => panic!("independent peer session unavailable"),
        }
    }

    fn send(&self, packet: &[u8]) { assert_eq!(self.udp.send(packet).unwrap(), packet.len()); }
}

fn pump(engine: &mut Engine<MockPort>, peer: &mut ReferencePeer, ready: impl Fn(&Engine<MockPort>, &ReferencePeer) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        engine.step().unwrap();
        peer.step();
        if ready(engine, peer) { return; }
        assert!(Instant::now() < deadline, "packet exchange timed out: {:?}", engine.stats());
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn config_and_vpn1_packet_contract() {
    let own = secret();
    let peer = StaticSecret::from(secret());
    let endpoint = "192.0.2.5:51820".parse().unwrap();
    let text = configuration(&own, &PublicKey::from(&peer), &secret(), endpoint);
    let config = Config::read(text.as_bytes()).unwrap();
    assert_eq!(config.policy().device_header().unwrap(), [
        b'V', b'P', b'N', b'1', 10, 77, 0, 2, 192, 0, 2, 5, 10, 77, 0, 1,
        0xca, 0x6c, 0x05, 0x8c,
    ]);
    assert!(Config::parse(&text.replace("0.0.0.0/0", "198.51.100.0/24")).is_err());
    assert!(Config::parse(&text.replace("DNS = 10.77.0.1\n", "")).is_err());
    assert!(Config::parse(&text.replace("MTU = 1420", "MTU = 1500")).is_err());
    assert!(Config::parse(&text.replace("MTU = 1420", "PreUp = echo unexpected")).is_err());
    let provider = text.replace("Address = 10.77.0.2/32", "Address = fd00::2/128, 10.77.0.2/32")
        .replace("DNS = 10.77.0.1", "DNS = fd00::1, 10.77.0.1\nDNS = 10.77.0.3")
        .replace("AllowedIPs = 0.0.0.0/0", "AllowedIPs = 0.0.0.0/0, ::/0")
        .replace("192.0.2.5:51820", "PEER.example.invalid:51820");
    let mut dual_stack = Config::parse(&provider).unwrap();
    dual_stack.policy().validate_profile().unwrap();
    assert!(matches!(&dual_stack.policy().endpoint, Endpoint::Name { name, port: 51820 } if name == "peer.example.invalid"));
    assert!(dual_stack.policy().device_header().is_err());
    assert!(dual_stack.resolve_endpoint("198.18.0.1".parse().unwrap()).is_err());
    assert!(dual_stack.resolve_endpoint(CLIENT_IP).is_err());
    dual_stack.resolve_endpoint("192.0.2.5".parse().unwrap()).unwrap();
    assert_eq!(dual_stack.policy().device_header().unwrap(), config.policy().device_header().unwrap());
    let mut ipv6 = vec![0; 40];
    ipv6[0] = 0x60;
    assert!(!wireguard_violet::engine::allows_inbound(dual_stack.policy(), &ipv6));
    assert!(!wireguard_violet::engine::allows_outbound(dual_stack.policy(), &ipv6));
    assert!(Config::parse(&provider.replace("10.77.0.2/32", "fd00::3/128")).is_err());
    assert!(Config::parse(&provider.replace("10.77.0.1", "fd00::4").replace("10.77.0.3", "fd00::5")).is_err());
    assert!(Config::parse(&provider.replace("PEER.example.invalid", "bad..name")).is_err());
    assert!(Config::parse(&provider.replace("PEER.example.invalid", "10.0x02")).is_err());
    assert!(Config::parse(&provider.replace("PEER.example.invalid", "[2001:db8::5]")).is_err());
    assert!(Config::parse(&format!("{}\n[Peer]\n", *text)).is_err());
}

#[test]
fn persistent_engine_with_independent_wireguard_udp_peer() {
    let client_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let peer_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    client_socket.connect(peer_socket.local_addr().unwrap()).unwrap();
    peer_socket.connect(client_socket.local_addr().unwrap()).unwrap();
    client_socket.set_nonblocking(true).unwrap();
    peer_socket.set_nonblocking(true).unwrap();

    let client_key = secret();
    let peer_key = StaticSecret::from(secret());
    let psk = secret();
    let config = Config::read(configuration(&client_key, &PublicKey::from(&peer_key), &psk, peer_socket.local_addr().unwrap()).as_bytes()).unwrap();
    let peer_tunnel = Tunn::new(peer_key, PublicKey::from(&StaticSecret::from(client_key)), Some(psk), None, 0x1234, None);
    let mut peer = ReferencePeer { udp: peer_socket, tunnel: peer_tunnel, received: vec![], datagram_sizes: vec![] };
    let shared = Rc::new(RefCell::new(State::default()));
    let mut engine = Engine::new(config, MockPort { udp: client_socket, state: shared.clone() }).unwrap();

    // The packet appears before the initial handshake can leave Radio. Both
    // handshake and the queued IP packet must survive transient backpressure.
    let outgoing = packet(CLIENT_IP, REMOTE_IP, 1420, 0x3b);
    shared.borrow_mut().blocked = true;
    shared.borrow_mut().outbound.push_back(outgoing.clone());
    engine.step().unwrap();
    assert!(shared.borrow().sent_datagrams.is_empty());
    shared.borrow_mut().blocked = false;
    pump(&mut engine, &mut peer, |_, peer| !peer.received.is_empty());
    assert_eq!(&peer.received, &[outgoing]);
    assert!(peer.datagram_sizes.contains(&148) && peer.datagram_sizes.contains(&32));
    assert!(engine.handshake_age().is_some());
    println!("PASS independent UDP WireGuard peer, initial handshake, backpressure and queued 1420-byte IP packet");

    let incoming = packet(REMOTE_IP, CLIENT_IP, 1420, 0x69);
    let authentic = peer.encrypt(&incoming);
    let mut tampered = authentic.clone();
    *tampered.last_mut().unwrap() ^= 0x80;
    peer.send(&tampered);
    peer.send(&authentic);
    peer.send(&authentic);
    pump(&mut engine, &mut peer, |engine, _| engine.stats().rejected >= 2 && !shared.borrow().inbound.is_empty());
    assert_eq!(shared.borrow().inbound, vec![incoming]);
    println!("PASS inbound raw IPv4, tamper rejection and replay rejection");

    let invalid_dest = packet(REMOTE_IP, Ipv4Addr::new(10, 77, 0, 99), 80, 0x66);
    let invalid_wire = peer.encrypt(&invalid_dest);
    peer.send(&invalid_wire);
    shared.borrow_mut().outbound.push_back(packet(REMOTE_IP, CLIENT_IP, 80, 0x66));
    shared.borrow_mut().outbound.push_back(packet(CLIENT_IP, REMOTE_IP, 1421, 0x33));
    pump(&mut engine, &mut peer, |engine, _| engine.stats().rejected >= 5);
    assert_eq!(shared.borrow().inbound.len(), 1);
    assert_eq!(peer.received.len(), 1);
    println!("PASS incoming address policy, outgoing source policy and MTU enforcement");

    // A second independent endpoint cannot impersonate the configured UDP peer.
    let rogue = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client_address = peer.udp.peer_addr().unwrap();
    let delivered = engine.stats().received_outer;
    let valid_wire = peer.encrypt(&packet(REMOTE_IP, CLIENT_IP, 80, 0x77));
    rogue.send_to(&valid_wire, client_address).unwrap();
    for _ in 0..10 { engine.step().unwrap(); std::thread::sleep(Duration::from_millis(2)); }
    assert_eq!(engine.stats().received_outer, delivered);
    peer.send(&valid_wire);
    pump(&mut engine, &mut peer, |_, _| shared.borrow().inbound.len() == 2);
    println!("PASS pinned peer UDP endpoint and resumed bidirectional session");

    // Radio may lose Wi-Fi while an encrypted packet is queued. ENETDOWN is
    // a carrier state, not a revoked descriptor: discard stale frames, keep
    // checking the same port, and authenticate a fresh handshake on recovery.
    let sent = shared.borrow().sent_datagrams.len();
    let old_received = peer.received.len();
    shared.borrow_mut().blocked = true;
    shared.borrow_mut().outbound.push_back(packet(CLIENT_IP, REMOTE_IP, 80, 0x5a));
    engine.step().unwrap();
    shared.borrow_mut().down = true;
    shared.borrow_mut().blocked = false;
    for _ in 0..5 { assert!(!engine.step().unwrap()); }
    assert!(engine.carrier_down() && engine.handshake_age().is_none());
    assert_eq!(shared.borrow().sent_datagrams.len(), sent);
    shared.borrow_mut().down = false;
    engine.step().unwrap();
    assert!(engine.handshake_age().is_none(), "previous handshake must not claim recovery");
    pump(&mut engine, &mut peer, |engine, _| engine.handshake_age().is_some());
    assert!(!engine.carrier_down());
    let fresh = packet(CLIENT_IP, REMOTE_IP, 80, 0x6b);
    shared.borrow_mut().outbound.push_back(fresh.clone());
    pump(&mut engine, &mut peer, |_, peer| peer.received.len() > old_received);
    assert_eq!(&peer.received[old_received..], &[fresh]);
    let incoming = packet(REMOTE_IP, CLIENT_IP, 80, 0x6c);
    let wire = peer.encrypt(&incoming);
    peer.send(&wire);
    pump(&mut engine, &mut peer, |_, _| shared.borrow().inbound.len() == 3);
    assert_eq!(&shared.borrow().inbound[2], &incoming);
    println!("PASS same descriptor waits through carrier outage, drops stale output and reauthenticates");

    shared.borrow_mut().down = true;
    assert!(!engine.step().unwrap());
    assert!(engine.carrier_down());
    shared.borrow_mut().revoked = true;
    assert_eq!(engine.step().unwrap_err().kind(), ErrorKind::UnexpectedEof);
    println!("PASS device revocation terminates VPN engine");
}

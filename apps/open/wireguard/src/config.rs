//! Owner-provisioned, single-peer WireGuard client configuration.
use std::{
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    str::FromStr,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use boringtun::x25519::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub const MAX_MTU: usize = 1420;
pub const MIN_MTU: usize = 1280;
const MAX_CONFIG: u64 = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cidr {
    pub address: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.address, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.prefix)).unwrap_or(0);
                u32::from(a) & mask == u32::from(b) & mask
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(self.prefix)).unwrap_or(0);
                u128::from(a) & mask == u128::from(b) & mask
            }
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = value.split_once('/').ok_or("address requires a CIDR prefix")?;
        let address: IpAddr = address.parse().map_err(|_| "invalid IP address")?;
        let prefix: u8 = prefix.parse().map_err(|_| "invalid CIDR prefix")?;
        if prefix > if address.is_ipv4() { 32 } else { 128 } {
            return Err("CIDR prefix out of range");
        }
        Ok(Self { address, prefix })
    }
}

#[derive(Clone)]
pub enum Endpoint {
    Address(SocketAddrV4),
    Name { name: String, port: u16 },
}

impl FromStr for Endpoint {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if let Ok(addr) = value.parse::<SocketAddr>() {
            return match addr {
                SocketAddr::V4(addr) if addr.port() != 0 && usable((*addr.ip()).into()) => Ok(Self::Address(addr)),
                _ => Err("an IPv4 peer endpoint is required"),
            };
        }
        let (name, port) = value.rsplit_once(':').ok_or("endpoint requires a hostname or IPv4 address and UDP port")?;
        let port = port.parse::<u16>().map_err(|_| "invalid peer port")?;
        let name = name.strip_suffix('.').unwrap_or(name);
        if port == 0 || !valid_hostname(name) { return Err("invalid peer hostname or port"); }
        Ok(Self::Name { name: name.to_ascii_lowercase(), port })
    }
}

fn valid_hostname(name: &str) -> bool {
    let last = name.rsplit('.').next().unwrap_or("");
    let numeric_tail = last.bytes().all(|byte| byte.is_ascii_digit()) ||
        (last.get(..2).is_some_and(|prefix| prefix.eq_ignore_ascii_case("0x")) &&
            last[2..].bytes().all(|byte| byte.is_ascii_hexdigit()));
    name.len() <= 253 && name.contains('.') && !numeric_tail && name.split('.').all(|label|
        !label.is_empty() && label.len() <= 63 &&
        !label.starts_with('-') && !label.ends_with('-') &&
        label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
}

// Radio, not the runtime's per-app synthetic DNS addresses, supplies real
// IPv4 endpoints. Never configure its outer PCB to a stand-in address.
fn device_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a != 0 && a != 127 && a < 224 && !(a == 198 && matches!(b, 18 | 19))
}

#[derive(Clone)]
pub struct Policy {
    pub endpoint: Endpoint,
    pub listen_port: u16,
    pub addresses: Vec<Cidr>,
    pub allowed_ips: Vec<Cidr>,
    pub dns: Vec<IpAddr>,
    pub mtu: usize,
}

impl Policy {
    pub fn local_contains(&self, address: IpAddr) -> bool {
        self.addresses.iter().any(|item| item.address == address)
    }

    pub fn peer_contains(&self, address: IpAddr) -> bool {
        self.allowed_ips.iter().any(|item| item.contains(address))
    }

    pub fn resolved_endpoint(&self) -> io::Result<SocketAddrV4> {
        match self.endpoint {
            Endpoint::Address(addr) => Ok(addr),
            Endpoint::Name { .. } => Err(invalid("peer hostname requires native IPv4 resolution")),
        }
    }

    pub fn validate_profile(&self) -> io::Result<()> {
        if !self.addresses.iter().any(|item| matches!(item.address, IpAddr::V4(ip) if device_ipv4(ip))) {
            return Err(invalid("a usable IPv4 tunnel address is required"));
        }
        if matches!(self.endpoint, Endpoint::Address(_)) { self.validate_device()?; }
        Ok(())
    }

    pub fn device_header(&self) -> io::Result<[u8; 20]> {
        let local = self.addresses.iter().find_map(|item| match item.address { IpAddr::V4(ip) => Some(ip), _ => None })
            .ok_or_else(|| invalid("an IPv4 tunnel address is required"))?;
        let endpoint = self.resolved_endpoint()?;
        let dns = self.dns.iter().find_map(|ip| match ip { IpAddr::V4(ip) if device_ipv4(*ip) => Some(*ip), _ => None })
            .ok_or_else(|| invalid("an IPv4 DNS server is required"))?;
        let mut header = [0u8; 20];
        header[..4].copy_from_slice(b"VPN1");
        header[4..8].copy_from_slice(&local.octets());
        header[8..12].copy_from_slice(&endpoint.ip().octets());
        header[12..16].copy_from_slice(&dns.octets());
        header[16..18].copy_from_slice(&endpoint.port().to_be_bytes());
        header[18..20].copy_from_slice(&(self.mtu as u16).to_be_bytes());
        Ok(header)
    }

    /// The image's Radio interface cannot use loopback, multicast or reserved
    /// first-octet addresses for its local address, endpoint or DNS. Keep this
    /// check separate from parsing so independent loopback engine tests work.
    pub fn validate_device(&self) -> io::Result<()> {
        let header = self.device_header()?;
        let unicast = |ip: &[u8]| device_ipv4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]));
        if !unicast(&header[4..8]) || !unicast(&header[8..12]) || !unicast(&header[12..16])
            || header[4..8] == header[8..12] {
            return Err(invalid("VPN addresses must be non-loopback IPv4 unicast addresses"));
        }
        Ok(())
    }
}

// Secrets never implement Debug and are never included in a parser error.
pub struct Config {
    pub(crate) policy: Policy,
    pub(crate) private: StaticSecret,
    pub(crate) peer_public: PublicKey,
    pub(crate) psk: Option<Zeroizing<[u8; 32]>>,
    pub(crate) keepalive: Option<u16>,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn key(value: &str) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let mut decoded = Zeroizing::new([0u8; 32]);
    if value.len() != 44 || STANDARD.decode_slice(value, decoded.as_mut()).ok() != Some(32) {
        return Err("invalid base64 WireGuard key");
    }
    if decoded.iter().all(|byte| *byte == 0) {
        return Err("zero WireGuard key");
    }
    Ok(decoded)
}

fn list<T: FromStr>(value: &str, cap: usize) -> Result<Vec<T>, &'static str> {
    let items: Vec<_> = value.split(',').map(|v| v.trim().parse()).collect::<Result<_, _>>()
        .map_err(|_| "invalid address or prefix list")?;
    if items.is_empty() || items.len() > cap {
        return Err("address list size out of range");
    }
    Ok(items)
}

fn set<T>(field: &mut Option<T>, value: T) -> Result<(), &'static str> {
    if field.is_some() {
        return Err("duplicate field");
    }
    *field = Some(value);
    Ok(())
}

fn append<T>(field: &mut Option<Vec<T>>, value: Vec<T>, cap: usize) -> Result<(), &'static str> {
    let field = field.get_or_insert_with(Vec::new);
    if field.len() + value.len() > cap { return Err("address list size out of range"); }
    field.extend(value);
    Ok(())
}

fn usable(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && ip != IpAddr::V4(Ipv4Addr::BROADCAST)
}

impl Config {
    pub fn policy(&self) -> &Policy { &self.policy }

    /// Called only with the real IPv4 answer from Violet's native Radio.
    /// The engine pins it for the lifetime of this connection.
    pub fn resolve_endpoint(&mut self, ip: Ipv4Addr) -> io::Result<()> {
        let Endpoint::Name { port, .. } = self.policy.endpoint else {
            return Err(invalid("endpoint is already numeric"));
        };
        self.policy.validate_profile()?;
        if !device_ipv4(ip) || self.policy.local_contains(ip.into()) {
            return Err(invalid("peer hostname has no usable IPv4 answer"));
        }
        self.policy.endpoint = Endpoint::Address(SocketAddrV4::new(ip, port));
        Ok(())
    }

    /// Read a bounded config from an already owner-authorized input. The
    /// temporary plaintext buffer is erased on both success and error.
    pub fn read(reader: impl Read) -> io::Result<Self> {
        let mut input = Zeroizing::new(Vec::with_capacity(MAX_CONFIG as usize));
        reader.take(MAX_CONFIG + 1).read_to_end(&mut input)?;
        if input.len() > MAX_CONFIG as usize {
            return Err(invalid("configuration exceeds 16 KiB"));
        }
        let text = std::str::from_utf8(&input).map_err(|_| invalid("configuration is not UTF-8"))?;
        Self::parse(text)
    }

    pub fn parse(text: &str) -> io::Result<Self> {
        let (mut interface, mut peer) = (false, false);
        let (mut private, mut public, mut psk, mut keepalive) = (None, None, None, None);
        let (mut addresses, mut allowed_ips, mut endpoint, mut listen_port, mut dns, mut mtu) =
            (None, None, None, None, None, None);

        for (line_no, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() { continue; }
            let result: Result<(), &'static str> = (|| {
                if line == "[Interface]" && !interface && !peer {
                    interface = true;
                    return Ok(());
                }
                if line == "[Peer]" && interface && !peer {
                    peer = true;
                    return Ok(());
                }
                if !interface || line.starts_with('[') { return Err("unexpected or repeated section"); }
                let (name, value) = line.split_once('=').ok_or("field must use name=value")?;
                let value = value.trim();
                match (peer, name.trim()) {
                    (false, "PrivateKey") => set(&mut private, key(value)?),
                    (false, "Address") => append(&mut addresses, list::<Cidr>(value, 8)?, 8),
                    (false, "DNS") => append(&mut dns, list::<IpAddr>(value, 8)?, 8),
                    (false, "MTU") => set(&mut mtu, value.parse::<usize>().map_err(|_| "invalid MTU")?),
                    (false, "ListenPort") => set(&mut listen_port, value.parse::<u16>().map_err(|_| "invalid listen port")?),
                    (true, "PublicKey") => set(&mut public, key(value)?),
                    (true, "PresharedKey") => set(&mut psk, key(value)?),
                    (true, "Endpoint") => set(&mut endpoint, value.parse::<Endpoint>()?),
                    (true, "AllowedIPs") => append(&mut allowed_ips, list::<Cidr>(value, 64)?, 64),
                    (true, "PersistentKeepalive") => set(&mut keepalive, value.parse::<u16>().map_err(|_| "invalid persistent keepalive")?),
                    _ => Err("unsupported or misplaced field"),
                }
            })();
            result.map_err(|reason| invalid(format!("configuration line {}: {reason}", line_no + 1)))?;
        }
        let private = StaticSecret::from(*private.ok_or_else(|| invalid("PrivateKey is required"))?);
        let peer_public = PublicKey::from(*public.ok_or_else(|| invalid("PublicKey is required"))?);
        if !private.diffie_hellman(&peer_public).was_contributory()
            || PublicKey::from(&private) == peer_public {
            return Err(invalid("invalid or self-referential peer public key"));
        }
        let policy = Policy {
            endpoint: endpoint.ok_or_else(|| invalid("Endpoint is required"))?,
            addresses: addresses.ok_or_else(|| invalid("Address is required"))?,
            allowed_ips: allowed_ips.ok_or_else(|| invalid("AllowedIPs is required"))?,
            listen_port: listen_port.unwrap_or(0),
            dns: dns.unwrap_or_default(),
            mtu: mtu.unwrap_or(MAX_MTU),
        };
        if !(MIN_MTU..=MAX_MTU).contains(&policy.mtu) ||
            policy.addresses.iter().filter(|n| n.address.is_ipv4()).count() != 1 ||
            policy.addresses.iter().any(|n| !usable(n.address)) {
            return Err(invalid("one IPv4 tunnel address and MTU 1280–1420 are required"));
        }
        let default = "0.0.0.0/0".parse::<Cidr>().unwrap();
        let mut v4_routes = policy.allowed_ips.iter().filter(|n| n.address.is_ipv4());
        if v4_routes.next() != Some(&default) || v4_routes.next().is_some() {
            return Err(invalid("Violet system VPN requires AllowedIPs = 0.0.0.0/0"));
        }
        if !policy.dns.iter().any(|ip| matches!(ip, IpAddr::V4(ip) if device_ipv4(*ip))) ||
            policy.dns.iter().any(|&ip| !usable(ip)) {
            return Err(invalid("at least one usable IPv4 DNS server is required"));
        }
        if policy.listen_port != 0 { return Err(invalid("the Radio service assigns the outer UDP source port")); }
        Ok(Self { policy, private, peer_public, psk, keepalive: keepalive.filter(|value| *value != 0) })
    }
}

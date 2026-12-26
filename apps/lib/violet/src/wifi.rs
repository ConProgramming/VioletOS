//! Wi-Fi through the "wifi" commands in /dev/violet/sys (runtime/open/wifi.rs).
//! Anyone may scan and read the state; only /apps/wifi may join or leave.
#[cfg(feature = "net")]
use std::num::NonZeroU32;

use crate::device::{fields, sys};

/// The record a WPA3 or 802.1X join takes (the same file Radio reads).
#[path = "../../../../targets/moto-g-pure/credential.rs"]
pub mod credential;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Security {
    /// WPA2-Personal: needs a password.
    Wpa2,
    /// WPA3-Personal (SAE) only: needs a password.
    Wpa3,
    /// WPA2/WPA3 transition mode: one password for both; Radio uses WPA3.
    Wpa2Wpa3,
    /// WPA2/WPA3-Enterprise (802.1X): an identity, a password or client
    /// certificate, and the authority and name the server must prove.
    Enterprise,
    Open,
    /// Something Radio cannot join (WEP, TKIP-only WPA, OWE, ...).
    Other,
}

impl Security {
    /// Joined with a typed password (WPA2 or WPA3 Personal).
    pub fn personal(self) -> bool {
        matches!(self, Security::Wpa2 | Security::Wpa3 | Security::Wpa2Wpa3)
    }
    /// What the list says about it.
    pub fn label(self) -> &'static str {
        match self {
            Security::Wpa2 => "WPA2",
            Security::Wpa3 => "WPA3",
            Security::Wpa2Wpa3 => "WPA2/WPA3",
            Security::Enterprise => "Enterprise",
            Security::Open => "Open",
            Security::Other => "Not supported",
        }
    }
    /// The details page's name for it.
    pub fn name(self) -> &'static str {
        match self {
            Security::Wpa2 => "WPA2-Personal",
            Security::Wpa3 => "WPA3-Personal",
            Security::Wpa2Wpa3 => "WPA2/WPA3-Personal",
            Security::Enterprise => "WPA2/WPA3-Enterprise",
            Security::Open => "None",
            Security::Other => "Not supported",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Network {
    /// Radio's profile ID for this access point.
    pub id: u32,
    pub channel: u32,
    pub rssi: Option<i8>,
    pub security: Security,
    pub ssid: Vec<u8>,
}

impl Network {
    /// The name to show (an SSID is bytes, almost always UTF-8).
    pub fn name(&self) -> String {
        let s = String::from_utf8_lossy(&self.ssid).into_owned();
        if s.trim().is_empty() { "(hidden network)".to_string() } else { s }
    }
    pub fn bars(&self) -> u32 {
        signal_bars(self.rssi)
    }
    pub fn band(&self) -> &'static str {
        if self.channel == 0 { "" } else if self.channel <= 14 { "2.4 GHz" } else { "5 GHz" }
    }
    /// The channel's centre frequency in MHz (IEEE 802.11: 2407 + 5 n in the 2.4 GHz band, with
    /// channel 14 at 2484, and 5000 + 5 n in the 5 GHz band); 0 for no channel.
    pub fn mhz(&self) -> u32 {
        match self.channel {
            0 => 0,
            14 => 2484,
            n @ 1..=13 => 2407 + 5 * n,
            n => 5000 + 5 * n,
        }
    }
}

pub fn signal_bars(rssi: Option<i8>) -> u32 {
    match rssi {
        Some(-55..=0) => 3,
        Some(-67..=-56) | None => 2,
        Some(-79..=-68) => 1,
        _ => 0,
    }
}

/// What the runtime reports in "wifi".
#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    /// "scanning", "joining" or "leaving" while a request runs.
    pub busy: Option<String>,
    pub auto: bool,
    /// Visible saved profile being auto-joined. Only Settings receives this ID.
    pub target: Option<u32>,
    pub link: String,
    pub channel: u32,
    pub rssi: Option<i8>,
    /// Submitted group-key replies since Radio initialization.
    pub rekeys: u32,
    pub gtk_install_seen: bool,
    pub deauth: u32,
    /// The joined network's profile ID, 0 for none.
    pub connected: u32,
    pub ssid: Vec<u8>,
    /// Radio is hosting Phone Internet instead of joining a network.
    pub hosting: bool,
    /// The last request and its outcome: ("join", false, reason).
    pub last: Option<(String, bool, u32)>,
    /// How the joined network was joined: its key management (8 for WPA3's
    /// SAE) and the Transition Disable bits it sent (bit 0: WPA3 only).
    pub keys: u32,
    pub transition_disable: u32,
    /// The joined link's addresses, as far as Radio reports them (empty when
    /// it does not, and for every app but Settings): this phone's address
    /// with its prefix length ("192.168.1.23/24"), the router, the DNS
    /// server, the Wi-Fi address the phone joined with and the access point's.
    pub ip: String,
    pub router: String,
    pub dns: String,
    pub mac: String,
    pub ap: String,
    /// The link's mode, 0 each when not known: the Wi-Fi generation (1 for 802.11a/b/g, 4 for
    /// 802.11n, 5 for 802.11ac, 6 for 802.11ax), the spatial streams and the channel width in MHz.
    pub generation: u32,
    pub streams: u32,
    pub width: u32,
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn state() -> State {
    let f = fields(&sys("wifi"));
    let get = |k: &str| f.get(k).map(String::as_str).unwrap_or("");
    State {
        link: get("link").into(),
        channel: get("channel").parse().unwrap_or(0),
        rssi: get("rssi").parse().ok().filter(|v| *v < 0),
        rekeys: get("rekeys").parse().unwrap_or(0),
        gtk_install_seen: get("gtk_install_seen") == "1",
        deauth: get("deauth").parse().unwrap_or(0),
        auto: get("auto") == "1",
        target: get("target").parse().ok().filter(|&id| id != 0),
        busy: Some(get("state")).filter(|s| !s.is_empty() && *s != "idle").map(String::from),
        connected: get("connected").parse().unwrap_or(0),
        ssid: unhex(get("ssid")).unwrap_or_default(),
        hosting: get("hosting") == "1",
        last: match get("last") {
            "" | "-" => None,
            what => Some((what.to_string(), get("result") == "ok", get("reason").parse().unwrap_or(0))),
        },
        keys: get("keys").parse().unwrap_or(0),
        transition_disable: get("td").parse().unwrap_or(0),
        ip: get("ip").into(),
        router: get("router").into(),
        dns: get("dns").into(),
        mac: get("mac").into(),
        ap: get("ap").into(),
        generation: get("gen").parse().unwrap_or(0),
        streams: get("streams").parse().unwrap_or(0),
        width: get("width").parse().unwrap_or(0),
    }
}

impl State {
    /// Whether `n` is the joined network. Radio tries every access point with
    /// the chosen name, so the one it joined can differ from the one chosen.
    pub fn is_joined(&self, n: &Network) -> bool {
        self.connected != 0 && (n.id == self.connected || (!self.ssid.is_empty() && n.ssid == self.ssid))
    }
}

/// Start a scan; poll `state()` until it is no longer busy, then read `networks()`.
pub fn scan() -> Result<(), String> {
    answer(sys("wifi scan"))
}

/// The networks from the last scan, one entry per name (the first access point
/// seen for it: Radio tries each one with that name when joining).
pub fn networks() -> Vec<Network> {
    let mut out: Vec<Network> = Vec::new();
    for line in sys("wifi list").lines() {
        let f = fields(line);
        let Some(id) = f.get("id").and_then(|v| v.parse().ok()) else { continue };
        let ssid = f.get("ssid").and_then(|v| unhex(v)).unwrap_or_default();
        if !ssid.is_empty() && out.iter().any(|n| n.ssid == ssid) {
            continue;
        }
        out.push(Network {
            id,
            rssi: f.get("rssi").and_then(|v| v.parse().ok()),
            channel: f.get("channel").and_then(|v| v.parse().ok()).unwrap_or(0),
            security: match f.get("security").map(String::as_str) {
                Some("wpa2") => Security::Wpa2,
                Some("wpa3") => Security::Wpa3,
                Some("wpa2-wpa3") => Security::Wpa2Wpa3,
                Some("enterprise") => Security::Enterprise,
                Some("open") => Security::Open,
                _ => Security::Other,
            },
            ssid,
        });
    }
    out
}

/// Start joining network `id`, with its WPA2 key when it has one and its
/// credential (WPA3, Enterprise) when it needs one.
pub fn join(id: u32, key: Option<&[u8; 32]>, credential: Option<&[u8]>) -> Result<(), String> {
    let key = key.map_or_else(|| "-".to_string(), |k| hex(k));
    match credential {
        Some(c) => answer(sys(&format!("wifi join {id} {key} {}", hex(c)))),
        None if key == "-" => answer(sys(&format!("wifi join {id}"))),
        None => answer(sys(&format!("wifi join {id} {key}"))),
    }
}

/// A WPA3-Personal credential: the password (SAE needs it itself, not the
/// PBKDF2 key). `flags`: credential::FLAG_SAE_ONLY once the network is known
/// to take WPA3.
pub fn sae_credential(ssid: &[u8], password: &str, flags: u8) -> Option<Vec<u8>> {
    let c = credential::Credential {
        ssid,
        method: credential::METHOD_SAE,
        password: password.as_bytes(),
        flags,
        ..Default::default()
    };
    record(&c)
}

/// The record for `c`, if it is complete.
pub fn record(c: &credential::Credential) -> Option<Vec<u8>> {
    let mut out = vec![0u8; credential::MAX];
    let n = credential::build(c, &mut out)?;
    out.truncate(n);
    Some(out)
}

/// `record` with `flags` added (a network found to take WPA3).
pub fn with_flags(record: &[u8], flags: u8) -> Option<Vec<u8>> {
    let mut out = vec![0u8; credential::MAX];
    let n = credential::with_flags(record, flags, &mut out)?;
    out.truncate(n);
    Some(out)
}

/// What goes out before PEAP's tunnel exists: "anonymous" with the
/// identity's realm, so the account name is only sent inside it.
pub fn anonymous(identity: &str) -> String {
    match identity.rsplit_once('@') {
        Some((_, realm)) if !realm.is_empty() => format!("anonymous@{realm}"),
        _ => "anonymous".to_string(),
    }
}

/// Where certificates for Enterprise networks are kept: a network's
/// authority (DER or PEM: .der, .pem, .crt, .cer), and for EAP-TLS a client
/// certificate with its private key beside it (NAME.key, DER or PEM).
pub const CERTIFICATES: &str = "/data/certificates";

/// A certificate file: its name, the DER bytes, and the DER private key
/// beside it if there is one.
#[derive(Clone, Debug, PartialEq)]
pub struct Certificate {
    pub name: String,
    pub der: Vec<u8>,
    pub key: Option<Vec<u8>>,
}

/// The certificates in CERTIFICATES, by name.
pub fn certificates() -> Vec<Certificate> {
    let mut out = Vec::new();
    let Ok(dir) = std::fs::read_dir(CERTIFICATES) else { return out };
    let mut names: Vec<String> = dir.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect();
    names.sort();
    for name in &names {
        let Some((stem, ext)) = name.rsplit_once('.') else { continue };
        if !matches!(ext, "der" | "pem" | "crt" | "cer") {
            continue;
        }
        let Some(cert) = std::fs::read(format!("{CERTIFICATES}/{name}")).ok().and_then(|b| der(&b, "CERTIFICATE")) else { continue };
        let key = std::fs::read(format!("{CERTIFICATES}/{stem}.key")).ok().and_then(|b| der(&b, "PRIVATE KEY"));
        out.push(Certificate { name: stem.to_string(), der: cert, key });
    }
    out
}

/// DER bytes from a DER file, or from the first PEM block whose label ends
/// with `label` ("CERTIFICATE"; "PRIVATE KEY" also takes "RSA PRIVATE KEY"
/// and "EC PRIVATE KEY").
pub fn der(bytes: &[u8], label: &str) -> Option<Vec<u8>> {
    if bytes.first() == Some(&0x30) {
        return Some(bytes.to_vec());
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.lines().map(str::trim);
    loop {
        let line = lines.next()?;
        if line.starts_with("-----BEGIN ") && line.trim_end_matches('-').ends_with(label) {
            break;
        }
    }
    let body: String = lines.take_while(|l| !l.starts_with("-----END ")).collect();
    base64(&body)
}

fn base64(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for c in text.bytes().filter(|c| !c.is_ascii_whitespace()) {
        if c == b'=' {
            break;
        }
        acc = acc << 6 | u32::from(value(c)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    (!out.is_empty()).then_some(out)
}

pub fn leave() -> Result<(), String> {
    answer(sys("wifi leave"))
}

/// Have Radio drop the WPA3 password or Enterprise sign-in it holds (after
/// Forget; a leave does it too).
pub fn forget() -> Result<(), String> {
    answer(sys("wifi forget"))
}

fn answer(a: String) -> Result<(), String> {
    if a == "ok" { Ok(()) } else { Err(a.trim_start_matches("error ").to_string()) }
}

/// The WPA2 pairwise master key: PBKDF2-HMAC-SHA1 of the passphrase, salted
/// with the SSID, 4096 rounds (IEEE 802.11i). The password never leaves the app.
#[cfg(feature = "net")]
pub fn pmk(ssid: &[u8], passphrase: &str) -> [u8; 32] {
    let mut key = [0u8; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA1,
        NonZeroU32::new(4096).unwrap(),
        ssid,
        passphrase.as_bytes(),
        &mut key,
    );
    key
}

/// A WPA2 passphrase is 8 to 63 printable ASCII characters.
pub fn valid_passphrase(p: &str) -> bool {
    (8..=63).contains(&p.len()) && p.bytes().all(|b| (32..127).contains(&b))
}

/// A WPA3-only (SAE) password may be shorter: 1 to 63 printable characters
/// here (what the keyboard types).
pub fn valid_sae_password(p: &str) -> bool {
    (1..=63).contains(&p.len()) && p.bytes().all(|b| (32..127).contains(&b))
}

/// Why a join failed, for people (reasons from runtime/protocol.rs).
pub fn reason(code: u32) -> &'static str {
    match code {
        52 => "Wrong password. Check it and try again.",
        53 => "Connected, but the network gave no address.",
        49 => "The network is out of range. Scan again.",
        47 | 48 => "The network didn't answer. Move closer and try again.",
        57 => "The network didn't finish connecting. Try again.",
        50 => "This network needs its password.",
        61 => "The network's server wasn't trusted. Check the certificate, the server name and the date.",
        62 => "The network refused the sign-in. Check the identity and password.",
        63 => "This network uses WPA3, but this access point offered only WPA2.",
        2 => "Radio refused this network.",
        3 => "Wi-Fi is unavailable right now.",
        _ => "Couldn't connect. Try again.",
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "net")]
    #[test]
    fn pmk_matches_ieee_test_vector() {
        // IEEE 802.11i-2004, H.4.1: "password" and "IEEE".
        let key = super::pmk(b"IEEE", "password");
        assert_eq!(super::hex(&key), "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e");
    }

    #[test]
    fn pem_and_der_certificates_read_the_same() {
        let der = vec![0x30, 0x03, 0x02, 0x01, 0x05];
        assert_eq!(super::der(&der, "CERTIFICATE"), Some(der.clone()));
        let pem = "junk\n-----BEGIN CERTIFICATE-----\nMAMCAQU=\n-----END CERTIFICATE-----\n";
        assert_eq!(super::der(pem.as_bytes(), "CERTIFICATE"), Some(der.clone()));
        let key = "-----BEGIN EC PRIVATE KEY-----\nMAMCAQU=\n-----END EC PRIVATE KEY-----";
        assert_eq!(super::der(key.as_bytes(), "PRIVATE KEY"), Some(der));
        assert_eq!(super::der(b"-----BEGIN CERTIFICATE-----\n!!\n", "CERTIFICATE"), None);
        assert_eq!(super::anonymous("rose@violet.test"), "anonymous@violet.test");
        assert_eq!(super::anonymous("rose"), "anonymous");
    }

    #[test]
    fn a_wpa3_credential_carries_the_password() {
        let c = super::sae_credential(b"Home", "correct horse", 0).unwrap();
        let parsed = super::credential::parse(&c).unwrap();
        assert_eq!((parsed.ssid, parsed.password, parsed.flags), (&b"Home"[..], &b"correct horse"[..], 0));
        let only = super::with_flags(&c, super::credential::FLAG_SAE_ONLY).unwrap();
        assert_eq!(super::credential::parse(&only).unwrap().flags, super::credential::FLAG_SAE_ONLY);
    }
}

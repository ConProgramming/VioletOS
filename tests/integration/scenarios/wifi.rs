//! WPA3-Personal (SAE) and 802.1X (PEAP, EAP-TLS) joins: Radio's handset
//! station code (tests/integration/radio, the shipped targets/moto-g-pure
//! sources) against a software access point, and the way a network's
//! credential travels from Settings' saved networks through the Open Runtime
//! (runtime/open/wifi.rs, shipped) to Radio.
use crate::kernel;
use crate::open::{fs::Fs, wifi::Wifi};
use crate::protocol::*;
use crate::radio::ap::{self, beacon, hex, Ap, Many, Plug, Server};
use crate::radio::credential::{self, Credential};
use crate::radio::join::{self, Env, Method};
use crate::radio::passive_scan::{AccessPoint, Results};
use crate::radio::wlan_axi::Axi;
use crate::radio::{eap, radio_io};
use crate::world::serve_through_runtime;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

const STATION: [u8; 6] = [2, 17, 34, 51, 68, 85];
const BSSID: [u8; 6] = [2, 5, 6, 7, 8, 9];
const SSID: &[u8] = b"wpa3 test";
/// RSN bodies after the ciphers: SAE alone with MFPC and MFPR; PSK and SAE
/// with MFPC (transition mode); PSK alone; 802.1X with SHA-256 and MFPR.
const SAE_ONLY: &[u8] = &[1, 0, 0, 0x0f, 0xac, 8, 0xc0, 0];
const TRANSITION: &[u8] = &[2, 0, 0, 0x0f, 0xac, 2, 0, 0x0f, 0xac, 8, 0x80, 0];
const TRANSITION_NO_MFP: &[u8] = &[2, 0, 0, 0x0f, 0xac, 2, 0, 0x0f, 0xac, 8, 0, 0];
const PSK_ONLY: &[u8] = &[1, 0, 0, 0x0f, 0xac, 2, 0, 0];
const ENTERPRISE: &[u8] = &[2, 0, 0, 0x0f, 0xac, 1, 0, 0x0f, 0xac, 5, 0xc0, 0];
/// RSN Extension: SAE hash-to-element.
const RSNXE_H2E: &[u8] = &[244, 1, 0x20];
/// BSS membership selector 123 (H2E only), as an extended rate.
const H2E_ONLY: &[u8] = &[50, 1, 0x80 | 123];

/// The access point as Radio's scan keeps it.
fn scanned(bssid: [u8; 6], rsn: &[u8], extra: &[u8]) -> AccessPoint {
    let mut r = Results::default();
    r.frame(&beacon(bssid, SSID, 6, rsn, extra));
    assert_eq!(r.ap_count, 1, "the scan keeps it");
    r.aps[0]
}

/// What join.rs gets from Radio: scripted random numbers, memory for TLS,
/// the clock, and a stand-in for hostap's 4-way handshake that records the
/// keys it was handed.
struct TestEnv {
    randoms: VecDeque<[u8; 32]>,
    counter: u8,
    tls: Vec<u64>,
    unix: u64,
    eap: Option<eap::Eap>,
    handed: Option<([u8; 32], Option<[u8; 16]>, AccessPoint)>,
    transition_disable: u8,
    /// WPA2 handshakes run (the links), and what they answer.
    psk: Vec<AccessPoint>,
    psk_result: Result<(), u32>,
    /// The channels tried, as Radio records them.
    tried: Vec<u32>,
}

impl TestEnv {
    fn new() -> TestEnv {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        TestEnv {
            randoms: VecDeque::new(),
            counter: 0,
            tls: vec![0u64; 8192],
            unix: now,
            eap: None,
            handed: None,
            transition_disable: 0,
            psk: Vec::new(),
            psk_result: Ok(()),
            tried: Vec::new(),
        }
    }
}

impl Env for TestEnv {
    fn random(&mut self, out: &mut [u8]) -> bool {
        if out.len() == 32 {
            if let Some(r) = self.randoms.pop_front() {
                out.copy_from_slice(&r);
                return true;
            }
        }
        for b in out.iter_mut() {
            self.counter = self.counter.wrapping_add(1);
            *b = self.counter.wrapping_mul(29) ^ 0x6b;
        }
        out[0] &= 0x7f;
        true
    }
    fn tls_memory(&mut self) -> (*mut u8, usize) {
        (self.tls.as_mut_ptr() as *mut u8, self.tls.len() * 8)
    }
    fn unix_time(&mut self) -> u64 {
        self.unix
    }
    fn eap_slot(&mut self) -> &mut Option<eap::Eap> {
        &mut self.eap
    }
    fn handshake(&mut self, _: &mut Axi, link: &AccessPoint, pmk: &[u8; 32], pmkid: Option<&[u8; 16]>) -> Result<u8, u32> {
        self.handed = Some((*pmk, pmkid.copied(), *link));
        Ok(self.transition_disable)
    }
    fn psk_handshake(&mut self, _: &mut Axi, link: &AccessPoint) -> Result<(), u32> {
        self.psk.push(*link);
        self.psk_result
    }
    fn tried(&mut self, channels: u32) {
        self.tried.push(channels);
    }
}

/// The register model with `ap` on the air, and the station started on it.
fn on_air(ap: &Rc<RefCell<Ap>>, station: [u8; 6]) -> Axi {
    radio_io::reset();
    radio_io::with(|m| m.air = Some(Box::new(Plug(ap.clone()))));
    Axi::started(station)
}

fn sae_credential(password: &[u8], flags: u8) -> Vec<u8> {
    let c = Credential { ssid: SSID, method: credential::METHOD_SAE, password, flags, ..Default::default() };
    let mut out = vec![0u8; credential::MAX];
    let n = credential::build(&c, &mut out).unwrap();
    out.truncate(n);
    out
}

/// The RSN element's key management and capabilities in the station's association request.
fn sent_rsn(ap: &Rc<RefCell<Ap>>) -> (u8, u16, bool) {
    let elements = ap.borrow().association.clone().expect("the station associated");
    let mut rest = &elements[..];
    let (mut akm, mut caps, mut rsnxe) = (0, 0, false);
    while rest.len() >= 2 {
        let (id, n) = (rest[0], rest[1] as usize);
        let v = &rest[2..2 + n];
        if id == 48 {
            // version, group, one pairwise suite, one key management, capabilities
            akm = v[17];
            caps = u16::from_le_bytes([v[18], v[19]]);
        }
        if id == 244 {
            rsnxe = v == [0x20];
        }
        rest = &rest[2 + n..];
    }
    (akm, caps, rsnxe)
}

#[test]
fn wpa3_joins_with_the_annex_j10_exchange() {
    // Annex J.10's addresses have the group bit set, which a scan would not
    // keep: the access point is scanned under another address and given the
    // annex's.
    let mut link = scanned(BSSID, SAE_ONLY, &[]);
    link.bssid = ap::J10_AP;
    let air = Ap::new(ap::J10_AP, ap::J10_STA, ap::Sae::Vector, None);
    let mut axi = on_air(&air, ap::J10_STA);
    let record = {
        let c = Credential { ssid: SSID, method: credential::METHOD_SAE, password: ap::J10_PASSWORD, ..Default::default() };
        let mut out = vec![0u8; 256];
        let n = credential::build(&c, &mut out).unwrap();
        out.truncate(n);
        out
    };
    let c = credential::parse(&record).unwrap();
    let (planned, method) = join::plan(&link, Some(&c), false).unwrap();
    assert_eq!((method, planned.akm, planned.mfp), (Method::Sae { h2e: false }, 8, 2));
    let mut env = TestEnv::new();
    env.randoms.push_back(hex(ap::J10_RAND).try_into().unwrap());
    env.randoms.push_back(hex(ap::J10_MASK).try_into().unwrap());
    let joined = join::run(&mut axi, &planned, method, &c, &mut env).expect("joined");
    assert_eq!(joined.aid, 3);
    let (pmk, pmkid, handed) = env.handed.unwrap();
    assert_eq!(pmk.to_vec(), hex(ap::J10_PMK), "the PMK is the annex's");
    assert_eq!(pmkid.unwrap().to_vec(), hex(ap::J10_PMKID), "and so is the PMKID");
    assert_eq!(air.borrow().pmk, Some(pmk), "the access point accepted the station's confirm");
    assert_eq!(handed.akm, 8);
    // Association: SAE in the RSN element with management frame protection
    // capable and required (the access point requires it).
    assert_eq!(sent_rsn(&air), (8, 0xc0, false));
    assert_eq!(air.borrow().sae_frames.len(), 2, "one commit, one confirm");
}

#[test]
fn wpa3_with_hash_to_element_and_an_anti_clogging_token() {
    for (extra, h2e_only) in [(RSNXE_H2E.to_vec(), false), ([RSNXE_H2E, H2E_ONLY].concat(), true)] {
        let link = scanned(BSSID, SAE_ONLY, &extra);
        assert!(link.sae && link.h2e && link.h2e_only == h2e_only);
        let air = Ap::new(BSSID, STATION, ap::Sae::Peer { password: b"correct horse".to_vec(), h2e: true, token: true, state: None, tokens_sent: 0 }, None);
        let mut axi = on_air(&air, STATION);
        let record = sae_credential(b"correct horse", 0);
        let c = credential::parse(&record).unwrap();
        let (planned, method) = join::plan(&link, Some(&c), false).unwrap();
        assert_eq!(method, Method::Sae { h2e: true });
        let mut env = TestEnv::new();
        join::run(&mut axi, &planned, method, &c, &mut env).expect("joined");
        let (pmk, pmkid, _) = env.handed.unwrap();
        assert_eq!((Some(pmk), pmkid), (air.borrow().pmk, air.borrow().pmkid));
        // The token was asked for and sent back (three SAE frames), and the
        // association request says the station used hash-to-element.
        assert_eq!(air.borrow().sae_frames.len(), 3);
        assert_eq!(sent_rsn(&air), (8, 0xc0, true));
    }
    // Hunting-and-pecking with a transition-mode access point (frame
    // protection capable, not required): SAE, protected.
    let link = scanned(BSSID, TRANSITION, &[]);
    let air = Ap::new(BSSID, STATION, ap::Sae::Peer { password: b"correct horse".to_vec(), h2e: false, token: false, state: None, tokens_sent: 0 }, None);
    let mut axi = on_air(&air, STATION);
    let record = sae_credential(b"correct horse", 0);
    let c = credential::parse(&record).unwrap();
    let (planned, method) = join::plan(&link, Some(&c), true).unwrap();
    assert_eq!((method, planned.mfp), (Method::Sae { h2e: false }, 1));
    let mut env = TestEnv::new();
    join::run(&mut axi, &planned, method, &c, &mut env).expect("joined");
    assert_eq!(Some(env.handed.unwrap().0), air.borrow().pmk);
    assert_eq!(sent_rsn(&air), (8, 0x80, false));
}

#[test]
fn a_wrong_wpa3_password_and_a_silent_access_point_are_told_apart() {
    let link = scanned(BSSID, SAE_ONLY, &[]);
    let record = sae_credential(b"wrong horse", 0);
    let c = credential::parse(&record).unwrap();
    let (planned, method) = join::plan(&link, Some(&c), false).unwrap();
    // The access point answers the commit, then drops a confirm it cannot verify.
    let air = Ap::new(BSSID, STATION, ap::Sae::Peer { password: b"correct horse".to_vec(), h2e: false, token: false, state: None, tokens_sent: 0 }, None);
    let mut axi = on_air(&air, STATION);
    let mut env = TestEnv::new();
    assert_eq!(join::run(&mut axi, &planned, method, &c, &mut env).err(), Some(JOIN_AUTH));
    assert!(env.handed.is_none() && air.borrow().pmk.is_none());
    // Retransmitted, then given up inside the channel grant.
    let confirms = air.borrow().sae_frames.iter().filter(|f| f[2] == 2).count();
    assert!((2..=6).contains(&confirms), "{confirms} confirms");
    // Nobody answers at all.
    let air = Ap::new(BSSID, STATION, ap::Sae::Silent, None);
    let mut axi = on_air(&air, STATION);
    assert_eq!(join::run(&mut axi, &planned, method, &c, &mut TestEnv::new()).err(), Some(JOIN_NO_ANSWER));
    assert!(air.borrow().association.is_none(), "no association without SAE");
}

#[test]
fn transition_mode_prefers_wpa3_and_a_network_known_to_take_it_never_falls_back() {
    let record = sae_credential(b"correct horse", 0);
    let c = credential::parse(&record).unwrap();
    let only = sae_credential(b"correct horse", credential::FLAG_SAE_ONLY);
    let known = credential::parse(&only).unwrap();
    let plan = |rsn: &[u8], c: &Credential, psk: bool| join::plan(&scanned(BSSID, rsn, &[]), Some(c), psk).map(|(l, m)| (m, l.akm, l.mfp));
    // SAE where it can be used, PSK only where it cannot and the key is at hand.
    assert_eq!(plan(TRANSITION, &c, true), Ok((Method::Sae { h2e: false }, 8, 1)));
    assert_eq!(plan(TRANSITION_NO_MFP, &c, true), Ok((Method::Psk, 2, 0)));
    assert_eq!(plan(PSK_ONLY, &c, true), Ok((Method::Psk, 2, 0)));
    assert_eq!(plan(PSK_ONLY, &c, false), Err(JOIN_NO_KEY));
    // Known to take WPA3: a same-named access point offering only WPA2 gets nothing.
    assert_eq!(plan(PSK_ONLY, &known, true), Err(JOIN_DOWNGRADE));
    assert_eq!(plan(TRANSITION_NO_MFP, &known, true), Err(JOIN_DOWNGRADE));
    assert_eq!(plan(TRANSITION, &known, true), Ok((Method::Sae { h2e: false }, 8, 1)));
    // H2E only: SAE by hash-to-element, never PSK.
    let h2e_only = scanned(BSSID, TRANSITION, &[RSNXE_H2E, H2E_ONLY].concat());
    assert_eq!(join::plan(&h2e_only, Some(&c), true).map(|(_, m)| m), Ok(Method::Sae { h2e: true }));
    // No credential: a WPA3-only or Enterprise access point needs one.
    assert_eq!(join::plan(&scanned(BSSID, SAE_ONLY, &[]), None, true).err(), Some(JOIN_NO_KEY));
    assert_eq!(join::plan(&scanned(BSSID, ENTERPRISE, &[]), None, true).err(), Some(JOIN_NO_KEY));
    assert_eq!(join::plan(&scanned(BSSID, PSK_ONLY, &[]), None, true).map(|(_, m)| m), Ok(Method::Psk));
}

#[test]
fn the_scan_keeps_wpa3_and_enterprise_networks() {
    let a = scanned(BSSID, SAE_ONLY, RSNXE_H2E);
    assert!(a.sae && !a.wpa2_psk_ccmp && !a.eap && a.h2e && !a.h2e_only && a.joinable());
    assert_eq!(&a.rsnxe[..a.rsnxe_len], RSNXE_H2E);
    let t = scanned(BSSID, TRANSITION, &[]);
    assert!(t.sae && t.wpa2_psk_ccmp && (t.akm, t.mfp) == (2, 0), "WPA2 keeps what it always agreed");
    let n = scanned(BSSID, TRANSITION_NO_MFP, &[]);
    assert!(!n.sae && n.wpa2_psk_ccmp, "SAE needs frame protection");
    let e = scanned(BSSID, ENTERPRISE, &[]);
    assert!(e.eap && !e.sae && !e.wpa2_psk_ccmp && e.joinable());
    // SAE with a group management cipher Radio lacks, required: not joinable.
    let bad = scanned(BSSID, &[1, 0, 0, 0x0f, 0xac, 8, 0xc0, 0, 0, 0, 0, 0x0f, 0xac, 12], &[]);
    assert!(!bad.sae && !bad.joinable());
}

// ------------------------------------------- the whole join (radio.rs)

/// A scan of access points named SSID: (address, channel, RSN body).
fn scan_of(aps: &[([u8; 6], u8, &[u8])]) -> Results {
    let mut r = Results::default();
    for (bssid, channel, rsn) in aps {
        r.frame(&beacon(*bssid, SSID, *channel, rsn, &[]));
    }
    assert_eq!(r.ap_count, aps.len(), "the scan keeps each");
    r
}

fn peer(password: &[u8]) -> ap::Sae {
    ap::Sae::Peer { password: password.to_vec(), h2e: false, token: false, state: None, tokens_sent: 0 }
}

/// Several access points on the air, and the station started.
fn all_on_air(aps: &[&Rc<RefCell<Ap>>]) -> Axi {
    radio_io::reset();
    let many = Many(aps.iter().map(|a| (*a).clone()).collect());
    radio_io::with(|m| m.air = Some(Box::new(many)));
    Axi::started(STATION)
}

#[test]
fn transition_mode_falls_back_to_wpa2_on_the_same_access_point() {
    let r = scan_of(&[(BSSID, 6, TRANSITION)]);
    let record = sae_credential(b"correct horse", 0);
    let c = credential::parse(&record).unwrap();
    // SAE goes unanswered (the firmware passing no SAE frames) or is
    // refused: WPA2 with the PSK on the same access point, as a network
    // without a credential joins.
    for sae in [ap::Sae::Silent, peer(b"other horse")] {
        let air = Ap::new(BSSID, STATION, sae, None);
        let mut axi = on_air(&air, STATION);
        let mut env = TestEnv::new();
        let j = join::secure(&mut axi, &r.aps[..r.ap_count], &r.aps[0], &c, true, &mut env).expect("joined with WPA2");
        assert_eq!((j.link.akm, j.link.mfp, j.transition_disable), (2, 0, 0), "the link the scan agreed for WPA2");
        assert_eq!(env.psk.len(), 1);
        assert!(env.handed.is_none(), "no SAE key");
        assert!(!air.borrow().sae_frames.is_empty(), "SAE was tried first");
        assert_eq!(sent_rsn(&air).0, 2, "associated for PSK");
    }
    // Without the PSK, or for a network known to take WPA3: no fallback.
    let only = sae_credential(b"correct horse", credential::FLAG_SAE_ONLY);
    let known = credential::parse(&only).unwrap();
    for (c, psk) in [(&c, false), (&known, true)] {
        let air = Ap::new(BSSID, STATION, ap::Sae::Silent, None);
        let mut axi = on_air(&air, STATION);
        let mut env = TestEnv::new();
        assert_eq!(join::secure(&mut axi, &r.aps[..r.ap_count], &r.aps[0], c, psk, &mut env).err(), Some(JOIN_NO_ANSWER));
        assert!(env.psk.is_empty() && air.borrow().association.is_none());
    }
    // WPA2 refuses the key as well: a wrong password, and the join ends.
    let air = Ap::new(BSSID, STATION, peer(b"other horse"), None);
    let mut axi = on_air(&air, STATION);
    let mut env = TestEnv::new();
    env.psk_result = Err(JOIN_AUTH);
    assert_eq!(join::secure(&mut axi, &r.aps[..r.ap_count], &r.aps[0], &c, true, &mut env).err(), Some(JOIN_AUTH));
    // A WPA2-only access point with the name is joined with the PSK straight away.
    let r = scan_of(&[(BSSID, 6, PSK_ONLY)]);
    let air = Ap::new(BSSID, STATION, ap::Sae::Silent, None);
    let mut axi = on_air(&air, STATION);
    let mut env = TestEnv::new();
    join::secure(&mut axi, &r.aps[..r.ap_count], &r.aps[0], &c, true, &mut env).expect("joined");
    assert!(air.borrow().sae_frames.is_empty() && env.psk.len() == 1);
}

#[test]
fn every_access_point_with_the_name_is_tried_5_ghz_first() {
    const B2: [u8; 6] = [2, 5, 6, 7, 8, 10];
    const B3: [u8; 6] = [2, 5, 6, 7, 8, 11];
    let record = sae_credential(b"correct horse", 0);
    let c = credential::parse(&record).unwrap();
    // A 2.4 GHz one comes first in the scan, but the 5 GHz one is tried
    // first; it and the first 2.4 GHz one do not answer, and the last joins.
    let r = scan_of(&[(BSSID, 6, SAE_ONLY), (B3, 36, SAE_ONLY), (B2, 11, SAE_ONLY)]);
    let good = Ap::new(B2, STATION, peer(b"correct horse"), None);
    let (quiet, quieter) = (Ap::new(B3, STATION, ap::Sae::Silent, None), Ap::new(BSSID, STATION, ap::Sae::Silent, None));
    let mut axi = all_on_air(&[&good, &quiet, &quieter]);
    let mut env = TestEnv::new();
    let j = join::secure(&mut axi, &r.aps[..r.ap_count], &r.aps[0], &c, false, &mut env).expect("joined");
    assert_eq!((j.link.bssid, j.link.channel, j.link.akm), (B2, 11, 8));
    assert_eq!(env.tried, vec![36, 36 << 8 | 6, 36 << 16 | 6 << 8 | 11], "channels tried, last in the low byte");
    assert_eq!(Some(env.handed.unwrap().0), good.borrow().pmk);
    // A refused password on the first ends the join: the next never hears
    // from the station.
    let r = scan_of(&[(BSSID, 6, SAE_ONLY), (B3, 36, SAE_ONLY)]);
    let wrong = Ap::new(B3, STATION, peer(b"other horse"), None);
    let good = Ap::new(BSSID, STATION, peer(b"correct horse"), None);
    let mut axi = all_on_air(&[&wrong, &good]);
    let mut env = TestEnv::new();
    assert_eq!(join::secure(&mut axi, &r.aps[..r.ap_count], &r.aps[0], &c, false, &mut env).err(), Some(JOIN_AUTH));
    assert!(good.borrow().sae_frames.is_empty());
    assert_eq!(env.tried, vec![36]);
    // No access point with the name.
    let other = Results::default();
    let mut env = TestEnv::new();
    assert_eq!(join::secure(&mut axi, &other.aps[..0], &r.aps[0], &c, false, &mut env).err(), Some(JOIN_NOT_FOUND));
}

#[test]
fn a_dropped_wpa3_or_enterprise_link_joins_again_with_its_credential() {
    // radio.rs relink: join_one on the link that was joined.
    let r = scan_of(&[(BSSID, 6, TRANSITION)]);
    let air = Ap::new(BSSID, STATION, peer(b"correct horse"), None);
    let mut axi = on_air(&air, STATION);
    let record = sae_credential(b"correct horse", 0);
    let c = credential::parse(&record).unwrap();
    let mut env = TestEnv::new();
    let j = join::secure(&mut axi, &r.aps[..r.ap_count], &r.aps[0], &c, true, &mut env).expect("joined");
    assert_eq!(j.link.akm, 8);
    let first = air.borrow().pmk;
    air.borrow_mut().sae = peer(b"correct horse");
    let again = join::join_one(&mut axi, &j.link, &c, true, &mut env).expect("joined again");
    assert_eq!(again.link.akm, 8);
    assert!(air.borrow().pmk.is_some() && air.borrow().pmk != first, "a new exchange, a new key");
    assert_eq!(Some(env.handed.unwrap().0), air.borrow().pmk);
    assert!(env.psk.is_empty());
    // Enterprise: EAP again with a fresh server conversation.
    let air = radius(eap::TYPE_PEAP, 1000);
    let mut axi = on_air(&air, STATION);
    let e = Enterprise::peap();
    let record = e.record();
    let c = credential::parse(&record).unwrap();
    let link = scanned(BSSID, ENTERPRISE, &[]);
    let mut env = TestEnv::new();
    let j = join::join_one(&mut axi, &link, &c, false, &mut env).expect("joined");
    air.borrow_mut().server = Some(radius_server(eap::TYPE_PEAP, 1000));
    let again = join::join_one(&mut axi, &j.link, &c, false, &mut env).expect("joined again");
    assert_eq!(again.link.akm, 5);
    assert_eq!(env.handed.unwrap().0[..], air.borrow().server.as_ref().unwrap().msk.unwrap()[..32]);
}

// ---------------------------------------------------------------- 802.1X

fn pki(name: &str) -> Vec<u8> {
    let dir = std::env::var("WIFI_PKI").expect("tests/integration/run.sh sets WIFI_PKI");
    std::fs::read(format!("{dir}/{name}")).unwrap_or_else(|e| panic!("{dir}/{name}: {e}"))
}

struct Enterprise {
    tls: bool,
    ca: Vec<u8>,
    server: &'static [u8],
    password: &'static [u8],
    cert: Vec<u8>,
    key: Vec<u8>,
}

impl Enterprise {
    fn peap() -> Enterprise {
        Enterprise { tls: false, ca: pki("ca.der"), server: b"radius.violet.test", password: b"hunter22", cert: Vec::new(), key: Vec::new() }
    }
    fn tls() -> Enterprise {
        Enterprise { tls: true, password: b"", cert: pki("client.der"), key: pki("client.key.der"), ..Enterprise::peap() }
    }
    fn record(&self) -> Vec<u8> {
        let c = Credential {
            ssid: SSID,
            method: if self.tls { credential::METHOD_TLS } else { credential::METHOD_PEAP },
            password: self.password,
            identity: b"rose@violet.test",
            outer: if self.tls { b"" } else { b"anonymous@violet.test" },
            ca: &self.ca,
            server: self.server,
            cert: &self.cert,
            key: &self.key,
            flags: 0,
        };
        let mut out = vec![0u8; credential::MAX];
        let n = credential::build(&c, &mut out).unwrap();
        out.truncate(n);
        out
    }
}

/// A server running `method` with the test PKI.
fn radius_server(method: u8, fragment: usize) -> Server {
    let mut server = Server::new(method, pki("server.der"), pki("server.key.der"));
    server.user = b"rose@violet.test".to_vec();
    server.password = b"hunter22".to_vec();
    server.fragment = fragment;
    if method == eap::TYPE_TLS {
        server.client_ca = Some(pki("ca.der"));
    }
    server
}

/// An Enterprise access point whose server runs `method` with the test PKI.
fn radius(method: u8, fragment: usize) -> Rc<RefCell<Ap>> {
    Ap::new(BSSID, STATION, ap::Sae::Silent, Some(radius_server(method, fragment)))
}

fn enterprise_join(air: &Rc<RefCell<Ap>>, e: &Enterprise, env: &mut TestEnv) -> Result<join::Joined, u32> {
    let link = scanned(BSSID, ENTERPRISE, &[]);
    let mut axi = on_air(air, STATION);
    let record = e.record();
    let c = credential::parse(&record).unwrap();
    let (planned, method) = join::plan(&link, Some(&c), false)?;
    assert_eq!((method, planned.akm, planned.mfp), (Method::Eap, 5, 2), "802.1X with SHA-256, protected as required");
    join::run(&mut axi, &planned, method, &c, env)
}

#[test]
fn peap_mschapv2_joins_and_hands_over_the_servers_key() {
    for fragment in [4000, 1000, 200] {
        let air = radius(eap::TYPE_PEAP, fragment);
        let mut env = TestEnv::new();
        enterprise_join(&air, &Enterprise::peap(), &mut env).expect("joined");
        let server = air.borrow();
        let server = server.server.as_ref().unwrap();
        let (pmk, pmkid, link) = env.handed.unwrap();
        assert_eq!(pmk[..], server.msk.unwrap()[..32], "the PMK is the MSK's first half, as the server derived it");
        assert_eq!((pmkid, link.akm), (None, 5));
        // The account went only inside the tunnel.
        assert_eq!(server.outer, b"anonymous@violet.test");
        assert_eq!(server.inner, b"rose@violet.test");
        assert_eq!(sent_rsn(&air).0, 5);
        assert!(env.eap.is_none(), "the EAP state (with the password) is gone");
    }
}

#[test]
fn peap_refuses_a_server_it_cannot_check() {
    // The wrong password: the server says no.
    let air = radius(eap::TYPE_PEAP, 1000);
    let e = Enterprise { password: b"hunter23", ..Enterprise::peap() };
    assert_eq!(enterprise_join(&air, &e, &mut TestEnv::new()).err(), Some(JOIN_SIGN_IN_REFUSED));
    // An authority that did not sign the server, a server name it does not
    // carry, a clock past its dates, no clock at all: the tunnel never comes
    // up, and the password never leaves the phone.
    for (e, unix) in [
        (Enterprise { ca: pki("other-ca.der"), ..Enterprise::peap() }, None),
        (Enterprise { server: b"evil.violet.test", ..Enterprise::peap() }, None),
        (Enterprise::peap(), Some(TestEnv::new().unix + 40 * 86_400)),
        (Enterprise::peap(), Some(0)),
    ] {
        let air = radius(eap::TYPE_PEAP, 1000);
        let mut env = TestEnv::new();
        if let Some(u) = unix {
            env.unix = u;
        }
        assert_eq!(enterprise_join(&air, &e, &mut env).err(), Some(JOIN_SERVER_REFUSED));
        let server = air.borrow();
        assert!(server.server.as_ref().unwrap().inner.is_empty(), "nothing inside a tunnel");
        assert!(env.handed.is_none());
    }
}

#[test]
fn eap_tls_joins_with_a_client_certificate() {
    let air = radius(eap::TYPE_TLS, 1000);
    let mut env = TestEnv::new();
    enterprise_join(&air, &Enterprise::tls(), &mut env).expect("joined");
    let (pmk, _, _) = env.handed.unwrap();
    assert_eq!(pmk[..], air.borrow().server.as_ref().unwrap().msk.unwrap()[..32]);
    assert_eq!(air.borrow().server.as_ref().unwrap().outer, b"rose@violet.test");
    // A client certificate from an authority the server does not trust.
    let air = radius(eap::TYPE_TLS, 1000);
    let e = Enterprise { cert: pki("stranger.der"), key: pki("stranger.key.der"), ..Enterprise::tls() };
    // The server's unknown_ca alert says the sign-in (the client
    // certificate) was refused, not the server.
    assert_eq!(enterprise_join(&air, &e, &mut TestEnv::new()).err(), Some(JOIN_SIGN_IN_REFUSED));
    assert!(air.borrow().server.as_ref().unwrap().refused);
    // Received alerts about certificates are the client's; anything else
    // (and Radio's own X.509 errors) is not.
    assert!(join::client_certificate_refused(256 + 48) && join::client_certificate_refused(256 + 42));
    assert!(!join::client_certificate_refused(256 + 40) && !join::client_certificate_refused(48) && !join::client_certificate_refused(0));
}

// ------------------------------------------------- Settings to Radio

/// Radio's side of WIFI_SECRET and PROFILE: the pieces go through Radio's
/// own answer (join.rs `secret`) into the shipped credential store, and a
/// join takes the credential only if it came right before it (`take_fresh`,
/// as radio.rs does). The join answer's key management stands in for what
/// radio.rs reports: 8 for a join with a credential, 2 without.
struct FakeRadio {
    store: credential::Store,
    joins: Vec<Message>,
    /// For each join: whether it had a credential.
    fresh: Vec<bool>,
    /// Every EXECUTE: its key and arg.
    order: Vec<(u32, u32)>,
    /// Profile IDs whose join fails (with JOIN_SIGN_IN_REFUSED).
    fail: Vec<u32>,
    /// Answer the drop of the credential with an error.
    refuse_forget: bool,
}

fn fake_radio(scan: Vec<(u32, &'static [u8], u32)>) -> Rc<RefCell<FakeRadio>> {
    let radio = Rc::new(RefCell::new(FakeRadio {
        store: credential::Store::new(),
        joins: Vec::new(),
        fresh: Vec::new(),
        order: Vec::new(),
        fail: Vec::new(),
        refuse_forget: false,
    }));
    let r = radio.clone();
    serve_through_runtime(move |m: Message| {
        let mut radio = r.borrow_mut();
        if m.op == EXECUTE {
            radio.order.push((m.key, m.arg));
        }
        match (m.op, m.key) {
            (EXECUTE, WIFI_SECRET) if m.arg == 0 && radio.refuse_forget => Message::error(OFFLINE),
            (EXECUTE, WIFI_SECRET) => join::secret(&mut radio.store, &m),
            (EXECUTE, PROFILE) if m.value == 0 => Message::result(0),
            (EXECUTE, PROFILE) => {
                let fresh = radio.store.take_fresh();
                radio.joins.push(m);
                radio.fresh.push(fresh);
                if radio.fail.contains(&m.value) {
                    let mut e = Message::error(OFFLINE);
                    e.value = JOIN_SIGN_IN_REFUSED;
                    return e;
                }
                let mut r = Message::result(m.value);
                r.data[0] = if fresh { 8 } else { 2 };
                r
            }
            (GET, PROFILE) => Message::result(radio.joins.last().filter(|j| !radio.fail.contains(&j.value)).map_or(0, |j| j.value)),
            (EXECUTE, RADIO) => Message::result(0),
            (GET, SCAN) => match scan.get(m.value as usize) {
                Some((id, ssid, flags)) => {
                    let mut r = Message::result(*id);
                    r.put_text(ssid);
                    r.arg = *flags | 6;
                    r
                }
                None => Message::result(0),
            },
            _ => Message::error(OFFLINE),
        }
    });
    radio
}

/// The Enterprise test record for `ssid`, with an authority of `ca_len` bytes.
fn enterprise_for(ssid: &[u8], ca: Vec<u8>) -> Vec<u8> {
    let e = Enterprise { ca, ..Enterprise::peap() };
    let base = e.record();
    let mut r = credential::parse(&base).unwrap();
    r.ssid = ssid;
    let mut out = vec![0u8; credential::MAX];
    let n = credential::build(&r, &mut out).unwrap();
    out.truncate(n);
    out
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn settings_leave_supersedes_a_busy_auto_check_without_starting_its_scan() {
    let blocked = Rc::new(std::cell::Cell::new(true));
    let busy = blocked.clone();
    let calls = Rc::new(RefCell::new(Vec::new()));
    let trace = calls.clone();
    let mut reply = Message::result(0);
    kernel::ipc::serve(kernel::sys::SLOT_RUNTIME, move |m| {
        if m.op == POLL {
            return if busy.get() { Message::error(BUSY) } else { reply };
        }
        trace.borrow_mut().push((m.op, m.key, m.value));
        reply = Message::result(0);
        Message::result(1)
    });
    let mut fs = Fs::new(&[]);
    *fs.writable(crate::open::wifi::SAVED, true, true, 0).unwrap() = b"41 open\n".to_vec();
    let mut wifi = Wifi::default();
    run_for(&mut wifi, &fs, 9);
    assert_eq!(&*calls.borrow(), &[(GET, PROFILE, 0)]);
    assert_eq!(wifi.command(true, &mut "leave".split_whitespace()), "ok\n");
    assert!(wifi.command(true, &mut "state".split_whitespace()).contains("state=leaving"));
    blocked.set(false);
    run_for(&mut wifi, &fs, 35);
    assert_eq!(&*calls.borrow(), &[(GET, PROFILE, 0), (EXECUTE, WIFI_SECRET, 0), (EXECUTE, PROFILE, 0)]);
}

#[test]
fn status_distinguishes_fogona_radio_off_from_loss_of_transport_and_legacy_idle() {
    for (arg, available, expected) in [
        (PROFILE_SWITCH, 1, "off"), (PROFILE_SWITCH | 1, 1, "down"),
        (PROFILE_SWITCH, 0, "unavailable"), (0, 0, "down")
    ] {
        serve_through_runtime(move |_| {
            let mut r = Message::result(0).with_arg(arg);
            r.data[3] = available;
            r
        });
        let status = Wifi::default().command(false, &mut "state".split_whitespace());
        assert!(status.split_whitespace().any(|s| s.strip_prefix("link=") == Some(expected)));
    }
}

#[test]
fn only_settings_sees_the_saved_target_while_an_auto_join_is_pending() {
    let mut reply = Message::result(0);
    kernel::ipc::serve(kernel::sys::SLOT_RUNTIME, move |m| {
        if m.op == POLL { return reply; }
        reply = match (m.op, m.key, m.value) {
            (GET, SCAN, 0) => {
                let mut row = Message::result(7).with_arg(SCAN_OPEN | 6);
                row.put_text(b"A");
                row
            }
            (EXECUTE, PROFILE, 7) => Message::error(BUSY),
            _ => Message::result(0),
        };
        Message::result(1)
    });
    let mut wifi = Wifi::default();
    let mut fs = Fs::new(&[]);
    *fs.writable(crate::open::wifi::SAVED, true, true, 0).unwrap() = b"41 open\n".to_vec();
    run_for(&mut wifi, &fs, 12);
    for (admin, expected) in [(true, "target=7"), (false, "target=0")] {
        let status = wifi.command(admin, &mut "state".split_whitespace());
        assert!(status.contains("state=joining"));
        assert!(status.split_whitespace().any(|field| field == expected));
    }
}

#[test]
fn settings_leave_cancels_a_held_auto_join_before_its_deadline() {
    let trace = Rc::new(RefCell::new(Vec::new()));
    let observed = trace.clone();
    let mut id = 0;
    let mut held = None;
    let mut reply = Message::result(0);
    kernel::ipc::serve(kernel::sys::SLOT_RUNTIME, move |m| {
        if m.op == POLL {
            assert_eq!(m.value, id);
            if held == Some(id) {
                if m.key != RADIO_CANCEL { return Message::error(BUSY); }
                observed.borrow_mut().push((m.op, m.key));
                held = None;
                return Message::error(OFFLINE);
            }
            return reply;
        }
        assert!(held.is_none(), "a new request cannot occupy the held join cell");
        id += 1;
        reply = Message::result(0);
        if (m.op, m.key, m.value) == (GET, SCAN, 0) {
            reply = Message::result(7).with_arg(SCAN_OPEN);
            reply.put_text(b"A");
        }
        if (m.op, m.key, m.value) == (EXECUTE, PROFILE, 7) {
            assert_eq!(m.arg, RADIO_AUTO_JOIN);
            held = Some(id);
        }
        observed.borrow_mut().push((m.op, m.key));
        Message::result(id)
    });
    let mut fs = Fs::new(&[]);
    *fs.writable(crate::open::wifi::SAVED, true, true, 0).unwrap() = b"41 open\n".to_vec();
    let mut wifi = Wifi::default();
    run_for(&mut wifi, &fs, 10);
    assert_eq!(trace.borrow().last(), Some(&(EXECUTE, PROFILE)));
    assert_eq!(wifi.command(true, &mut "leave".split_whitespace()), "ok\n");
    assert!(trace.borrow().ends_with(&[(POLL, RADIO_CANCEL), (EXECUTE, WIFI_SECRET), (EXECUTE, PROFILE)]));
}

#[test]
fn busy_fogona_switch_publishes_rollback_without_consuming_the_join_result() {
    let finish = Rc::new(std::cell::Cell::new(false));
    let restored = finish.clone();
    let mut held = false;
    let mut ticket = 0;
    let mut reply = Message::result(0);
    kernel::ipc::serve(kernel::sys::SLOT_RUNTIME, move |m| {
        if m.op == POLL {
            assert_eq!(m.value, ticket);
            if !held { return reply; }
            if restored.get() {
                held = false;
                let mut failed = Message::error(OFFLINE);
                failed.value = JOIN_NO_ANSWER;
                return failed;
            }
            let mut busy = Message::error(BUSY);
            if m.key == PROFILE {
                busy.arg = PROFILE_SWITCH | 1;
                busy.data[2] = 1;
                busy.data[3] = 1;
                busy.data[12] = 1;
            }
            return busy;
        }
        assert!(!held, "every status read must use the existing join ticket");
        ticket += 1;
        reply = Message::result(0);
        if (m.op, m.key) == (GET, PROFILE) {
            reply = Message::result(5).with_arg(PROFILE_SWITCH | 1);
            reply.data[0] = 6;
            reply.data[3] = 1;
            reply.data[12] = 1;
        }
        held = (m.op, m.key, m.value) == (EXECUTE, PROFILE, 8);
        Message::result(ticket)
    });
    let mut wifi = Wifi::default();
    assert_eq!(wifi.command(true, &mut "join 8".split_whitespace()), "ok\n");
    assert!(wifi.command(false, &mut "state".split_whitespace()).contains("link=connecting"));
    kernel::clock::advance_ns(1_000_000_000);
    let rollback = wifi.command(false, &mut "state".split_whitespace());
    for field in ["state=joining", "connected=0", "link=reconnecting", "last=-", "gtk_install_seen=1"] {
        assert!(rollback.split_whitespace().any(|s| s == field), "{rollback}");
    }
    let info = wifi.command(false, &mut "info".split_whitespace());
    assert!(info.starts_with("channel=0 "));
    assert!(info.split_whitespace().any(|s| s == "gtk_install_seen=1"));
    finish.set(true);
    let restored = wifi.command(false, &mut "state".split_whitespace());
    for field in ["state=idle", "connected=5", "link=up", "last=join", "result=failed"] {
        assert!(restored.split_whitespace().any(|s| s == field), "{restored}");
    }
    assert!(restored.contains(&format!("reason={JOIN_NO_ANSWER} ")));
}

#[test]
fn failed_direct_switch_reports_the_error_while_the_old_link_is_active() {
    let mut wifi = Wifi::default();
    let commands = Rc::new(RefCell::new(Vec::new()));
    let trace = commands.clone();
    serve_through_runtime(move |m| {
        if m.op == EXECUTE { trace.borrow_mut().push((m.key, m.value)); }
        match (m.op, m.key) {
            (GET, PROFILE) => Message::result(1).with_arg(PROFILE_SWITCH | 1),
            (EXECUTE, PROFILE) => {
                let mut r = Message::error(OFFLINE);
                r.value = JOIN_AUTH;
                r
            }
            _ => Message::result(0),
        }
    });
    assert_eq!(wifi.command(true, &mut "join 2".split_whitespace()), "ok\n");
    let state = wifi.command(true, &mut "state".split_whitespace());
    assert!(state.contains("connected=1 ") && state.contains("last=join result=failed reason=52"));
    assert_eq!(&*commands.borrow(), &[(WIFI_SECRET, 0), (PROFILE, 2)]);
}

#[test]
fn the_joined_links_addresses_reach_settings_and_no_other_app() {
    // Radio's answer as ip/client.c station_net_link and the access point's address fill it.
    let lease: [u8; 19] = [24, 192, 168, 7, 23, 192, 168, 7, 1, 9, 9, 9, 9, 0x02, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e];
    let joined = Rc::new(std::cell::Cell::new(3u32));
    let (radio, with_lease) = (joined.clone(), Rc::new(std::cell::Cell::new(true)));
    let lease_now = with_lease.clone();
    serve_through_runtime(move |m| match (m.op, m.key) {
        (GET, PROFILE) if radio.get() != 0 && lease_now.get() => Message::result(radio.get()).with_arg(1).with_link(&lease, &[0xf0, 0x9f, 0xc2, 1, 2, 3], Link::mode_of(4, 1, 20)),
        (GET, PROFILE) => Message::result(radio.get()).with_arg(1),
        _ => Message::result(0),
    });
    let mut wifi = Wifi::default();
    let settings = wifi.command(true, &mut "state".split_whitespace());
    for field in ["connected=3", "ip=192.168.7.23/24", "router=192.168.7.1", "dns=9.9.9.9", "mac=02:1a:2b:3c:4d:5e", "ap=f0:9f:c2:01:02:03", "gen=4", "streams=1", "width=20"] {
        assert!(settings.split_whitespace().any(|s| s == field), "{field} in {settings}");
    }
    // Any other app sees that the phone is connected, and none of the addresses.
    let other = Wifi::default().command(false, &mut "state".split_whitespace());
    assert!(other.contains("connected=3 "), "{other}");
    for field in ["ip=", "router=", "dns=", "mac=", "ap=", "gen=", "streams=", "width="] {
        assert!(!other.split_whitespace().any(|s| s.starts_with(field)), "{field} in {other}");
    }
    // A Radio that reports none (before the lease, or one that does not know them): no fields, not zeros.
    with_lease.set(false);
    let bare = Wifi::default().command(true, &mut "state".split_whitespace());
    assert!(bare.contains("connected=3 ") && !bare.contains(" ip=") && !bare.contains(" mac="), "{bare}");
    // A field Radio leaves at zero is left out on its own (the G Play's Radio does not give the access point's).
    with_lease.set(true);
    let partial = Message::result(3).with_link(&lease, &[0; 6], Link::mode_of(LINK_LEGACY, 0, 0)).link().unwrap();
    assert_eq!((partial.ap, partial.mode[0], partial.streams_and_mhz()), ([0; 6], LINK_LEGACY, (0, 0)));
    assert_eq!(Link { mode: Link::mode_of(5, 2, 80), ..partial }.streams_and_mhz(), (2, 80));
    // Not connected: nothing is kept from the last link.
    joined.set(0);
    let left = Wifi::default().command(true, &mut "state".split_whitespace());
    assert!(left.contains("connected=0 ") && !left.contains(" ip="), "{left}");
}

#[test]
fn settings_hands_radio_the_credential_in_pieces_before_the_join() {
    let radio = fake_radio(vec![(7, b"Office", SCAN_EAP)]);
    let mut wifi = Wifi::default();
    let fs = Fs::new(&[]);
    wifi.tick(&fs, 1_000, 1_800_000_000);
    let record = enterprise_for(b"Office", vec![0x30; 1500]);
    let line = format!("join 7 - {}", hexs(&record));
    assert_eq!(wifi.command(true, &mut line.split_whitespace()), "ok\n");
    for _ in 0..200 {
        wifi.tick(&fs, 2_000, 1_800_000_000);
    }
    let r = radio.borrow();
    // Every piece, in order, then the join; Radio has the whole record, and
    // the join took it.
    let pieces = r.order.iter().filter(|o| **o == (WIFI_SECRET, record.len() as u32)).count();
    assert_eq!(pieces, record.len().div_ceil(credential::PIECE));
    assert!(!r.order.contains(&(WIFI_SECRET, 0)), "nothing dropped");
    assert_eq!(r.order.iter().rposition(|o| o.0 == WIFI_SECRET).unwrap() + 1, r.order.iter().position(|o| o.0 == PROFILE).unwrap());
    assert_eq!(r.fresh, vec![true]);
    let kept = r.store.get(b"Office").unwrap();
    assert_eq!((kept.server, kept.ca.len()), (&b"radius.violet.test"[..], 1500));
    let join = r.joins.last().unwrap();
    assert_eq!((join.value, join.data, u64::from_le_bytes(join.tail)), (7, [0; 32], 1_800_000_000), "no PSK, and the wall clock");
    drop(r);
    // The state says how it was joined.
    assert!(wifi.command(true, &mut "state".split_whitespace()).contains(" keys=8 "));
    // Only Settings (wifi-admin) joins.
    assert!(wifi.command(false, &mut line.split_whitespace()).starts_with("error denied"));
    // A credential that is not hex, or too long, is refused before Radio sees it.
    assert!(wifi.command(true, &mut "join 7 - 0g".split_whitespace()).starts_with("error"));
    let long = format!("join 7 - {}", "00".repeat(credential::MAX + 1));
    assert!(wifi.command(true, &mut long.split_whitespace()).starts_with("error"));
}

/// The runtime's loop for `seconds`: a tick every 50 ms on the clock the
/// shipped code reads.
fn run_for(wifi: &mut Wifi, fs: &Fs, seconds: u64) {
    for _ in 0..seconds * 20 {
        kernel::clock::advance_ns(50_000_000);
        wifi.tick(fs, kernel::clock::now_ns(), 1_800_000_000);
    }
}

#[test]
fn saved_wpa3_and_enterprise_networks_rejoin_with_their_credentials() {
    // Two saved networks in range: Enterprise (most recent, but its join is
    // refused) and WPA3. Each goes with its own credential.
    let radio = fake_radio(vec![(9, b"Other", SCAN_WPA2), (7, b"Office", SCAN_EAP), (8, SSID, SCAN_SAE | SCAN_WPA2)]);
    radio.borrow_mut().fail.push(7);
    let mut wifi = Wifi::default();
    let mut fs = Fs::new(&[]);
    let office = enterprise_for(b"Office", pki("ca.der"));
    let record = sae_credential(b"correct horse", credential::FLAG_SAE_ONLY);
    let pmk = [0x42u8; 32];
    let saved = format!(
        "{} eap {}\n{} {}\n{} sae {} {}\n",
        hexs(b"Office"),
        hexs(&office),
        hexs(b"Other"),
        hexs(&[7u8; 32]),
        hexs(SSID),
        hexs(&pmk),
        hexs(&record)
    );
    *fs.writable(crate::open::wifi::SAVED, true, true, 0).unwrap() = saved.into_bytes();
    // The auto-connector's first look comes a few seconds after boot.
    run_for(&mut wifi, &fs, 20);
    let r = radio.borrow();
    let ids: Vec<u32> = r.joins.iter().map(|j| j.value).collect();
    assert_eq!(&ids[..2], &[7, 9], "Enterprise first, then the next saved network in range (WPA2)");
    // Enterprise: its pieces, then a join with no PSK that took them.
    let first = r.order.iter().position(|o| o.0 == PROFILE).unwrap();
    let pieces = r.order[..first].iter().filter(|o| **o == (WIFI_SECRET, office.len() as u32)).count();
    assert_eq!(pieces, office.len().div_ceil(credential::PIECE));
    assert_eq!((r.joins[0].data, r.fresh[0]), ([0; 32], true));
    // WPA2: the Enterprise sign-in dropped first, and nothing taken.
    assert_eq!(r.order[first + 1..].iter().position(|o| o.0 == PROFILE).map(|k| r.order[first + k]), Some((WIFI_SECRET, 0)));
    assert_eq!((r.joins[1].data, r.fresh[1]), ([7; 32], false));
    assert!(r.store.get(b"Office").is_none(), "the sign-in left Radio");
    drop(r);
    assert!(kernel::serial::lines().iter().any(|l| l.contains("auto-join")));
    // Without the WPA2 network in range: the WPA3 one, with its credential and PMK.
    let radio = fake_radio(vec![(7, b"Office", SCAN_EAP), (8, SSID, SCAN_SAE | SCAN_WPA2)]);
    radio.borrow_mut().fail.push(7);
    let mut wifi = Wifi::default();
    run_for(&mut wifi, &fs, 20);
    let r = radio.borrow();
    let join = r.joins.last().expect("an auto-join");
    assert_eq!((join.value, join.data, *r.fresh.last().unwrap()), (8, pmk, true), "the WPA3 network, with its PMK for transition mode");
    assert_eq!(r.store.get(SSID).unwrap().flags, credential::FLAG_SAE_ONLY);
}

#[test]
fn a_join_without_a_credential_drops_the_one_radio_holds() {
    let radio = fake_radio(vec![(8, SSID, SCAN_SAE | SCAN_WPA2)]);
    let mut wifi = Wifi::default();
    let fs = Fs::new(&[]);
    let settle = |wifi: &mut Wifi| {
        for _ in 0..50 {
            wifi.tick(&fs, 2_000, 1_800_000_000);
        }
    };
    settle(&mut wifi);
    let record = sae_credential(b"correct horse", credential::FLAG_SAE_ONLY);
    let pmk = [0x42u8; 32];
    let with = format!("join 8 {} {}", hexs(&pmk), hexs(&record));
    assert_eq!(wifi.command(true, &mut with.split_whitespace()), "ok\n");
    settle(&mut wifi);
    assert!(wifi.command(true, &mut "state".split_whitespace()).contains(" keys=8 "));
    assert!(radio.borrow().store.get(SSID).is_some());
    // The same network with its WPA2 key alone (a saved key, one tap): Radio
    // drops the WPA3 password first, and the join takes no credential.
    let plain = format!("join 8 {}", hexs(&pmk));
    assert_eq!(wifi.command(true, &mut plain.split_whitespace()), "ok\n");
    settle(&mut wifi);
    {
        let r = radio.borrow();
        let join = r.order.iter().rposition(|o| o.0 == PROFILE).unwrap();
        assert_eq!(r.order[join - 1], (WIFI_SECRET, 0), "dropped right before the join");
        assert!(r.store.get(SSID).is_none());
        assert_eq!(r.fresh, vec![true, false]);
    }
    assert!(wifi.command(true, &mut "state".split_whitespace()).contains(" keys=2 "));
    // A drop that fails (an older Radio) does not stop the WPA2 join.
    radio.borrow_mut().refuse_forget = true;
    assert_eq!(wifi.command(true, &mut plain.split_whitespace()), "ok\n");
    settle(&mut wifi);
    assert_eq!(radio.borrow().joins.len(), 3);
    assert!(wifi.command(true, &mut "state".split_whitespace()).contains(" result=ok "));
    radio.borrow_mut().refuse_forget = false;
    // A leave drops it, before leaving.
    assert_eq!(wifi.command(true, &mut with.split_whitespace()), "ok\n");
    settle(&mut wifi);
    assert!(radio.borrow().store.get(SSID).is_some());
    assert_eq!(wifi.command(true, &mut "leave".split_whitespace()), "ok\n");
    settle(&mut wifi);
    {
        let r = radio.borrow();
        assert_eq!(&r.order[r.order.len() - 2..], &[(WIFI_SECRET, 0), (PROFILE, 0)]);
        assert!(r.store.get(SSID).is_none());
    }
    // So does Settings' Forget; only Settings may.
    assert_eq!(wifi.command(true, &mut with.split_whitespace()), "ok\n");
    settle(&mut wifi);
    assert!(wifi.command(false, &mut "forget".split_whitespace()).starts_with("error denied"));
    assert!(radio.borrow().store.get(SSID).is_some());
    assert_eq!(wifi.command(true, &mut "forget".split_whitespace()), "ok\n");
    settle(&mut wifi);
    assert!(radio.borrow().store.get(SSID).is_none());
}

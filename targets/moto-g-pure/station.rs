//! Infrastructure station management frames for a CCMP network (WPA2 or
//! WPA3, Personal or Enterprise) or an open one, and the frames that carry
//! WPA3-Personal SAE (sae.rs).
use super::passive_scan::AccessPoint;

/// The RSN element for an access point without management frame protection:
/// CCMP-128 for group and pairwise traffic, PSK, no capabilities.
pub const RSN: &[u8] = &[
    48, 20, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 2, 0, 0,
];
pub const RSN_MAX: usize = 28;

/// The RSN element this station sends to `ap`, in the association request and
/// again in message 2 of the handshake. With management frame protection
/// (`ap.mfp`, IEEE 802.11w) it sets MFPC, and MFPR when the access point
/// requires protection, and names BIP-CMAC-128 after an empty PMKID list.
/// SAE (AKM 8) always sets MFPC: WPA3-Personal requires it, and an access
/// point refuses SAE without it.
pub fn rsne(ap: &AccessPoint, out: &mut [u8; RSN_MAX]) -> usize {
    out[..RSN.len()].copy_from_slice(RSN);
    if matches!(ap.akm, 1 | 5 | 6 | 8) {
        // PSK with SHA-256 (00-0F-AC:6), SAE (:8), 802.1X (:1) or 802.1X with SHA-256 (:5).
        out[19] = ap.akm;
    }
    let mfp = if ap.akm == 8 { ap.mfp.max(1) } else { ap.mfp };
    if mfp == 0 {
        return RSN.len();
    }
    out[1] = RSN_MAX as u8 - 2;
    out[20] = if mfp == 2 { 0xc0 } else { 0x80 };
    out[22..].copy_from_slice(&[0, 0, 0, 15, 172, 6]);
    RSN_MAX
}

/// The largest authentication or association request `request` writes.
pub const REQUEST_MAX: usize = 192;

/// Whether this station joins `ap` as 802.11n (HT, 20 MHz): it is an HT
/// access point that speaks WMM, without which HT rates are not used.
pub fn ht(ap: &AccessPoint) -> bool {
    ap.ht && ap.wmm
}

/// The mode of this station's link to `ap` for Settings, as (Wi-Fi
/// generation, spatial streams, channel width in MHz), the numbers of
/// runtime/protocol.rs `Link::mode_of`: 802.11n with one stream at 20 MHz
/// (HT_CAP below) when it joins as HT, else 802.11a/b/g (generation 1),
/// where streams and width say nothing.
pub fn link_mode(ap: &AccessPoint) -> (u8, u8, u32) {
    if ht(ap) { (4, 1, 20) } else { (1, 0, 0) }
}

/// This station's HT Capabilities element body: 20 MHz only, short guard
/// interval at 20 MHz, SM power save off, MCS 0-7 (one stream), A-MPDUs of
/// up to 64 KiB with 4 us between them.
pub const HT_CAP: [u8; 26] = [
    0x2c, 0x00, // HT capability information: SM power save disabled (3), SGI 20 MHz.
    0x17, // A-MPDU parameters: maximum length exponent 3, density 5 (4 us).
    0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // Supported MCS set: 0-7.
    0, 0, // HT extended capabilities.
    0, 0, 0, 0, // Transmit beamforming.
    0, // Antenna selection.
];
/// WMM information element body: version 1, no U-APSD.
const WMM_INFO: [u8; 7] = [0x00, 0x50, 0xf2, 0x02, 0x00, 0x01, 0x00];

pub fn request(ap: &AccessPoint, station: [u8; 6], associate: bool, out: &mut [u8; REQUEST_MAX]) -> usize {
    out.fill(0);
    out[0] = if associate { 0 } else { 0xb0 };
    out[4..10].copy_from_slice(&ap.bssid);
    out[10..16].copy_from_slice(&station);
    out[16..22].copy_from_slice(&ap.bssid);
    if !associate {
        out[26] = 1; // Open System transaction 1 precedes WPA2 key negotiation.
        return 30;
    }
    // Infrastructure, plus privacy for WPA2.
    out[24..26].copy_from_slice(&(if ap.open { 0x01u16 } else { 0x11 }).to_le_bytes());
    out[26..28].copy_from_slice(&10u16.to_le_bytes());
    let mut pos = 28;
    let mut ie = |tag, data: &[u8]| {
        out[pos] = tag;
        out[pos + 1] = data.len() as u8;
        out[pos + 2..pos + 2 + data.len()].copy_from_slice(data);
        pos += 2 + data.len();
    };
    ie(0, &ap.ssid[..ap.ssid_len]);
    let rates = &ap.rates[..ap.rate_count];
    let basic = rates.len().min(8);
    ie(1, &rates[..basic]);
    if rates.len() > basic {
        ie(50, &rates[basic..]);
    }
    // In the standard's order: RSN, HT Capabilities, RSN Extension, and
    // vendor elements (WMM) last.
    if !ap.open {
        let mut rsn = [0; RSN_MAX];
        let n = rsne(ap, &mut rsn);
        out[pos..pos + n].copy_from_slice(&rsn[..n]);
        pos += n;
    }
    if ht(ap) {
        out[pos..pos + 2].copy_from_slice(&[45, HT_CAP.len() as u8]);
        out[pos + 2..pos + 2 + HT_CAP.len()].copy_from_slice(&HT_CAP);
        pos += 2 + HT_CAP.len();
    }
    if let Some(x) = rsnxe(ap).filter(|_| !ap.open) {
        out[pos..pos + x.len()].copy_from_slice(&x);
        pos += x.len();
    }
    if ap.wmm {
        out[pos..pos + 2].copy_from_slice(&[221, WMM_INFO.len() as u8]);
        out[pos + 2..pos + 2 + WMM_INFO.len()].copy_from_slice(&WMM_INFO);
        pos += 2 + WMM_INFO.len();
    }
    pos
}

/// The RSN Extension element this station sends: with SAE by hash-to-element
/// (which `sae::choose` picks when the access point has it) it says so
/// (bit 5), in the association request and again in message 2. None otherwise.
pub fn rsnxe(ap: &AccessPoint) -> Option<[u8; 3]> {
    (ap.akm == 8 && (ap.h2e || ap.h2e_only)).then_some([244, 1, 1 << 5])
}

/// An SAE authentication frame (algorithm 3) to `ap`: `body` is what sae.rs
/// `Sae::message` wrote, from the algorithm number on.
pub fn sae_request(ap: &AccessPoint, station: [u8; 6], body: &[u8], out: &mut [u8]) -> usize {
    let n = 24 + body.len();
    out[..24].fill(0);
    out[0] = 0xb0;
    out[4..10].copy_from_slice(&ap.bssid);
    out[10..16].copy_from_slice(&station);
    out[16..22].copy_from_slice(&ap.bssid);
    out[24..n].copy_from_slice(body);
    n
}

/// The body of an SAE authentication frame from `ap` to this station, for
/// sae.rs `Sae::receive`; None for any other frame.
pub fn sae_response<'a>(frame: &'a [u8], ap: &AccessPoint, station: [u8; 6]) -> Option<&'a [u8]> {
    (frame.len() >= 30
        && frame[0] == 0xb0
        && frame[1] & 0x43 == 0
        && frame[4..10] == station
        && frame[10..16] == ap.bssid
        && frame[16..22] == ap.bssid
        && frame[24..26] == [3, 0])
        .then(|| &frame[24..])
}

/// `response`'s error when the access point says "try again later" (status 30):
/// it still holds a protected association with this station and is checking it
/// with an SA Query that nobody will answer (IEEE 802.11-2020 11.3.5.3). The low
/// bits say how long to wait, in milliseconds.
pub const LATER: u32 = 0x4c00_0000;
/// Longest wait an access point is given, in time units (1.024 ms): the wait
/// and the second request happen inside the channel grant of the first, which
/// is at least 1.6 s. hostapd names 1000.
const LATER_LIMIT: u32 = 1150;

/// The wait in milliseconds, if `error` is a "try again later".
pub fn later(error: u32) -> Option<u32> {
    (error & 0xff00_0000 == LATER).then_some(error & 0xffff)
}

/// The association comeback time among a response's elements (Timeout Interval,
/// ID 56, type 3, in time units), as milliseconds with a little to spare. An
/// access point that names none gets the standard's default of a second.
fn comeback(mut elements: &[u8]) -> u32 {
    let mut units = 1000;
    while let Some(body) = elements.get(2..).and_then(|rest| rest.get(..usize::from(elements[1]))) {
        if elements[0] == 56 && body.len() == 5 && body[0] == 3 {
            units = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
        }
        elements = &elements[2 + body.len()..];
    }
    units.min(LATER_LIMIT) * 1024 / 1000 + 25
}

// Ignore unrelated traffic. Only a successful response from this BSSID advances state.
pub fn response(
    frame: &[u8],
    ap: &AccessPoint,
    station: [u8; 6],
    associate: bool,
) -> Option<Result<u16, u32>> {
    if frame.len() < 30
        || frame[0] != if associate { 0x10 } else { 0xb0 }
        || frame[1] & 3 != 0
        || frame[4..10] != station
        || frame[10..16] != ap.bssid
        || frame[16..22] != ap.bssid
    {
        return None;
    }
    if !associate && frame[24..28] != [0, 0, 2, 0] {
        return None;
    }
    let status = if associate {
        &frame[26..28]
    } else {
        &frame[28..30]
    };
    if associate && status == [30, 0] {
        return Some(Err(LATER | comeback(&frame[30..])));
    }
    if status != [0, 0] {
        return Some(Err(49));
    }
    if !associate {
        return Some(Ok(0));
    }
    let aid = u16::from_le_bytes([frame[28], frame[29]]) & 0x3fff;
    Some(if (1..=2007).contains(&aid) {
        Ok(aid)
    } else {
        Err(49)
    })
}

// Gen4m long-preamble CCK and legacy OFDM hardware rate codes.
pub fn basic_rate(ap: &AccessPoint) -> u8 {
    let rates = [
        (2, 0),
        (4, 1),
        (11, 2),
        (12, 0x4b),
        (18, 0x4f),
        (22, 3),
        (24, 0x4a),
        (36, 0x4e),
        (48, 0x49),
        (72, 0x4d),
        (96, 0x48),
        (108, 0x4c),
    ];
    rates
        .into_iter()
        .find(|(raw, _)| ap.rates[..ap.rate_count].contains(&(raw | 128)))
        .map(|(_, code)| code)
        .unwrap_or(if ap.channel > 14 { 0x4b } else { 0 })
}

/// The factory Gen4m ABI uses one station (WTBL 1) and a separate group key (WTBL 2).
pub fn firmware_peer(ap: &AccessPoint, aid: u16) -> ([u8; 116], [u8; 168]) {
    let mut bss = [0; 116];
    let mut sta = [0; 168];
    let mut basic = 0u16;
    let mut allowed = 0u16;
    let rates = [2, 4, 11, 22, 44, 66, 12, 18, 24, 36, 48, 72, 96, 108];
    for &rate in &ap.rates[..ap.rate_count] {
        if let Some(i) = rates.iter().position(|&v| v == rate & 127) {
            allowed |= 1 << i;
            if rate & 128 != 0 {
                basic |= 1 << i;
            }
        }
    }
    let phy = if ap.channel > 14 { 3 } else { 1 };
    bss[1] = 0; // Gen4m MEDIA_STATE_CONNECTED.
    bss[3] = ap.ssid_len as u8;
    bss[4..36].copy_from_slice(&ap.ssid);
    bss[36..42].copy_from_slice(&ap.bssid);
    bss[44..46].copy_from_slice(&allowed.to_le_bytes());
    bss[46..48].copy_from_slice(&basic.to_le_bytes());
    bss[50] = basic_rate(ap);
    // Basic PHY type, then gen4m's auth mode and encryption status:
    // WPA2-PSK (7) with AES (6), or open (0) with encryption disabled (1).
    // SAE is gen4m's AUTH_MODE_WPA3_SAE (11) and 802.1X its AUTH_MODE_WPA2
    // (6), both with AES: values from the vendor driver's enum, not yet seen
    // accepted by this firmware.
    let (auth, enc) = match ap.akm {
        _ if ap.open => (0, 1),
        8 => (11, 6),
        1 | 5 => (6, 6),
        _ => (7, 6),
    };
    bss[52..56].copy_from_slice(&[phy, auth, enc, 1 << phy]);
    bss[58] = 2;
    bss[69..71].copy_from_slice(&[if ap.channel > 14 { 2 } else { 1 }, ap.channel]);
    bss[82] = 1;
    bss[88..90].fill(1);
    bss[90] = 4;
    bss[93] = 1;
    sta[1] = 0x41;
    sta[2..8].copy_from_slice(&ap.bssid);
    sta[8..10].copy_from_slice(&aid.to_le_bytes());
    sta[10] = 10;
    sta[13] = 1 << phy;
    sta[14..16].copy_from_slice(&allowed.to_le_bytes());
    sta[16..18].copy_from_slice(&basic.to_le_bytes());
    sta[20] = 2; // Associated.
    sta[51] = 1; // Request the firmware's activation event.
    sta[54..56].copy_from_slice(&[1, 2]);
    // QoS (WMM) and 802.11n, in gen4m's CMD_UPDATE_STA_RECORD and
    // CMD_SET_BSS_INFO: ucIsQBSS (BSS 42), the HT bit (index 4) of
    // ucPhyTypeSet (BSS 55) and ucDesiredPhyTypeSet (station 13), ucIsQoS
    // (18), and the access point's HT capabilities: ucMcsSet (21),
    // aucRxMcsBitmask (24-33), u2RxHighestSupportedRate (34), u2HtCapInfo
    // (40, without 40 MHz: this station uses 20), u2HtExtendedCap (42) and
    // ucAmpduParam (48).
    if ap.wmm {
        bss[42] = 1;
        sta[18] = 1;
    }
    if ht(ap) {
        const HT: u8 = 1 << 4;
        bss[55] |= HT;
        sta[13] |= HT;
        // What both ends can do: this chip sends one stream (MCS 0-7) at 20
        // MHz, without LDPC or STBC, so only the short guard interval at 20
        // MHz (bit 5) and SM power save (bits 2-3) of the access point's
        // capabilities apply. Offering the firmware its two-stream MCS or
        // LDPC leaves it sending what nothing receives.
        let peer = &ap.ht_cap;
        sta[21] = peer[3] & HT_CAP[3];
        sta[24] = peer[3] & HT_CAP[3];
        let info = u16::from_le_bytes([peer[0], peer[1]]) & 0x002c;
        sta[40..42].copy_from_slice(&info.to_le_bytes());
        sta[48] = peer[2];
    }
    (bss, sta)
}

/// Extract EAPOL from an RX data descriptor in Ethernet or native 802.11 format.
pub fn eapol<'a>(packet: &'a [u8], mac: &[u8; 6], ap: &[u8; 6]) -> Option<&'a [u8]> {
    if packet.len() < 16 || packet[10] & 0xfa != 0 {
        return None;
    }
    let ty = u16::from_le_bytes([packet[2], packet[3]]);
    let offloaded = ty & 0xe00f == 0xe001
        && ((packet[13] >> 4) & 3 == 1 || packet[6] & 0x80 != 0);
    if packet[3] >> 5 != 2 && !offloaded {
        return None;
    }
    let frame = super::passive_scan::rx_payload(packet)?;
    let body = if packet[6] & 0x80 != 0 {
        if frame.get(..6)? != mac || frame.get(6..12)? != ap || frame.get(12..14)? != [0x88, 0x8e] {
            return None;
        }
        frame.get(14..)?
    } else {
        if frame.first()? & 0x0f != 8
            || frame.get(1)? & 3 != 2
            || frame.get(4..10)? != mac
            || frame.get(10..16)? != ap
            || frame.get(16..22)? != ap
        {
            return None;
        }
        let hdr = if frame[0] & 0x80 != 0 { 26 } else { 24 };
        if frame.get(hdr..hdr + 8)? != [0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e] {
            return None;
        }
        frame.get(hdr + 8..)?
    };
    let len = u16::from_be_bytes(body.get(2..4)?.try_into().ok()?) as usize;
    body.get(..4 + len)
}

/// The firmware decrypted this received frame with CCMP and found nothing
/// wrong with it: what `ethernet` asks of every data frame on a keyed link.
/// (`eapol` also takes frames that arrived in the clear, which is how the
/// first handshake's frames come.)
pub fn decrypted(packet: &[u8]) -> bool {
    packet.len() >= 16
        && packet[9] >> 4 == 4
        && packet[10] & 0xfe == 0
        && packet[11] & 1 == 0
        && (packet[6] & 0x80 != 0
            || super::passive_scan::rx_payload(packet).and_then(|f| f.get(1)).is_some_and(|b| b & 0x40 != 0))
}

/// `open`: the link is an open network, whose frames carry no cipher.
pub fn ethernet(packet: &[u8], mac: &[u8; 6], ap: &[u8; 6], out: &mut [u8], open: bool) -> Option<usize> {
    if packet.len() < 16
        || packet[3] >> 5 != 2
        || packet[10] & 0xfe != 0
        || packet[11] & 1 != 0
        || (!open && packet[9] >> 4 != 4)
        || !matches!(packet[8], 1 | 2)
        || packet[7] & 3 != 0
    {
        return None;
    }
    let f = super::passive_scan::rx_payload(packet)?;
    let target = |dst: &[u8]| dst == mac || dst.first().is_some_and(|b| b & 1 != 0);
    if packet[6] & 0x80 != 0 {
        if f.len() < 14 || f.len() > out.len() || !target(&f[..6]) {
            return None;
        }
        out[..f.len()].copy_from_slice(f);
        return Some(f.len());
    }
    if f.len() < 32
        || f[0] & 0x0f != 8
        || f[1] & 0x43 != if open { 0x02 } else { 0x42 }
        || f[10..16] != *ap
        || !target(&f[4..10])
    {
        return None;
    }
    let hdr = if f[0] & 128 != 0 { 26 } else { 24 };
    if f.get(hdr..hdr + 6)? != [0xaa, 0xaa, 3, 0, 0, 0] {
        return None;
    }
    let payload = f.get(hdr + 6..)?;
    let n = 12 + payload.len();
    if n > out.len() {
        return None;
    }
    out[..6].copy_from_slice(&f[4..10]);
    out[6..12].copy_from_slice(&f[16..22]);
    out[12..n].copy_from_slice(payload);
    Some(n)
}

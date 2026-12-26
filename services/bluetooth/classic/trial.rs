//! Opt-in Classic headset trial for the developer USB client. The controller
//! handles SSP. Display owns the confirmation, and a single selected link
//! gets a short stereo A2DP test after encryption is verified.
use super::{le16, smp, Addr, Ask, Host, NOBODY};
use super::super::classic::{avdtp, l2cap};
use alloc::string::String;
use alloc::vec::Vec;

const READ_BUFFER_SIZE: u16 = 0x1005;
const WRITE_SSP_MODE: u16 = 0x0c56;
const CONNECT: u16 = 0x0405;
const DISCONNECT: u16 = 0x0406;
const CANCEL_CONNECT: u16 = 0x0408;
const REJECT_PIN: u16 = 0x040e;
const AUTHENTICATE: u16 = 0x0411;
const ENCRYPT: u16 = 0x0413;
const REJECT_LINK_KEY: u16 = 0x040c;
const IO_REPLY: u16 = 0x042b;
const CONFIRM: u16 = 0x042c;
const REJECT_CONFIRM: u16 = 0x042d;
const REJECT_PASSKEY: u16 = 0x042f;
const REJECT_OOB: u16 = 0x0433;
const READ_KEY_SIZE: u16 = 0x1408;
const SOURCE: u8 = 1;
const SETUP_MS: u64 = 30_000;

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Buffers,
    Ssp,
    Connecting,
    Pairing,
    Encrypting,
    KeySize,
    Opening,
    Playing,
    Draining,
    Stopping,
    Ended,
}

pub(super) struct Trial {
    pub(super) owner: u8,
    address: Addr,
    handle: Option<u16>,
    phase: Phase,
    deadline: u64,
    approved: bool,
    acl_len: usize,
    rx: Vec<u8>,
    l2: l2cap::Signalling,
    av: avdtp::Session,
    signalling: Option<u16>,
    media: Option<u16>,
    rate: u32,
    frame_samples: usize,
    position: u32,
    due_ms: u64,
}

impl Trial {
    pub(super) fn start(host: &mut Host, owner: u8, address: Addr) -> Self {
        let caps = avdtp::SbcCaps { freq: 0x3, mode: 0x3, ..avdtp::SbcCaps::ALL };
        let source = avdtp::Endpoint {
            seid: SOURCE, sink: false, caps, state: avdtp::State::Idle, config: None, peer: 0,
        };
        host.line(owner, String::from("classic connecting"));
        host.command(READ_BUFFER_SIZE, &[], NOBODY);
        Self {
            owner, address, handle: None, phase: Phase::Buffers, deadline: host.now + SETUP_MS,
            approved: false, acl_len: 0, rx: Vec::new(), l2: l2cap::Signalling::new(&[]),
            av: avdtp::Session::new(alloc::vec![source]), signalling: None, media: None,
            rate: 0, frame_samples: 0, position: 0, due_ms: 0,
        }
    }

    pub(super) fn ended(&self) -> bool {
        self.phase == Phase::Ended
    }

    #[cfg(violet_classic_trial)]
    pub(super) fn playing(&self) -> bool {
        matches!(self.phase, Phase::Playing | Phase::Draining)
    }

    fn ask_is_ours(&self, host: &Host) -> bool {
        host.ask.as_ref().is_some_and(|a| Some(a.link) == self.handle)
    }

    pub(super) fn stop(&mut self, host: &mut Host, why: &str) {
        if matches!(self.phase, Phase::Stopping | Phase::Ended) {
            return;
        }
        if self.ask_is_ours(host) {
            host.ask = None;
            host.command(REJECT_CONFIRM, &self.address.b, NOBODY);
        }
        self.av.close_media(SOURCE);
        if let Some(h) = self.handle {
            // Drop media which has not yet reached the multiplexer.
            host.out.retain(|p| p.first() != Some(&2) || le16(p, 1) & 0xfff != h);
            let [lo, hi] = h.to_le_bytes();
            host.command(DISCONNECT, &[lo, hi, 0x13], NOBODY);
        } else if self.phase == Phase::Connecting {
            host.command(CANCEL_CONNECT, &self.address.b, NOBODY);
        } else {
            self.phase = Phase::Ended;
            host.line(self.owner, String::from("classic ") + why);
            return;
        }
        self.phase = Phase::Stopping;
        host.line(self.owner, String::from("classic ") + why);
    }

    pub(super) fn complete(&mut self, host: &mut Host, op: u16, status: u8, data: &[u8]) {
        match (self.phase, op) {
            (Phase::Buffers, READ_BUFFER_SIZE) if status == 0 && data.len() >= 7
                && le16(data, 0) >= 48 && le16(data, 3) != 0 =>
            {
                self.acl_len = usize::from(le16(data, 0)).min(1021);
                self.phase = Phase::Ssp;
                host.command(WRITE_SSP_MODE, &[1], NOBODY);
                return;
            }
            (Phase::Ssp, WRITE_SSP_MODE) if status == 0 => {
                let mut p = self.address.b.to_vec();
                // DM1/DH1/DH3/DH5 allowed, standard page scan, no clock offset, role switch allowed.
                p.extend_from_slice(&[0x18, 0xcc, 0x01, 0, 0, 0, 1]);
                self.phase = Phase::Connecting;
                host.command(CONNECT, &p, NOBODY);
                return;
            }
            (Phase::Connecting, CONNECT) if status != 0 => {
                self.phase = Phase::Ended;
                host.line(self.owner, String::from("classic controller refused connection"));
                return;
            }
            (Phase::Stopping, CANCEL_CONNECT) if status == 0 => {
                self.phase = Phase::Ended;
                return;
            }
            (Phase::KeySize, READ_KEY_SIZE) if status == 0 && data.len() == 3
                && Some(le16(data, 0) & 0xfff) == self.handle && data[2] == 16 =>
            {
                self.phase = Phase::Opening;
                self.deadline = host.now + SETUP_MS;
                self.signalling = Some(self.l2.connect(l2cap::PSM_AVDTP));
                self.flush_signals(host);
                host.line(self.owner, String::from("classic encrypted, opening stereo"));
                return;
            }
            _ => {}
        }
        if matches!(op, READ_BUFFER_SIZE | WRITE_SSP_MODE | AUTHENTICATE | ENCRYPT | READ_KEY_SIZE | IO_REPLY | CONFIRM)
            && status != 0
        {
            self.stop(host, "controller refused setup");
        } else if self.phase == Phase::KeySize && op == READ_KEY_SIZE {
            self.stop(host, "full-length encryption key not confirmed");
        }
    }

    pub(super) fn answer(&mut self, host: &mut Host, link: u16, allowed: bool) -> bool {
        if Some(link) != self.handle || !self.ask_is_ours(host) {
            return false;
        }
        if allowed && self.phase == Phase::Pairing {
            host.ask = None;
            self.approved = true;
            host.command(CONFIRM, &self.address.b, NOBODY);
        } else {
            self.stop(host, "pairing declined");
        }
        true
    }

    pub(super) fn event(&mut self, host: &mut Host, code: u8, event: &[u8]) -> bool {
        if code == 0x03 && event.len() == 11 && event[3..9] == self.address.b {
            if self.phase == Phase::Connecting && event[0] == 0 && event[9] == 1 {
                let h = le16(event, 1) & 0xfff;
                self.handle = Some(h);
                self.phase = Phase::Pairing;
                self.deadline = host.now + SETUP_MS;
                host.command(AUTHENTICATE, &h.to_le_bytes(), NOBODY);
            } else if self.phase == Phase::Stopping && event[0] == 0 && event[9] == 1 {
                let h = le16(event, 1) & 0xfff;
                let [lo, hi] = h.to_le_bytes();
                self.handle = Some(h);
                host.command(DISCONNECT, &[lo, hi, 0x13], NOBODY);
            } else if matches!(self.phase, Phase::Connecting | Phase::Stopping) {
                self.phase = Phase::Ended;
                host.line(self.owner, String::from("classic connection ended"));
            }
            return true;
        }
        if matches!(code, 0x05 | 0x06 | 0x08 | 0x30 | 0x59) && event.len() >= 3
            && Some(le16(event, 1) & 0xfff) == self.handle
        {
            match code {
                0x05 if event[0] == 0 => {
                    if self.ask_is_ours(host) {
                        host.ask = None;
                    }
                    self.phase = Phase::Ended;
                    host.line(self.owner, String::from("classic disconnected"));
                }
                0x06 if self.phase == Phase::Pairing => {
                    if event[0] != 0 || !self.approved {
                        self.stop(host, "authentication did not complete with approval");
                    } else {
                        self.phase = Phase::Encrypting;
                        host.command(ENCRYPT, &[event[1], event[2], 1], NOBODY);
                    }
                }
                0x08 | 0x59 => {
                    if event[0] != 0 || event.get(3).is_none_or(|&enabled| enabled == 0) {
                        self.stop(host, "encryption unavailable");
                    } else if self.phase == Phase::Encrypting {
                        self.phase = Phase::KeySize;
                        host.command(READ_KEY_SIZE, &event[1..3], NOBODY);
                    }
                }
                _ => {}
            }
            return true;
        }
        if code == 0x36 && event.len() == 7 && event[1..] == self.address.b {
            if event[0] != 0 {
                self.stop(host, "secure pairing failed");
            }
            return true;
        }
        if self.phase != Phase::Pairing || event.get(..6) != Some(&self.address.b[..]) {
            return false;
        }
        match code {
            0x16 | 0x34 | 0x35 => {
                let op = match code { 0x16 => REJECT_PIN, 0x34 => REJECT_PASSKEY, _ => REJECT_OOB };
                host.command(op, &self.address.b, NOBODY);
                self.stop(host, "headset requires a different pairing method");
            }
            0x17 => host.command(REJECT_LINK_KEY, &self.address.b, NOBODY),
            0x31 => {
                let mut params = self.address.b.to_vec();
                // DisplayYesNo, no out-of-band data, no bonding requested.
                params.extend_from_slice(&[1, 0, 0]);
                host.command(IO_REPLY, &params, NOBODY);
            }
            0x33 if event.len() == 10 => {
                if host.ask.is_some() || self.approved {
                    host.command(REJECT_CONFIRM, &self.address.b, NOBODY);
                    self.stop(host, "overlapping pairing request");
                } else if let Some(link) = self.handle {
                    host.ask = Some(Ask {
                        link, method: smp::Method::JustWorks, digits: None,
                        name: self.address.text(), client: Some(self.owner),
                    });
                }
            }
            _ => return false,
        }
        true
    }

    fn send(&self, host: &mut Host, cid: u16, data: &[u8]) {
        let Some(h) = self.handle else { return };
        let mut pdu = Vec::with_capacity(data.len() + 4);
        pdu.extend_from_slice(&(data.len() as u16).to_le_bytes());
        pdu.extend_from_slice(&cid.to_le_bytes());
        pdu.extend_from_slice(data);
        for (i, bytes) in pdu.chunks(self.acl_len).enumerate() {
            let mut p = Vec::with_capacity(bytes.len() + 5);
            p.push(2);
            let field = if i == 0 { h } else { h | 0x1000 };
            p.extend_from_slice(&field.to_le_bytes());
            p.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
            p.extend_from_slice(bytes);
            host.out.push_back(p);
        }
    }

    fn flush_signals(&mut self, host: &mut Host) {
        for msg in core::mem::take(&mut self.l2.out) {
            self.send(host, l2cap::SIGNALLING, &msg);
        }
        if let Some(remote) = self.signalling.and_then(|cid| self.l2.remote_of(cid)) {
            for msg in core::mem::take(&mut self.av.out) {
                self.send(host, remote, &msg);
            }
        }
    }

    pub(super) fn acl(&mut self, host: &mut Host, packet: &[u8]) -> bool {
        let field = le16(packet, 1);
        if Some(field & 0xfff) != self.handle {
            return false;
        }
        if !matches!(self.phase, Phase::Opening | Phase::Playing | Phase::Draining) {
            return true;
        }
        let part = &packet[5..];
        if part.len() != usize::from(le16(packet, 3)) {
            self.rx.clear();
            return true;
        }
        if field >> 12 & 3 == 1 {
            if self.rx.is_empty() {
                return true;
            }
        } else {
            self.rx.clear();
            if part.len() < 4 || le16(part, 0) > l2cap::MTU {
                return true;
            }
        }
        if self.rx.len() + part.len() > usize::from(l2cap::MTU) + 4 {
            self.rx.clear();
            return true;
        }
        self.rx.extend_from_slice(part);
        let expected = 4 + usize::from(le16(&self.rx, 0));
        if self.rx.len() >= expected {
            let pdu = core::mem::take(&mut self.rx);
            if pdu.len() == expected {
                self.pdu(host, le16(&pdu, 2), &pdu[4..]);
                self.flush_signals(host);
            }
        }
        true
    }

    fn pdu(&mut self, host: &mut Host, cid: u16, data: &[u8]) {
        if cid == l2cap::SIGNALLING {
            for event in self.l2.receive(data) {
                match event {
                    l2cap::Event::Open { local, .. } if self.signalling == Some(local) => self.av.stream(),
                    l2cap::Event::Open { local, mtu, .. } if self.media == Some(local) => {
                        let mut seed = [0u8; 10];
                        if !host.take_random(&mut seed) {
                            self.stop(host, "media randomness unavailable");
                            return;
                        }
                        let clock = avdtp::MediaClock {
                            sequence: le16(&seed, 0),
                            timestamp: u32::from_le_bytes(seed[2..6].try_into().unwrap()),
                            ssrc: u32::from_le_bytes(seed[6..10].try_into().unwrap()),
                        };
                        if self.av.open_media(SOURCE, mtu, clock) {
                            self.av.start();
                        } else {
                            self.stop(host, "headset media channel too small");
                        }
                    }
                    l2cap::Event::Closed { local } if self.signalling == Some(local) || self.media == Some(local) => {
                        self.stop(host, "headset closed channel");
                    }
                    _ => {}
                }
            }
        } else if Some(cid) == self.signalling {
            for event in self.av.receive(data) {
                match event {
                    avdtp::Event::Configured { config, .. } => {
                        if let Some(cfg) = config.config() {
                            self.rate = cfg.rate;
                            self.frame_samples = cfg.blocks * cfg.subbands;
                        }
                    }
                    avdtp::Event::Opened { .. } if self.media.is_none() => self.media = Some(self.l2.connect(l2cap::PSM_AVDTP)),
                    avdtp::Event::Started { .. } if self.phase == Phase::Opening && self.rate > 0 => {
                        self.phase = Phase::Playing;
                        self.due_ms = host.now;
                        self.deadline = host.now + 8_000;
                        host.line(self.owner, String::from("classic stereo test playing"));
                    }
                    avdtp::Event::Rejected { .. } | avdtp::Event::Closed { .. } | avdtp::Event::Suspended { .. } => {
                        self.stop(host, "headset stopped the stream");
                    }
                    _ => {}
                }
            }
        }
    }

    pub(super) fn poll(&mut self, host: &mut Host) {
        if self.phase == Phase::Draining && host.now >= self.due_ms {
            self.stop(host, "stereo test sent");
        } else if host.now >= self.deadline {
            self.stop(host, "test timed out");
        } else if self.phase == Phase::Playing && host.now >= self.due_ms && host.out.is_empty() {
            let frames = self.frame_samples * 4;
            let mut pcm = Vec::with_capacity(frames * 2);
            for i in 0..frames as u32 {
                let index = self.position + i;
                let first = index < self.rate;
                let (at, hz) = if first { (index, 440) } else { (index - self.rate, 660) };
                let fade = (self.rate / 200).max(1);
                let edge = if at < self.rate { at.min(self.rate - at).min(fade) } else { 0 };
                let phase = at.wrapping_mul(hz) % self.rate;
                // Quiet triangle test signals, with a short ramp at each edge.
                let tri = (phase.min(self.rate - phase) * 8000 / self.rate) as i32 - 2000;
                let sample = (tri * edge as i32 / fade as i32) as i16;
                pcm.extend_from_slice(&if first { [sample, 0] } else { [0, sample] });
            }
            let Some((packet, samples)) = self.av.media_packet(&pcm) else { return };
            let Some(remote) = self.media.and_then(|cid| self.l2.remote_of(cid)) else { return };
            self.send(host, remote, &packet);
            self.position += samples as u32 / 2;
            if self.position >= self.rate * 2 {
                self.phase = Phase::Draining;
                self.due_ms = host.now + 500;
            } else {
                // Carry fractional milliseconds across packets, and bound catch-up after a stall.
                let elapsed = |position| u64::from(position) * 1000 / u64::from(self.rate);
                self.due_ms = self.due_ms.max(host.now.saturating_sub(20))
                    + elapsed(self.position) - elapsed(self.position - samples as u32 / 2);
            }
        }
    }
}

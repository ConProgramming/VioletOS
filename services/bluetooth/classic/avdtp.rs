//! AVDTP 1.3 signalling and A2DP 1.3 (SBC) on top of it: stream endpoints,
//! their state machine (idle, configured, open, streaming), the initiator's
//! stream set-up (discover, capabilities, configuration, open, start) and the
//! acceptor's answers, and A2DP media packets (RTP header, SBC payload
//! header, frames). Pure: signalling messages (the payload of the AVDTP
//! signalling channel) in, messages and events out.
use super::sbc;
use alloc::vec::Vec;

pub const DISCOVER: u8 = 0x01;
pub const GET_CAPABILITIES: u8 = 0x02;
pub const SET_CONFIGURATION: u8 = 0x03;
pub const OPEN: u8 = 0x06;
pub const START: u8 = 0x07;
pub const CLOSE: u8 = 0x08;
pub const SUSPEND: u8 = 0x09;
pub const ABORT: u8 = 0x0a;
pub const GET_ALL_CAPABILITIES: u8 = 0x0c;

const COMMAND: u8 = 0;
const ACCEPT: u8 = 2;
const REJECT: u8 = 3;

pub const BAD_ACP_SEID: u8 = 0x12;
pub const SEP_IN_USE: u8 = 0x13;
pub const BAD_STATE: u8 = 0x31;
pub const UNSUPPORTED_CONFIGURATION: u8 = 0x29;
pub const NOT_SUPPORTED_COMMAND: u8 = 0x19;

const MEDIA_TRANSPORT: u8 = 0x01;
const MEDIA_CODEC: u8 = 0x07;
const AUDIO: u8 = 0x00;
const SBC: u8 = 0x00;
const MEDIA_HEADER_BYTES: usize = 13;
const MAX_SBC_FRAMES: usize = 15;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum State {
    Idle,
    Configured,
    Open,
    Streaming,
}

/// SBC's codec information element (A2DP 4.3.2): what an endpoint can do,
/// or (one bit per field) what a configuration chose.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SbcCaps {
    pub freq: u8,
    pub mode: u8,
    pub blocks: u8,
    pub subbands: u8,
    pub alloc: u8,
    pub min_bitpool: u8,
    pub max_bitpool: u8,
}
impl SbcCaps {
    /// Everything A2DP lets a sink claim (a sink must take all of 44.1/48 kHz, every mode, ...).
    pub const ALL: SbcCaps = SbcCaps { freq: 0xf, mode: 0xf, blocks: 0xf, subbands: 0x3, alloc: 0x3, min_bitpool: 2, max_bitpool: 53 };
    pub fn bytes(&self) -> [u8; 4] {
        [self.freq << 4 | self.mode, self.blocks << 4 | self.subbands << 2 | self.alloc, self.min_bitpool, self.max_bitpool]
    }
    pub fn parse(b: &[u8]) -> Option<SbcCaps> {
        (b.len() == 4).then(|| SbcCaps { freq: b[0] >> 4, mode: b[0] & 15, blocks: b[1] >> 4, subbands: b[1] >> 2 & 3, alloc: b[1] & 3, min_bitpool: b[2], max_bitpool: b[3] })
    }
    /// The best configuration both sides take: 48 or 44.1 kHz, joint
    /// stereo, 16 blocks, 8 subbands, loudness, the highest common bitpool.
    pub fn choose(&self, ours: &SbcCaps) -> Option<SbcCaps> {
        let pick = |both: u8, order: &[u8]| order.iter().copied().find(|&b| both & b != 0);
        let freq = pick(self.freq & ours.freq, &[0x1, 0x2, 0x4, 0x8])?;
        let mode = pick(self.mode & ours.mode, &[0x1, 0x2, 0x4, 0x8])?;
        let blocks = pick(self.blocks & ours.blocks, &[0x1, 0x2, 0x4, 0x8])?;
        let subbands = pick(self.subbands & ours.subbands, &[0x1, 0x2])?;
        let alloc = pick(self.alloc & ours.alloc, &[0x1, 0x2])?;
        let (lo, hi) = (self.min_bitpool.max(ours.min_bitpool), self.max_bitpool.min(ours.max_bitpool));
        (lo <= hi && lo >= 2).then_some(SbcCaps { freq, mode, blocks, subbands, alloc, min_bitpool: lo, max_bitpool: hi })
    }
    /// A configuration (one bit per field) as the encoder's settings.
    pub fn config(&self) -> Option<sbc::Config> {
        let one = |v: u8, bits: &[(u8, u32)]| bits.iter().find(|b| b.0 == v).map(|b| b.1);
        Some(sbc::Config {
            rate: one(self.freq, &[(8, 16000), (4, 32000), (2, 44100), (1, 48000)])?,
            mode: [sbc::Mode::Mono, sbc::Mode::Dual, sbc::Mode::Stereo, sbc::Mode::Joint][one(self.mode, &[(8, 0), (4, 1), (2, 2), (1, 3)])? as usize],
            blocks: one(self.blocks, &[(8, 4), (4, 8), (2, 12), (1, 16)])? as usize,
            subbands: one(self.subbands, &[(2, 4), (1, 8)])? as usize,
            snr: one(self.alloc, &[(2, 1), (1, 0)])? == 1,
            bitpool: self.max_bitpool,
        })
    }
}

/// One local stream endpoint.
#[derive(Clone, Debug)]
pub struct Endpoint {
    pub seid: u8,
    pub sink: bool,
    pub caps: SbcCaps,
    pub state: State,
    pub config: Option<SbcCaps>,
    /// The remote endpoint it is configured with.
    pub peer: u8,
}

#[derive(Debug, PartialEq)]
pub enum Event {
    /// A stream is configured (this side or the peer chose).
    Configured { seid: u8, config: SbcCaps },
    /// Open: the media channel may be connected (by the initiator).
    Opened { seid: u8 },
    Started { seid: u8 },
    Suspended { seid: u8 },
    Closed { seid: u8 },
    /// A command of ours the peer rejected.
    Rejected { signal: u8, code: u8 },
}

/// The initiator's set-up, step by step.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Setup {
    None,
    Discovering,
    Capabilities(u8),
    Configuring(u8),
    Opening,
    Starting,
}

/// Initial RTP state for a new media channel. The transport chooses these
/// values for each stream.
pub struct MediaClock {
    pub sequence: u16,
    pub timestamp: u32,
    pub ssrc: u32,
}

struct MediaSource {
    seid: u8,
    encoder: sbc::Encoder,
    channels: usize,
    frame_bytes: usize,
    frame_limit: usize,
    clock: MediaClock,
}

pub struct Session {
    pub endpoints: Vec<Endpoint>,
    label: u8,
    setup: Setup,
    media: Option<MediaSource>,
    /// The peer's endpoints found by Discover: (seid, sink, in use).
    pub remote: Vec<(u8, bool, bool)>,
    /// Messages for the peer.
    pub out: Vec<Vec<u8>>,
}

fn header(label: u8, kind: u8) -> u8 {
    label << 4 | kind
}

impl Session {
    pub fn new(endpoints: Vec<Endpoint>) -> Session {
        Session { endpoints, label: 0, setup: Setup::None, media: None, remote: Vec::new(), out: Vec::new() }
    }
    fn command(&mut self, signal: u8, params: &[u8]) {
        self.label = (self.label + 1) & 15;
        let mut m = Vec::from([header(self.label, COMMAND), signal]);
        m.extend_from_slice(params);
        self.out.push(m);
    }
    /// Initiator: set up a stream from our source endpoint `seid` to a sink of the peer.
    pub fn stream(&mut self) {
        self.setup = Setup::Discovering;
        self.command(DISCOVER, &[]);
    }
    fn local(&mut self, seid: u8) -> Option<&mut Endpoint> {
        self.endpoints.iter_mut().find(|e| e.seid == seid)
    }
    fn source(&self) -> Option<u8> {
        self.endpoints.iter().find(|e| !e.sink && e.state == State::Idle).map(|e| e.seid)
    }

    fn caps_bytes(e: &Endpoint) -> Vec<u8> {
        let mut c = Vec::from([MEDIA_TRANSPORT, 0, MEDIA_CODEC, 6, AUDIO << 4, SBC]);
        c.extend_from_slice(&e.caps.bytes());
        c
    }
    /// The SBC element of a capability list, if there is one.
    fn sbc_of(caps: &[u8]) -> Option<SbcCaps> {
        let mut at = 0;
        while at + 2 <= caps.len() {
            let (cat, len) = (caps[at], caps[at + 1] as usize);
            let v = caps.get(at + 2..at + 2 + len)?;
            if cat == MEDIA_CODEC && len == 6 && v[0] >> 4 == AUDIO && v[1] == SBC {
                return SbcCaps::parse(&v[2..]);
            }
            at += 2 + len;
        }
        None
    }

    /// One signalling message from the peer.
    pub fn receive(&mut self, m: &[u8]) -> Vec<Event> {
        let mut ev = Vec::new();
        if m.len() < 2 {
            return ev;
        }
        let (label, kind, signal, p) = (m[0] >> 4, m[0] & 3, m[1] & 0x3f, &m[2..]);
        if m[0] >> 2 & 3 != 0 {
            // Only single packets: every message here fits one.
            return ev;
        }
        match kind {
            COMMAND => self.answer(label, signal, p, &mut ev),
            ACCEPT => self.accepted(signal, p, &mut ev),
            REJECT => {
                ev.push(Event::Rejected { signal, code: *p.last().unwrap_or(&0) });
                self.setup = Setup::None;
            }
            _ => {}
        }
        ev
    }

    fn answer(&mut self, label: u8, signal: u8, p: &[u8], ev: &mut Vec<Event>) {
        let accept = |s: &mut Session, params: &[u8]| {
            let mut r = Vec::from([header(label, ACCEPT), signal]);
            r.extend_from_slice(params);
            s.out.push(r);
        };
        let reject = |s: &mut Session, params: &[u8]| {
            let mut r = Vec::from([header(label, REJECT), signal]);
            r.extend_from_slice(params);
            s.out.push(r);
        };
        let seid = p.first().map_or(0, |b| b >> 2);
        match signal {
            DISCOVER => {
                let mut r = Vec::new();
                for e in &self.endpoints {
                    r.push(e.seid << 2 | ((e.state != State::Idle) as u8) << 1);
                    r.push(AUDIO << 4 | (e.sink as u8) << 3);
                }
                accept(self, &r);
            }
            GET_CAPABILITIES | GET_ALL_CAPABILITIES => match self.endpoints.iter().find(|e| e.seid == seid) {
                Some(e) => {
                    let c = Self::caps_bytes(e);
                    accept(self, &c);
                }
                None => reject(self, &[BAD_ACP_SEID]),
            },
            SET_CONFIGURATION if p.len() >= 2 => {
                let int = p[1] >> 2;
                let wanted = Self::sbc_of(&p[2..]);
                let Some(e) = self.local(seid) else { return reject(self, &[MEDIA_CODEC, BAD_ACP_SEID]) };
                if e.state != State::Idle {
                    return reject(self, &[MEDIA_CODEC, SEP_IN_USE]);
                }
                // One bit per field, inside what this endpoint takes.
                let ok = wanted.filter(|w| {
                    let one = |v: u8| v.count_ones() == 1;
                    one(w.freq) && one(w.mode) && one(w.blocks) && one(w.subbands) && one(w.alloc)
                        && w.freq & e.caps.freq != 0 && w.mode & e.caps.mode != 0 && w.blocks & e.caps.blocks != 0
                        && w.subbands & e.caps.subbands != 0 && w.alloc & e.caps.alloc != 0
                        && w.min_bitpool >= e.caps.min_bitpool.max(2) && w.max_bitpool <= e.caps.max_bitpool && w.min_bitpool <= w.max_bitpool
                });
                match ok {
                    Some(w) => {
                        e.state = State::Configured;
                        e.config = Some(w);
                        e.peer = int;
                        ev.push(Event::Configured { seid, config: w });
                        accept(self, &[]);
                    }
                    None => reject(self, &[MEDIA_CODEC, UNSUPPORTED_CONFIGURATION]),
                }
            }
            OPEN | START | SUSPEND | CLOSE | ABORT => {
                let (from, to): (&[State], State) = match signal {
                    OPEN => (&[State::Configured], State::Open),
                    START => (&[State::Open], State::Streaming),
                    SUSPEND => (&[State::Streaming], State::Open),
                    CLOSE => (&[State::Open, State::Streaming], State::Idle),
                    _ => (&[State::Configured, State::Open, State::Streaming], State::Idle),
                };
                let Some(e) = self.local(seid) else { return reject(self, &[p.first().copied().unwrap_or(0), BAD_ACP_SEID]) };
                if !from.contains(&e.state) {
                    return if signal == ABORT { accept(self, &[]) } else { reject(self, &[p[0], BAD_STATE]) };
                }
                e.state = to;
                if to == State::Idle {
                    e.config = None;
                    self.close_media(seid);
                }
                ev.push(match signal {
                    OPEN => Event::Opened { seid },
                    START => Event::Started { seid },
                    SUSPEND => Event::Suspended { seid },
                    _ => Event::Closed { seid },
                });
                accept(self, &[]);
            }
            // General reject for what is not known.
            _ => {
                self.out.push(Vec::from([header(label, 1), signal]));
            }
        }
    }

    fn accepted(&mut self, signal: u8, p: &[u8], ev: &mut Vec<Event>) {
        match (signal, self.setup) {
            (DISCOVER, Setup::Discovering) => {
                self.remote = p.chunks_exact(2).map(|c| (c[0] >> 2, c[1] >> 3 & 1 == 1, c[0] >> 1 & 1 == 1)).collect();
                match self.remote.iter().find(|r| r.1 && !r.2) {
                    Some(&(seid, _, _)) => {
                        self.setup = Setup::Capabilities(seid);
                        self.command(GET_CAPABILITIES, &[seid << 2]);
                    }
                    None => self.setup = Setup::None,
                }
            }
            (GET_CAPABILITIES, Setup::Capabilities(remote)) => {
                let Some(src) = self.source() else { return };
                let ours = self.endpoints.iter().find(|e| e.seid == src).unwrap().caps;
                let Some(chosen) = Self::sbc_of(p).and_then(|theirs| theirs.choose(&ours)) else {
                    self.setup = Setup::None;
                    return;
                };
                let e = self.local(src).unwrap();
                e.config = Some(chosen);
                e.peer = remote;
                self.setup = Setup::Configuring(src);
                let mut params = Vec::from([remote << 2, src << 2, MEDIA_TRANSPORT, 0, MEDIA_CODEC, 6, AUDIO << 4, SBC]);
                params.extend_from_slice(&chosen.bytes());
                self.command(SET_CONFIGURATION, &params);
            }
            (SET_CONFIGURATION, Setup::Configuring(src)) => {
                let e = self.local(src).unwrap();
                e.state = State::Configured;
                let (peer, config) = (e.peer, e.config.unwrap());
                ev.push(Event::Configured { seid: src, config });
                self.setup = Setup::Opening;
                self.command(OPEN, &[peer << 2]);
            }
            (OPEN, Setup::Opening) => {
                if let Some(e) = self.endpoints.iter_mut().find(|e| e.state == State::Configured && !e.sink) {
                    e.state = State::Open;
                    ev.push(Event::Opened { seid: e.seid });
                }
                self.setup = Setup::None;
            }
            (START, Setup::Starting) => {
                if let Some(e) = self.endpoints.iter_mut().find(|e| e.state == State::Open && !e.sink) {
                    e.state = State::Streaming;
                    ev.push(Event::Started { seid: e.seid });
                }
                self.setup = Setup::None;
            }
            _ => {}
        }
    }

    /// Initiator: start streaming on the open source endpoint (after the media channel is up).
    pub fn start(&mut self) {
        if let Some(e) = self.endpoints.iter().find(|e| e.state == State::Open && !e.sink) {
            let peer = e.peer;
            self.setup = Setup::Starting;
            self.command(START, &[peer << 2]);
        }
    }

    /// Set up the source when its media L2CAP channel opens. `mtu` is the
    /// peer's receive MTU for that channel, including the RTP and SBC headers.
    pub fn open_media(&mut self, seid: u8, mtu: u16, clock: MediaClock) -> bool {
        if self.media.is_some() {
            return false;
        }
        let Some(config) = self.endpoints.iter()
            .find(|e| e.seid == seid && !e.sink && e.state == State::Open)
            .and_then(|e| e.config?.config())
            .filter(sbc::Config::valid)
        else { return false };
        let frame_bytes = config.frame_len();
        let frame_limit = (usize::from(mtu).saturating_sub(MEDIA_HEADER_BYTES) / frame_bytes)
            .min(MAX_SBC_FRAMES);
        if frame_limit == 0 {
            return false;
        }
        self.media = Some(MediaSource {
            seid,
            encoder: sbc::Encoder::new(config),
            channels: config.channels(),
            frame_bytes,
            frame_limit,
            clock,
        });
        true
    }

    /// Stop accepting audio when the media channel closes, even if the
    /// signaling channel is still open.
    pub fn close_media(&mut self, seid: u8) {
        if self.media.as_ref().is_some_and(|media| media.seid == seid) {
            self.media = None;
        }
    }

    /// Encode one packet from interleaved PCM at the negotiated sample rate.
    /// Returns the packet and number of i16 samples consumed. The caller retains
    /// any remainder and calls only when the media channel can take a packet.
    pub fn media_packet(&mut self, pcm: &[i16]) -> Option<(Vec<u8>, usize)> {
        let media = self.media.as_mut()?;
        if !self.endpoints.iter().any(|e| e.seid == media.seid && e.state == State::Streaming) {
            return None;
        }
        let samples_per_channel = media.encoder.samples();
        let frame_samples = samples_per_channel * media.channels;
        let n = (pcm.len() / frame_samples).min(media.frame_limit);
        if n == 0 {
            return None;
        }
        let consumed = n * frame_samples;
        let mut packet = Vec::with_capacity(MEDIA_HEADER_BYTES + n * media.frame_bytes);
        packet.extend_from_slice(&[0x80, 0x60]);
        packet.extend_from_slice(&media.clock.sequence.to_be_bytes());
        packet.extend_from_slice(&media.clock.timestamp.to_be_bytes());
        packet.extend_from_slice(&media.clock.ssrc.to_be_bytes());
        packet.push(n as u8);
        for frame in pcm[..consumed].chunks_exact(frame_samples) {
            packet.extend_from_slice(&media.encoder.frame(frame));
        }
        media.clock.sequence = media.clock.sequence.wrapping_add(1);
        media.clock.timestamp = media.clock.timestamp.wrapping_add((n * samples_per_channel) as u32);
        Some((packet, consumed))
    }
}

/// The frames of a media packet (unfragmented): (sequence, timestamp, frames).
pub fn media_frames(p: &[u8]) -> Option<(u16, u32, Vec<sbc::Frame>)> {
    if p.len() < MEDIA_HEADER_BYTES || p[0] >> 6 != 2 || p[1] & 0x7f != 0x60 {
        return None;
    }
    let cc = (p[0] & 15) as usize;
    let at = 12 + 4 * cc;
    let n = (*p.get(at)? & 15) as usize;
    if p[at] & 0x80 != 0 {
        return None;
    }
    let mut frames = Vec::new();
    let mut i = at + 1;
    for _ in 0..n {
        let f = sbc::parse(p.get(i..)?)?;
        i += f.len;
        frames.push(f);
    }
    Some((u16::from_be_bytes([p[2], p[3]]), u32::from_be_bytes([p[4], p[5], p[6], p[7]]), frames))
}

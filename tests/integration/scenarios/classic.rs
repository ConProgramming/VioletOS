//! Classic Bluetooth profiles (services/bluetooth/classic), host-tested
//! only: L2CAP channels opened and configured, AVDTP stream set-up and A2DP
//! media with SBC between a source and a sink, RFCOMM framing checked
//! against TS 07.10's FCS and opened in both roles, and HFP's service level
//! connection traced against HFP 1.8 section 4.2.1. Each exchange runs two
//! independent instances against each other; where a specification gives
//! bytes or text, the test checks them.
use crate::classic::avdtp::{self, Endpoint, Event as Av, MediaClock, SbcCaps, Session, State};
use crate::classic::hfp::{Gateway, HandsFree};
use crate::classic::l2cap::{Event as L2, Signalling, PSM_AVDTP, PSM_RFCOMM};
use crate::classic::rfcomm::{self, Event as Rf};
use crate::classic::sbc::{self, Config, Encoder, Mode};
use crate::open::bluetooth::bt::host::Host;
use crate::open::bluetooth::{PairPrompt, PromptAct};
use crate::open::hcimux::{Mux, Refusal};

const CLASSIC_PEER: [u8; 6] = [1, 2, 3, 4, 5, 6];

struct ClassicController {
    mux: Mux,
    host: Host,
    hci: u8,
    usb: u8,
    now: u64,
}

impl ClassicController {
    fn new() -> Self {
        Self::with_le_buffers(4)
    }

    fn with_le_buffers(le_buffers: u8) -> Self {
        let mut mux = Mux::new(0);
        let hci = mux.open(0, b"bluetooth", true).unwrap();
        let mut host = Host::new();
        let usb = host.open(true, b"usb").unwrap();
        host.feed(&[1; 64]);
        host.up(0);
        let mut c = Self { mux, host, hci, usb, now: 0 };
        for _ in 0..32 {
            c.pump();
            let Some(p) = c.mux.out.first() else { break };
            let op = u16::from_le_bytes([p[1], p[2]]);
            let data: &[u8] = match op {
                0x1003 => &[0; 8],
                0x1009 => &[7, 8, 9, 10, 11, 12],
                0x2002 => &[251, 0, le_buffers],
                0x1005 => &[64, 0, 0, 1, 0, 0, 0],
                _ => &[],
            };
            c.command(op, data);
        }
        assert_eq!(c.host.state, crate::open::bluetooth::bt::host::State::Ready);
        c
    }

    fn pump(&mut self) {
        self.mux.poll(self.now);
        while let Some(p) = self.mux.take(self.hci) {
            self.host.receive(&p, self.now);
        }
        while let Some(p) = self.host.out.pop_front() {
            self.mux.write(self.hci, &p, self.now).unwrap();
        }
    }

    fn inject(&mut self, code: u8, data: &[u8]) {
        self.mux.receive(&[&[4, code, data.len() as u8], data].concat(), self.now);
        self.pump();
    }

    fn command(&mut self, op: u16, data: &[u8]) -> Vec<u8> {
        self.pump();
        assert!(!self.mux.out.is_empty(), "missing controller command {op:04x}");
        let p = self.mux.out.remove(0);
        let [lo, hi] = op.to_le_bytes();
        assert_eq!(&p[..3], &[1, lo, hi], "{p:02x?}");
        if matches!(op, 0x0405 | 0x0406 | 0x0411 | 0x0413) {
            self.inject(0x0f, &[0, 1, lo, hi]);
        } else {
            self.inject(0x0e, &[&[1, lo, hi, 0], data].concat());
        }
        p[4..].to_vec()
    }

    fn request_pairing(&mut self) {
        let other = self.mux.open(42, b"settings", true).unwrap();
        self.mux.write(other, &[&[1, 5, 4, 13], &[0; 13][..]].concat(), self.now).unwrap();
        assert_eq!(self.mux.take(other).unwrap(), [4, 0x0f, 4, 0x0c, 1, 5, 4]);
        self.mux.close(other, self.now);
        self.host.line_in(self.usb, "a2dp-test 06:05:04:03:02:01/p", self.now);
        self.command(0x1005, &[64, 0, 0, 2, 0, 0, 0]);
        assert_eq!(self.command(0x0c56, &[]), [1]);
        assert_eq!(self.command(0x0405, &[])[..6], CLASSIC_PEER);
        self.inject(0x03, &[&[0, 0x42, 0], &CLASSIC_PEER[..], &[1, 0]].concat());
        assert_eq!(self.command(0x0411, &[]), [0x42, 0]);
        self.inject(0x17, &CLASSIC_PEER);
        self.command(0x040c, &CLASSIC_PEER);
        self.inject(0x31, &CLASSIC_PEER);
        self.command(0x042b, &CLASSIC_PEER);
        self.inject(0x33, &[&CLASSIC_PEER[..], &[0; 4]].concat());
        assert!(self.mux.out.is_empty(), "controller can pair before approval");
    }

    fn confirm(&mut self, allow: bool) {
        let mut prompt = PairPrompt::default();
        assert!(matches!(prompt.step(&mut self.host, 42, false, false), PromptAct::Show { pid: 42, .. }));
        assert!(!prompt.answer(&mut self.host, 43, true));
        assert!(prompt.answer(&mut self.host, 42, allow));
        assert_eq!(self.command(if allow { 0x042c } else { 0x042d }, &CLASSIC_PEER), CLASSIC_PEER);
    }

    fn key_size(&mut self, len: u8) {
        self.inject(0x06, &[0, 0x42, 0]);
        assert_eq!(self.command(0x0413, &[]), [0x42, 0, 1]);
        self.inject(0x08, &[0, 0x42, 0, 1]);
        assert_eq!(self.command(0x1408, &[0x42, 0, len]), [0x42, 0]);
    }

    fn peer_pdu(&mut self, cid: u16, data: &[u8]) {
        let size = (data.len() as u16).to_le_bytes();
        let acl_size = (data.len() as u16 + 4).to_le_bytes();
        let p = [&[2, 0x42, 0x20], &acl_size[..], &size[..], &cid.to_le_bytes()[..], data].concat();
        self.mux.receive(&p, self.now);
        self.pump();
    }
}

#[test]
fn classic_trial_denial_and_short_key_do_not_open_media() {
    for approve in [false, true] {
        let mut c = ClassicController::new();
        c.request_pairing();
        c.confirm(approve);
        if approve {
            c.key_size(15);
        }
        c.command(0x0406, &[]);
        c.inject(0x05, &[0, 0x42, 0, 0x13]);
        assert!(c.mux.out.is_empty());
    }
}

#[test]
fn classic_trial_stop_discards_unsent_acl_under_backpressure() {
    for (le_buffers, sent) in [(4, false), (4, true), (0, false), (0, true)] {
        let mut c = ClassicController::with_le_buffers(le_buffers);
        c.request_pairing();
        c.confirm(true);
        c.key_size(16);
        // The first fragment is ready for the transport. Hold back its
        // completion and fill the software queue with further fragments.
        assert_eq!(c.mux.out.len(), 1);
        assert_eq!(c.mux.out[0][0], 2);
        if sent {
            c.mux.out.remove(0);
        }
        let acl = [2, 0x42, 0x10, 1, 0, 0];
        for _ in 0..32 {
            if !c.mux.writable(c.hci) {
                break;
            }
            c.mux.write(c.hci, &acl, c.now).unwrap();
        }
        assert!(!c.mux.writable(c.hci));
        c.host.line_in(c.usb, "a2dp-stop", c.now);
        c.command(0x0406, &[]);
        if sent {
            c.inject(0x13, &[1, 0x42, 0, 1, 0]);
        }
        assert!(matches!(c.mux.write(c.hci, &acl, c.now), Err(Refusal::Denied)));
        assert!(c.mux.out.is_empty());
        c.inject(0x05, &[0, 0x42, 0, 0x13]);
        c.request_pairing(); // The next explicit attempt can reuse the handle.
        c.confirm(true);
        c.key_size(16);
        assert_eq!(c.mux.out.len(), 1, "the new link can send with restored credits");
        assert_eq!(c.mux.out[0][0], 2);
    }
}

#[test]
fn classic_trial_streams_stereo_after_approval_and_encryption() {
    let mut c = ClassicController::new();
    c.request_pairing();
    c.confirm(true);
    c.key_size(16);
    let mut l2 = Signalling::new(&[PSM_AVDTP]);
    let mut sink = Session::new(vec![Endpoint {
        seid: 3, sink: true, caps: SbcCaps::ALL, state: State::Idle, config: None, peer: 0,
    }]);
    let (mut signal, mut media) = (None, None);
    let (mut rx, mut peaks) = (Vec::new(), [[0.0f32; 2]; 2]);
    let (mut frames, mut sample) = (0, 0);
    let mut stopped = false;
    for now in (0..4000).step_by(2) {
        c.now = now;
        c.host.tick(now);
        c.pump();
        while !c.mux.out.is_empty() {
            let p = c.mux.out.remove(0);
            if p[0] == 1 {
                assert_eq!(&p[..3], &[1, 6, 4]);
                c.inject(0x0f, &[0, 1, 6, 4]);
                c.inject(0x05, &[0, 0x42, 0, 0x13]);
                stopped = true;
                break;
            }
            assert_eq!(p[0], 2);
            assert!(p.len() <= 69);
            assert_eq!(rx.is_empty(), p[2] & 0x30 == 0);
            rx.extend_from_slice(&p[5..]);
            c.inject(0x13, &[1, 0x42, 0, 1, 0]);
            let length = u16::from_le_bytes([rx[0], rx[1]]) as usize;
            if rx.len() < length + 4 {
                continue;
            }
            assert_eq!(rx.len(), length + 4);
            let cid = u16::from_le_bytes([rx[2], rx[3]]);
            if cid == 1 {
                for e in l2.receive(&rx[4..]) {
                    if let L2::Open { local, .. } = e {
                        if signal.is_none() {
                            signal = Some(local);
                        } else {
                            assert!(media.replace(local).is_none());
                        }
                    }
                }
                for data in std::mem::take(&mut l2.out) {
                    c.peer_pdu(1, &data);
                }
            } else if Some(cid) == signal {
                sink.receive(&rx[4..]);
                for data in std::mem::take(&mut sink.out) {
                    c.peer_pdu(l2.remote_of(cid).unwrap(), &data);
                }
            } else {
                assert_eq!(Some(cid), media);
                let (_, ts, packet_frames) = avdtp::media_frames(&rx[4..]).unwrap();
                assert_eq!(ts, 0x01010101 + sample);
                for f in packet_frames {
                    assert_eq!(f.cfg.channels(), 2);
                    let first_half = usize::from(sample > f.cfg.rate + 1024);
                    if sample + 1024 < f.cfg.rate || first_half == 1 {
                        let mut decoder = sbc::Decoder::new(f.cfg.subbands);
                        for pair in decoder.decode(&f).chunks_exact(2) {
                            for (peak, &value) in peaks[first_half].iter_mut().zip(pair) {
                                *peak = peak.max(value.abs());
                            }
                        }
                    }
                    sample += (f.cfg.subbands * f.cfg.blocks) as u32;
                    frames += 1;
                }
            }
            rx.clear();
        }
        if stopped {
            break;
        }
    }
    assert!(stopped && frames > 600, "stopped={stopped}, frames={frames}");
    assert!(peaks[0][0] > 500.0 && peaks[0][0] > 4.0 * peaks[0][1], "{peaks:?}");
    assert!(peaks[1][1] > 500.0 && peaks[1][1] > 4.0 * peaks[1][0], "{peaks:?}");
}

/// Two signalling channels exchange C-frames until both are quiet.
fn exchange(a: &mut Signalling, b: &mut Signalling) -> (Vec<L2>, Vec<L2>) {
    let (mut ea, mut eb) = (Vec::new(), Vec::new());
    for _ in 0..20 {
        let (fa, fb): (Vec<_>, Vec<_>) = (a.out.drain(..).collect(), b.out.drain(..).collect());
        if fa.is_empty() && fb.is_empty() {
            break;
        }
        for f in fa {
            eb.extend(b.receive(&f));
        }
        for f in fb {
            ea.extend(a.receive(&f));
        }
    }
    (ea, eb)
}

#[test]
fn l2cap_channels_open_configure_and_close() {
    let mut phone = Signalling::new(&[]);
    let mut headset = Signalling::new(&[PSM_AVDTP]);
    let local = phone.connect(PSM_AVDTP);
    // The request is a Connection Request for PSM 0x0019 with our CID.
    assert_eq!(phone.out[0], vec![0x02, 1, 4, 0, 0x19, 0, local as u8, 0]);
    let (ep, eh) = exchange(&mut phone, &mut headset);
    let L2::Open { remote, mtu, .. } = ep[0] else { panic!("{ep:?}") };
    assert_eq!((ep.len(), eh.len()), (1, 1));
    assert_eq!(mtu, crate::classic::l2cap::MTU);
    assert_eq!(headset.local_of(local), Some(remote));
    // A PSM nobody serves is refused.
    phone.connect(PSM_RFCOMM);
    let (ep, eh) = exchange(&mut phone, &mut headset);
    assert!(matches!(ep[0], L2::Closed { .. }) && eh == [L2::Refused { psm: PSM_RFCOMM }]);
    phone.disconnect(local);
    let (ep, eh) = exchange(&mut phone, &mut headset);
    assert_eq!((ep, eh.len()), (vec![L2::Closed { local }], 1));
    // An unknown command is rejected, malformed frames are ignored.
    assert!(headset.receive(&[0x40, 9, 0, 0]).is_empty());
    assert_eq!(headset.out.pop(), Some(vec![0x01, 9, 2, 0, 0, 0]));
    assert!(headset.receive(&[0x02, 1, 9, 0, 0]).is_empty());
}

fn av_exchange(a: &mut Session, b: &mut Session) -> (Vec<Av>, Vec<Av>) {
    let (mut ea, mut eb) = (Vec::new(), Vec::new());
    for _ in 0..20 {
        let (fa, fb): (Vec<_>, Vec<_>) = (a.out.drain(..).collect(), b.out.drain(..).collect());
        if fa.is_empty() && fb.is_empty() {
            break;
        }
        for m in fa {
            eb.extend(b.receive(&m));
        }
        for m in fb {
            ea.extend(a.receive(&m));
        }
    }
    (ea, eb)
}

#[test]
fn a2dp_sets_up_a_stream_and_carries_sbc() {
    // The phone: an SBC source. A speaker: a sink taking 44.1 kHz only, bitpool up to 35.
    let source = Endpoint { seid: 1, sink: false, caps: SbcCaps::ALL, state: State::Idle, config: None, peer: 0 };
    let speaker_caps = SbcCaps { freq: 0x2, max_bitpool: 35, ..SbcCaps::ALL };
    let sink = Endpoint { seid: 3, sink: true, caps: speaker_caps, state: State::Idle, config: None, peer: 0 };
    let mut phone = Session::new(vec![source]);
    let mut speaker = Session::new(vec![sink]);
    phone.stream();
    // Discover is label 1, signal 1, no parameters.
    assert_eq!(phone.out[0], vec![0x10, avdtp::DISCOVER]);
    let (ep, es) = av_exchange(&mut phone, &mut speaker);
    let want = SbcCaps { freq: 0x2, mode: 0x1, blocks: 0x1, subbands: 0x1, alloc: 0x1, min_bitpool: 2, max_bitpool: 35 };
    assert_eq!(ep, vec![Av::Configured { seid: 1, config: want }, Av::Opened { seid: 1 }]);
    assert_eq!(es, vec![Av::Configured { seid: 3, config: want }, Av::Opened { seid: 3 }]);
    assert_eq!(phone.remote, vec![(3, true, false)]);
    // The negotiated stream is 44.1 kHz joint stereo. Allow two frames
    // per media packet, with one byte to spare.
    let cfg = want.config().unwrap();
    assert_eq!(cfg, Config { rate: 44100, blocks: 16, mode: Mode::Joint, snr: false, subbands: 8, bitpool: 35 });
    let frame_samples = cfg.blocks * cfg.subbands * cfg.channels();
    let pcm: Vec<i16> = (0..5 * frame_samples + 7)
        .map(|i| ((i as f32 * 0.07).sin() * 9000.0) as i16)
        .collect();
    let clock = || MediaClock { sequence: u16::MAX, timestamp: u32::MAX - 127, ssrc: 0x1234abcd };
    assert!(!phone.open_media(1, (12 + cfg.frame_len()) as u16, clock()));
    let mtu = 14 + 2 * cfg.frame_len();
    assert!(phone.open_media(1, mtu as u16, clock()));
    assert!(phone.media_packet(&pcm).is_none());
    phone.start();
    let (ep, es) = av_exchange(&mut phone, &mut speaker);
    assert_eq!((ep, es), (vec![Av::Started { seid: 1 }], vec![Av::Started { seid: 3 }]));
    assert!(phone.media_packet(&pcm[..frame_samples - 1]).is_none());
    let mut consumed = 0;
    for (sequence, timestamp, count) in [(u16::MAX, u32::MAX - 127, 2), (0, 128, 2), (1, 384, 1)] {
        let (packet, samples) = phone.media_packet(&pcm[consumed..]).unwrap();
        consumed += samples;
        assert_eq!(samples, count * frame_samples);
        assert!(packet.len() <= mtu);
        assert_eq!(&packet[8..12], &0x1234abcdu32.to_be_bytes());
        let (seq, ts, got) = avdtp::media_frames(&packet).unwrap();
        assert_eq!((seq, ts, got.len()), (sequence, timestamp, count));
        assert!(got.iter().all(|f| f.cfg == cfg && f.len == cfg.frame_len()));
    }
    assert_eq!(pcm.len() - consumed, 7);
    assert!(phone.media_packet(&pcm[consumed..]).is_none());
    assert_eq!(phone.receive(&[0x70, avdtp::SUSPEND, 1 << 2]), [Av::Suspended { seid: 1 }]);
    assert!(phone.media_packet(&pcm).is_none());
    phone.out.clear();
    assert_eq!(phone.receive(&[0x80, avdtp::START, 1 << 2]), [Av::Started { seid: 1 }]);
    let (packet, _) = phone.media_packet(&pcm).unwrap();
    let (seq, ts, _) = avdtp::media_frames(&packet).unwrap();
    assert_eq!((seq, ts), (2, 512));
    phone.close_media(1);
    assert!(phone.media_packet(&pcm).is_none());
    phone.receive(&[0x90, avdtp::SUSPEND, 1 << 2]);
    assert!(phone.open_media(1, u16::MAX, clock()));
    phone.receive(&[0xa0, avdtp::START, 1 << 2]);
    let (packet, samples) = phone.media_packet(&vec![0; 16 * frame_samples]).unwrap();
    assert_eq!(samples, 15 * frame_samples);
    assert_eq!(avdtp::media_frames(&packet).unwrap().2.len(), 15);
    assert_eq!(phone.receive(&[0xb0, avdtp::CLOSE, 1 << 2]), [Av::Closed { seid: 1 }]);
    assert!(phone.media_packet(&pcm).is_none());
    phone.out.clear();
    // A command in the wrong state is rejected; a second configuration of a busy endpoint too.
    let mut s = Session::new(vec![Endpoint { seid: 3, sink: true, caps: SbcCaps::ALL, state: State::Idle, config: None, peer: 0 }]);
    s.receive(&[0x50, avdtp::START, 3 << 2]);
    assert_eq!(s.out.pop(), Some(vec![0x53, avdtp::START, 3 << 2, avdtp::BAD_STATE]));
    s.receive(&[0x60, avdtp::GET_CAPABILITIES, 9 << 2]);
    assert_eq!(s.out.pop(), Some(vec![0x63, avdtp::GET_CAPABILITIES, avdtp::BAD_ACP_SEID]));
    // A configuration with two sampling frequencies at once is not one.
    let bad = SbcCaps { freq: 0x3, ..want };
    let mut m = vec![0x70, avdtp::SET_CONFIGURATION, 3 << 2, 1 << 2, 1, 0, 7, 6, 0, 0];
    m.extend_from_slice(&bad.bytes());
    s.receive(&m);
    assert_eq!(s.out.pop(), Some(vec![0x73, avdtp::SET_CONFIGURATION, 7, avdtp::UNSUPPORTED_CONFIGURATION]));
    // Closing returns the stream to idle.
    phone.out.push(vec![0x80, avdtp::CLOSE, 3 << 2]);
    let (_, es) = av_exchange(&mut phone, &mut speaker);
    assert_eq!(es, vec![Av::Closed { seid: 3 }]);
    assert_eq!(speaker.endpoints[0].state, State::Idle);
}

#[test]
fn sbc_frames_follow_the_specification_and_survive_a_round_trip() {
    // The CRC: x^8 + x^4 + x^3 + x^2 + 1 from 0x0F (A2DP 12.6.1). Zero bits give the initial value.
    assert_eq!(sbc::crc8(&[], 0), 0x0f);
    // Frame length (A2DP 12.9): mono, 4 subbands, 8 blocks, bitpool 10 = 4 + 2 + 10.
    let c = Config { rate: 16000, blocks: 8, mode: Mode::Mono, snr: true, subbands: 4, bitpool: 10 };
    assert_eq!(c.frame_len(), 16);
    let joint = Config { rate: 48000, blocks: 16, mode: Mode::Joint, snr: false, subbands: 8, bitpool: 51 };
    assert_eq!(joint.frame_len(), 4 + 8 + (8 + 16 * 51 + 7) / 8);
    // Bit allocation spends exactly the bitpool (when the scale factors allow it).
    let sf = vec![[8u8, 9, 7, 6, 5, 4, 3, 2], [7, 7, 6, 5, 4, 3, 2, 1]];
    let bits = sbc::allocate(&Config { mode: Mode::Stereo, ..joint }, &sf);
    assert_eq!(bits.iter().flatten().map(|&b| b as u32).sum::<u32>(), 51);
    // Encode a tone, parse every frame (CRC checked), decode, compare.
    for cfg in [joint, Config { rate: 44100, blocks: 16, mode: Mode::Stereo, snr: false, subbands: 8, bitpool: 53 }, c] {
        let mut enc = Encoder::new(cfg);
        let n = enc.samples();
        let ch = cfg.channels();
        let mut dec = sbc::Decoder::new(cfg.subbands);
        let (mut input, mut output) = (Vec::new(), Vec::new());
        for f in 0..60 {
            let pcm: Vec<i16> = (0..n * ch).map(|i| {
                let t = (f * n + i / ch) as f32 / cfg.rate as f32;
                ((2.0 * std::f32::consts::PI * 700.0 * t).sin() * 10000.0) as i16
            }).collect();
            input.extend(pcm.iter().step_by(ch).map(|&v| v as f32));
            let bytes = enc.frame(&pcm);
            assert_eq!(bytes.len(), cfg.frame_len());
            let frame = sbc::parse(&bytes).expect("a frame that parses");
            assert_eq!(frame.cfg, cfg);
            output.extend(dec.decode(&frame).iter().step_by(ch).copied());
            // One flipped bit in the header or scale factors fails the CRC.
            let mut bad = bytes.clone();
            bad[4] ^= 0x10;
            assert!(sbc::parse(&bad).is_none());
        }
        // The filter bank's delay and gain, then the signal back within the codec's noise.
        let (snr, gain) = (0..300).map(|d| {
            let (mut ab, mut bb) = (0f64, 0f64);
            for i in input.len() / 4..input.len() - 400 {
                ab += input[i] as f64 * output[i + d] as f64;
                bb += (output[i + d] as f64).powi(2);
            }
            let g = ab / bb.max(1.0);
            let (mut s, mut e) = (0f64, 0f64);
            for i in input.len() / 4..input.len() - 400 {
                s += (input[i] as f64).powi(2);
                e += (input[i] as f64 - g * output[i + d] as f64).powi(2);
            }
            (10.0 * (s / e).log10(), g)
        }).fold((f64::MIN, 0.0), |a, b| if b.0 > a.0 { b } else { a });
        assert!((0.8..1.25).contains(&gain), "{cfg:?}: gain {gain}");
        // Bitpool 10 on 4 subbands is a low rate; the others are A2DP's high-quality settings.
        assert!(snr > if cfg.bitpool < 20 { 12.0 } else { 40.0 }, "{cfg:?}: {snr} dB");
    }
}

#[test]
fn rfcomm_frames_have_ts_07_10_check_sequences() {
    // The well-known frames of a connection's start (TS 07.10; every
    // Bluetooth trace has them): SABM and UA on DLCI 0, DISC.
    assert_eq!(rfcomm::frame(0, true, rfcomm::SABM | 0x10, &[]), vec![0x03, 0x3f, 0x01, 0x1c]);
    assert_eq!(rfcomm::frame(0, true, rfcomm::UA | 0x10, &[]), vec![0x03, 0x73, 0x01, 0xd7]);
    assert_eq!(rfcomm::frame(0, true, rfcomm::DISC | 0x10, &[]), vec![0x03, 0x53, 0x01, 0xfd]);
    // UIH covers only the address and control; a long frame takes two length bytes.
    let long = rfcomm::frame(2, true, rfcomm::UIH, &[0x41; 200]);
    assert_eq!((long[2], long[3], long.len()), ((200u16 << 1) as u8, (200u16 >> 7) as u8, 205));
    assert_eq!(rfcomm::parse(&long).unwrap().3.len(), 200);
    let mut bad = long.clone();
    bad[1] ^= 1;
    assert!(rfcomm::parse(&bad).is_none());
}

fn rf_exchange(a: &mut rfcomm::Session, b: &mut rfcomm::Session) -> (Vec<Rf>, Vec<Rf>) {
    let (mut ea, mut eb) = (Vec::new(), Vec::new());
    for _ in 0..30 {
        let (fa, fb): (Vec<_>, Vec<_>) = (a.out.drain(..).collect(), b.out.drain(..).collect());
        if fa.is_empty() && fb.is_empty() {
            break;
        }
        for f in fa {
            eb.extend(b.receive(&f));
        }
        for f in fb {
            ea.extend(a.receive(&f));
        }
    }
    (ea, eb)
}

/// A headset (hands-free) opens RFCOMM to the phone's gateway and they set
/// up the service level connection; the gateway then reports the battery.
#[test]
fn hfp_service_level_connection_over_rfcomm() {
    let mut headset = rfcomm::Session::new(true);
    let mut phone = rfcomm::Session::new(false);
    headset.open(3);
    let (eh, ep) = rf_exchange(&mut headset, &mut phone);
    assert_eq!((eh, ep), (vec![Rf::Open(6)], vec![Rf::Open(6)]));
    let (mut hf, mut ag) = (HandsFree::new(), Gateway::new());
    let mut transcript = Vec::new();
    let mut to_ag = hf.start();
    for _ in 0..10 {
        if to_ag.is_empty() {
            break;
        }
        transcript.push(String::from_utf8_lossy(&to_ag).trim().to_string());
        assert!(headset.send(6, &to_ag));
        let (_, ep) = rf_exchange(&mut headset, &mut phone);
        let cmd: Vec<u8> = ep.iter().flat_map(|e| match e { Rf::Data(6, d) => d.clone(), _ => Vec::new() }).collect();
        let answer = ag.receive(&cmd);
        phone.send(6, &answer);
        let (eh, _) = rf_exchange(&mut headset, &mut phone);
        let reply: Vec<u8> = eh.iter().flat_map(|e| match e { Rf::Data(6, d) => d.clone(), _ => Vec::new() }).collect();
        to_ag = hf.receive(&reply);
    }
    // HFP 1.8 4.2.1.1-4.2.1.3, with codec negotiation and three-way calling on both sides.
    assert_eq!(transcript, ["AT+BRSF=130", "AT+BAC=1,2", "AT+CIND=?", "AT+CIND?", "AT+CMER=3,0,0,1", "AT+CHLD=?"]);
    assert!(hf.slc && ag.slc);
    assert_eq!(hf.ag_features, Some(crate::classic::hfp::AG_FEATURES));
    assert_eq!(hf.indicators, ["service", "call", "callsetup", "callheld", "signal", "roam", "battchg"]);
    assert_eq!(hf.values, [0, 0, 0, 0, 0, 0, 5]);
    assert_eq!(ag.codecs, [1, 2]);
    // The gateway's exact answers.
    let mut g = Gateway::new();
    assert_eq!(g.receive(b"AT+CIND=?\r"), b"\r\n+CIND: (\"service\",(0,1)),(\"call\",(0,1)),(\"callsetup\",(0-3)),(\"callheld\",(0-2)),(\"signal\",(0-5)),(\"roam\",(0,1)),(\"battchg\",(0-5))\r\n\r\nOK\r\n");
    assert_eq!(g.receive(b"AT+FOO\r"), b"\r\nERROR\r\n");
    assert!(g.indicate(7, 3).is_empty(), "no +CIEV before AT+CMER");
    // The battery drops: +CIEV: 7,3 reaches the headset.
    let update = ag.indicate(7, 3);
    assert_eq!(update, b"\r\n+CIEV: 7,3\r\n");
    phone.send(6, &update);
    let (eh, _) = rf_exchange(&mut headset, &mut phone);
    let Rf::Data(_, d) = &eh[0] else { panic!() };
    hf.receive(d);
    assert_eq!(hf.updates, [(7, 3)]);
    // The headset leaves: DISC on the multiplexer closes the channel.
    headset.out.push(rfcomm::frame(0, true, rfcomm::DISC | 0x10, &[]));
    let (_, ep) = rf_exchange(&mut headset, &mut phone);
    assert_eq!(ep, [Rf::Closed(6)]);
}

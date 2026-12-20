//! The phone's half of a conversation: the microphone stream
//! (/dev/violet/mic, 16 kHz mono) and the spoken replies, which arrive as
//! 24 kHz mono and are played at 48 kHz through /dev/violet/audio.
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 40 ms of microphone samples per message.
pub const MIC_CHUNK: usize = 640;

pub enum Mic {
    /// 16 kHz s16le samples, the chunk's peak, and when its last sample was read.
    Samples(Vec<u8>, u16, Instant),
    /// Microphone capability or user consent was revoked (`EACCES` / `EPERM`).
    PermissionDenied(String),
    Failed(String),
}

pub fn is_permission_denied(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::PermissionDenied
        || matches!(e.raw_os_error(), Some(libc::EACCES | libc::EPERM))
}

/// Read the microphone while `on` is set; reopened after each pause (the
/// Open Runtime turns the microphone off whenever the agent leaves the front).
/// Uses a bounded SyncSender + try_send so stale mic chunks are dropped instead
/// of piling up a multi-second backlog if the main loop is momentarily busy.
pub fn microphone(on: Arc<AtomicBool>, out: SyncSender<Mic>) {
    std::thread::spawn(move || loop {
        while !on.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(50));
        }
        // A silent device (especially Preview) may never complete a blocking read.
        // Check Mute/End even there, so the fd and its privacy indicator close together.
        let mut f = match OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open("/dev/violet/mic") {
            Ok(f) => f,
            Err(e) => {
                if is_permission_denied(&e) {
                    on.store(false, Ordering::Relaxed);
                    if out.send(Mic::PermissionDenied(format!("microphone: {e}"))).is_err() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                } else {
                    let _ = out.try_send(Mic::Failed(format!("microphone: {e}")));
                    std::thread::sleep(Duration::from_secs(5));
                }
                continue;
            }
        };
        let mut chunk = Vec::with_capacity(MIC_CHUNK * 2);
        let mut buf = [0u8; 2048];
        while on.load(Ordering::Relaxed) {
            let n = match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(e) => {
                    if is_permission_denied(&e) {
                        on.store(false, Ordering::Relaxed);
                        if out.send(Mic::PermissionDenied(format!("microphone: {e}"))).is_err() {
                            return;
                        }
                    } else if out.send(Mic::Failed(format!("microphone: {e}"))).is_err() {
                        return;
                    }
                    break;
                }
            };
            let read_at = Instant::now();
            chunk.extend_from_slice(&buf[..n & !1]);
            while chunk.len() >= MIC_CHUNK * 2 {
                let rest = chunk.split_off(MIC_CHUNK * 2);
                let peak = chunk.chunks_exact(2).map(|s| i16::from_le_bytes([s[0], s[1]]).unsigned_abs()).max().unwrap_or(0);
                // One read can hold more than one chunk: the earlier ones ended sooner.
                let at = read_at.checked_sub(Duration::from_micros(rest.len() as u64 / 2 * 1_000_000 / 16_000)).unwrap_or(read_at);
                match out.try_send(Mic::Samples(std::mem::replace(&mut chunk, rest), peak, at)) {
                    Ok(()) | Err(TrySendError::Full(_)) => {}
                    Err(TrySendError::Disconnected(_)) => return,
                }
            }
        }
    });
}

/// G.711 µ-law: 16 kHz speech in 8 bits a sample, half the bytes, fine for recognition.
pub fn mulaw(pcm: &[u8]) -> Vec<u8> {
    pcm.chunks_exact(2)
        .map(|b| {
            let v = i16::from_le_bytes([b[0], b[1]]) as i32;
            let sign = if v < 0 { 0x80 } else { 0 };
            let mag = (v.unsigned_abs().min(32635) + 0x84) as u32;
            let exp = (31 - mag.leading_zeros()).saturating_sub(7).min(7);
            let mant = (mag >> (exp + 3)) & 0x0f;
            !(sign | (exp << 4) as i32 | mant as i32) as u8
        })
        .collect()
}

/// G.711 µ-law back to s16le (the Mac's speech, record 0x24).
pub fn unmulaw(enc: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(enc.len() * 2);
    for &u in enc {
        let x = !u;
        let (exp, mant) = ((x >> 4) & 7, (x & 0x0f) as i32);
        let v = (((mant << 3) + 0x84) << exp) - 0x84;
        let v = if x & 0x80 != 0 { -v } else { v } as i16;
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

/// Sends the microphone only around speech. The phone's uplink cannot carry
/// 32 KB/s through a relay, and silence needs no bandwidth: a chunk goes out
/// when its peak clears the noise floor (tracked from quiet chunks) by 3x,
/// with 320 ms before it and 600 ms after; silence goes as a sample count, so
/// the Mac's endpointing (which counts samples) still sees time pass.
pub struct Gate {
    pub floor: f32,
    pub loudest: u16,
    /// How loud the speaker is in the microphone, as mic peak / playback peak,
    /// for each volume step (0: not heard at that step yet).
    coupling: [f32; 16],
    /// Chunks dropped as the agent's own voice since the last log line.
    pub echoes: u32,
    /// The longest wait from a reply's first sample to its echo, in ms, since the last log line.
    pub delay_ms: u32,
    hangover: u32,
    /// The playback peak, falling 30% a chunk after it ends: what is still in
    /// the audio pipeline and the room.
    env: f32,
    /// The run of playback being heard: its chunks, the two largest mic/playback
    /// ratios in it, and whether the owner spoke over it.
    run_chunks: u32,
    run_top: [f32; 2],
    run_owner: bool,
    run_started: Option<Instant>,
    /// Chunks of the run that passed as the owner, and the coupling it began with.
    run_passed: u32,
    run_c0: f32,
    /// After the owner was heard over a reply: the quieter parts of their words go too.
    over: u32,
    last_step: Option<u8>,
    last_at: Option<Instant>,
    /// A chunk above the echo, waiting for a second one to show it is the owner.
    held: Option<Vec<u8>>,
    preroll: std::collections::VecDeque<Vec<u8>>,
}

pub enum Gated {
    Audio(Vec<Vec<u8>>),
    Silence(u32),
}

/// Where the agent's voice comes out: the loudspeaker at a volume step, or
/// headphones (no echo to hold back).
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Route {
    Speaker(u8),
    Headphones,
}

impl Route {
    /// From the system's `status` answer ("... volume=8 headphones=0 ...").
    pub fn parse(status: &str) -> Option<Route> {
        let field = |k: &str| status.split_whitespace().find_map(|w| w.strip_prefix(k)?.strip_prefix('=')?.parse::<i32>().ok());
        if field("headphones") == Some(1) {
            return Some(Route::Headphones);
        }
        let v = field("volume")?;
        (0..16).contains(&v).then_some(Route::Speaker(v as u8))
    }
}

impl Default for Gate {
    fn default() -> Self {
        Gate {
            floor: 60.0,
            loudest: 0,
            coupling: [0.0; 16],
            echoes: 0,
            delay_ms: 0,
            hangover: 0,
            env: 0.0,
            run_chunks: 0,
            run_top: [0.0; 2],
            run_owner: false,
            run_started: None,
            run_passed: 0,
            run_c0: 0.0,
            over: 0,
            last_step: None,
            last_at: None,
            held: None,
            preroll: Default::default(),
        }
    }
}

/// The phone has no echo canceller and its speaker sits next to its
/// microphone, so the agent's own voice comes back loud enough to sound like
/// the owner talking over it: the Mac then hears it as a barge-in, stops the
/// reply and answers its own words. While the speaker plays (`playing`, the
/// playback peak around the chunk) a chunk counts as the owner only when it is
/// well above the echo that playback level makes (ECHO_MARGIN x coupling), and
/// the next chunk is too. A chunk taken for echo never goes to the Mac.
const ECHO_MARGIN: f32 = 2.0;
/// A step never heard is taken to echo at full level, so the first reply at
/// it cannot leak; the owner then has to wait for a gap or tap to interrupt.
const UNHEARD: f32 = 1.0;
/// A volume step is about 3 dB on both boards.
const STEP_GAIN: f32 = 1.41;
/// The envelope's fall per 40 ms chunk once playback ends (-77 dB/s: slower
/// than a furnished room's reverberation).
const ENV_FALL: f32 = 0.7;
/// A run teaches the coupling once it has this many chunks of playback (1 s).
const RUN_LEARNS: u32 = 25;
/// Playback quieter than this says little about the coupling.
const REFERENCE_MIN: u16 = 500;
/// Two seconds of "the owner" over a reply that keeps playing is the reply
/// itself: the Mac pauses within a second for a real interruption.
const LEAK_CHUNKS: u32 = 50;

impl Gate {
    pub fn reset_buffers(&mut self) {
        // The envelope stays: what was written still plays after Mute or End.
        self.preroll.clear();
        self.held = None;
        self.hangover = 0;
        self.over = 0;
    }

    /// The coupling at a volume step: learned there, or scaled from the
    /// nearest step below, or borrowed from the nearest above (an upper bound).
    pub fn coupling(&self, step: u8) -> f32 {
        let i = usize::from(step.min(15));
        if self.coupling[i] > 0.0 {
            return self.coupling[i];
        }
        if let Some(j) = (0..i).rev().find(|&j| self.coupling[j] > 0.0) {
            return (self.coupling[j] * STEP_GAIN.powi((i - j) as i32)).min(4.0);
        }
        (i + 1..16).find(|&j| self.coupling[j] > 0.0).map_or(UNHEARD, |j| self.coupling[j])
    }

    fn end_run(&mut self, step: Option<u8>) {
        if let Some(step) = step.filter(|_| self.run_chunks >= RUN_LEARNS && !self.run_owner) {
            // The second largest ratio: one knock on the table is not the speaker.
            let heard = self.run_top[1];
            let c = &mut self.coupling[usize::from(step.min(15))];
            *c = if *c > 0.0 { heard.max(*c * 0.6) } else { heard }.clamp(0.05, 4.0);
        }
        self.run_chunks = 0;
        self.run_top = [0.0; 2];
        self.run_owner = false;
        self.run_started = None;
        self.run_passed = 0;
        self.run_c0 = 0.0;
        self.over = 0;
    }

    /// `at`: when the chunk ended; `playing`: the playback peak around then
    /// (PlayLog::level_at), in the same units as `peak`.
    pub fn feed(&mut self, pcm: Vec<u8>, peak: u16, playing: u16, route: Route, at: Instant) -> Gated {
        let p = peak as f32;
        self.loudest = self.loudest.max(peak);
        let threshold = (self.floor * 3.0).max(150.0);
        let loud = p > threshold;
        let held = self.held.take();
        let step = match route {
            Route::Speaker(step) => Some(step),
            Route::Headphones => None,
        };
        // The gate is not fed while muted or dictating: the envelope falls by the clock.
        let chunks = self.last_at.map_or(1.0, |t| at.saturating_duration_since(t).as_secs_f32() / 0.04).max(1.0);
        self.last_at = Some(at);
        self.env = if step.is_some() { (playing as f32).max(self.env * ENV_FALL.powf(chunks)) } else { 0.0 };
        if step != self.last_step {
            // What the run heard belongs to the step it was heard at.
            self.end_run(None);
            self.last_step = step;
        }
        let i = usize::from(step.unwrap_or(0).min(15));
        let c = step.map_or(0.0, |s| self.coupling(s));
        let bound = c * self.env * ECHO_MARGIN;
        if bound <= threshold {
            // Nothing of the speaker to hear: the run of playback is over.
            if self.run_chunks > 0 || self.run_started.is_some() || self.run_passed > 0 {
                self.end_run(step);
            }
            self.env = if self.env < 1.0 { 0.0 } else { self.env };
        } else {
            if self.run_started.is_none() && self.run_chunks == 0 && playing > 0 {
                self.run_started = Some(at);
            }
            if self.run_c0 == 0.0 {
                self.run_c0 = c;
                // A step known only from its neighbours is tracked from here on.
                if self.coupling[i] == 0.0 && self.coupling.iter().any(|&c| c > 0.0) {
                    self.coupling[i] = c;
                }
            }
            let learned = self.coupling[i] > 0.0;
            let owner = loud && p >= bound;
            // The quieter parts of the owner's words, once they were heard over the reply.
            let rest = loud && !owner && self.over > 0;
            if playing >= REFERENCE_MIN {
                // Against the envelope: a duck or a quiet passage does not make the echo look larger.
                let q = p / self.env;
                if owner || rest {
                    self.run_passed += 1;
                    if learned && owner && q < c * 3.0 && c < self.run_c0 * 2.0 {
                        // Just above the echo: more likely the echo than the owner.
                        self.coupling[i] = (c + 0.05 * (q - c)).min(4.0);
                    }
                    if learned && self.run_passed % LEAK_CHUNKS == 0 {
                        self.coupling[i] = (c * 2.0).min(4.0);
                        self.over = 0;
                    }
                } else {
                    self.run_chunks += 1;
                    if q > self.run_top[0] {
                        self.run_top = [q, self.run_top[0]];
                    } else if q > self.run_top[1] {
                        self.run_top[1] = q;
                    }
                    if learned && loud && q > c && !self.run_owner {
                        self.coupling[i] = (c * 0.7 + q.min(c * 2.0) * 0.3).min(4.0);
                    } else if !learned && self.run_chunks == 2 * RUN_LEARNS && !self.run_owner {
                        // A long first reply: two seconds of it are enough to know the step.
                        self.coupling[i] = self.run_top[1].clamp(0.05, 4.0);
                    }
                }
            }
            if rest {
                self.over -= 1;
                let mut out: Vec<Vec<u8>> = held.into_iter().collect();
                out.push(pcm);
                return Gated::Audio(out);
            }
            if loud && !owner {
                self.echoes += 1;
                if let Some(t) = self.run_started.take() {
                    // The first echo of a run: how late the speaker is (for the log).
                    self.delay_ms = self.delay_ms.max(at.saturating_duration_since(t).as_millis() as u32);
                }
                // Not the owner, but not the room's floor either: don't learn it.
                // The pre-roll and a lone chunk held back (uncounted) go as time too.
                self.hangover = self.hangover.saturating_sub(1);
                let n = pcm.len() + held.map_or(0, |h| h.len()) + self.preroll.drain(..).map(|c| c.len()).sum::<usize>();
                return Gated::Silence((n / 2) as u32);
            }
            if owner && held.is_none() && self.hangover == 0 && self.over == 0 {
                // One chunk above the echo may be a click or a peak of the
                // reply: it goes with the next one, if that is above it too.
                self.held = Some(pcm);
                return Gated::Silence(0);
            }
            if owner {
                self.run_owner = true;
                // Well above the echo: their quieter syllables follow for 600 ms.
                if p >= bound * 1.5 {
                    self.over = 15;
                }
            }
        }
        // A lone chunk that was held back is time, not speech.
        let mut lone = 0;
        let mut out: Vec<Vec<u8>> = Vec::new();
        match held {
            Some(h) if loud => {
                out.extend(self.preroll.drain(..));
                out.push(h);
            }
            Some(h) => lone = (h.len() + self.preroll.drain(..).map(|c| c.len()).sum::<usize>()) as u32 / 2,
            None => {}
        }
        if !loud {
            // Follow the floor down quickly and up slowly.
            self.floor = if p < self.floor { p.max(10.0) } else { self.floor * 0.98 + p * 0.02 };
        }
        if loud {
            self.hangover = 15; // 600 ms
            out.extend(self.preroll.drain(..));
            out.push(pcm);
            return Gated::Audio(out);
        }
        if self.hangover > 0 {
            self.hangover -= 1;
            return Gated::Audio(vec![pcm]);
        }
        let n = (pcm.len() / 2) as u32;
        self.preroll.push_back(pcm);
        if self.preroll.len() > 8 {
            self.preroll.pop_front();
            return Gated::Silence(n + lone);
        }
        Gated::Silence(lone)
    }
}

/// What the speaker was given to play and when, for the microphone gate. It
/// outlives a stop or a pause: samples already written still come out.
#[derive(Default)]
pub struct PlayLog(Mutex<std::collections::VecDeque<(Instant, Instant, u16)>>);

/// The speaker's sound reaches the microphone after the mixer, the board's
/// buffers (up to 235 ms on the Moto G Play) and the microphone's own blocks.
const ECHO_BEFORE: Duration = Duration::from_millis(400);
const ECHO_AFTER: Duration = Duration::from_millis(60);

impl PlayLog {
    fn push(&self, start: Instant, end: Instant, peak: u16) {
        let mut spans = self.0.lock().unwrap();
        while spans.front().is_some_and(|s| s.1 + Duration::from_secs(2) < start) {
            spans.pop_front();
        }
        spans.push_back((start, end, peak));
    }

    /// The loudest sample due from `ECHO_BEFORE` before `t` to `ECHO_AFTER` after it.
    pub fn level_at(&self, t: Instant) -> u16 {
        self.0.lock().unwrap().iter().filter(|s| s.1 + ECHO_BEFORE > t && s.0 < t + ECHO_AFTER).map(|s| s.2).max().unwrap_or(0)
    }
}

pub enum Speech {
    /// A piece of a segment: 24 kHz s16le mono (one message from the Mac).
    Pcm(u32, Vec<u8>),
    /// A control from the Mac's speaker: duck, unduck, pause, resume, stop.
    Control(String, f32),
}

/// Reports for the Mac, in the form of Rose's browser player
/// (RoseOS web/audio.js): {"type":"played","seg","samples","done"} for the
/// piece playing (samples within that piece) every 100 ms and when it ends,
/// and {"type":"stopped","seg","samples"} after a stop.
pub enum Played {
    Report(String),
    Audible(bool),
}

/// Upsample 24 kHz mono to 48 kHz mono, carrying the last sample between chunks.
pub fn upsample(pcm: &[i16], last: &mut i16) -> Vec<u8> {
    let mut out = Vec::with_capacity(pcm.len() * 4);
    for &v in pcm {
        let mid = ((*last as i32 + v as i32) / 2) as i16;
        out.extend_from_slice(&mid.to_le_bytes());
        out.extend_from_slice(&v.to_le_bytes());
        *last = v;
    }
    out
}

struct Piece {
    id: u64,
    seg: u32,
    pcm: Vec<i16>,
    written: usize,
}

/// A run of samples handed to Audio and when it plays.
#[derive(Clone, Copy)]
struct Chunk {
    piece: u64,
    first: usize,
    n: usize,
    start: Instant,
    end: Instant,
    peak: u16,
}

/// The loudest chunk around now, for the voice glow on the screen.
const GLOW_BEFORE: Duration = Duration::from_millis(180);
const GLOW_AFTER: Duration = Duration::from_millis(40);

fn playing_level(chunks: &std::collections::VecDeque<Chunk>, now: Instant) -> u16 {
    chunks.iter().filter(|c| c.end + GLOW_BEFORE > now && c.start < now + GLOW_AFTER).map(|c| c.peak).max().unwrap_or(0)
}

const RATE: u32 = 24_000;
/// How far ahead of the speaker samples are written: small, so a pause or a
/// stop takes effect quickly and the play position stays honest.
const AHEAD: Duration = Duration::from_millis(140);
const STEP: usize = 960; // 40 ms

fn played_of(chunks: &std::collections::VecDeque<Chunk>, piece: u64, now: Instant) -> usize {
    let mut n = 0;
    for c in chunks.iter().filter(|c| c.piece == piece) {
        if now >= c.end {
            n = n.max(c.first + c.n);
        } else if now > c.start {
            let f = (now - c.start).as_secs_f32() / (c.end - c.start).as_secs_f32();
            n = n.max(c.first + (c.n as f32 * f) as usize);
        }
    }
    n
}

/// The phone's player for the Mac's speech.
/// `level`: the peak of what the speaker plays around now (24 kHz sample
/// units, 0 when quiet), for the screen; `log`: every part written, for the
/// microphone gate's echo check.
pub fn speaker(input: Receiver<Speech>, played: Sender<Played>, level: Arc<AtomicU32>, log: Arc<PlayLog>) {
    std::thread::spawn(move || {
        use std::collections::VecDeque;
        let mut out: Option<File> = None;
        let mut last = 0i16;
        let mut pieces: VecDeque<Piece> = VecDeque::new();
        let mut chunks: VecDeque<Chunk> = VecDeque::new();
        let (mut gain, mut paused) = (1.0f32, false);
        let mut next_id = 0u64;
        let mut reported = Instant::now();
        let mut audible = false;
        let mut quiet_since: Option<Instant> = None;
        // Chunks of finished pieces, kept for the level a little longer.
        let mut tail: VecDeque<Chunk> = VecDeque::new();
        loop {
            let msg = match input.recv_timeout(Duration::from_millis(20)) {
                Ok(m) => Some(m),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => None,
                Err(_) => return,
            };
            let now = Instant::now();
            match msg {
                Some(Speech::Pcm(seg, bytes)) => {
                    let pcm = bytes.chunks_exact(2).map(|b| i16::from_le_bytes([b[0], b[1]])).collect();
                    next_id += 1;
                    pieces.push_back(Piece { id: next_id, seg, pcm, written: 0 });
                }
                Some(Speech::Control(kind, g)) => match kind.as_str() {
                    "duck" => gain = g,
                    "unduck" => gain = 1.0,
                    "pause" => paused = true,
                    "resume" => {
                        paused = false;
                        gain = 1.0;
                    }
                    "stop" => {
                        let head = pieces.iter().find(|p| played_of(&chunks, p.id, now) < p.pcm.len());
                        let (seg, at) = head.map_or((-1i64, 0), |p| (p.seg as i64, played_of(&chunks, p.id, now)));
                        let _ = played.send(Played::Report(format!("{{\"type\":\"stopped\",\"seg\":{seg},\"samples\":{at}}}")));
                        pieces.clear();
                        chunks.clear();
                        tail.clear();
                        // What Audio already holds still plays: the gate's log keeps it.
                        out = None;
                        paused = false;
                        gain = 1.0;
                    }
                    _ => {}
                },
                None => {}
            }
            // Keep about 140 ms written ahead while not paused.
            if !paused {
                loop {
                    let ahead_until = chunks.back().map_or(now, |c| c.end.max(now));
                    if ahead_until > now + AHEAD {
                        break;
                    }
                    let Some(p) = pieces.iter_mut().find(|p| p.written < p.pcm.len()) else { break };
                    let n = (p.pcm.len() - p.written).min(STEP);
                    let part: Vec<i16> = p.pcm[p.written..p.written + n].iter().map(|&v| (v as f32 * gain) as i16).collect();
                    if out.is_none() {
                        out = open_audio();
                    }
                    if let Some(f) = out.as_mut() {
                        if f.write_all(&upsample(&part, &mut last)).is_err() {
                            out = None;
                        }
                    }
                    let dur = Duration::from_micros(n as u64 * 1_000_000 / RATE as u64);
                    let peak = part.iter().map(|v| v.unsigned_abs()).max().unwrap_or(0);
                    chunks.push_back(Chunk { piece: p.id, first: p.written, n, start: ahead_until, end: ahead_until + dur, peak });
                    log.push(ahead_until, ahead_until + dur, peak);
                    p.written += n;
                }
            }
            // Pieces that finished playing, then the one playing, every 100 ms.
            while let Some(p) = pieces.front() {
                if p.written == p.pcm.len() && played_of(&chunks, p.id, now) >= p.pcm.len() {
                    let _ = played.send(Played::Report(format!("{{\"type\":\"played\",\"seg\":{},\"samples\":{},\"done\":true}}", p.seg, p.pcm.len())));
                    let id = p.id;
                    pieces.pop_front();
                    tail.extend(chunks.iter().filter(|c| c.piece == id).map(|c| Chunk { piece: 0, ..*c }));
                    chunks.retain(|c| c.piece != id);
                } else {
                    break;
                }
            }
            if now - reported >= Duration::from_millis(100) {
                reported = now;
                if let Some(p) = pieces.front() {
                    let at = played_of(&chunks, p.id, now);
                    if at > 0 {
                        let _ = played.send(Played::Report(format!("{{\"type\":\"played\",\"seg\":{},\"samples\":{at},\"done\":false}}", p.seg)));
                    }
                }
            }
            while tail.front().is_some_and(|c| c.end + GLOW_BEFORE < now) {
                tail.pop_front();
            }
            let heard = playing_level(&chunks, now).max(playing_level(&tail, now));
            level.store(if paused { 0 } else { u32::from(heard) }, Ordering::Relaxed);
            // Audible while anything is queued or still playing; quiet only after
            // half a second without (the gaps between synthesized pieces).
            let playing = !paused && (!pieces.is_empty() || chunks.back().is_some_and(|c| c.end > now));
            if playing {
                quiet_since = None;
            } else if audible && quiet_since.is_none() {
                quiet_since = Some(now);
            }
            let now_audible = playing || quiet_since.is_some_and(|q| now - q < Duration::from_millis(500));
            if now_audible != audible {
                audible = now_audible;
                if !audible {
                    // Close /dev/violet/audio once playback naturally finishes so the
                    // speaker DMA does not keep spinning while idle.
                    out = None;
                }
                let _ = played.send(Played::Audible(audible));
            }
        }
    });
}

fn open_audio() -> Option<File> {
    let f = OpenOptions::new().write(true).open("/dev/violet/audio").ok()?;
    // AudioConfig: 48 kHz, mono, s16le, stop in the background.
    let config: [u32; 4] = [48_000, 1, 1, 0];
    unsafe { libc::ioctl(f.as_raw_fd(), 0x5610, config.as_ptr()) };
    Some(f)
}

#[cfg(test)]
mod tests {
    #[test]
    fn mulaw_known_values() {
        let enc = |v: i16| super::mulaw(&v.to_le_bytes())[0];
        assert_eq!(enc(0), 0xff);
        assert_eq!(enc(-1), 0x7f);
        assert_eq!(enc(32767), 0x80);
        assert_eq!(enc(-32768), 0x00);
    }
    fn chunk(peak: i16) -> Vec<u8> {
        let mut v = vec![0u8; super::MIC_CHUNK * 2];
        v[..2].copy_from_slice(&peak.to_le_bytes());
        v
    }
    fn sent(g: super::Gated) -> bool {
        matches!(g, super::Gated::Audio(_))
    }
    use super::{Gate, Gated, Route, MIC_CHUNK};
    use std::time::{Duration, Instant};
    const SPK: Route = Route::Speaker(8);
    /// Feeds 40 ms chunks on a clock of their own.
    struct Room {
        g: Gate,
        t: Instant,
        samples: u32,
    }
    impl Room {
        fn new() -> Room {
            let mut r = Room { g: Gate::default(), t: Instant::now(), samples: 0 };
            r.run(20, 0, |_| 40); // a quiet room
            r
        }
        fn feed(&mut self, mic: u16, playing: u16, route: Route) -> bool {
            self.t += Duration::from_millis(40);
            let g = self.g.feed(chunk(mic as i16), mic, playing, route, self.t);
            self.samples += match &g {
                Gated::Silence(n) => *n,
                Gated::Audio(c) => c.iter().map(|c| (c.len() / 2) as u32).sum(),
            };
            sent(g)
        }
        /// `n` chunks with playback at `playing`; how many went to the Mac.
        fn run(&mut self, n: u32, playing: u16, mic: impl Fn(u32) -> u16) -> u32 {
            (0..n).map(|i| self.feed(mic(i), playing, SPK) as u32).sum()
        }
        /// The envelope falling after playback, in a quiet room.
        fn settle(&mut self) {
            self.run(40, 0, |_| 40);
        }
    }
    #[test]
    fn echo_of_the_speaker_is_not_the_owner() {
        let mut r = Room::new();
        // The agent speaks at 8000; its echo reaches the microphone at ~2000.
        let echo = |i: u32| (1500 + (i % 7) * 150) as u16;
        assert_eq!(r.run(100, 8000, echo), 0);
        r.settle();
        let c = r.g.coupling(8);
        assert!((0.25..0.32).contains(&c), "coupling {c}");
        // The owner talks over the next reply, well above the echo: heard from the second chunk.
        assert_eq!(r.run(10, 8000, echo), 0);
        assert!(!r.feed(9000, 8000, SPK));
        assert!(r.feed(9000, 8000, SPK));
        // Without playback, ordinary speech goes as before.
        let mut r = Room::new();
        assert!(r.feed(600, 0, SPK));
    }
    #[test]
    fn first_reply_does_not_leak_however_loud_the_echo() {
        // Nothing learned yet and an echo as loud as the playback itself.
        let mut r = Room::new();
        assert_eq!(r.run(50, 8000, |i| (6000 + (i % 5) * 400) as u16), 0);
    }
    #[test]
    fn echo_after_the_owner_spoke_is_not_sent() {
        let mut r = Room::new();
        r.run(50, 8000, |_| 2000);
        r.settle();
        // The owner's last word arms the 600 ms hangover, then the reply starts.
        assert!(r.feed(3000, 0, SPK));
        assert_eq!(r.run(15, 8000, |_| 2000), 0);
    }
    #[test]
    fn quiet_moments_do_not_lower_the_coupling() {
        let mut r = Room::new();
        // True coupling 0.5: syllables at 4000 between dips at 300.
        let syllables = |i: u32| if i % 3 == 0 { 4000 } else { 300 };
        r.run(50, 8000, syllables);
        r.settle();
        assert_eq!(r.run(125, 8000, syllables), 0);
        r.settle();
        assert!(r.g.coupling(8) >= 0.45, "coupling {}", r.g.coupling(8));
    }
    #[test]
    fn late_echo_at_the_start_of_a_reply_is_still_learned() {
        let mut r = Room::new();
        // The amplifier wakes 300 ms into the first reply.
        assert_eq!(r.run(60, 8000, |i| if i < 8 { 40 } else { 4000 }), 0);
        r.settle();
        assert!((0.45..0.55).contains(&r.g.coupling(8)), "coupling {}", r.g.coupling(8));
    }
    #[test]
    fn a_long_first_reply_lets_the_owner_in_after_two_seconds() {
        let mut r = Room::new();
        assert_eq!(r.run(60, 8000, |_| 2000), 0);
        assert!(!r.feed(5000, 8000, SPK));
        assert!(r.feed(5000, 8000, SPK));
    }
    #[test]
    fn a_far_too_low_coupling_recovers() {
        let mut r = Room::new();
        r.g.coupling[8] = 0.05; // the echo is 12 times what was learned
        r.run(250, 8000, |_| 4800);
        assert_eq!(r.run(20, 8000, |_| 4800), 0);
        // And the owner's talking over a reply does not stick: three clean replies later
        // the threshold is back within reach.
        r.settle();
        for _ in 0..3 {
            r.run(30, 8000, |_| 1000);
            r.settle();
        }
        assert!(r.g.coupling(8) < 0.2, "coupling {}", r.g.coupling(8));
    }
    #[test]
    fn the_owner_talking_over_a_reply_is_heard_to_the_end_and_not_learned() {
        let mut r = Room::new();
        r.run(50, 8000, |_| 430);
        r.settle();
        let before = r.g.coupling(8);
        r.run(10, 8000, |_| 430);
        // A second and a half of speech with its dips, until the Mac pauses the reply.
        let words = |i: u32| if i % 4 == 3 { 700 } else { 3500 + (i % 5) * 300 } as u16;
        assert_eq!(r.run(38, 8000, words), 37);
        r.settle();
        assert_eq!(r.g.coupling(8), before);
        // The same at a coupling like the Moto G Pure's.
        let mut r = Room::new();
        r.run(50, 8000, |i| (1500 + (i % 7) * 150) as u16);
        r.settle();
        r.run(10, 8000, |_| 2000);
        assert_eq!(r.run(38, 8000, |i| if i % 4 == 3 { 3000 } else { 9000 }), 37);
    }
    #[test]
    fn a_step_known_from_its_neighbour_still_adapts() {
        let mut r = Room::new();
        r.g.coupling[4] = 0.052; // step 8 is taken to be 0.21, and is really 0.43
        let at8 = |r: &mut Room, n: u32| (0..n).map(|_| r.feed(3400, 8000, Route::Speaker(8)) as u32).sum::<u32>();
        at8(&mut r, 100);
        r.settle();
        assert_eq!(at8(&mut r, 50), 0);
    }
    #[test]
    fn a_volume_change_mid_reply_teaches_neither_step() {
        let mut r = Room::new();
        for _ in 0..60 {
            r.feed(700, 8000, Route::Speaker(4));
        }
        for _ in 0..10 {
            r.feed(2000, 8000, Route::Speaker(10));
        }
        r.settle();
        // Step 10 keeps what step 4 implies for it, not step 4's ratios.
        assert!(r.g.coupling[10] > 0.5, "coupling {}", r.g.coupling[10]);
    }
    #[test]
    fn the_envelope_falls_while_the_gate_is_not_fed() {
        let mut r = Room::new();
        r.run(50, 8000, |_| 2000);
        r.t += Duration::from_secs(30); // muted
        assert!(r.feed(1500, 0, SPK));
    }
    #[test]
    fn a_knock_does_not_teach_the_coupling() {
        let mut r = Room::new();
        r.run(60, 8000, |i| if i == 30 { 12000 } else { 2000 });
        r.settle();
        assert!(r.g.coupling(8) < 0.3, "coupling {}", r.g.coupling(8));
    }
    #[test]
    fn a_leak_raises_the_coupling_until_it_stops() {
        let mut r = Room::new();
        r.g.coupling[8] = 0.25; // learned a little low: the phone now lies against a wall
        let leaked = r.run(40, 8000, |_| 4800);
        assert!(leaked <= 12, "{leaked} chunks of echo went to the Mac");
        assert_eq!(r.run(20, 8000, |_| 4800), 0);
    }
    #[test]
    fn the_tail_after_playback_is_covered() {
        let mut r = Room::new();
        r.run(50, 8000, |_| 2000);
        // Stopped or between sentences: the pipeline and the room still sound for a while.
        assert_eq!(r.run(6, 0, |i| (2000 >> i) as u16), 0);
        // The owner answers 800 ms later at an ordinary level.
        r.run(14, 0, |_| 40);
        assert!(r.feed(1500, 0, SPK));
    }
    #[test]
    fn mute_does_not_forget_what_still_plays() {
        let mut r = Room::new();
        r.run(50, 8000, |_| 2000);
        r.g.reset_buffers();
        assert_eq!(r.run(4, 0, |i| (2000 >> i) as u16), 0);
    }
    #[test]
    fn a_volume_step_moves_the_threshold() {
        let mut r = Room::new();
        r.run(50, 8000, |_| 2000);
        r.settle();
        assert!((r.g.coupling(10) / r.g.coupling(8) - 1.99).abs() < 0.05);
        assert_eq!(r.g.coupling(5), r.g.coupling(8));
        // Two steps up the same reply is twice as loud in the microphone.
        assert_eq!((0..50).map(|_| r.feed(4000, 8000, Route::Speaker(10)) as u32).sum::<u32>(), 0);
    }
    #[test]
    fn headphones_have_no_echo() {
        let mut r = Room::new();
        assert!(r.feed(600, 8000, Route::Headphones));
        assert_eq!(r.g.coupling(8), super::UNHEARD);
    }
    #[test]
    fn a_lone_peak_over_the_reply_is_not_the_owner() {
        let mut r = Room::new();
        r.run(50, 8000, |_| 2000);
        r.settle();
        assert_eq!(r.run(30, 8000, |i| if i == 15 { 9000 } else { 2000 }), 0);
    }
    #[test]
    fn route_from_status() {
        assert_eq!(Route::parse("battery=80 volume=8 headphones=0 focused=1"), Some(Route::Speaker(8)));
        assert_eq!(Route::parse("battery=80 volume=8 headphones=1"), Some(Route::Headphones));
        assert_eq!(Route::parse("battery=80 volume=-1 headphones=0"), None);
        assert_eq!(Route::parse(""), None);
    }
    #[test]
    fn play_log_covers_the_pipeline_and_outlives_a_stop() {
        let log = super::PlayLog::default();
        let t = Instant::now();
        let ms = Duration::from_millis;
        log.push(t, t + ms(40), 8000);
        log.push(t + ms(40), t + ms(80), 3000);
        assert_eq!(log.level_at(t - ms(100)), 0);
        assert_eq!(log.level_at(t - ms(50)), 8000); // a chunk that ends as the speaker starts
        assert_eq!(log.level_at(t + ms(430)), 8000);
        assert_eq!(log.level_at(t + ms(460)), 3000);
        assert_eq!(log.level_at(t + ms(500)), 0);
        log.push(t + ms(3000), t + ms(3040), 100);
        assert_eq!(log.0.lock().unwrap().len(), 1);
    }
    #[test]
    fn held_back_echo_still_counts_as_time() {
        let mut r = Room::new();
        r.samples = 0;
        // Quiet, echo, a lone peak, the owner over the reply, and quiet again.
        let mic = |i: u32| match i {
            0..=4 => 40,
            5..=19 => 1800,
            20 => 20000,
            21..=24 => 1800,
            25..=29 => 20000,
            _ => 40,
        };
        r.run(60, 8000, mic);
        r.settle();
        assert_eq!(r.samples, 100 * MIC_CHUNK as u32);
    }
    #[test]
    fn mulaw_round_trip() {
        for v in [-32768i16, -20000, -1000, -100, -1, 0, 1, 100, 1000, 20000, 32767] {
            let back = i16::from_le_bytes(super::unmulaw(&super::mulaw(&v.to_le_bytes()))[..2].try_into().unwrap());
            let err = (back as i32 - v as i32).abs();
            assert!(err <= (v as i32).abs() / 16 + 8, "{v} -> {back}");
        }
    }
    #[test]
    fn upsample_doubles() {
        let mut last = 0;
        let out = super::upsample(&[100, 200], &mut last);
        let v: Vec<i16> = out.chunks_exact(2).map(|s| i16::from_le_bytes([s[0], s[1]])).collect();
        assert_eq!(v, vec![50, 100, 150, 200]);
        assert_eq!(last, 200);
    }

    #[test]
    fn permission_denied_detection_catches_kind_eacces_and_eperm() {
        use std::io::{Error, ErrorKind};
        assert!(super::is_permission_denied(&Error::new(ErrorKind::PermissionDenied, "denied")));
        assert!(super::is_permission_denied(&Error::from_raw_os_error(libc::EACCES)));
        assert!(super::is_permission_denied(&Error::from_raw_os_error(libc::EPERM)));
        assert!(!super::is_permission_denied(&Error::new(ErrorKind::BrokenPipe, "pipe")));
        assert!(!super::is_permission_denied(&Error::new(ErrorKind::NotFound, "missing")));
    }
}

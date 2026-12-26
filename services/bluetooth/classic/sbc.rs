//! SBC, A2DP's mandatory codec (A2DP 1.3 Appendix B): an encoder and a
//! decoder for 4 or 8 subbands, 4 to 16 blocks, mono, dual channel, stereo
//! and joint stereo (the encoder writes stereo, or joint stereo with every
//! join flag clear), loudness and SNR allocation.
//!
//! The frame format, the CRC, the bit allocation and the quantization are
//! the specification's. The filter bank is the specification's structure
//! (an 10M-tap window, then the cosine matrix cos((k + 1/2)(i - M/2)π/M)),
//! but its window is computed (a Kaiser-windowed sinc prototype with the
//! same cutoff, π/2M), not the specification's tabulated one, which is not
//! in this repository. ffmpeg's independent SBC decoder decodes what this
//! encoder writes (check_sbc.sh); the host tests check the frames and a
//! round trip through the decoder here.
use alloc::vec::Vec;

pub const SYNC: u8 = 0x9c;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    Mono = 0,
    Dual = 1,
    Stereo = 2,
    Joint = 3,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Config {
    /// 16000, 32000, 44100 or 48000.
    pub rate: u32,
    /// 4, 8, 12 or 16.
    pub blocks: usize,
    pub mode: Mode,
    /// Loudness (false) or SNR (true) allocation.
    pub snr: bool,
    /// 4 or 8.
    pub subbands: usize,
    pub bitpool: u8,
}

impl Config {
    pub fn channels(&self) -> usize {
        if self.mode == Mode::Mono { 1 } else { 2 }
    }
    fn freq_index(&self) -> usize {
        match self.rate {
            16000 => 0,
            32000 => 1,
            44100 => 2,
            _ => 3,
        }
    }
    /// The frame's length in bytes (A2DP Appendix B 12.9).
    pub fn frame_len(&self) -> usize {
        let (nrof_ch, nrof_sb, blocks, bp) = (self.channels(), self.subbands, self.blocks, self.bitpool as usize);
        let bits = match self.mode {
            Mode::Mono | Mode::Dual => blocks * nrof_ch * bp,
            Mode::Stereo => blocks * bp,
            Mode::Joint => nrof_sb + blocks * bp,
        };
        4 + (4 * nrof_sb * nrof_ch) / 8 + (bits + 7) / 8
    }
    /// The bitpool limits (A2DP 4.3.2.6): 2..=16 x subbands per channel.
    pub fn valid(&self) -> bool {
        matches!(self.rate, 16000 | 32000 | 44100 | 48000)
            && matches!(self.blocks, 4 | 8 | 12 | 16)
            && matches!(self.subbands, 4 | 8)
            && self.bitpool >= 2
            && (self.bitpool as usize) <= 16 * self.subbands * if matches!(self.mode, Mode::Mono | Mode::Dual) { 1 } else { 2 }
    }
}

/// CRC-8, x^8 + x^4 + x^3 + x^2 + 1, initial value 0x0F, over `bits` bits of `data`.
pub fn crc8(data: &[u8], bits: usize) -> u8 {
    let mut crc: u8 = 0x0f;
    for i in 0..bits {
        let bit = data[i / 8] >> (7 - i % 8) & 1;
        let top = crc >> 7;
        crc <<= 1;
        if top ^ bit == 1 {
            crc ^= 0x1d;
        }
    }
    crc
}

const OFFSET4: [[i32; 4]; 4] = [[-1, 0, 0, 0], [-2, 0, 0, 1], [-2, 0, 0, 1], [-2, 0, 0, 1]];
const OFFSET8: [[i32; 8]; 4] = [[-2, 0, 0, 0, 0, 0, 0, 1], [-3, 0, 0, 0, 0, 0, 1, 2], [-4, 0, 0, 0, 0, 0, 1, 2], [-4, 0, 0, 0, 0, 0, 1, 2]];

/// Bits per subband for the scale factors of the channels allocated
/// together (A2DP Appendix B 12.6.3; both channels at once for stereo and
/// joint stereo, one at a time for mono and dual channel).
pub fn allocate(cfg: &Config, sf: &[[u8; 8]]) -> Vec<[u8; 8]> {
    let nsb = cfg.subbands;
    let fi = cfg.freq_index();
    let need = |s: u8, sb: usize| -> i32 {
        if cfg.snr {
            return s as i32;
        }
        if s == 0 {
            return -5;
        }
        let off = if nsb == 4 { OFFSET4[fi][sb] } else { OFFSET8[fi][sb] };
        let loud = s as i32 - off;
        if loud > 0 { loud / 2 } else { loud }
    };
    let groups: Vec<Vec<usize>> = match cfg.mode {
        Mode::Mono => alloc::vec![alloc::vec![0]],
        Mode::Dual => alloc::vec![alloc::vec![0], alloc::vec![1]],
        _ => alloc::vec![alloc::vec![0, 1]],
    };
    let mut bits = alloc::vec![[0u8; 8]; cfg.channels()];
    let bitpool = cfg.bitpool as i32;
    for g in groups {
        let mut bitneed = [[0i32; 8]; 2];
        let mut max = i32::MIN;
        for (k, &ch) in g.iter().enumerate() {
            for sb in 0..nsb {
                bitneed[k][sb] = need(sf[ch][sb], sb);
                max = max.max(bitneed[k][sb]);
            }
        }
        let (mut bitcount, mut slicecount, mut bitslice) = (0i32, 0i32, max + 1);
        loop {
            bitslice -= 1;
            bitcount += slicecount;
            slicecount = 0;
            for k in 0..g.len() {
                for sb in 0..nsb {
                    let b = bitneed[k][sb];
                    if b > bitslice + 1 && b < bitslice + 16 {
                        slicecount += 1;
                    } else if b == bitslice + 1 {
                        slicecount += 2;
                    }
                }
            }
            if bitcount + slicecount >= bitpool {
                break;
            }
        }
        if bitcount + slicecount == bitpool {
            bitcount += slicecount;
            bitslice -= 1;
        }
        let mut b = [[0i32; 8]; 2];
        for k in 0..g.len() {
            for sb in 0..nsb {
                b[k][sb] = if bitneed[k][sb] < bitslice + 2 { 0 } else { (bitneed[k][sb] - bitslice).min(16) };
            }
        }
        // What is left: first to subbands that have some, then to any (channels interleaved).
        let order: Vec<(usize, usize)> = (0..nsb).flat_map(|sb| (0..g.len()).map(move |k| (k, sb))).collect();
        for &(k, sb) in &order {
            if bitcount >= bitpool {
                break;
            }
            if b[k][sb] >= 2 && b[k][sb] < 16 {
                b[k][sb] += 1;
                bitcount += 1;
            } else if bitneed[k][sb] == bitslice + 1 && bitpool > bitcount + 1 {
                b[k][sb] = 2;
                bitcount += 2;
            }
        }
        for &(k, sb) in &order {
            if bitcount >= bitpool {
                break;
            }
            if b[k][sb] < 16 {
                b[k][sb] += 1;
                bitcount += 1;
            }
        }
        for (k, &ch) in g.iter().enumerate() {
            for sb in 0..nsb {
                bits[ch][sb] = b[k][sb] as u8;
            }
        }
    }
    bits
}

struct Writer {
    out: Vec<u8>,
    bit: usize,
}
impl Writer {
    fn put(&mut self, v: u32, n: usize) {
        for i in (0..n).rev() {
            if self.bit % 8 == 0 {
                self.out.push(0);
            }
            let b = (v >> i & 1) as u8;
            let last = self.out.len() - 1;
            self.out[last] |= b << (7 - self.bit % 8);
            self.bit += 1;
        }
    }
}
struct Reader<'a> {
    data: &'a [u8],
    bit: usize,
}
impl Reader<'_> {
    fn get(&mut self, n: usize) -> Option<u32> {
        let mut v = 0;
        for _ in 0..n {
            let byte = *self.data.get(self.bit / 8)?;
            v = v << 1 | (byte >> (7 - self.bit % 8) & 1) as u32;
            self.bit += 1;
        }
        Some(v)
    }
}

/// The analysis and synthesis window: a Kaiser-windowed sinc lowpass at
/// π/2M, 10M taps, scaled so a full-scale sine comes back at full scale.
fn window(m: usize) -> Vec<f32> {
    let n = 10 * m;
    let beta = 8.0f64;
    let beta_squared = beta * beta;
    let bessel_from_square = |x_squared: f64| {
        // I0's series uses only x squared. Keep the window calculation
        // freestanding and avoid taking a square root just to square it.
        let (mut sum, mut term) = (1.0f64, 1.0f64);
        for k in 1..30 {
            term *= x_squared / (4 * k * k) as f64;
            sum += term;
        }
        sum
    };
    let normalizer = bessel_from_square(beta_squared);
    let mid = (n as f64) / 2.0;
    (0..n)
        .map(|i| {
            let t = i as f64 - mid;
            let x = t / (2.0 * m as f64);
            let sinc = if t == 0.0 { 1.0 } else { libm_sin(core::f64::consts::PI * x) / (core::f64::consts::PI * x) };
            let r = t / mid;
            let w = if r.abs() >= 1.0 { 0.0 } else { bessel_from_square(beta_squared * (1.0 - r * r)) / normalizer };
            // The window changes sign every 2M taps: the 2M-point cosine
            // matrix repeats with a sign flip, and the folding (Y) does not.
            let sign = if (i / (2 * m)) % 2 == 1 { -1.0 } else { 1.0 };
            (sign * sinc * w / m as f64) as f32
        })
        .collect()
}
fn libm_sin(x: f64) -> f64 {
    // Range-reduced Taylor series: enough for a filter table built once.
    let pi = core::f64::consts::PI;
    let mut x = x % (2.0 * pi);
    if x > pi {
        x -= 2.0 * pi;
    } else if x < -pi {
        x += 2.0 * pi;
    }
    let (mut sum, mut term) = (x, x);
    for k in 1..12 {
        term *= -x * x / ((2 * k) * (2 * k + 1)) as f64;
        sum += term;
    }
    sum
}
fn libm_cos(x: f64) -> f64 {
    libm_sin(x + core::f64::consts::FRAC_PI_2)
}

/// The cosine matrix cos((k + 1/2)(i - M/2)π/M), k < M, i < 2M.
fn matrix(m: usize) -> Vec<f32> {
    let mut out = Vec::with_capacity(2 * m * m);
    for k in 0..m {
        for i in 0..2 * m {
            out.push(libm_cos((k as f64 + 0.5) * (i as f64 - m as f64 / 2.0) * core::f64::consts::PI / m as f64) as f32);
        }
    }
    out
}

pub struct Encoder {
    pub cfg: Config,
    x: Vec<[f32; 80]>,
    win: Vec<f32>,
    mat: Vec<f32>,
}

impl Encoder {
    pub fn new(cfg: Config) -> Encoder {
        let m = cfg.subbands;
        // The analysis window has the opposite sign to the synthesis one, as
        // the specification's tables do: ffmpeg's decoder then gives the
        // input back with its own sign.
        let win = window(m).iter().map(|w| -w).collect();
        Encoder { cfg, x: alloc::vec![[0.0; 80]; cfg.channels()], win, mat: matrix(m) }
    }
    /// PCM samples per frame per channel.
    pub fn samples(&self) -> usize {
        self.cfg.blocks * self.cfg.subbands
    }
    /// One block of M new samples of channel `ch`: its M subband samples.
    fn analyze(&mut self, ch: usize, pcm: &[f32], out: &mut [f32]) {
        let m = self.cfg.subbands;
        let x = &mut self.x[ch];
        x.copy_within(0..10 * m - m, m);
        for i in 0..m {
            x[m - 1 - i] = pcm[i];
        }
        let mut y = [0f32; 16];
        for i in 0..2 * m {
            for j in 0..5 {
                y[i] += self.win[i + 2 * m * j] * x[i + 2 * m * j];
            }
        }
        for k in 0..m {
            out[k] = (0..2 * m).map(|i| self.mat[k * 2 * m + i] * y[i]).sum();
        }
    }
    /// One frame from `samples()` samples per channel, interleaved, as i16.
    pub fn frame(&mut self, pcm: &[i16]) -> Vec<u8> {
        let (cfg, ch_n, m, blocks) = (self.cfg, self.cfg.channels(), self.cfg.subbands, self.cfg.blocks);
        let mut sb = alloc::vec![[[0f32; 8]; 2]; blocks];
        for blk in 0..blocks {
            for ch in 0..ch_n {
                let mut block = [0f32; 8];
                for i in 0..m {
                    block[i] = pcm[(blk * m + i) * ch_n + ch] as f32;
                }
                let mut s = [0f32; 8];
                self.analyze(ch, &block[..m], &mut s[..m]);
                sb[blk][ch] = s;
            }
        }
        // Scale factors: the smallest sf with every |sample| < 2^(sf+1).
        let mut sf = alloc::vec![[0u8; 8]; ch_n];
        for ch in 0..ch_n {
            for s in 0..m {
                let peak = (0..blocks).map(|b| { let v = sb[b][ch][s]; if v < 0.0 { -v } else { v } }).fold(0.0f32, |a, v| if v > a { v } else { a });
                let mut f = 0u8;
                while f < 15 && peak >= (2u32 << f) as f32 {
                    f += 1;
                }
                sf[ch][s] = f;
            }
        }
        let bits = allocate(&cfg, &sf);
        let mut w = Writer { out: Vec::new(), bit: 0 };
        let fi = cfg.freq_index() as u32;
        let bl = (cfg.blocks / 4 - 1) as u32;
        w.put(SYNC as u32, 8);
        w.put(fi << 6 | bl << 4 | (cfg.mode as u32) << 2 | (cfg.snr as u32) << 1 | (m == 8) as u32, 8);
        w.put(cfg.bitpool as u32, 8);
        w.put(0, 8); // the CRC, below
        if cfg.mode == Mode::Joint {
            w.put(0, m);
        }
        for ch in 0..ch_n {
            for s in 0..m {
                w.put(sf[ch][s] as u32, 4);
            }
        }
        // The CRC covers bytes 1-2 and the join flags and scale factors.
        let crc_bits = 16 + if cfg.mode == Mode::Joint { m } else { 0 } + 4 * m * ch_n;
        let mut covered = Vec::from(&w.out[1..3]);
        covered.extend_from_slice(&w.out[4..]);
        w.out[3] = crc8(&covered, crc_bits);
        for blk in 0..blocks {
            for ch in 0..ch_n {
                for s in 0..m {
                    let b = bits[ch][s];
                    if b == 0 {
                        continue;
                    }
                    let levels = ((1u32 << b) - 1) as f32;
                    let scale = (2u32 << sf[ch][s]) as f32;
                    // Non-negative, so the cast is the floor.
                    let q = ((sb[blk][ch][s] / scale + 1.0) * levels / 2.0) as i32;
                    w.put(q.clamp(0, levels as i32) as u32, b as usize);
                }
            }
        }
        debug_assert_eq!(w.out.len(), cfg.frame_len());
        w.out
    }
}

/// A parsed frame: its configuration and subband samples [block][channel][subband].
pub struct Frame {
    pub cfg: Config,
    pub samples: Vec<[[f32; 8]; 2]>,
    pub len: usize,
}

/// Parses one frame (and checks its CRC). None for a bad one.
pub fn parse(data: &[u8]) -> Option<Frame> {
    if data.len() < 4 || data[0] != SYNC {
        return None;
    }
    let h = data[1];
    let cfg = Config {
        rate: [16000, 32000, 44100, 48000][(h >> 6) as usize],
        blocks: 4 * ((h >> 4 & 3) as usize + 1),
        mode: [Mode::Mono, Mode::Dual, Mode::Stereo, Mode::Joint][(h >> 2 & 3) as usize],
        snr: h >> 1 & 1 == 1,
        subbands: if h & 1 == 1 { 8 } else { 4 },
        bitpool: data[2],
    };
    if !cfg.valid() || data.len() < cfg.frame_len() {
        return None;
    }
    let (m, ch_n) = (cfg.subbands, cfg.channels());
    let mut r = Reader { data, bit: 32 };
    let mut join = [false; 8];
    if cfg.mode == Mode::Joint {
        for j in join.iter_mut().take(m) {
            *j = r.get(1)? == 1;
        }
    }
    let mut sf = alloc::vec![[0u8; 8]; ch_n];
    for ch in 0..ch_n {
        for s in 0..m {
            sf[ch][s] = r.get(4)? as u8;
        }
    }
    let crc_bits = 16 + if cfg.mode == Mode::Joint { m } else { 0 } + 4 * m * ch_n;
    let mut covered = Vec::from(&data[1..3]);
    covered.extend_from_slice(&data[4..cfg.frame_len()]);
    if crc8(&covered, crc_bits) != data[3] {
        return None;
    }
    let bits = allocate(&cfg, &sf);
    let mut samples = alloc::vec![[[0f32; 8]; 2]; cfg.blocks];
    for blk in 0..cfg.blocks {
        for ch in 0..ch_n {
            for s in 0..m {
                let b = bits[ch][s];
                if b == 0 {
                    continue;
                }
                let q = r.get(b as usize)? as f32;
                let levels = ((1u32 << b) - 1) as f32;
                let scale = (2u32 << sf[ch][s]) as f32;
                samples[blk][ch][s] = scale * ((2.0 * q + 1.0) / levels - 1.0);
            }
        }
        if cfg.mode == Mode::Joint {
            for s in 0..m {
                if join[s] {
                    let (a, b) = (samples[blk][0][s], samples[blk][1][s]);
                    samples[blk][0][s] = a + b;
                    samples[blk][1][s] = a - b;
                }
            }
        }
    }
    Some(Frame { cfg, samples, len: cfg.frame_len() })
}

/// The synthesis side of the same filter bank, for the round trip.
pub struct Decoder {
    v: Vec<[f32; 160]>,
    win: Vec<f32>,
    /// N[k][i] = cos((i + 1/2)(k + M/2)π/M), k < 2M, i < M.
    mat: Vec<f32>,
    m: usize,
}
impl Decoder {
    pub fn new(m: usize) -> Decoder {
        let mut mat = Vec::with_capacity(2 * m * m);
        for k in 0..2 * m {
            for i in 0..m {
                mat.push(libm_cos((i as f64 + 0.5) * (k as f64 + m as f64 / 2.0) * core::f64::consts::PI / m as f64) as f32);
            }
        }
        Decoder { v: alloc::vec![[0.0; 160]; 2], win: window(m), mat, m }
    }
    /// PCM (interleaved) from a frame.
    pub fn decode(&mut self, f: &Frame) -> Vec<f32> {
        let (m, ch_n) = (self.m, f.cfg.channels());
        let mut out = alloc::vec![0f32; f.cfg.blocks * m * ch_n];
        for (blk, s) in f.samples.iter().enumerate() {
            for ch in 0..ch_n {
                let v = &mut self.v[ch];
                v.copy_within(0..20 * m - 2 * m, 2 * m);
                for k in 0..2 * m {
                    v[k] = (0..m).map(|i| self.mat[k * m + i] * s[ch][i]).sum();
                }
                // The 10M-tap window over every other half of V, as the specification arranges it.
                let mut u = [0f32; 80];
                for i in 0..5 {
                    for j in 0..m {
                        u[i * 2 * m + j] = v[i * 4 * m + j];
                        u[i * 2 * m + m + j] = v[i * 4 * m + 3 * m + j];
                    }
                }
                for j in 0..m {
                    let mut x = 0.0;
                    for i in 0..10 {
                        x += u[j + m * i] * self.win[j + m * i];
                    }
                    // The sign that gives the encoder's input back (measured for each M;
                    // ffmpeg's decoder gives it back with the encoder's sign for both).
                    let sign = if m == 4 { -1.0 } else { 1.0 };
                    out[(blk * m + j) * ch_n + ch] = sign * x * m as f32;
                }
            }
        }
        out
    }
}

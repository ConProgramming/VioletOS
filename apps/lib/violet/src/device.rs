//! /dev/violet/screen, events and sys.
use std::fs::File;
use std::io::Read;
use std::sync::mpsc;

#[cfg(not(all(target_os = "macos", violet_mac_host)))]
use std::fs::OpenOptions;
#[cfg(not(all(target_os = "macos", violet_mac_host)))]
use std::io::Write;
#[cfg(not(all(target_os = "macos", violet_mac_host)))]
use std::os::fd::AsRawFd;

#[cfg(not(all(target_os = "macos", violet_mac_host)))]
use crate::canvas::{Canvas, Rect};

#[cfg(all(target_os = "macos", violet_mac_host))]
#[path = "mac_host.rs"]
mod mac_host;
#[cfg(all(target_os = "macos", violet_mac_host))]
pub use mac_host::{events, sys, Screen};

pub const W: usize = 720;
pub const H: usize = 1600;

/// Snapshot returned by `SCREEN_IOC_VSYNC_INFO` (`0x5605`) or `SCREEN_IOC_WAIT_VSYNC`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VsyncInfo {
    pub seq: u32,
    pub period_us: u32,
    pub timestamp_us: u64,
}

/// Monotonic clock in microseconds (`CLOCK_MONOTONIC`, same epoch as `OpenRT` VSync timestamps).
pub fn monotonic_us() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec.max(0) as u64) * 1_000_000 + (ts.tv_nsec.max(0) as u64) / 1000
}

/// The app's mapped BGRA8888 surface.
#[cfg(not(all(target_os = "macos", violet_mac_host)))]
pub struct Screen {
    file: File,
    pix: *mut u32,
    pacer: crate::frame::VsyncPacer,
    vsync_supported: Option<bool>,
}

// The mapping lasts as long as the process; the compositor thread owns the
// Screen it presents with.
#[cfg(not(all(target_os = "macos", violet_mac_host)))]
unsafe impl Send for Screen {}

#[cfg(not(all(target_os = "macos", violet_mac_host)))]
impl Screen {
    pub fn open() -> std::io::Result<Screen> {
        let file = OpenOptions::new().read(true).write(true).open("/dev/violet/screen")?;
        let mut info = [0u32; 6];
        // SCREEN_IOC_INFO: width, height, stride, format, buffers, buffer bytes.
        if unsafe { libc::ioctl(file.as_raw_fd(), 0x5601, info.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let map = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                info[5] as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if map == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        crate::frame::start_mark("screen");
        Ok(Screen { file, pix: map as *mut u32, pacer: crate::frame::VsyncPacer::new(), vsync_supported: None })
    }

    /// A canvas that draws straight into the screen surface, so `show` has
    /// nothing to copy: only the rectangle is presented. Prefer it to
    /// `Canvas::new(W, H)` for the frame an app shows.
    pub fn canvas(&mut self) -> Canvas {
        unsafe { Canvas::from_raw(self.pix, W, H) }
    }

    /// Present a rectangle of the canvas: copied to the screen surface first
    /// unless the canvas is the surface itself (`Screen::canvas`).
    pub fn show(&mut self, c: &Canvas, r: Rect) {
        let r = r.intersect(Rect::new(0, 0, W as i32, H as i32));
        if r.is_empty() {
            return;
        }
        if c.pixels_ptr() != self.pix as *const u32 {
            for y in r.y0..r.y1 {
                let row = y as usize * W;
                let src = &c.px[row + r.x0 as usize..row + r.x1 as usize];
                unsafe {
                    std::ptr::copy_nonoverlapping(src.as_ptr(), self.pix.add(row + r.x0 as usize), src.len());
                }
            }
        }
        let before = self.vsync_info();
        let show_start_us = if before.is_some() { monotonic_us() } else { 0 };
        // PresentRect: x, y, width, height, buffer, flags.
        let words = [r.x0 as u32, r.y0 as u32, r.width() as u32, r.height() as u32, 0, 0];
        let mut bytes = [0u8; 24];
        for (i, w) in words.iter().enumerate() {
            bytes[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
        let _ = self.file.write_all(&bytes);
        if before.is_some() {
            let end_us = monotonic_us();
            let large = i64::from(r.width()) * i64::from(r.height()) >= (W * H / 2) as i64;
            if let Some(after) = self.vsync_info() {
                self.pacer.after_show(before, after, show_start_us, end_us, large);
            }
        }
        crate::frame::presented();
        crate::frame::start_mark("first frame");
    }

    /// Non-blocking query of the current panel frame sequence, period in µs, and latest
    /// VSync start timestamp on `CLOCK_MONOTONIC` (`SCREEN_IOC_VSYNC_INFO`, `0x5605`).
    pub fn vsync_info(&mut self) -> Option<VsyncInfo> {
        if self.vsync_supported == Some(false) {
            return None;
        }
        let mut info = [0u32; 4];
        if unsafe { libc::ioctl(self.file.as_raw_fd(), 0x5605, info.as_mut_ptr()) } != 0 {
            if self.vsync_supported.is_none() {
                self.vsync_supported = Some(false);
            }
            return None;
        }
        self.vsync_supported = Some(true);
        let timestamp_us = u64::from(info[2]) | (u64::from(info[3]) << 32);
        if info[1] == 0 || timestamp_us == 0 {
            return None;
        }
        Some(VsyncInfo { seq: info[0], period_us: info[1], timestamp_us })
    }

    /// Mark the start of frame rendering so `VsyncPacer` measures total `draw + present` work.
    pub fn begin_frame(&mut self) {
        if self.vsync_supported != Some(false) {
            self.pacer.begin_draw(monotonic_us());
        }
    }

    /// Consume the currently due VSync slot when a paced frame skips `show()` (e.g. sub-pixel scroll).
    pub fn skip_frame(&mut self) {
        if self.vsync_supported != Some(false) {
            self.pacer.skip_frame(monotonic_us());
        }
    }

    /// Delay until the next hardware VSync minus the adaptive `draw + present` lead, or `None`
    /// when `SCREEN_IOC_VSYNC_INFO` is unavailable.
    pub fn vsync_due(&mut self) -> Option<std::time::Duration> {
        let info = self.vsync_info()?;
        Some(self.pacer.due(info, monotonic_us()))
    }

    /// Wait until the panel starts its next frame (SCREEN_IOC_WAIT_VSYNC);
    /// returns the frame's sequence number and period in microseconds.
    pub fn wait_vsync(&mut self) -> Option<(u32, u32)> {
        let mut info = [0u32; 4];
        if unsafe { libc::ioctl(self.file.as_raw_fd(), 0x5604, info.as_mut_ptr()) } != 0 {
            return None;
        }
        Some((info[0], info[1]))
    }

    pub fn show_all(&mut self, c: &Canvas) {
        self.show(c, Rect::new(0, 0, W as i32, H as i32));
    }
}

/// Event kinds from /dev/violet/events.
pub const TOUCH_DOWN: u16 = 1;
pub const TOUCH_MOVE: u16 = 2;
pub const TOUCH_UP: u16 = 3;
pub const KEY_DOWN: u16 = 4;
pub const KEY_UP: u16 = 5;
/// KEY_DOWN's code when the power key is held (sent to Home, for its power sheet).
pub const KEY_POWER: u16 = 4;
/// KEY_DOWN/KEY_UP code for the side capacitive fingerprint sensor button.
pub const KEY_FINGER: u16 = 5;
pub const JACK: u16 = 6;
pub const LIFECYCLE: u16 = 7;
/// A Bluetooth keyboard typed a character: `value` is it (runtime/open/bluetooth.rs).
pub const TEXT: u16 = 8;
/// A Bluetooth mouse moved: x and y, `code` the wheel, `value` the buttons.
pub const POINTER: u16 = 9;
/// Multi-touch contact slot events (`code` = tracking slot id, `x`/`y` = screen pixels,
/// `value` = active contact count in low byte).
pub const MT_DOWN: u16 = 10;
pub const MT_MOVE: u16 = 11;
pub const MT_UP: u16 = 12;
/// An advertised app operation is ready to take on the app event loop.
pub const APP_API: u16 = 13;
/// KEY_DOWN codes of a Bluetooth keyboard: KEY_HID | its HID usage.
pub const KEY_HID: u16 = 0x100;
pub const KEY_ENTER: u16 = KEY_HID | 0x28;
pub const KEY_BACKSPACE: u16 = KEY_HID | 0x2a;
/// Lifecycle values.
pub const FOCUS_GAINED: i32 = 1;
pub const FOCUS_LOST: i32 = 2;
pub const QUIT: i32 = 3;
/// Memory is low: free caches and buffers (sent once to apps behind the front one).
pub const LOW_MEMORY: i32 = 4;
/// Refresh the installed app list after a successful installation or removal.
pub const APPS_CHANGED: i32 = 5;

#[derive(Clone, Copy, Debug)]
pub struct Event {
    /// When the touch was sampled (the runtime's monotonic clock, microseconds): for a finger's
    /// speed, which needs the times the samples were taken, not the times they were handled.
    /// 0 for events made in the application.
    pub t_us: u64,
    pub kind: u16,
    pub code: u16,
    pub x: i32,
    pub y: i32,
    pub value: i32,
}

impl Event {
    pub fn focus_gained(&self) -> bool {
        self.kind == LIFECYCLE && self.value == FOCUS_GAINED
    }
    pub fn low_memory(&self) -> bool {
        self.kind == LIFECYCLE && self.value == LOW_MEMORY
    }
}

/// Events from /dev/violet/events, read on their own thread.
pub type Events = mpsc::Receiver<Event>;

#[cfg(not(all(target_os = "macos", violet_mac_host)))]
pub fn events() -> std::io::Result<Events> {
    let mut f = File::open("/dev/violet/events")?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut raw = [0u8; 24];
        while f.read_exact(&mut raw).is_ok() {
            let word = |at: usize| i32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
            let e = Event {
                t_us: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
                kind: u16::from_le_bytes([raw[8], raw[9]]),
                code: u16::from_le_bytes([raw[10], raw[11]]),
                x: word(12),
                y: word(16),
                value: word(20),
            };
            if tx.send(e).is_err() {
                return;
            }
        }
    });
    Ok(rx)
}

/// The answer to "update hand", and to what starts an install, when the last touch came from a
/// computer on the cable (runtime/open/sysui.rs `needs_a_hand`).
pub const TOUCH_THE_PHONE: &str = "error touch the phone";
/// How long that lasts yet. (A phone that does not say: the whole minute.)
pub fn hand_wait() -> std::time::Duration {
    std::time::Duration::from_secs(fields(&sys("usb")).get("wait").and_then(|s| s.parse().ok()).unwrap_or(60))
}
/// What an app says then: a title and the line under it, or both in one.
pub const A_HAND_LINES: (&str, &str) = ("A computer tapped this", "Wait a minute, then tap again");
pub const A_HAND: &str = "A computer tapped this. Wait a minute, then tap again";

/// Send one command to /dev/violet/sys and return the answer line.
#[cfg(not(all(target_os = "macos", violet_mac_host)))]
pub fn sys(line: &str) -> String {
    let Ok(mut f) = OpenOptions::new().read(true).write(true).open("/dev/violet/sys") else {
        return String::new();
    };
    let _ = f.write_all(format!("{line}\n").as_bytes());
    let mut buf = [0u8; 4096];
    let n = f.read(&mut buf).unwrap_or(0);
    String::from_utf8_lossy(&buf[..n]).trim().to_string()
}

/// Parse a "key=value key=value" answer.
pub fn fields(answer: &str) -> std::collections::HashMap<String, String> {
    answer
        .split_whitespace()
        .filter_map(|w| w.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Back to the Home screen.
pub fn home() {
    sys("home");
}

/// Opt this process into multi-touch slot events (`MT_DOWN`, `MT_MOVE`, `MT_UP`)
/// alongside primary `TOUCH_DOWN`, `TOUCH_MOVE`, and `TOUCH_UP`.
pub fn enable_multitouch() -> bool {
    sys("multitouch 1") == "ok"
}

/// Two-finger pinch and pan recognizer fed by `MT_DOWN`, `MT_MOVE`, and `MT_UP`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PinchEvent {
    /// Two tracked contacts are now down (`cx`, `cy`: centroid; `span`: distance between contacts).
    Start { cx: f32, cy: f32, span: f32 },
    /// Centroid moved by `(dx, dy)` and span changed by multiplicative `scale` around `(cx, cy)`.
    Move { cx: f32, cy: f32, dx: f32, dy: f32, scale: f32, span: f32 },
    /// Pinch ended because one of the two tracked contacts lifted; `remaining` is the surviving contact `(slot_id, x, y)` if one remains down.
    End { cx: f32, cy: f32, remaining: Option<(u16, f32, f32)> },
}

/// Stateful 2-finger pinch recognizer (ignores a 3rd contact while a pair is active).
#[derive(Clone, Copy, Debug)]
pub struct Pinch {
    slots: [Option<(u16, f32, f32)>; 6],
    pair: Option<(u16, u16)>,
    min_span: f32,
    cx: f32,
    cy: f32,
    span: f32,
}

impl Default for Pinch {
    fn default() -> Self {
        Self::new()
    }
}

impl Pinch {
    /// Default recognizer using a 24 px minimum span in raw 720x1600 event coordinates.
    pub const fn new() -> Self {
        Self::with_min_span(24.0)
    }

    /// Recognizer with a caller-scaled minimum span threshold (`min_span > 0`).
    pub const fn with_min_span(min_span: f32) -> Self {
        Self {
            slots: [None; 6],
            pair: None,
            min_span,
            cx: 0.0,
            cy: 0.0,
            span: 0.0,
        }
    }

    pub fn reset(&mut self) {
        self.slots = [None; 6];
        self.pair = None;
        self.cx = 0.0;
        self.cy = 0.0;
        self.span = 0.0;
    }

    pub fn active(&self) -> bool {
        self.pair.is_some()
    }

    pub fn count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    pub fn slot(&self, id: u16) -> Option<(f32, f32)> {
        self.slots.iter().flatten().find(|s| s.0 == id).map(|s| (s.1, s.2))
    }

    /// Feed a raw `Event` in screen pixel coordinates.
    pub fn feed(&mut self, e: &Event) -> Option<PinchEvent> {
        self.touch(e.kind, e.code, e.x as f32, e.y as f32)
    }

    /// Process one `MT_DOWN`, `MT_MOVE`, or `MT_UP` event in caller coordinates.
    pub fn touch(&mut self, kind: u16, id: u16, x: f32, y: f32) -> Option<PinchEvent> {
        match kind {
            MT_DOWN => {
                self.upsert(id, x, y);
                if let Some((a, b)) = self.pair {
                    if id == a || id == b {
                        self.reanchor_pair();
                    }
                    None
                } else {
                    self.try_start()
                }
            }
            MT_MOVE => {
                self.upsert(id, x, y);
                if let Some((a, b)) = self.pair {
                    if id != a && id != b {
                        return None;
                    }
                    let ((ax, ay), (bx, by)) = (self.slot(a)?, self.slot(b)?);
                    let (cx, cy) = ((ax + bx) * 0.5, (ay + by) * 0.5);
                    let nspan = (bx - ax).hypot(by - ay);
                    let (dx, dy) = (cx - self.cx, cy - self.cy);
                    let scale = if self.span >= self.min_span && nspan >= self.min_span {
                        let s = (nspan / self.span).clamp(0.5, 2.0);
                        self.span = nspan;
                        s
                    } else {
                        if nspan >= self.min_span {
                            self.span = nspan;
                        }
                        1.0
                    };
                    self.cx = cx;
                    self.cy = cy;
                    Some(PinchEvent::Move { cx, cy, dx, dy, scale, span: nspan })
                } else if self.count() >= 2 {
                    self.try_start()
                } else {
                    None
                }
            }
            MT_UP => {
                self.remove(id);
                let (a, b) = self.pair?;
                if id != a && id != b {
                    return None;
                }
                self.pair = None;
                let other = if id == a { b } else { a };
                let remaining = self.slot(other).map(|(rx, ry)| (other, rx, ry));
                Some(PinchEvent::End { cx: self.cx, cy: self.cy, remaining })
            }
            _ => None,
        }
    }

    fn upsert(&mut self, id: u16, x: f32, y: f32) {
        for slot in self.slots.iter_mut() {
            if matches!(slot, Some((sid, _, _)) if *sid == id) {
                *slot = Some((id, x, y));
                return;
            }
        }
        if let Some(empty) = self.slots.iter_mut().find(|s| s.is_none()) {
            *empty = Some((id, x, y));
        }
    }

    fn remove(&mut self, id: u16) {
        for slot in self.slots.iter_mut() {
            if matches!(slot, Some((sid, _, _)) if *sid == id) {
                *slot = None;
            }
        }
    }

    fn reanchor_pair(&mut self) {
        if let Some((a, b)) = self.pair {
            if let (Some((ax, ay)), Some((bx, by))) = (self.slot(a), self.slot(b)) {
                self.cx = (ax + bx) * 0.5;
                self.cy = (ay + by) * 0.5;
                self.span = (bx - ax).hypot(by - ay);
            }
        }
    }

    fn try_start(&mut self) -> Option<PinchEvent> {
        let mut iter = self.slots.iter().flatten().copied();
        let (a, ax, ay) = iter.next()?;
        let (b, bx, by) = iter.next()?;
        self.pair = Some((a, b));
        self.cx = (ax + bx) * 0.5;
        self.cy = (ay + by) * 0.5;
        self.span = (bx - ax).hypot(by - ay);
        Some(PinchEvent::Start { cx: self.cx, cy: self.cy, span: self.span })
    }
}

/// A line in the system log (the USB diagnostics log on the handset).
pub fn log(line: &str) {
    sys(&format!("log {line}"));
}

/// Python apps need /bin/python3, which the handset gets as an installed package.
/// One built for the other architecture (a 32-bit package kept across the move to
/// the 64-bit system) cannot run, so it does not count: the Mac installs this one's.
pub fn has_python() -> bool {
    let mut head = [0u8; 5];
    let read = File::open("/bin/python3").and_then(|mut f| f.read_exact(&mut head));
    read.is_ok() && python_runs_here(&head)
}

/// An ELF header (its first five bytes) for this architecture's word size.
fn python_runs_here(head: &[u8; 5]) -> bool {
    let class = if cfg!(target_pointer_width = "64") { 2 } else { 1 };
    &head[..4] == b"\x7fELF" && head[4] == class
}

#[cfg(test)]
mod interpreter_tests {
    /// A Python of the other word size (the 32-bit package left on a 64-bit phone) is not Python here.
    #[test]
    fn python_of_the_other_architecture_does_not_count() {
        let (here, other) = if cfg!(target_pointer_width = "64") { (2, 1) } else { (1, 2) };
        assert!(super::python_runs_here(&[0x7f, b'E', b'L', b'F', here]));
        assert!(!super::python_runs_here(&[0x7f, b'E', b'L', b'F', other]));
        assert!(!super::python_runs_here(b"#!/bi"));
    }
}

#[cfg(test)]
mod pinch_tests {
    use super::*;

    fn evt(kind: u16, code: u16, x: i32, y: i32) -> Event {
        Event { t_us: 0, kind, code, x, y, value: 0 }
    }

    #[test]
    fn single_finger_never_activates_pinch() {
        let mut p = Pinch::new();
        assert_eq!(p.touch(MT_DOWN, 0, 100.0, 200.0), None);
        assert!(!p.active());
        assert_eq!(p.touch(MT_MOVE, 0, 150.0, 250.0), None);
        assert_eq!(p.touch(MT_UP, 0, 150.0, 250.0), None);
        assert_eq!(p.count(), 0);
    }

    #[test]
    fn two_finger_zoom_pan_ignores_third_and_returns_remaining() {
        let mut p = Pinch::new();
        assert_eq!(p.feed(&evt(MT_DOWN, 0, 100, 200)), None);
        assert_eq!(
            p.feed(&evt(MT_DOWN, 1, 200, 200)),
            Some(PinchEvent::Start { cx: 150.0, cy: 200.0, span: 100.0 })
        );
        assert!(p.active());
        // Third finger touches: stays locked to slots (0, 1).
        assert_eq!(p.feed(&evt(MT_DOWN, 2, 300, 400)), None);
        assert_eq!(p.feed(&evt(MT_MOVE, 2, 310, 410)), None);
        // Spread slot 1 from 200 -> 250 (+25 centroid dx, span 100 -> 150 = 1.5x).
        assert_eq!(
            p.feed(&evt(MT_MOVE, 1, 250, 200)),
            Some(PinchEvent::Move { cx: 175.0, cy: 200.0, dx: 25.0, dy: 0.0, scale: 1.5, span: 150.0 })
        );
        // Primary slot 0 lifts first: remaining must report surviving slot 1.
        assert_eq!(
            p.feed(&evt(MT_UP, 0, 100, 200)),
            Some(PinchEvent::End { cx: 175.0, cy: 200.0, remaining: Some((1, 250.0, 200.0)) })
        );
        assert!(!p.active());
        assert_eq!(p.feed(&evt(MT_UP, 1, 250, 200)), None);
        p.reset();
        assert_eq!(p.count(), 0);
    }

    #[test]
    fn tiny_span_does_not_spike_scale_across_threshold() {
        let mut p = Pinch::with_min_span(24.0);
        assert_eq!(p.touch(MT_DOWN, 0, 100.0, 100.0), None);
        assert!(matches!(p.touch(MT_DOWN, 1, 110.0, 100.0), Some(PinchEvent::Start { .. })));
        // 10 -> 20 (< 24): scale stays 1.0.
        assert_eq!(
            p.touch(MT_MOVE, 1, 120.0, 100.0),
            Some(PinchEvent::Move { cx: 110.0, cy: 100.0, dx: 5.0, dy: 0.0, scale: 1.0, span: 20.0 })
        );
        // Crosses threshold 20 -> 30: adopts baseline cleanly with scale 1.0 (no 30/10=3x jump!).
        assert_eq!(
            p.touch(MT_MOVE, 1, 130.0, 100.0),
            Some(PinchEvent::Move { cx: 115.0, cy: 100.0, dx: 5.0, dy: 0.0, scale: 1.0, span: 30.0 })
        );
        // Now 30 -> 45: clean 1.5x zoom.
        assert_eq!(
            p.touch(MT_MOVE, 1, 145.0, 100.0),
            Some(PinchEvent::Move { cx: 122.5, cy: 100.0, dx: 7.5, dy: 0.0, scale: 1.5, span: 45.0 })
        );
    }
}

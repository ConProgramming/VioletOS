//! The desk calculator of Faceplate (os/apps/calculator.js): a display in the largest type
//! the result allows, the sum above it, and a tight deck of keys: digits grey-white,
//! functions recessed, operations black, equals the one orange key.
use std::sync::mpsc::RecvTimeoutError;

use violet::{
    device,
    faceplate::{
        self as fp,
        parts::{self, Tone},
        spring::Motion,
        tokens::{device::HANDSET, layout, press, space, spring},
        Style, Typography,
    },
    Canvas, Rect, Screen,
};

const KEYS: [&str; 19] = [
    "AC", "±", "%", "÷", "7", "8", "9", "×", "4", "5", "6", "−", "1", "2", "3", "+", "0", ".", "=",
];
/// The equals key, the one accent key.
const EQUALS: usize = 18;
/// The deck is one control group: its keys stand a tight seam apart.
const GAP: f32 = layout::SEAM_TIGHT;
const COLS: f32 = layout::COLS_COMPACT;
const ROWS: f32 = 5.0;
/// The module of this deck: the width between the margins in four columns.
const CELL: f32 = (HANDSET.width - 2.0 * layout::MARGIN - (COLS - 1.0) * GAP) / COLS;
const TOP: f32 = HANDSET.height - HANDSET.safe_bottom - ROWS * CELL - (ROWS - 1.0) * GAP;

/// (8 Dec) In Studio the keys are the studio's round keys (os/looks.css: `--fp-shape-key: 999px`),
/// each a whole cell, the cells the page's gap apart (owner-calculator: 81 across, 4 apart,
/// the deck 12 in and 12 over the foot).
fn studio() -> bool {
    fp::studio::on()
}

/// The gap between keys and the side of a cell: the tight seam, or Studio's gap.
fn grid() -> (f32, f32) {
    if studio() {
        let gap = fp::studio::gap();
        (gap, (HANDSET.width - 2.0 * layout::MARGIN - (COLS - 1.0) * gap) / COLS)
    } else {
        (GAP, CELL)
    }
}

/// The top of the deck.
fn top() -> f32 {
    if studio() {
        let (gap, cell) = grid();
        HANDSET.height - HANDSET.safe_bottom - ROWS * cell - (ROWS - 1.0) * gap
    } else {
        TOP
    }
}

/// The display zone rests on the deck: a seam over it, then the zone's own foot.
fn foot() -> f32 {
    top() - layout::SEAM - layout::STACK_LG
}
const RIGHT: f32 = HANDSET.width - layout::INSET;
const ROOM: f32 = HANDSET.width - 2.0 * layout::INSET;
/// A sideways swipe across the display this long removes the last digit.
const SWIPE: f32 = space::S24;

/// The cell of key `i` in the deck: x, y, width, height. The zero spans two columns.
fn cell(i: usize) -> (f32, f32, f32, f32) {
    let row = i / 4;
    let col = if i > 16 { i % 4 + 1 } else { i % 4 };
    let ((gap, side), top) = (grid(), top());
    (
        layout::MARGIN + col as f32 * (side + gap),
        top + row as f32 * (side + gap),
        if i == 16 { side * 2.0 + gap } else { side },
        side,
    )
}

/// A key of the deck: a module (81) square (calculator.json: 12.75, 368.25, 81 by 81 in
/// cells of 82.5, `shape="square"`), the zero as wide as its two cells and as high as the
/// others. Each edge stands on the device pixel the reference's own picture has it on: a key
/// that begins on half a pixel begins on the even one (12.75 at 26, 97.25 at 194).
const KEY: f32 = (HANDSET.width - 2.0 * layout::MARGIN - (COLS - 1.0) * layout::SEAM) / COLS;

/// The key `i` itself in its cell: x, y, width, height, centred.
fn key(i: usize) -> (f32, f32, f32, f32) {
    let (x, y, w, h) = cell(i);
    if studio() {
        return (x, y, w, h);
    }
    let (kx, kw) = if i == 16 { (x, w) } else { (x + (w - KEY) / 2.0, KEY) };
    let even = |v: f32| (v * fp::SCALE).round_ties_even() / fp::SCALE;
    (even(kx), even(y + (h - KEY) / 2.0), kw, KEY)
}

fn cell_rect(i: usize) -> Rect {
    let (x, y, w, h) = cell(i);
    fp::bounds(x, y, w, h)
}

fn display_rect() -> Rect {
    fp::bounds(0.0, 0.0, HANDSET.width, top() - layout::SEAM)
}

fn group(raw: &str) -> String {
    if raw.contains('e') || raw == "Error" {
        return raw.to_owned();
    }
    let unsigned = raw.trim_start_matches('-');
    let (whole, decimal) = unsigned
        .split_once('.')
        .map_or((unsigned, None), |(w, d)| (w, Some(d)));
    let mut s = String::new();
    if raw.starts_with('-') {
        s.push('−')
    }
    for (i, ch) in whole.chars().enumerate() {
        if i > 0 && (whole.len() - i) % 3 == 0 {
            s.push(',')
        }
        s.push(ch);
    }
    if let Some(d) = decimal {
        s.push('.');
        s.push_str(d);
    }
    s
}
fn number(n: f64) -> String {
    if !n.is_finite() {
        return "Error".into();
    }
    if n == 0.0 {
        return "0".into();
    }
    let scale = 10.0f64.powf(9.0 - n.abs().log10().floor());
    let rounded = if scale.is_finite() && scale > 0.0 {
        (n * scale).round() / scale
    } else {
        n
    };
    if rounded.abs() >= 1e21 || rounded.abs() < 1e-6 {
        format!("{rounded:e}")
    } else {
        rounded.to_string()
    }
}
fn compute(a: f64, op: &str, b: f64) -> f64 {
    match op {
        "+" => a + b,
        "−" => a - b,
        "×" => a * b,
        "÷" => a / b,
        _ => b,
    }
}

struct Calc {
    current: String,
    accumulator: f64,
    op: Option<&'static str>,
    last: Option<(&'static str, f64)>,
    tape: String,
    fresh: bool,
}
impl Calc {
    fn new() -> Self {
        Self {
            current: "0".into(),
            accumulator: 0.0,
            op: None,
            last: None,
            tape: String::new(),
            fresh: true,
        }
    }
    fn press(&mut self, k: &'static str) {
        let digit = k.len() == 1 && k.as_bytes()[0].is_ascii_digit();
        if self.current == "Error" && !(digit || k == "AC") {
            return;
        }
        if k != "=" {
            self.tape.clear()
        }
        let value = self.current.parse::<f64>().unwrap_or(0.0);
        match k {
            _ if digit => {
                if self.fresh || self.current == "0" {
                    self.current = k.into()
                } else if self.current.bytes().filter(u8::is_ascii_digit).count() < 9 {
                    self.current.push_str(k)
                }
                self.fresh = false;
            }
            "." => {
                if self.fresh {
                    self.current = "0.".into()
                } else if !self.current.contains('.') {
                    self.current.push('.')
                }
                self.fresh = false;
            }
            "AC" => {
                if self.clears_entry() {
                    self.current = "0".into();
                    self.fresh = true;
                } else {
                    *self = Self::new()
                }
            }
            "±" => {
                if self.current.starts_with('-') {
                    self.current.remove(0);
                } else if self.current != "0" {
                    self.current.insert(0, '-')
                }
            }
            "%" => {
                self.current = number(value / 100.0);
                self.fresh = true;
            }
            "=" => {
                let run = if let Some(op) = self.op.take() {
                    self.last = Some((op, value));
                    Some((self.accumulator, op, value))
                } else {
                    self.last.map(|(op, b)| (value, op, b))
                };
                if let Some((a, op, b)) = run {
                    self.tape = format!("{} {op} {} =", group(&number(a)), group(&number(b)));
                    self.current = number(compute(a, op, b));
                }
                self.fresh = true;
                // equals is felt as the sum is worked out, or refused (calculator.js)
                fp::feel::haptic(if self.current == "Error" { "error" } else { "commit" });
            }
            "+" | "−" | "×" | "÷" => {
                self.accumulator = if let Some(op) = self.op.filter(|_| !self.fresh) {
                    let n = compute(self.accumulator, op, value);
                    self.current = number(n);
                    n
                } else {
                    value
                };
                self.op = Some(k);
                self.last = None;
                self.fresh = true;
            }
            _ => {}
        }
    }
    fn backspace(&mut self) {
        if !self.fresh && self.current != "Error" {
            fp::feel::haptic("tick");
            self.current.pop();
            if self.current.is_empty() || self.current == "-" {
                self.current = "0".into()
            }
        }
    }
    /// With a figure being entered the first key clears that figure only, and reads C.
    fn clears_entry(&self) -> bool {
        self.current != "0" && !self.fresh
    }
    /// The figure in the display, as it is shown.
    fn shown(&self) -> String {
        group(&self.current)
    }
    /// The sum that stays above its result, like the strip of a desk calculator.
    fn strip(&self) -> String {
        self.op.map_or_else(
            || self.tape.clone(),
            |op| format!("{} {op}", group(&number(self.accumulator))),
        )
    }
    /// The word on key `i` and its tone. The pending operation's key inverts: black to white.
    fn key(&self, i: usize) -> (&'static str, Tone) {
        let k = KEYS[i];
        match k {
            "AC" => (if self.clears_entry() { "C" } else { k }, Tone::Well),
            "±" | "%" => (k, Tone::Well),
            "=" => (k, Tone::Accent),
            "+" | "−" | "×" | "÷" => (k, if self.op == Some(k) && self.fresh { Tone::Key } else { Tone::Strong }),
            _ => (k, Tone::Key),
        }
    }
}

/// Where `Typography::label` sets the baseline of a line, under the top of its line box.
/// The shared type does not say, so it is measured: a capital stands on the baseline.
fn baseline(fonts: &Typography, style: Style) -> f32 {
    let top = style.size.ceil();
    let (w, h) = (fp::px(style.size) + 2, fp::px(top + style.line.max(style.size) + style.size));
    let mut scratch = Canvas::new(w as usize, h as usize);
    let paper = scratch.get(0, 0);
    fonts.label(&mut scratch, style, "H", 0.0, top, !paper);
    let foot = (0..h).rev().find(|&y| (0..w).any(|x| scratch.get(x, y) != paper)).map_or(0, |y| y + 1);
    foot as f32 / fp::SCALE - top
}

/// The sum above the result: `readout-md` (round 29; the owner: "the text of what you are
/// multiplying still too small"), its figures tabular, in the second ink.
fn sum_style() -> Style {
    fp::t().readout_md
}

/// The sum keeps its distance to the figure: when the figure is set smaller to fit, the sum
/// comes down by this share of the height the figure lost (os/apps/calculator.js,
/// `(1 − v) × out.offsetHeight × 0.74`, the figure's line box being its height).
const SUM_FOLLOWS: f32 = 0.74;

/// Where the sum's line begins with the figure at `scale`: at full size `stack-sm` over the
/// figure's line, and lower by what the figure lost, times `SUM_FOLLOWS`.
fn sum_top(scale: f32) -> f32 {
    let (display, sum) = (fp::t().display, sum_style());
    foot() - display.line - layout::STACK_SM - sum.line + (1.0 - scale) * display.line * SUM_FOLLOWS
}

/// A figure space is as wide as a tabular figure.
const FIGURE_SPACE: &str = "\u{2007}";

/// The figures of the display are tabular (`font-variant-numeric: tabular-nums`): every
/// digit takes the same room, so a figure does not shift as it is entered. The shared type
/// sets a line by its characters' own widths; here each digit is set in the middle of a
/// figure space instead. Returns where each character begins and the width of the whole.
fn tabular(fonts: &Typography, style: Style, value: &str) -> (Vec<(char, f32)>, f32) {
    let cell = fonts.width(style, FIGURE_SPACE);
    let mut pen = 0.0;
    let mut places = Vec::with_capacity(value.len());
    let mut one = [0u8; 4];
    for ch in value.chars() {
        let own = fonts.width(style, ch.encode_utf8(&mut one));
        if ch.is_ascii_digit() {
            places.push((ch, pen + (cell - own) / 2.0));
            pen += cell;
        } else {
            places.push((ch, pen));
            pen += own;
        }
    }
    (places, pen)
}

/// One size of type, scaled to the width it has: `scale = min(1, room / natural width)`.
fn fit(fonts: &Typography, value: &str) -> f32 {
    (ROOM / tabular(fonts, fp::t().display, value).1.max(1.0)).min(1.0)
}

/// The display type at a scale, and where its line box begins, so that the figure is the
/// full-size figure scaled about the bottom right corner of its line: (style, x, top).
fn figure(fonts: &Typography, value: &str, scale: f32) -> (Style, f32, f32) {
    let full = fp::t().display;
    let style = Style { size: full.size * scale, line: full.line * scale, ..full };
    // at full size the baseline stands on a whole pixel, half a pixel going down, as `label` sets it
    let foot = foot();
    let rest = (foot - full.line + baseline(fonts, full) + 0.5).floor();
    let base = foot - scale * (foot - rest);
    (style, RIGHT - tabular(fonts, style, value).1, base - baseline(fonts, style))
}

/// On its way to a new size the figure takes whole device pixels of type only, so the
/// glyphs kept for it stay few; at rest it has the size its width asks for.
fn stepped(scale: f32) -> f32 {
    let size = fp::t().display.size * fp::SCALE;
    (size * scale).round() / size
}

struct Face {
    calc: Calc,
    /// How large the figure stands now: it moves to its new size on the spring `snap`.
    scale: Motion,
    held: Option<usize>,
    /// The keys going down and coming back on the spring `press` (2 px an edge), not in one
    /// frame; a key is named by its place in the deck.
    presses: parts::Presses,
}

impl Face {
    fn new() -> Self {
        Self { calc: Calc::new(), scale: Motion::at(1.0), held: None, presses: Default::default() }
    }

    /// The calculator went behind another application (or came back): no key is held, and a
    /// key held as it went is at rest when it is seen again, not springing up then.
    fn let_go(&mut self) {
        self.held = None;
        self.presses.clear();
    }

    /// The figure has changed: aim for the size it now needs.
    fn refit(&mut self, fonts: &Typography) {
        let to = fit(fonts, &self.calc.shown());
        if to != self.scale.target {
            self.scale.aim(to);
        }
    }

    fn draw(&self, canvas: &mut Canvas, fonts: &Typography, area: Rect) {
        if self.held.is_none() {
            // no finger on a key: every key still down comes back from where it is, drawn in
            // this area or not (each moving key asks for its own cell next frame)
            self.presses.let_go();
        }
        canvas.set_clip(area);
        canvas.fill(area, fp::g().chassis);
        if area.touches(display_rect()) {
            let value = self.calc.shown();
            let scale = if self.scale.moving() { stepped(self.scale.value) } else { self.scale.value };
            let (style, x, top) = figure(fonts, &value, scale);
            let mut one = [0u8; 4];
            for (ch, at) in tabular(fonts, style, &value).0 {
                fonts.label(canvas, style, ch.encode_utf8(&mut one), x + at, top, fp::g().ink_1);
            }
            // the sum moves with the figure: the same scale, on the same spring
            let sum = sum_style();
            let (places, width) = tabular(fonts, sum, &self.calc.strip());
            for (ch, at) in places {
                fonts.label(canvas, sum, ch.encode_utf8(&mut one), RIGHT - width + at, sum_top(scale), fp::g().ink_2);
            }
        }
        for i in 0..KEYS.len() {
            if !cell_rect(i).touches(area) {
                continue;
            }
            let (word, tone) = self.calc.key(i);
            if studio() {
                let (x, y, w, h) = cell(i);
                let pressed = self.held == Some(i);
                // the key goes down on its spring as before: a disc smaller by its travel
                let t = self.presses.travel(i as u64, pressed);
                let (fill, ink) = studio_tones(tone, pressed);
                canvas.fill(cell_rect(i), fp::studio::GROUND);
                canvas.round_rect(fp::bounds(x + t, y + t, w - 2.0 * t, h - 2.0 * t), (h / 2.0 - t) * fp::SCALE, fill);
                let style = studio_sign(word, tone);
                fonts.label_mid(canvas, style, word, x, x + w, y + (h - style.line) / 2.0, ink);
                continue;
            }
            // The Calculator is never compact: its keys are the screen, a module each, and
            // their words stay in `title`. The shared key gives the plate, its tone and its
            // travel; it would set the word smaller when keys are compact, so the word is
            // printed here.
            let (x, y, w, h) = cell(i);
            let (kx, ky, kw, kh) = key(i);
            let pressed = self.held == Some(i);
            parts::key_moving(canvas, fonts, kx, ky, kw, kh, "", None, tone, pressed, self.presses.travel(i as u64, pressed));
            let style = fp::t().title;
            fonts.label_mid(canvas, style, word, x, x + w, y + (h - style.line) / 2.0, parts::key_tones(tone, pressed).1);
        }
        fp::home_indicator(canvas);
        canvas.reset_clip();
    }
}

/// (9 Dec, faceplate 436fc06, the owner: "make the calculator signs slightly larger") In Studio
/// Inter draws ÷ × − + = small beside its figures: the operators (the dark keys) at 24, ± and %
/// at 20 (`interactions.calculator.signs`, line-height 1), the figures and AC stay in `title` 17.
fn studio_sign(word: &str, tone: Tone) -> fp::Style {
    use fp::interactions::calculator::signs;
    let title = fp::t().title;
    let size = match (word, tone) {
        (_, Tone::Strong | Tone::Accent) => signs::OPERATORS,
        ("±" | "%", _) => signs::MODIFIERS,
        _ => return title,
    };
    fp::Style { size, line: size, ..title }
}

/// Studio's round keys (owner-calculator): the digits the grey tile, the functions a darker
/// grey, the operations near-black and equals black (the theme's accent); a key under a
/// finger the pressed tile, a dark one #262626.
fn studio_tones(tone: Tone, pressed: bool) -> (violet::Color, violet::Color) {
    use fp::studio::{KEY_PRESSED, ON_KEY, PRESSED, TILE};
    const WELL: violet::Color = 0xFFC8C8C8;
    const WELL_PRESSED: violet::Color = 0xFFB8B8B8;
    const STRONG: violet::Color = 0xFF1C1C1C;
    let ink = fp::g().ink_1;
    match (tone, pressed) {
        (Tone::Well, false) => (WELL, ink),
        (Tone::Well, true) => (WELL_PRESSED, ink),
        (Tone::Strong, false) => (STRONG, ON_KEY),
        (Tone::Accent, false) => (fp::studio::KEY, ON_KEY),
        (Tone::Strong | Tone::Accent, true) => (KEY_PRESSED, ON_KEY),
        (_, false) => (TILE, ink),
        (_, true) => (PRESSED, ink),
    }
}

/// Every key of the deck is square but the zero, which spans two columns (calculator.js:
/// `shape="square"` but for the zero's `label`): a square key is felt as it goes down.
fn square(i: usize) -> bool {
    i != 16
}

fn key_at(x: i32, y: i32) -> Option<usize> {
    (0..KEYS.len()).find(|&i| cell_rect(i).contains(x, y))
}

/// A press is given up once the finger is this far outside its key.
fn still_on(i: usize, x: i32, y: i32) -> bool {
    cell_rect(i).inset(-fp::px(press::CANCEL_DISTANCE)).contains(x, y)
}

fn main() {
    let mut screen = Screen::open().expect("display");
    let input = violet::events().expect("input");
    let mut canvas = screen.canvas();
    let fonts = Typography::load();
    let mut face = Face::new();
    let mut start: Option<(i32, i32, Option<usize>)> = None;
    let full = canvas.bounds();
    let nothing = Rect::new(0, 0, 0, 0);
    face.draw(&mut canvas, &fonts, full);
    screen.show_all(&canvas);
    let _ = violet::app_api::advertise(&["value", "clear"]);
    println!("calculator: ready");
    // which place of the grain the equals key was last drawn with (accentKey live)
    let mut grain = parts::grain_step();
    // while another application is in front its grain is not seen: the calculator sleeps
    let mut in_front = true;
    loop {
        // (a key on its way down or back asks for frames as the figure does)
        let wait = if face.scale.moving() || face.presses.moving() {
            Some(violet::frame::due())
        } else if in_front {
            // the live grain steps on the clock, eight times a second
            parts::grain_wait()
        } else {
            None
        };
        let e = if let Some(wait) = wait {
            match input.recv_timeout(wait) {
                Ok(e) => Some(e),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            }
        } else {
            let Ok(e) = input.recv() else { return };
            Some(e)
        };
        let mut area = nothing;
        if face.scale.moving() {
            face.scale.advance(violet::frame::time(), &spring::SNAP, 0.001);
            area = display_rect();
        }
        // each key on its way down or back is drawn where its spring has it
        if face.presses.moving() {
            face.presses.each_moving(|i| area = area.union(cell_rect(i as usize)));
        }
        // the grain of the equals key steps on while it is live
        if parts::grain_step() != grain {
            grain = parts::grain_step();
            area = area.union(cell_rect(EQUALS));
        }
        if let Some(e) = e {
            let before = face.held;
            let touched = if e.focus_gained() {
                in_front = true;
                face.let_go();
                start = None;
                // a setting of Appearance may have changed while another application was in front
                if fp::refresh() {
                    face.scale.set(fit(&fonts, &face.calc.shown()));
                }
                full
            } else if e.kind == device::LIFECYCLE && e.value == device::FOCUS_LOST {
                in_front = false;
                // (a key held as it went does not stay down, nor press itself on a later lift)
                face.let_go();
                start = None;
                nothing
            } else if e.kind == device::APP_API {
                let mut redraw = nothing;
                if let Ok(Some(request)) = violet::app_api::take() {
                    let response = if !request.payload.is_empty() || start.is_some() {
                        "busy_or_invalid".to_string()
                    } else {
                        match request.method.as_str() {
                            "value" => face.calc.shown(),
                            "clear" => {
                                face.calc.press("AC");
                                redraw = full;
                                face.calc.shown()
                            }
                            _ => "unsupported".into(),
                        }
                    };
                    let _ = request.respond(response.as_bytes());
                }
                redraw
            } else if e.kind == device::TOUCH_DOWN {
                let hit = key_at(e.x, e.y);
                face.held = hit;
                // the key is felt as it goes down, on the frame it is drawn down
                if let Some(i) = hit {
                    fp::feel::key_down(face.calc.key(i).1, square(i));
                }
                start = Some((e.x, e.y, hit));
                hit.map_or(nothing, cell_rect)
            } else if e.kind == device::TOUCH_MOVE {
                face.held = start.and_then(|(_, _, i)| i).filter(|&i| still_on(i, e.x, e.y));
                if before == face.held {
                    nothing
                } else {
                    before.or(face.held).map_or(nothing, cell_rect)
                }
            } else if e.kind == device::TOUCH_UP {
                let began = start.take();
                face.held = None;
                if let Some(i) = before {
                    face.calc.press(KEYS[i]);
                    full
                } else if began.is_some_and(|(x, y, i)| {
                    i.is_none() && y < fp::px(top()) && ((e.x - x).abs() as f32) > SWIPE * fp::SCALE && (e.x - x).abs() > (e.y - y).abs()
                }) {
                    face.calc.backspace();
                    full
                } else {
                    nothing
                }
            } else if let Some(key) = violet::keyboard::from_event(&e) {
                use violet::keyboard::Key;
                let k = match key {
                    Key::Char(ch) | Key::Typed(ch) => KEYS
                        .iter()
                        .copied()
                        .find(|k| k.chars().next() == Some(ch))
                        .or(match ch {
                            '-' => Some("−"),
                            '*' => Some("×"),
                            '/' => Some("÷"),
                            ',' => Some("."),
                            _ => None,
                        }),
                    Key::Go => Some("="),
                    // the reference's Backspace is the key that clears
                    Key::Back => Some("AC"),
                    _ => None,
                };
                match k {
                    Some(k) => {
                        face.calc.press(k);
                        full
                    }
                    None => nothing,
                }
            } else {
                nothing
            };
            if touched == full {
                face.refit(&fonts);
            }
            area = area.union(touched);
        }
        if !area.is_empty() {
            face.draw(&mut canvas, &fonts, area);
            screen.show(&canvas, area);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard};
    use violet::faceplate::look::{settings_from, wear};

    /// The look is one for the whole process: a test that wears one holds this meanwhile.
    static LOOK: Mutex<()> = Mutex::new(());
    fn dressed(pairs: &[(&str, &str)]) -> MutexGuard<'static, ()> {
        let guard = LOOK.lock().unwrap_or_else(|e| e.into_inner());
        wear(settings_from(pairs));
        guard
    }

    #[test]
    fn tape_and_repeated_equals() {
        let mut c = Calc::new();
        for k in ["1", "2", "6", "×", "7", ".", "5", "="] {
            c.press(k)
        }
        assert_eq!(c.current, "945");
        assert_eq!(c.tape, "126 × 7.5 =");
        c.press("=");
        assert_eq!(c.current, "7087.5");
    }
    #[test]
    fn equals_is_felt_as_a_commit_or_an_error_and_a_swipe_back_as_a_tick() {
        use violet::faceplate::feel;
        feel::record(true);
        let mut c = Calc::new();
        for k in ["1", "2", "+", "3"] {
            c.press(k)
        }
        assert_eq!(feel::take(), Vec::<&str>::new(), "digits and operations are felt as they go down, not here");
        c.backspace();
        assert_eq!(feel::take(), ["tick"]);
        c.press("4");
        c.press("=");
        assert_eq!(feel::take(), ["commit"]);
        for k in ["÷", "0", "="] {
            c.press(k)
        }
        assert_eq!(feel::take(), ["error"]);
        c.backspace();
        assert_eq!(feel::take(), Vec::<&str>::new(), "nothing to take back from an error");
        feel::record(false);
        // every key but the wide zero is square: all of them press as they go down but the zero
        assert!(square(0) && square(18) && !square(16));
    }

    #[test]
    fn zero_division_and_recovery() {
        let mut c = Calc::new();
        for k in ["1", "÷", "0", "="] {
            c.press(k)
        }
        assert_eq!(c.current, "Error");
        c.press("4");
        assert_eq!(c.current, "4");
    }

    #[test]
    fn the_pending_operation_inverts_and_the_first_key_reads_c_while_a_figure_is_entered() {
        let mut c = Calc::new();
        assert_eq!(c.key(0), ("AC", Tone::Well));
        c.press("7");
        assert_eq!(c.key(0), ("C", Tone::Well));
        c.press("×");
        // black to white while it waits for its second figure, and black again once that begins
        assert_eq!(c.key(7), ("×", Tone::Key));
        assert_eq!(c.key(3), ("÷", Tone::Strong));
        assert_eq!(c.strip(), "7 ×");
        c.press("2");
        assert_eq!(c.key(7), ("×", Tone::Strong));
        assert_eq!((c.key(18), c.key(4)), (("=", Tone::Accent), ("7", Tone::Key)));
    }

    #[test]
    fn the_deck_is_five_rows_of_one_module_a_tight_seam_apart() {
        let _look = dressed(&[]);
        let (x, y, w, h) = cell(0);
        assert_eq!((x, y, w, h), (12.0, 367.5, 82.5, 82.5));
        // the zero spans two columns, the point and the equals follow it
        assert_eq!(cell(16), (12.0, 705.5, 167.0, 82.5));
        assert_eq!(cell(18).0 + cell(18).2, HANDSET.width - layout::MARGIN);
        assert_eq!(cell(18).1 + cell(18).3, HANDSET.height - HANDSET.safe_bottom);
    }

    /// Studio (owner-calculator): round keys a whole cell each, 81 across and the page's gap
    /// (4) apart, the zero a capsule over two cells.
    #[test]
    fn in_studio_the_signs_are_larger_than_the_figures() {
        let _look = dressed(&[("form", "studio"), ("theme", "studio"), ("seam", "4")]);
        assert_eq!(studio_sign("÷", Tone::Strong).size, 24.0);
        assert_eq!(studio_sign("=", Tone::Accent).size, 24.0);
        assert_eq!(studio_sign("±", Tone::Well).size, 20.0);
        assert_eq!(studio_sign("%", Tone::Well).size, 20.0);
        assert_eq!(studio_sign("7", Tone::Key).size, fp::t().title.size);
        assert_eq!(studio_sign("AC", Tone::Well).size, fp::t().title.size);
    }

    #[test]
    fn in_studio_the_keys_are_discs_81_across_4_apart() {
        let _look = dressed(&[("form", "studio"), ("theme", "studio"), ("seam", "4")]);
        assert_eq!(cell(0), (12.0, 367.0, 81.0, 81.0));
        assert_eq!(cell(3), (267.0, 367.0, 81.0, 81.0));
        assert_eq!(cell(16), (12.0, 707.0, 166.0, 81.0));
        assert_eq!(key(18), cell(18));
        assert_eq!(foot(), 339.0);
        assert_eq!(studio_tones(Tone::Key, true).0, fp::studio::PRESSED);
        assert_eq!(studio_tones(Tone::Strong, true).0, fp::studio::KEY_PRESSED);
    }

    /// The keys are 81 squares centred in the 82.5 cells (calculator.json), on the device pixels
    /// the reference's picture has them: columns 26-188, 194-356, 364-526, 532-694 and rows
    /// 736-898, 906-1068, 1074-1236, 1244-1406, 1412-1574; the zero 24-358.
    #[test]
    fn a_key_is_a_module_square_centred_in_its_cell() {
        let _look = dressed(&[]);
        let device = |i: usize| {
            let (x, y, w, h) = key(i);
            fp::bounds(x, y, w, h)
        };
        let cols: Vec<(i32, i32)> = (4..8).map(|i| (device(i).x0, device(i).x1)).collect();
        assert_eq!(cols, [(26, 188), (194, 356), (364, 526), (532, 694)]);
        let rows: Vec<(i32, i32)> = [1, 5, 9, 13, 17].iter().map(|&i| (device(i).y0, device(i).y1)).collect();
        assert_eq!(rows, [(736, 898), (906, 1068), (1074, 1236), (1244, 1406), (1412, 1574)]);
        assert_eq!((device(16).x0, device(16).x1, device(16).y0, device(16).y1), (24, 358, 1412, 1574));
        // drawn so: the ground shows in the cell's rim, the key inside it
        let fonts = Typography::load();
        let mut canvas = Canvas::new(violet::W, violet::H);
        let all = canvas.bounds();
        Face::new().draw(&mut canvas, &fonts, all);
        let chassis = fp::g().chassis | 0xff00_0000;
        let key = fp::b().key | 0xff00_0000;
        let mid = (906 + 1068) / 2;
        assert_eq!((canvas.get(25, mid) | 0xff00_0000, canvas.get(26, mid) | 0xff00_0000), (chassis, key));
        assert_eq!((canvas.get(193, mid) | 0xff00_0000, canvas.get(194, mid) | 0xff00_0000), (chassis, key));
        assert_eq!((canvas.get(355, mid) | 0xff00_0000, canvas.get(356, mid) | 0xff00_0000), (key, chassis));
    }

    #[test]
    fn the_figure_is_scaled_to_its_width_about_the_bottom_right_corner_of_its_line() {
        let fonts = Typography::load();
        let _look = dressed(&[]);
        assert_eq!(fit(&fonts, "945"), 1.0);
        // nine digits and two commas are 552.5 wide in Inter (512 in Space Grotesk, which
        // handoff/screens/calculator-long.json measured) and stand in 312
        let long = "123,456,789";
        let scale = fit(&fonts, long);
        assert!((scale - 312.0 / 552.5).abs() < 0.004, "{scale}");
        let (style, x, top) = figure(&fonts, long, scale);
        assert!((x - layout::INSET).abs() < 0.01 && (x + tabular(&fonts, style, long).1 - RIGHT).abs() < 0.01);
        // at full size the line box rests on the foot of the display zone, on a whole pixel
        let (full, _, rest) = figure(&fonts, "945", 1.0);
        assert_eq!((full.size, rest), (fp::t().display.size, (foot() - fp::t().display.line).round()));
        // scaled, the baseline has come down towards that foot by the same share
        let drop = |s: Style, t: f32| foot() - (t + baseline(&fonts, s));
        assert!((drop(style, top) - scale * drop(full, rest)).abs() < 0.01);
        // on its way the type takes whole device pixels only
        assert_eq!(stepped(scale + 0.001) * fp::t().display.size * fp::SCALE, 109.0);
    }

    #[test]
    fn every_digit_takes_the_room_of_a_figure_space() {
        let fonts = Typography::load();
        let _look = dressed(&[]);
        let style = fp::t().display;
        let cell = fonts.width(style, FIGURE_SPACE);
        // “945” is three rooms wide. The room was Space Grotesk's figure space, 0.62 em
        // (handoff/screens/calculator.json: 159.84). Inter as shipped has no figure space, so
        // the room is its missing glyph's advance, 0.656 em less the tracking: 170.28
        assert!((tabular(&fonts, style, "945").1 - 170.28).abs() < 0.05);
        // and no digit is wider than its room
        assert!(('0'..='9').all(|d| fonts.width(style, d.encode_utf8(&mut [0; 4])) <= cell));
        assert_eq!(tabular(&fonts, style, "111").1, tabular(&fonts, style, "808").1);
        // a digit stands in the middle of its room; a comma keeps its own width
        let (places, width) = tabular(&fonts, style, "1,0");
        let comma = fonts.width(style, ",");
        assert_eq!(places[1].1, cell);
        assert!((width - (2.0 * cell + comma)).abs() < 1e-3);
        assert!((places[0].1 - (cell - fonts.width(style, "1")) / 2.0).abs() < 1e-3 && places[0].1 > 0.0);
    }

    /// Round 29: the sum is `readout-md` with tabular figures and keeps its distance to the figure.
    #[test]
    fn the_sum_is_a_readout_that_comes_down_with_a_smaller_figure() {
        let fonts = Typography::load();
        let _look = dressed(&[]);
        let sum = sum_style();
        // handoff/screens/calculator.json at 483196f: "126 × 7.5 =" 34 px on a line of 38, its
        // box (43 high) at 202.5, so its line at 205; 185 wide in Inter (172 in Space Grotesk),
        // ending at the inset
        assert_eq!((sum.size, sum.line, sum.mono), (34.0, 38.0, false));
        assert!((sum_top(1.0) - 205.0).abs() <= 0.5, "{}", sum_top(1.0));
        let width = tabular(&fonts, sum, "126 × 7.5 =").1;
        assert!((width - 185.0).abs() < 4.0, "{width}");
        // the figure set at 0.6 has lost 0.4 of its line (88): the sum comes down 0.74 of that
        assert!((sum_top(0.6) - (sum_top(1.0) + 0.4 * 88.0 * 0.74)).abs() < 1e-3);
        // and so it stays near the figure: the room between the sum and the figure's line grows
        // by only the rest (0.26) of what the figure lost
        let gap = |s: f32| (foot() - s * fp::t().display.line) - (sum_top(s) + sum.line);
        assert_eq!(gap(1.0), layout::STACK_SM);
        assert!((gap(0.6) - gap(1.0) - 0.4 * 88.0 * (1.0 - SUM_FOLLOWS)).abs() < 1e-3);
        // the sum's figures take the same room each
        assert_eq!(tabular(&fonts, sum, "111 +").1, tabular(&fonts, sum, "808 +").1);
    }

    #[test]
    fn the_sum_is_drawn_lower_when_the_figure_is_long() {
        let fonts = Typography::load();
        let _look = dressed(&[]);
        let ink = fp::g().ink_2 | 0xff00_0000;
        // the first row of the display that holds the sum's ink
        let first_row = |keys: &[&'static str]| {
            let mut face = Face::new();
            for k in keys {
                face.calc.press(k);
            }
            face.scale = Motion::at(fit(&fonts, &face.calc.shown()));
            let mut canvas = Canvas::new(violet::W, violet::H);
            let all = canvas.bounds();
            face.draw(&mut canvas, &fonts, all);
            (0..fp::px(foot())).find(|&y| (fp::px(layout::INSET)..fp::px(RIGHT)).any(|x| canvas.get(x, y) | 0xff00_0000 == ink))
        };
        let short = first_row(&["1", "2", "+"]).unwrap();
        let long = first_row(&["1", "2", "3", "4", "5", "6", "7", "8", "9", "+"]).unwrap();
        let lost = (1.0 - fit(&fonts, "123,456,789")) * fp::t().display.line * SUM_FOLLOWS;
        assert!(((long - short) as f32 / fp::SCALE - lost).abs() <= 1.0, "{short} {long} {lost}");
    }

    /// Round 17: the Calculator is never compact. Its keys stay a module each.
    #[test]
    fn compact_changes_nothing() {
        let fonts = Typography::load();
        let picture = |pairs: &[(&str, &str)]| {
            let _look = dressed(pairs);
            let mut canvas = Canvas::new(violet::W, violet::H);
            let mut face = Face::new();
            for k in ["1", "2", "6", "×", "7"] {
                face.calc.press(k);
            }
            let all = canvas.bounds();
            face.draw(&mut canvas, &fonts, all);
            canvas.px.to_vec()
        };
        assert!(picture(&[]) == picture(&[("density", "compact")]));
        // and a key is a module square in its cell, compact or not
        let _look = dressed(&[("density", "compact")]);
        let mut canvas = Canvas::new(violet::W, violet::H);
        let all = canvas.bounds();
        Face::new().draw(&mut canvas, &fonts, all);
        let (x, y, w, h) = key(4);
        let key = fp::b().key | 0xff00_0000;
        for (px, py) in [(x + 1.0, y + h / 2.0), (x + w - 1.0, y + h / 2.0), (x + w / 2.0, y + 1.0), (x + w / 2.0, y + h - 1.0)] {
            assert_eq!(canvas.get(fp::px(px), fp::px(py)) | 0xff00_0000, key);
        }
    }

    /// A key goes down on the spring `press` and comes back on it: at its edge (where a key
    /// 2 px down shows the chassis) it is still the key the frame it is touched, the chassis
    /// once its spring has taken it down, and the key again once it has come back.
    #[test]
    fn a_key_goes_down_and_comes_back_on_the_press_spring() {
        let fonts = Typography::load();
        let _look = dressed(&[]);
        let mut canvas = Canvas::new(violet::W, violet::H);
        let all = canvas.bounds();
        let mut face = Face::new();
        let (x, y, _, h) = cell(4);
        let edge = |canvas: &Canvas| canvas.get(fp::px(x + 1.0), fp::px(y + h / 2.0)) | 0xff00_0000;
        let chassis = fp::g().chassis | 0xff00_0000;
        face.held = Some(4);
        face.draw(&mut canvas, &fonts, all);
        assert_ne!(edge(&canvas), chassis, "not down in one frame");
        assert!(face.presses.moving());
        std::thread::sleep(std::time::Duration::from_millis(400));
        face.draw(&mut canvas, &fonts, all);
        assert_eq!(edge(&canvas), chassis, "down");
        // let go: it comes back over frames, and only that key is asked to be drawn again
        face.held = None;
        face.draw(&mut canvas, &fonts, all);
        assert!(face.presses.moving());
        let mut drawn = Vec::new();
        face.presses.each_moving(|i| drawn.push(i));
        assert_eq!(drawn, [4]);
        std::thread::sleep(std::time::Duration::from_millis(400));
        assert!(!face.presses.moving());
        face.draw(&mut canvas, &fonts, all);
        assert_ne!(edge(&canvas), chassis, "back up");
    }

    /// A key held as the calculator goes behind another application is at rest when the
    /// calculator is seen again: it does not stay down, spring up then, or press itself.
    #[test]
    fn a_key_held_as_the_calculator_goes_behind_is_at_rest_when_it_comes_back() {
        let fonts = Typography::load();
        let _look = dressed(&[]);
        let mut canvas = Canvas::new(violet::W, violet::H);
        let all = canvas.bounds();
        let mut face = Face::new();
        let (x, y, _, h) = cell(4);
        let edge = |canvas: &Canvas| canvas.get(fp::px(x + 1.0), fp::px(y + h / 2.0)) | 0xff00_0000;
        let chassis = fp::g().chassis | 0xff00_0000;
        face.held = Some(4);
        face.draw(&mut canvas, &fonts, all);
        std::thread::sleep(std::time::Duration::from_millis(400));
        face.draw(&mut canvas, &fonts, all);
        assert_eq!(edge(&canvas), chassis, "held all the way down");
        assert!(!face.presses.moving());
        face.let_go();
        assert_eq!(face.held, None);
        assert!(!face.presses.moving(), "no frames are asked for behind another application");
        face.draw(&mut canvas, &fonts, all);
        assert_ne!(edge(&canvas), chassis, "seen again: at rest");
        assert!(!face.presses.moving(), "not springing up");
    }

    /// A key let go is on its way back the moment it is let go, whether its cell is drawn
    /// then or not: the loop asks for the next frame at once.
    #[test]
    fn a_key_let_go_asks_for_frames_until_it_is_back() {
        let fonts = Typography::load();
        let _look = dressed(&[]);
        let mut canvas = Canvas::new(violet::W, violet::H);
        let mut face = Face::new();
        face.held = Some(4);
        face.draw(&mut canvas, &fonts, cell_rect(4));
        std::thread::sleep(std::time::Duration::from_millis(400));
        face.draw(&mut canvas, &fonts, cell_rect(4));
        assert!(!face.presses.moving(), "down and still");
        face.held = None;
        // only the figure is drawn this frame: the key comes back all the same
        face.draw(&mut canvas, &fonts, display_rect());
        assert!(face.presses.moving());
        let mut drawn = Vec::new();
        face.presses.each_moving(|i| drawn.push(i));
        assert_eq!(drawn, [4], "and its cell is asked to be drawn");
        std::thread::sleep(std::time::Duration::from_millis(400));
        assert!(!face.presses.moving());
    }

    #[test]
    fn a_finger_that_leaves_its_key_gives_the_press_up() {
        let r = cell_rect(4);
        assert_eq!(key_at(r.x0 + 4, r.y0 + 4), Some(4));
        assert!(still_on(4, r.x0 - fp::px(press::CANCEL_DISTANCE) + 1, r.y0));
        assert!(!still_on(4, r.x0 - fp::px(press::CANCEL_DISTANCE) - 1, r.y0));
    }
}

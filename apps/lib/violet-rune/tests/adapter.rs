use std::io;
use violet_rune::{
    Backend, CpuBackend, EventResult, FallbackBackend, Frame, H, Input, W, render_cpu,
    render_pixels, render_pixels_with, render_with,
    rune_core::color::Color,
    rune_runtime::{Cx, El, Env, col, el, text},
    runtime,
    semantics::{PublicElement, Publisher, snapshot},
    violet::{Event, device, faceplate::semantics as violet_semantics},
};
const BG: u32 = 0xf6f4f8;
const ACCENT: u32 = 0x5740c1;

#[derive(Default)]
struct State {
    count: u32,
}

fn view(state: &State, _: &mut Cx<State>) -> El {
    col()
        .w_full()
        .h_full()
        .padding(20.0)
        .gap(14.0)
        .fill(Color::srgb(BG))
        .child(
            el().key("button")
                .role("button")
                .focusable(true)
                .w_full()
                .h(100.0)
                .fill(Color::srgb(ACCENT))
                .on_press(|s: &mut State| s.count += 1),
        )
        .child(
            el().key("disabled")
                .role("button")
                .disabled(true)
                .w_full()
                .h(100.0)
                .on_press(|s: &mut State| s.count += 10),
        )
        .child(text(&state.count.to_string()).key("count").role("status"))
        .child(text("private-text-fixture").key("private"))
        .child(
            col()
                .secure()
                .child(text("synthetic withheld").key("secure-child")),
        )
        .child(text("first").test_id("collision").key("first"))
        .child(text("second").test_id("collision").key("second"))
}

fn tree(rt: &violet_rune::rune_runtime::Runtime<State>) -> violet_semantics::UiTreeSnapshot {
    snapshot(rt, "counter", |key| match key {
        "button" => Some(PublicElement::new("Count up")),
        "disabled" => Some(PublicElement::new("Unavailable")),
        "count" => Some(PublicElement {
            label: "Count".into(),
            value: Some(rt.state.count.to_string()),
        }),
        "secure-child" | "collision" => Some(PublicElement::new("should never appear")),
        _ => None,
    })
}

fn event(kind: u16, x: f32, y: f32, t_us: u64, value: i32) -> Event {
    Event {
        kind,
        code: 0,
        x: x as i32,
        y: y as i32,
        t_us,
        value,
    }
}

fn paint(rt: &mut violet_rune::rune_runtime::Runtime<State>, pixels: &mut [u32]) {
    render_pixels(rt, pixels, 0.02, Color::srgb(BG)).expect("real Rune rendering");
}

#[test]
fn native_touch_semantics_and_focus() {
    let mut rt = runtime(State::default(), view, Env::new(false, 1.0));
    let mut input = Input::new(&mut rt);
    let mut pixels = vec![0; (W * H) as usize];
    paint(&mut rt, &mut pixels);
    let first = tree(&rt);
    let el = first.elements.iter().find(|e| e.id == "button").unwrap();
    assert!(el.enabled && el.visible);
    let x = el.rect[0] + el.rect[2] / 2;
    let y = el.rect[1] + el.rect[3] / 2;
    assert_eq!(
        pixels[y as usize * W as usize + x as usize] & 0xffffff,
        ACCENT
    );
    assert!(
        first
            .elements
            .iter()
            .any(|e| e.id == "disabled" && !e.enabled)
    );
    assert!(
        !first
            .elements
            .iter()
            .any(|e| matches!(e.id.as_str(), "private" | "secure-child" | "collision"))
    );
    let json = violet_semantics::to_json(&first);
    assert!(!json.contains("private-text-fixture") && !json.contains("synthetic withheld"));

    let (x, y) = rt.find("button").unwrap();
    assert_eq!(
        input.handle(&mut rt, event(device::TOUCH_DOWN, x, y, 1_000_000, 0)),
        EventResult::Redraw
    );
    paint(&mut rt, &mut pixels);
    assert_eq!(rt.state.count, 0, "held touch must not activate");
    input.handle(&mut rt, event(device::TOUCH_UP, x, y, 1_040_000, 0));
    paint(&mut rt, &mut pixels);
    assert_eq!(rt.state.count, 1);
    assert_eq!(
        tree(&rt)
            .elements
            .iter()
            .find(|e| e.id == "count")
            .unwrap()
            .value
            .as_deref(),
        Some("1")
    );

    let (dx, dy) = rt.find("disabled").unwrap();
    input.handle(&mut rt, event(device::TOUCH_DOWN, dx, dy, 1_100_000, 0));
    input.handle(&mut rt, event(device::TOUCH_UP, dx, dy, 1_140_000, 0));
    paint(&mut rt, &mut pixels);
    assert_eq!(rt.state.count, 1);

    input.handle(&mut rt, event(device::TOUCH_DOWN, x, y, 1_200_000, 0));
    paint(&mut rt, &mut pixels);
    input.handle(&mut rt, event(device::TOUCH_MOVE, 2.0, 500.0, 1_240_000, 0));
    input.handle(&mut rt, event(device::TOUCH_UP, 2.0, 500.0, 1_280_000, 0));
    paint(&mut rt, &mut pixels);
    assert_eq!(rt.state.count, 1, "dragged-away release must not activate");

    input.handle(&mut rt, event(device::TOUCH_DOWN, x, y, 1_300_000, 0));
    paint(&mut rt, &mut pixels);
    input.handle(
        &mut rt,
        event(device::LIFECYCLE, 0.0, 0.0, 1_310_000, device::FOCUS_LOST),
    );
    assert!(!input.focused());
    assert_eq!(input.next_wake(&rt), None);
    assert_eq!(
        input.handle(&mut rt, event(device::TOUCH_UP, x, y, 1_320_000, 0)),
        EventResult::Ignored
    );
    input.handle(
        &mut rt,
        event(device::LIFECYCLE, 0.0, 0.0, 1_330_000, device::FOCUS_GAINED),
    );
    assert_eq!(
        input.handle(&mut rt, event(device::TOUCH_UP, x, y, 1_340_000, 0)),
        EventResult::Ignored
    );
    paint(&mut rt, &mut pixels);
    assert_eq!(rt.state.count, 1, "focus loss cancels the prior touch");
}

struct Fails(usize);
impl Backend for Fails {
    fn render(&mut self, _: &Frame<'_>, target: &mut [u8]) -> io::Result<()> {
        self.0 += 1;
        target.fill(0xff);
        Err(io::Error::other("synthetic unavailable accelerator"))
    }
}

#[test]
fn fallback_paints_identical_cpu_frame() {
    let mut rt = runtime(State::default(), view, Env::new(false, 1.0));
    let mut target = vec![0; (W * H * 4) as usize];
    let mut expected = target.clone();
    render_cpu(&mut rt, &mut expected, 0.0, Color::srgb(BG)).unwrap();
    let mut backend = FallbackBackend::new(Fails(0));
    render_with(&mut rt, &mut target, 0.0, Color::srgb(BG), &mut backend).unwrap();
    assert_eq!(target, expected);
    assert!(backend.using_cpu());
    render_with(&mut rt, &mut target, 0.0, Color::srgb(BG), &mut backend).unwrap();
    assert_eq!(target, expected);
    backend.retry_primary();
    assert!(!backend.using_cpu());
    // Invalid frame sizes or deltas never invoke any renderer or advance state.
    assert!(
        render_with(
            &mut rt,
            &mut target[..16],
            0.0,
            Color::srgb(BG),
            &mut CpuBackend
        )
        .is_err()
    );
    assert!(render_cpu(&mut rt, &mut target, f64::NAN, Color::srgb(BG)).is_err());
}

struct LimitedBackend<'a>(&'a std::cell::Cell<usize>);

impl Backend for LimitedBackend<'_> {
    fn render(&mut self, frame: &Frame<'_>, target: &mut [u8]) -> io::Result<()> {
        self.0.set(self.0.get() + 1);
        if self.0.get() == 1 {
            target.fill(0xff);
            return Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported scene"));
        }
        CpuBackend.render(frame, target)
    }
}

#[test]
fn embedded_backend_retries_after_unsupported_scene() {
    let mut rt = runtime(State::default(), view, Env::new(false, 1.0));
    let mut pixels = vec![0; (W * H) as usize];
    let mut expected = pixels.clone();
    render_pixels(&mut rt, &mut expected, 0.0, Color::srgb(BG)).unwrap();
    let calls = std::cell::Cell::new(0);
    let mut backend = FallbackBackend::new(LimitedBackend(&calls));
    render_pixels_with(&mut rt, &mut pixels, 0.0, Color::srgb(BG), &mut backend).unwrap();
    assert_eq!(pixels, expected);
    assert!(!backend.using_cpu());
    render_pixels_with(&mut rt, &mut pixels, 0.0, Color::srgb(BG), &mut backend).unwrap();
    assert_eq!(pixels, expected);
    assert!(!backend.using_cpu());
    // The first call can fail only because this particular scene is unsupported.
    // Ensure a later frame actually reaches the accelerator again.
    assert_eq!(calls.get(), 2);
}

#[test]
fn publisher_owner_dedupe_and_clear() {
    let owner = "rune-sdk-fixture";
    let mut publisher = Publisher::new(owner).unwrap();
    let wrong = violet_semantics::UiTreeSnapshot {
        app: "different".into(),
        ..Default::default()
    };
    assert!(publisher.publish(wrong).is_err());
    let tree = violet_semantics::UiTreeSnapshot {
        app: owner.into(),
        ..Default::default()
    };
    assert!(publisher.publish(tree.clone()).unwrap());
    assert!(!publisher.publish(tree).unwrap());
    publisher.invalidate();
    assert!(publisher.clear().unwrap());
    let path = violet_semantics::session_path_for(owner);
    std::fs::remove_file(path).unwrap();
}

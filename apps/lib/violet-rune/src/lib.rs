//! An optional retained UI for Violet apps, using the normal Violet SDK for
//! screen presentation, lifecycle, input and semantic automation.
mod input;
mod render;
pub mod semantics;

pub use input::{EventResult, Input};
pub use render::{
    Backend, CpuBackend, FallbackBackend, Frame, render_cpu, render_pixels, render_pixels_with,
    render_with,
};
pub use rune_core;
pub use rune_runtime;
pub use violet;

use rune_core::color::Color;
use rune_runtime::{Cx, El, Env, Runtime};
use rune_text::{FontConfig, FontSmoothing, TextSystem};
use std::{io, sync::mpsc::RecvTimeoutError, time::Instant};

pub const W: u32 = violet::W as u32;
pub const H: u32 = violet::H as u32;

/// Build an actual Rune runtime without desktop/system fonts. Violet's screen
/// coordinates are device pixels (the scale is fixed at one); app models and the existing Violet services
/// remain ordinary Rust code owned by the app.
pub fn runtime<S: 'static>(state: S, view: fn(&S, &mut Cx<S>) -> El, env: Env) -> Runtime<S> {
    rune_runtime_paint::register_paint_hooks();
    let mut text = TextSystem::with_config(FontConfig::new().system_fonts(false));
    text.set_font_smoothing(FontSmoothing::Windfoil);
    rune_cpu_boot::attach_text(&mut text.atlas);
    Runtime::with_text(
        state,
        view,
        (W as f32, H as f32),
        Env::new(env.system_dark, 1.0),
        text,
    )
}

/// Run a stand-alone retained app using Violet's existing screen and event
/// interfaces. Apps with background engines can instead embed the runtime,
/// input state, renderer and semantic publisher in their own event loop.
///
/// `public` is the application's explicit semantic disclosure policy. Its
/// labels and values should be authored public information, never raw user
/// text. Return `None` for any private node.
pub fn run<S: 'static>(
    app: &str,
    rt: Runtime<S>,
    clear: Color,
    public: impl Fn(&S, &str) -> Option<semantics::PublicElement>,
) -> io::Result<()> {
    run_with(app, rt, clear, public, CpuBackend)
}

/// Same lifecycle using an explicitly supplied frame backend. No networking
/// or graphics permissions are requested by the adapter.
pub fn run_with<S: 'static>(
    app: &str,
    mut rt: Runtime<S>,
    clear: Color,
    public: impl Fn(&S, &str) -> Option<semantics::PublicElement>,
    mut backend: impl Backend,
) -> io::Result<()> {
    let mut screen = violet::Screen::open()?;
    let events = violet::events()?;
    let mut input = Input::new(&mut rt);
    let mut publisher = semantics::Publisher::new(app)?;
    let mut last_frame = Instant::now();
    let mut redraw = true;
    let result = loop {
        if redraw && input.focused() {
            let now = Instant::now();
            let dt = now.saturating_duration_since(last_frame).as_secs_f64();
            last_frame = now;
            screen.begin_frame();
            let mut canvas = screen.canvas();
            if let Err(error) = render::render_canvas(&mut rt, &mut canvas, dt, clear, &mut backend)
            {
                break Err(error);
            }
            screen.show_all(&canvas);
            let tree = semantics::snapshot(&rt, app, |key| public(&rt.state, key));
            // Optional semantic metadata must not take the app down on older
            // runtimes. Only successful publications advance the cache.
            let _ = publisher.publish(tree);
        }
        let event = match input.next_wake(&rt) {
            Some(timeout) => match events.recv_timeout(timeout) {
                Ok(event) => Some(event),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => break Ok(()),
            },
            None => match events.recv() {
                Ok(event) => Some(event),
                Err(_) => break Ok(()),
            },
        };
        redraw = match event {
            None => true,
            Some(event) => {
                let was_focused = input.focused();
                let result = input.handle(&mut rt, event);
                if was_focused && !input.focused() {
                    let _ = publisher.clear();
                } else if !was_focused && input.focused() {
                    last_frame = Instant::now();
                    publisher.invalidate();
                }
                match result {
                    EventResult::Ignored => {
                        input.focused()
                            && ((rt.animating()
                                && last_frame.elapsed() >= std::time::Duration::from_millis(16))
                                || rt.next_wake().is_some_and(|d| d.is_zero()))
                    }
                    EventResult::Redraw => true,
                    EventResult::Quit => break Ok(()),
                }
            }
        };
    };
    let _ = publisher.clear();
    result
}

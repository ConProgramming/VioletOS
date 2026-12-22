//! A complete Violet app using the optional Rune renderer and Violet lifecycle.
use violet_rune::{
    run,
    rune_core::{color::Color, tok::TextStyle},
    rune_runtime::{Cx, El, Env, col, text},
    runtime,
};

#[derive(Default)]
struct Counter {
    count: u32,
}

fn view(state: &Counter, _: &mut Cx<Counter>) -> El {
    col()
        .w_full()
        .h_full()
        .padding(44.0)
        .gap(30.0)
        .fill(Color::srgb(0xf6f4f8))
        .child(
            text("Counter")
                .font(TextStyle::new(56.0, 600.0))
                .color(Color::srgb(0x1a1722)),
        )
        .child(
            text(&state.count.to_string())
                .font(TextStyle::new(74.0, 600.0))
                .color(Color::srgb(0x1a1722))
                .key("count")
                .role("status"),
        )
        .child(
            col()
                .key("increment")
                .role("button")
                .focusable(true)
                .w_full()
                .h(128.0)
                .radius(32.0)
                .center()
                .fill(Color::srgb(0x5740c1))
                .child(
                    text("Increment")
                        .font(TextStyle::new(38.0, 600.0))
                        .color(Color::srgb(0xffffff)),
                )
                .on_press(|s: &mut Counter| s.count = s.count.saturating_add(1)),
        )
}

fn main() -> std::io::Result<()> {
    let rt = runtime(Counter::default(), view, Env::new(false, 1.0));
    run(rt, Color::srgb(0xf6f4f8))
}

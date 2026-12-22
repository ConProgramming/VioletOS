//! Use Violet's typed hardware events and Rune's touch gesture engine.
use rune_core::{Key, KeyEvent, Mods};
use rune_runtime::{Runtime, TouchPhase};
use std::time::Duration;
use violet::{Event, device};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventResult {
    Ignored,
    Redraw,
    Quit,
}

/// Small per-view lifecycle state. Pointer sequences are canceled on focus
/// loss rather than delivering a stale release to a new or hidden view.
pub struct Input {
    focused: bool,
    next_id: u64,
    touch: Option<(u64, f32, f32, f64)>,
}

impl Input {
    pub fn new<S: 'static>(rt: &mut Runtime<S>) -> Self {
        rt.window_focus(true);
        Self {
            focused: true,
            next_id: 0,
            touch: None,
        }
    }

    pub fn focused(&self) -> bool {
        self.focused
    }

    /// A settled foreground view sleeps until input or its own next timer.
    /// A background view has no render timer.
    pub fn next_wake<S: 'static>(&self, rt: &Runtime<S>) -> Option<Duration> {
        if !self.focused {
            return None;
        }
        rt.animating()
            .then(|| Duration::from_millis(16))
            .into_iter()
            .chain(rt.next_wake())
            .min()
    }

    pub fn cancel<S: 'static>(&mut self, rt: &mut Runtime<S>) {
        if let Some((id, x, y, time)) = self.touch.take() {
            rt.touch(id, TouchPhase::Cancelled, x, y, time);
        }
        rt.cancel_pointer();
    }

    pub fn handle<S: 'static>(&mut self, rt: &mut Runtime<S>, event: Event) -> EventResult {
        use device::{
            FOCUS_GAINED, FOCUS_LOST, KEY_DOWN, KEY_UP, LIFECYCLE, QUIT, TEXT, TOUCH_DOWN,
            TOUCH_MOVE, TOUCH_UP,
        };
        if event.kind == LIFECYCLE {
            return match event.value {
                QUIT => {
                    self.cancel(rt);
                    self.focused = false;
                    rt.window_focus(false);
                    EventResult::Quit
                }
                FOCUS_LOST => {
                    self.cancel(rt);
                    self.focused = false;
                    rt.window_focus(false);
                    EventResult::Ignored
                }
                FOCUS_GAINED => {
                    self.focused = true;
                    rt.window_focus(true);
                    EventResult::Redraw
                }
                _ => EventResult::Ignored,
            };
        }
        if !self.focused {
            return EventResult::Ignored;
        }
        let time = if event.t_us == 0 {
            device::monotonic_us()
        } else {
            event.t_us
        };
        let sample = |previous: f64| {
            (
                event.x as f32,
                event.y as f32,
                (time as f64 / 1_000_000.0).max(previous),
            )
        };
        match event.kind {
            TOUCH_DOWN => {
                self.cancel(rt);
                self.next_id = self.next_id.wrapping_add(1);
                let (x, y, t) = sample(0.0);
                self.touch = Some((self.next_id, x, y, t));
                rt.touch(self.next_id, TouchPhase::Started, x, y, t);
            }
            TOUCH_MOVE | TOUCH_UP => {
                let Some((id, _, _, previous)) = self.touch else {
                    return EventResult::Ignored;
                };
                let (x, y, t) = sample(previous);
                let phase = if event.kind == TOUCH_MOVE {
                    self.touch = Some((id, x, y, t));
                    TouchPhase::Moved
                } else {
                    self.touch = None;
                    TouchPhase::Ended
                };
                rt.touch(id, phase, x, y, t);
            }
            TEXT => {
                let Some(c) = u32::try_from(event.value).ok().and_then(char::from_u32) else {
                    return EventResult::Ignored;
                };
                if c.is_control() {
                    return EventResult::Ignored;
                }
                rt.key(KeyEvent {
                    key: Key::Text(c.to_string()),
                    mods: Mods::NONE,
                });
            }
            KEY_DOWN | KEY_UP => {
                // TEXT carries already translated printable characters. Only
                // forward supported non-printable HID keys here to avoid
                // double insertion. No invented modifier or IME state.
                let key = match event.code {
                    device::KEY_ENTER => Key::Enter,
                    device::KEY_BACKSPACE => Key::Backspace,
                    0x129 => Key::Escape,
                    0x12b => Key::Tab,
                    0x14a => Key::Home,
                    0x14b => Key::PageUp,
                    0x14c => Key::Delete,
                    0x14d => Key::End,
                    0x14e => Key::PageDown,
                    0x14f => Key::Right,
                    0x150 => Key::Left,
                    0x151 => Key::Down,
                    0x152 => Key::Up,
                    _ => return EventResult::Ignored,
                };
                let key = KeyEvent {
                    key,
                    mods: Mods::NONE,
                };
                if event.kind == KEY_DOWN {
                    rt.key(key);
                } else {
                    rt.key_up(key);
                }
            }
            _ => return EventResult::Ignored,
        }
        EventResult::Redraw
    }
}

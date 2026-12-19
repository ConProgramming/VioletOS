//! Semantic UI Tree (`violet.ui_tree.v1`) metadata publisher for Faceplate apps.
//!
//! Apps call `publish(&snapshot)` when layout or scroll settles (never per-frame).
//! The Open Runtime aggregates the foreground process's snapshot with live compositor/lock/foreground
//! state in `/dev/violet/sys` (`ui-tree`) and exposes it identically over Emulator VSHM and
//! Physical Device PhoneLink/USB.
use crate::{Color, Rect};
use std::fmt::Write as _;
use std::sync::Mutex;

/// Maximum serialized JSON size accepted by runtime `ui-tree` aggregation.
pub const MAX_TREE_BYTES: usize = 16 * 1024;
static PUBLISH_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiElement {
    pub id: String,
    pub role: String,
    pub package: Option<String>,
    pub label: String,
    /// Screen-space device pixels: `[x, y, w, h]` in `720x1600` coordinates.
    pub rect: [i32; 4],
    pub visible: bool,
    pub enabled: bool,
    pub running: bool,
    pub lead: bool,
    pub color: Option<Color>,
    pub value: Option<String>,
}

impl UiElement {
    pub fn from_rect(id: impl Into<String>, role: impl Into<String>, label: impl Into<String>, r: Rect) -> Self {
        let w = r.width().max(0);
        let h = r.height().max(0);
        let visible = w > 0 && h > 0 && r.x1 > 0 && r.x0 < crate::W as i32 && r.y1 > 0 && r.y0 < crate::H as i32;
        Self {
            id: id.into(),
            role: role.into(),
            package: None,
            label: label.into(),
            rect: [r.x0, r.y0, w, h],
            visible,
            enabled: true,
            running: false,
            lead: false,
            color: None,
            value: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct UiTreeSnapshot {
    pub app: String,
    pub scroll_y: i32,
    pub editing: bool,
    pub searching: bool,
    pub elements: Vec<UiElement>,
}

/// Path for Home's legacy semantic UI tree, retained for older runtimes.
pub fn path_for(app: &str) -> String {
    format!("/tmp/.ui-tree-{app}.json")
}

/// Path for the current process's semantic snapshot.
pub fn session_path_for(app: &str) -> String {
    format!("/tmp/.ui-tree-{app}-{}.json", std::process::id())
}

fn push_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Serialize a snapshot into compact `violet.ui_tree.v1` JSON without serde dependency.
pub fn to_json(snap: &UiTreeSnapshot) -> String {
    let mut out = String::with_capacity(256 + snap.elements.len() * 128);
    out.push_str("{\"schema\":\"violet.ui_tree.v1\",\"app\":");
    push_escaped(&mut out, &snap.app);
    let _ = write!(
        &mut out,
        ",\"screen\":[{},{}],\"scroll_y\":{},\"editing\":{},\"searching\":{},\"elements\":[",
        crate::W,
        crate::H,
        snap.scroll_y,
        snap.editing,
        snap.searching,
    );
    let mut first = true;
    for el in &snap.elements {
        let mut element = String::new();
        element.push_str("{\"id\":");
        push_escaped(&mut element, &el.id);
        element.push_str(",\"role\":");
        push_escaped(&mut element, &el.role);
        if let Some(pkg) = &el.package {
            element.push_str(",\"package\":");
            push_escaped(&mut element, pkg);
        }
        element.push_str(",\"label\":");
        push_escaped(&mut element, &el.label);
        let _ = write!(
            &mut element,
            ",\"rect\":[{},{},{},{}],\"visible\":{},\"enabled\":{},\"running\":{},\"lead\":{}",
            el.rect[0], el.rect[1], el.rect[2], el.rect[3], el.visible, el.enabled, el.running, el.lead
        );
        if let Some(c) = el.color {
            let r = (c >> 16) & 0xff;
            let g = (c >> 8) & 0xff;
            let b = c & 0xff;
            let _ = write!(&mut element, ",\"color\":\"#{r:02X}{g:02X}{b:02X}\"");
        }
        if let Some(v) = &el.value {
            element.push_str(",\"value\":");
            push_escaped(&mut element, v);
        }
        element.push('}');
        if out.len() + element.len() + 3 > MAX_TREE_BYTES {
            break;
        }
        if !first { out.push(','); }
        first = false;
        out.push_str(&element);
    }
    out.push_str("]}");
    out
}

/// Atomically publish the current process snapshot. Best-effort; never panics.
pub fn publish(snap: &UiTreeSnapshot) -> std::io::Result<()> {
    if snap.app.is_empty()
        || !snap
            .app
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(std::io::Error::other("invalid app name"));
    }
    let json = to_json(snap);
    if json.len() > MAX_TREE_BYTES {
        return Err(std::io::Error::other("semantic snapshot too large"));
    }
    let _guard = PUBLISH_LOCK.lock().map_err(|_| std::io::Error::other("semantic publication lock poisoned"))?;
    let path = session_path_for(&snap.app);
    let staging = format!("{path}.next");
    let result = std::fs::write(&staging, &json).and_then(|()| std::fs::rename(&staging, &path));
    if result.is_err() {
        let _ = std::fs::remove_file(&staging);
        // The shipped Home publisher can still update a runtime predating app snapshots.
        if snap.app == "home" {
            let legacy = path_for(&snap.app);
            let staging = format!("{legacy}.next");
            let result = std::fs::write(&staging, json).and_then(|()| std::fs::rename(&staging, &legacy));
            if result.is_err() { let _ = std::fs::remove_file(&staging); }
            return result;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_element_cannot_overflow_snapshot() {
        let mut snap = UiTreeSnapshot { app: "notes".into(), ..Default::default() };
        snap.elements.push(UiElement::from_rect("save", "button", "Save", Rect::new(0, 0, 100, 100)));
        snap.elements.push(UiElement::from_rect("large", "label", "x".repeat(MAX_TREE_BYTES), Rect::new(0, 0, 100, 100)));
        let json = to_json(&snap);
        assert!(json.len() <= MAX_TREE_BYTES);
        assert!(json.contains("\"id\":\"save\""));
        assert!(!json.contains("\"id\":\"large\""));
        assert!(json.ends_with("]}"));
    }

    #[test]
    fn serializes_compact_ui_tree_json() {
        let mut el = UiElement::from_rect("tile.music", "app_tile", "Music", Rect::new(24, 140, 352, 468));
        el.package = Some("music".into());
        el.color = Some(0xfff7_d94c);
        let snap = UiTreeSnapshot {
            app: "home".into(),
            scroll_y: 0,
            editing: false,
            searching: false,
            elements: vec![el],
        };
        let s = to_json(&snap);
        assert!(s.contains("\"schema\":\"violet.ui_tree.v1\""));
        assert!(s.contains("\"id\":\"tile.music\""));
        assert!(s.contains("\"package\":\"music\""));
        assert!(s.contains("\"rect\":[24,140,328,328]"));
        assert!(s.contains("\"visible\":true"));
        assert!(s.contains("\"enabled\":true"));
        assert!(s.contains("\"color\":\"#F7D94C\""));
    }
}

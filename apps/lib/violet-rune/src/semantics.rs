//! Translate explicit public Rune nodes to Violet's owner-scoped UI tree.
//! The runtime's secure flags, clipping, focus and lifecycle remain authoritative.
use rune_runtime::Runtime;
use std::{collections::HashMap, io};
use violet::{
    Rect,
    faceplate::semantics::{self, UiElement, UiTreeSnapshot},
};

/// Public metadata supplied by the app for an explicitly allowed stable Rune
/// key or test ID. No labels, text, values or internal paths are exported
/// automatically. Keep semantic IDs and supplied metadata free of user data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicElement {
    pub label: String,
    pub value: Option<String>,
}

impl PublicElement {
    pub fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: None,
        }
    }
}

/// Collect the last presented geometry; the closure intentionally receives
/// only the authored key, not arbitrary rendered strings. Conflicting IDs are
/// omitted rather than deriving unstable IDs from tree paths.
pub fn snapshot<S: 'static>(
    rt: &Runtime<S>,
    app: &str,
    public: impl Fn(&str) -> Option<PublicElement>,
) -> UiTreeSnapshot {
    let nodes = rt.elements();
    let mut occurrences = HashMap::new();
    for node in &nodes {
        if let Some(key) = node.test_id.as_ref().or(node.key.as_ref()) {
            *occurrences.entry(key.as_str()).or_insert(0usize) += 1;
        }
    }
    let elements = nodes
        .iter()
        .filter_map(|node| {
            let key = node.test_id.as_ref().or(node.key.as_ref())?;
            if key.is_empty() || occurrences.get(key.as_str()) != Some(&1) {
                return None;
            }
            if node.exiting
                || node.inert
                || !node.opacity.is_finite()
                || node.opacity <= 0.0
                || rt.element_is_secure(&node.path)
                || !node.visible.iter().all(|v| v.is_finite())
            {
                return None;
            }
            let [x, y, w, h] = node.visible;
            if w <= 0.0 || h <= 0.0 {
                return None;
            }
            let rect = Rect::new(
                x.floor().clamp(0.0, violet::W as f32) as i32,
                y.floor().clamp(0.0, violet::H as f32) as i32,
                (x + w).ceil().clamp(0.0, violet::W as f32) as i32,
                (y + h).ceil().clamp(0.0, violet::H as f32) as i32,
            );
            if rect.is_empty() {
                return None;
            }
            let info = public(key)?;
            let mut element = UiElement::from_rect(key, node.role, info.label, rect);
            element.enabled = !node.disabled;
            // Never export editable text values from this bridge; app policy may
            // expose status labels/counters rather than fields.
            if matches!(node.role, "label" | "text" | "status") {
                element.value = info.value;
            }
            Some(element)
        })
        .collect();
    UiTreeSnapshot {
        app: app.into(),
        elements,
        ..Default::default()
    }
}

/// Cache successful publications and clear the owner snapshot on background
/// or exit. The OS still enforces which owner is visible or actionable.
pub struct Publisher {
    app: String,
    last: Option<UiTreeSnapshot>,
}

impl Publisher {
    pub fn new(app: &str) -> io::Result<Self> {
        if app.is_empty()
            || !app
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid app name",
            ));
        }
        Ok(Self {
            app: app.into(),
            last: None,
        })
    }

    pub fn invalidate(&mut self) {
        self.last = None;
    }

    pub fn publish(&mut self, tree: UiTreeSnapshot) -> io::Result<bool> {
        if tree.app != self.app {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "incorrect snapshot owner",
            ));
        }
        if self.last.as_ref() == Some(&tree) {
            return Ok(false);
        }
        semantics::publish(&tree)?;
        self.last = Some(tree);
        Ok(true)
    }

    pub fn clear(&mut self) -> io::Result<bool> {
        self.publish(UiTreeSnapshot {
            app: self.app.clone(),
            ..Default::default()
        })
    }
}

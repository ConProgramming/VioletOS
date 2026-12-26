//! Drawing Settings › Wi-Fi. Everything comes from `View`, so a preview can be
//! drawn without the devices.
use violet::faceplate::{
    self as fp,
    parts::{self, Row, Tone, Trail, FULL},
    tokens::{layout, size, space},
    Typography,
};
use violet::wifi::{Network, Security};
use violet::{Canvas, Fonts, Rect};

use super::faceplate::{self as fpage, Lamp};
use super::studio;
use violet::keyboard::{self, Keyboard};

/// Logical pixels to the panel's.
fn px(v: f32) -> i32 {
    (v * fp::SCALE).round() as i32
}

/// Where a page's parts begin: under the name of the page, as on every Settings page.
fn window_top() -> f32 {
    if super::studio::on() {
        return super::studio::PAGE_TOP;
    }
    parts::title_top(true) + fp::t().readout_md.line + layout::STACK_MD
}

/// The list page: the Wi-Fi row (its state), "Networks" over the list, which scrolls in a
/// window cut round, and Scan again under it.
const LIST_TOP: i32 = 516;
pub const LIST_BOTTOM: i32 = 1410;
/// Where the list of networks begins: in Studio under the Wi-Fi row (its state on a second
/// line), 24, and the name "Networks" 12 down, 20 high, 8 over the rows.
pub fn list_top() -> i32 {
    if !studio::on() {
        return LIST_TOP;
    }
    let state = TYPE.with(|f| studio::row_height_any(f, &Row::new("Wi-Fi").caption("Connected")));
    px(window_top() + state + layout::STACK_LG + studio::label_top() + parts::caption_style().line + layout::STACK_SM)
}
/// A row of the list, in the panel's pixels: a row of the look.
pub fn row_h() -> i32 {
    px(fp::look().row)
}
/// From one network's row to the next (in Studio a seam stands between them).
fn pitch() -> i32 {
    px(studio::pitch(fp::look().row))
}
/// The height of `rows` rows of the list.
fn rows_h(rows: usize) -> i32 {
    (rows as i32 * pitch() - (pitch() - row_h())).max(0)
}
/// Scan again, under the list (in Studio it scrolls with the page: `scroll` device px).
pub fn scan_rect(count: usize, scroll: i32) -> Rect {
    if studio::on() {
        let y = list_top() + if count == 0 { px(studio::LINE) } else { rows_h(count) } + px(layout::STACK_LG) - scroll;
        return Rect::new(px(studio::X), y, px(studio::X + studio::W), y + px(studio::ROW));
    }
    let y = (list_top() + rows_h(count.max(1))).min(LIST_BOTTOM) + px(layout::STACK_LG);
    Rect::new(px(layout::MARGIN), y, px(layout::MARGIN + FULL), y + row_h())
}

/// (9 Dec, the owner: "weird edges at the top of the scrolling like in Settings › Wi-Fi") Where
/// the list page's rows can be seen and touched, in the panel's pixels. In Studio the whole page
/// scrolls as every Settings page does (faceplate owner-settings-wifi: the Wi-Fi row, "Networks",
/// the networks and Scan again move together under the name, cut round at the window's top, soft
/// at its foot); nothing stands still over the networks, so no row is cut straight under
/// "Networks". Else the networks alone scroll in their window.
pub fn window() -> (i32, i32) {
    if studio::on() {
        (px(studio::PAGE_TOP), px(fp::tokens::device::HANDSET.height - studio::PAGE_FOOT))
    } else {
        (list_top(), LIST_BOTTOM)
    }
}

/// (Studio) The Wi-Fi row at the top of the page, scrolled `scroll` device px.
pub fn state_rect(scroll: i32) -> Rect {
    let y = px(window_top()) - scroll;
    Rect::new(px(studio::X), y, px(studio::X + studio::W), y + px(studio::ROW_TWO))
}
// The password page: the field, the line under it (its own part), Show, and Connect, 2 apart
// as the parts of a sheet are.
pub const FIELD: Rect = Rect::new(24, 356, 696, 452);
pub const SHOW: Rect = Rect::new(24, 524, 696, 620);
pub fn connect_rect() -> Rect {
    Rect::new(24, 624, 696, 624 + px(fp::look().key))
}
// The Enterprise page: one box per field, the line under them, the Connect key, the keyboard
// below.
pub const FORM_TOP: i32 = 308;
pub const FORM_ROW: i32 = 112;
pub fn form_connect() -> Rect {
    let y = FORM_TOP + FIELDS.len() as i32 * FORM_ROW + px(layout::STACK_SM) + px(2.0 * parts::caption_style().line) + px(layout::STACK_MD);
    Rect::new(24, y, 696, y + px(fp::look().key))
}

/// A row of the Enterprise page.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Field {
    /// PEAP or EAP-TLS (a tap switches).
    Method,
    Identity,
    /// PEAP's password, or EAP-TLS's client certificate (a tap picks the next).
    Secret,
    /// The name the server's certificate must carry.
    Server,
    /// The authority it must chain to (a tap picks the next one).
    Authority,
}
pub const FIELDS: [Field; 5] = [Field::Method, Field::Identity, Field::Secret, Field::Server, Field::Authority];

pub fn field_rect(i: usize) -> Rect {
    let y = FORM_TOP + i as i32 * FORM_ROW;
    Rect::new(24, y, 696, y + FORM_ROW - px(layout::SEAM))
}

/// What the Enterprise page holds while it is filled in.
#[derive(Clone, Debug, Default)]
pub struct Form {
    /// EAP-TLS instead of PEAP.
    pub tls: bool,
    pub identity: String,
    pub password: String,
    pub server: String,
    /// The certificates in /data/certificates, and the chosen authority and
    /// (EAP-TLS) client certificate, as indexes into it.
    pub certs: Vec<violet::wifi::Certificate>,
    pub authority: Option<usize>,
    pub client: Option<usize>,
    /// The text field being typed into.
    pub focus: Option<Field>,
}

impl Form {
    /// The client certificates: the ones with a key beside them.
    pub fn clients(&self) -> Vec<usize> {
        (0..self.certs.len()).filter(|&i| self.certs[i].key.is_some()).collect()
    }
    /// Everything a join needs is there (an authority and a server name always).
    pub fn ready(&self) -> bool {
        !self.identity.is_empty()
            && !self.server.is_empty()
            && self.authority.is_some()
            && if self.tls { self.client.is_some() } else { !self.password.is_empty() }
    }
}

pub enum Page {
    List,
    Password { net: Network, text: String, show: bool, error: Option<String> },
    Enterprise { net: Network, form: Form, error: Option<String> },
    Details { net: Network },
}

/// Something under the finger, drawn pressed.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Hit {
    Home,
    Scan,
    Row(usize),
    Show,
    Connect,
    Disconnect,
    Forget,
    Field(usize),
    /// (Studio) The Wi-Fi row's switch: the radio stays on, and the row says so.
    Switch,
    /// (Studio) The password card's Cancel.
    Cancel,
}

pub struct View<'a> {
    pub page: &'a Page,
    pub nets: &'a [Network],
    pub state: &'a violet::wifi::State,
    pub connected_name: String,
    pub hosting: bool,
    /// "scanning", "joining" or "leaving".
    pub busy: Option<&'a str>,
    /// The network being joined, by profile ID.
    pub joining: Option<u32>,
    /// The SSIDs with a saved password.
    pub saved: Vec<&'a [u8]>,
    /// A line for the status card: the last result or problem.
    pub message: Option<&'a str>,
    pub scroll: i32,
    /// How far the details page is scrolled, in device px.
    pub detail_scroll: i32,
    pub pressed: Option<Hit>,
    /// How far each key that was touched has gone down (the spring `press`).
    pub presses: &'a parts::Presses,
    pub keyboard: &'a Keyboard,
}

impl View<'_> {
    fn is_saved(&self, ssid: &[u8]) -> bool {
        self.saved.contains(&ssid)
    }

    /// How far a key stands down now, held or not: down under the finger and back after it
    /// on the spring `press`, not in one frame.
    fn travel(&self, key: Hit) -> f32 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        key.hash(&mut h);
        self.presses.travel(h.finish(), self.pressed == Some(key))
    }
}

pub fn row_rect(i: usize, scroll: i32) -> Rect {
    let y = list_top() + i as i32 * pitch() - scroll;
    Rect::new(px(layout::MARGIN), y, px(layout::MARGIN + FULL), y + row_h())
}

pub fn max_scroll(rows: usize) -> i32 {
    if studio::on() {
        // the page's foot: Scan again, then 32 (as a Settings page ends)
        let (top, bottom) = window();
        return (scan_rect(rows, 0).y1 + px(32.0) - top - (bottom - top)).max(0);
    }
    (rows_h(rows) - (LIST_BOTTOM - list_top())).max(0)
}

/// The details page: the rows Disconnect and Forget network, in a list under the facts.
fn detail_rows(here: bool, saved: bool) -> Vec<(Row, Hit)> {
    let mut rows = Vec::new();
    if here {
        rows.push((Row::new("Disconnect").icon("close"), Hit::Disconnect));
    }
    if saved {
        rows.push((Row::new("Forget network").icon("trash"), Hit::Forget));
    }
    rows
}

fn facts_top() -> f32 {
    window_top()
}

/// The joined network's signal in dBm, when Radio or the scan measured one.
fn signal(state: &violet::wifi::State, net: &Network) -> Option<i8> {
    if state.is_joined(net) { state.rssi.or(net.rssi).filter(|v| *v < 0) } else { None }
}

/// What the Status row says: connected or not, with the signal after it when there is one.
pub fn status_words(state: &violet::wifi::State, net: &Network) -> String {
    match (state.is_joined(net), signal(state, net)) {
        (true, Some(dbm)) => format!("Connected \u{b7} {dbm} dBm"),
        (true, None) => "Connected".into(),
        _ => "Not connected".into(),
    }
}

/// How the joined network's keys were agreed (the key management of the join, `State::keys`),
/// with what the access point asked for the future (Transition Disable bit 0); empty when the
/// runtime does not say.
fn key_exchange(state: &violet::wifi::State) -> String {
    let name = match state.keys {
        2 => "PSK",
        6 => "PSK (SHA-256)",
        8 => "SAE",
        1 => "802.1X",
        5 => "802.1X (SHA-256)",
        _ => return String::new(),
    };
    if state.transition_disable & 1 != 0 { format!("{name} \u{b7} WPA3 only") } else { name.to_string() }
}

/// The link's mode as Radio reports it: "802.11n \u{b7} 1 stream \u{b7} 20 MHz"; empty when it does not.
fn link_mode(state: &violet::wifi::State, channel: u32) -> String {
    let name = match state.generation {
        1 if channel > 14 => "802.11a",
        1 => "802.11b/g",
        4 => "802.11n",
        5 => "802.11ac",
        6 => "802.11ax",
        _ => return String::new(),
    };
    let mut out = name.to_string();
    if state.streams != 0 {
        out += &format!(" \u{b7} {} stream{}", state.streams, if state.streams == 1 { "" } else { "s" });
    }
    if state.width != 0 {
        out += &format!(" \u{b7} {} MHz", state.width);
    }
    out
}

/// The facts of the details page, top to bottom. Status' value is drawn beside its lamp
/// (`details`, `status_words`). Channel is the channel, its band and its frequency: the one in
/// use while the network is the joined one. For the joined network the link follows as far as
/// the runtime and Radio report it, a row that is not known left out: the phone's address, its
/// router and DNS server, the Wi-Fi (MAC) address it joined with and the access point's. Then
/// Security, with how the keys were agreed and the link's mode for the joined network, over
/// the password. They are more than stand over Disconnect and Forget network on one screen:
/// the page scrolls (`detail_max_scroll`).
pub fn fact_rows(state: &violet::wifi::State, net: &Network, saved: bool) -> Vec<Row> {
    let here = state.is_joined(net);
    let on = Network { channel: if here && state.channel != 0 { state.channel } else { net.channel }, ..net.clone() };
    let channel = if on.channel == 0 { "\u{2014}".to_string() } else { format!("{} \u{b7} {} \u{b7} {} MHz", on.channel, on.band(), on.mhz()) };
    let secret = if net.security == Security::Enterprise { "Sign-in" } else { "Password" };
    let kept = if net.security == Security::Open { "none" } else if saved { "saved on this phone" } else { "not saved" };
    let link = |label: &str, value: String, rows: &mut Vec<Row>| {
        if here && !value.is_empty() {
            rows.push(Row::new(label).value(value));
        }
    };
    let mut rows = vec![Row::new("Status"), Row::new("Channel").value(channel)];
    for (label, value) in [("IP address", &state.ip), ("Router", &state.router), ("DNS server", &state.dns), ("Wi-Fi MAC address", &state.mac), ("Access point MAC", &state.ap)] {
        link(label, value.clone(), &mut rows);
    }
    // How the link is kept: its security, then the password, at the foot of the facts.
    rows.push(Row::new("Security").value(net.security.name()));
    link("Key exchange", key_exchange(state), &mut rows);
    link("Link mode", link_mode(state, on.channel), &mut rows);
    rows.push(Row::new(secret).value(kept));
    rows
}

fn actions_top(f: &Typography, facts: &[Row]) -> f32 {
    facts_top() + studio::list_height_any(f, facts) + layout::STACK_LG
}

/// Where the details page's rows can be seen: in Studio the whole page scrolls, on under the
/// band to the window's foot, as the list page does; else the rows scroll under the page's head.
fn detail_window() -> (i32, i32) {
    let foot = px(fp::tokens::device::HANDSET.height - studio::PAGE_FOOT);
    if studio::on() { (0, foot) } else { (px(facts_top()), foot) }
}

/// How far the details page scrolls, in device px: its last row (Forget network, Disconnect,
/// or the last fact) ends 32 over the window's foot, as a Settings page ends; 0 when it all fits.
pub fn detail_max_scroll(state: &violet::wifi::State, net: &Network, saved: bool) -> i32 {
    let end = TYPE.with(|f| {
        let facts = fact_rows(state, net, saved);
        let actions: Vec<Row> = detail_rows(state.is_joined(net), saved).into_iter().map(|(r, _)| r).collect();
        if actions.is_empty() { facts_top() + studio::list_height_any(f, &facts) } else { actions_top(f, &facts) + studio::list_height_any(f, &actions) }
    });
    (px(end + 32.0) - detail_window().1).max(0)
}

/// Where Disconnect and Forget network stand under the facts, in the panel's pixels, the page
/// scrolled `scroll` device px. One scrolled out of the window is not there to be touched.
pub fn detail_rects(state: &violet::wifi::State, net: &Network, saved: bool, scroll: i32) -> (Option<Rect>, Option<Rect>) {
    let rows = detail_rows(state.is_joined(net), saved);
    let top = TYPE.with(|f| actions_top(f, &fact_rows(state, net, saved)));
    let (h, step) = (fp::look().row, studio::pitch(fp::look().row));
    let (window_top, window_foot) = detail_window();
    let at = |hit: Hit| {
        let i = rows.iter().position(|(_, h2)| *h2 == hit)?;
        let r = Rect::new(px(layout::MARGIN), px(top + i as f32 * step) - scroll, px(layout::MARGIN + FULL), px(top + i as f32 * step + h) - scroll);
        (r.y1 > window_top && r.y0 < window_foot).then_some(r)
    };
    (at(Hit::Disconnect), at(Hit::Forget))
}

thread_local! { static TYPE: Typography = Typography::load(); }

pub fn draw(c: &mut Canvas, f: &Fonts, v: &View) {
    parts::ground(c);
    TYPE.with(|t| match v.page {
        Page::List if studio::on() => list_studio(c, t, v),
        Page::List => list(c, t, v),
        Page::Password { net, text, show, error } if studio::on() => password_studio(c, t, f, v, net, text, *show, error.as_deref()),
        Page::Password { net, text, show, error } => password(c, t, f, v, net, text, *show, error.as_deref()),
        Page::Enterprise { net, form, error } => enterprise(c, t, f, v, net, form, error.as_deref()),
        Page::Details { net } => details(c, t, v, net),
    });
}

fn head(c: &mut Canvas, f: &Typography, v: &View, title: &str) {
    studio::head(c, f, title, v.pressed == Some(Hit::Home), v.travel(Hit::Home));
}

/// A row's value at the left of its lamp (the row has no value of its own then).
fn value_by_lamp(c: &mut Canvas, f: &Typography, top: f32, h: f32, value: &str) {
    // (in Studio no lamp stands at the right: the value ends where a row's words end, 26 in)
    let right = if studio::on() { studio::X + studio::W - 26.0 } else { layout::MARGIN + FULL - layout::PAD_LG - size::LAMP_MD - space::S12 };
    f.label_end(c, fp::t().label, value, right, top + (h - fp::t().label.line) / 2.0, fp::b().ink_2);
}

/// What the Wi-Fi row says under its name: the joined network, or what is going on.
fn status<'a>(v: &'a View) -> &'a str {
    if let Some(message) = v.message {
        message
    } else if v.busy == Some("leaving") {
        "Disconnecting\u{2026}"
    } else if v.joining.is_some() {
        "Connecting\u{2026}"
    } else if v.hosting {
        "Phone internet"
    } else if v.state.connected != 0 {
        if v.connected_name.is_empty() { "Connected" } else { &v.connected_name }
    } else {
        "Not connected"
    }
}

/// The networks as rows: the lock (or the open wave), the name, what it is, a check on the one joined.
fn network_rows(v: &View) -> Vec<Row> {
    v.nets
        .iter()
        .map(|net| {
            let joined = v.state.is_joined(net);
            let joining = v.joining == Some(net.id);
            let no = net.security == Security::Other;
            let word = if joined {
                "connected"
            } else if joining {
                "joining\u{2026}"
            } else if no {
                "not supported"
            } else if v.is_saved(&net.ssid) {
                "saved"
            } else if net.security == Security::Open {
                "open"
            } else {
                "secured"
            };
            let trail = if joined { Trail::Check(true) } else if joining { Trail::Check(false) } else { Trail::Chevron };
            let row = Row::new(net.name()).icon(if net.security == Security::Open { "wifi" } else { "lock" }).value(word).trail(trail);
            Row { disabled: no, ..row }
        })
        .collect()
}

/// (9 Dec, faceplate owner-settings-wifi) The list page in Studio: one page that scrolls under
/// the name, as every page of Settings: the Wi-Fi row (its switch on: the radio stays on), 24,
/// "Networks" over the networks (or one soft line when there are none), 24, Scan again; cut
/// round where it meets the window's top and soft under the name (fp::studio::head_edge), on to
/// the screen's bottom edge.
fn list_studio(c: &mut Canvas, f: &Typography, v: &View) {
    // (9 Dec, night, the owner: "content should scroll past the edge of the phone") the rows run on
    // up under the band, the name scrolls with them, the back key floats over them (after them)
    let (top, _) = window();
    let top = top as f32 / fp::SCALE;
    // (9 Dec, evening, the scroll edge: faceplate 3b48da0) what scrolls runs on to the screen's
    // bottom edge; the ground comes in under the name once the page is scrolled
    let bottom = fp::tokens::device::HANDSET.height;
    let clip = c.clip();
    let reach = 0.0;
    c.set_clip(clip.intersect(fp::bounds(0.0, reach, fp::tokens::device::HANDSET.width, bottom - reach)));
    let pressed = v.pressed;
    // (the boxes are drawn where the scroll puts them, the words moved with them: Canvas::shifted)
    let off = v.scroll as f32 / fp::SCALE;
    c.shifted(-v.scroll, |c| {
        studio::name(c, f, "Wi-Fi", false);
        studio::list(c, f, top - off, None, &[Row::new("Wi-Fi").caption(status(v)).trail(Trail::Switch(1.0))], (pressed == Some(Hit::Switch)).then_some(0));
        let list_top = list_top() as f32 / fp::SCALE - off;
        if v.nets.is_empty() {
            let line = if v.busy == Some("scanning") { "Looking for networks\u{2026}" } else { "No networks found" };
            studio::quiet(c, f, list_top - studio::label_height(), "Networks", line);
        } else {
            let rows = network_rows(v);
            let row = match pressed {
                Some(Hit::Row(i)) => Some(i),
                _ => None,
            };
            let tops = studio::list(c, f, list_top - studio::label_height(), Some("Networks"), &rows, row);
            for (i, net) in v.nets.iter().enumerate() {
                if v.joining == Some(net.id) {
                    fpage::row_spinner(c, studio::X, studio::W, tops[i], studio::row_span(&tops, i));
                }
            }
        }
        let scanning = v.busy == Some("scanning");
        let sy = scan_rect(v.nets.len(), v.scroll).y0 as f32 / fp::SCALE;
        let tops = studio::list(c, f, sy, None, &[Row::new(if scanning { "Scanning\u{2026}" } else { "Scan again" }).icon("refresh")], (pressed == Some(Hit::Scan)).then_some(0));
        if scanning {
            fpage::row_spinner(c, studio::X, studio::W, tops[0], tops[1] - tops[0]);
        }
    });
    c.set_clip(clip);
    let max = max_scroll(v.nets.len()) as f32 / fp::SCALE;
    studio::edges(c, reach, None, off, max);
    studio::back_over(c, v.pressed == Some(Hit::Home), v.travel(Hit::Home), fp::studio::edges(off, max).0);
    fp::home_indicator(c);
}

fn list(c: &mut Canvas, f: &Typography, v: &View) {
    head(c, f, v, "Wi-Fi");
    let x = layout::MARGIN;
    let status = if let Some(message) = v.message {
        message
    } else if v.busy == Some("leaving") {
        "Disconnecting\u{2026}"
    } else if v.joining.is_some() {
        "Connecting\u{2026}"
    } else if v.hosting {
        "Phone internet"
    } else if v.state.connected != 0 {
        if v.connected_name.is_empty() { "Connected" } else { &v.connected_name }
    } else {
        "Not connected"
    };
    // the state of Wi-Fi: a lamp and a word (Wi-Fi has no switch: the radio stays on)
    let lamp = if v.joining.is_some() || v.busy == Some("leaving") {
        Lamp::Busy
    } else if v.state.connected != 0 || v.hosting {
        Lamp::On
    } else {
        Lamp::None
    };
    let top = window_top();
    let tops = studio::list_any(c, f, x, top, &[Row::new("Wi-Fi").caption(status)], None);
    fpage::row_lamp(c, x, FULL, tops[0], tops[1] - tops[0], lamp);
    let (list_top, list_bottom) = (list_top() as f32 / fp::SCALE, LIST_BOTTOM as f32 / fp::SCALE);
    studio::label_any(c, f, "Networks", x, list_top - parts::caption_style().line - layout::STACK_SM);
    if v.nets.is_empty() {
        f.label(c, fp::t().readout_sm, if v.busy == Some("scanning") { "Looking for networks" } else { "No networks found" }, x + layout::PAD, list_top, fp::g().ink_1);
    } else {
        let rows: Vec<Row> = v
            .nets
            .iter()
            .map(|net| {
                let joined = v.state.is_joined(net);
                let joining = v.joining == Some(net.id);
                let no = net.security == Security::Other;
                let word = if joined {
                    "connected"
                } else if joining {
                    "joining\u{2026}"
                } else if no {
                    "not supported"
                } else if v.is_saved(&net.ssid) {
                    "saved"
                } else if net.security == Security::Open {
                    "open"
                } else {
                    "secured"
                };
                let trail = if joined { Trail::Check(true) } else if joining { Trail::Check(false) } else { Trail::Chevron };
                let row = Row::new(net.name()).icon(if net.security == Security::Open { "wifi" } else { "lock" }).value(word).trail(trail);
                Row { disabled: no, ..row }
            })
            .collect();
        let bottom = (list_top + rows_h(rows.len()) as f32 / fp::SCALE).min(list_bottom);
        let clip = c.clip();
        c.set_clip(clip.intersect(fp::bounds(x, list_top, FULL, bottom - list_top)));
        let y = list_top - v.scroll as f32 / fp::SCALE;
        let pressed = match v.pressed {
            Some(Hit::Row(i)) => Some(i),
            _ => None,
        };
        let tops = studio::list_any(c, f, x, y, &rows, pressed);
        for (i, net) in v.nets.iter().enumerate() {
            if v.joining == Some(net.id) {
                fpage::row_spinner(c, x, FULL, tops[i], studio::row_span(&tops, i));
            }
        }
        c.set_clip(clip);
        // what scrolls is cut by the window's round corners and nothing else (round 27: no
        // blurred edge inside an application; in Studio each row is its own tile, cut straight)
        if !studio::on() {
            parts::round_window(c, x, list_top, FULL, bottom - list_top);
        }
    }
    let scan = scan_rect(v.nets.len(), 0);
    let scanning = v.busy == Some("scanning");
    let sy = scan.y0 as f32 / fp::SCALE;
    let tops = studio::list_any(c, f, x, sy, &[Row::new(if scanning { "Scanning\u{2026}" } else { "Scan again" }).icon("refresh")], (v.pressed == Some(Hit::Scan)).then_some(0));
    if scanning {
        fpage::row_spinner(c, x, FULL, tops[0], tops[1] - tops[0]);
    }
    fp::home_indicator(c);
}

/// A field: a box of the keys' tone with what is typed in it, and the caret while typing
/// (the field's word stands over it). No line round it.
fn field(c: &mut Canvas, f: &Typography, r: Rect, text: &str, caret: bool) {
    let (x, y, w, h) = (r.x0 as f32 / fp::SCALE, r.y0 as f32 / fp::SCALE, r.width() as f32 / fp::SCALE, r.height() as f32 / fp::SCALE);
    let bx = fp::b();
    fp::plate(c, fp::bounds(x, y, w, h), bx.key);
    let style = fp::t().label;
    let room = w - 2.0 * space::S16;
    // keep the end (where the caret is) in view
    let mut shown: Vec<char> = text.chars().collect();
    while f.width(style, &shown.iter().collect::<String>()) > room && !shown.is_empty() {
        shown.remove(0);
    }
    let shown: String = shown.into_iter().collect();
    let top = y + (h - style.line) / 2.0;
    f.label(c, style, &shown, x + space::S16, top, bx.ink_1);
    if caret {
        let at = x + space::S16 + f.width(style, &shown);
        c.fill(fp::bounds(at, top - 1.0, size::STROKE_MARK / 2.0 + 0.5, style.line + 2.0), bx.accent);
    }
}

/// A line under a field, as a part of its own (.hs-note): a box, caption, ink-2, the fault
/// tone when it reports a refusal. Returns its height.
fn hs_note(c: &mut Canvas, f: &Typography, x: f32, y: f32, w: f32, text: &str, fault: bool) -> f32 {
    let style = parts::caption_style();
    let lines = parts::wrap(f, style, text, w - 2.0 * layout::PAD);
    let h = 2.0 * space::S8 + lines.len() as f32 * style.line;
    let bx = fp::b();
    fp::plate(c, fp::bounds(x, y, w, h), bx.key);
    for (i, l) in lines.iter().enumerate() {
        f.label(c, style, l, x + layout::PAD, y + space::S8 + i as f32 * style.line, if fault { bx.fault } else { bx.ink_2 });
    }
    h
}

#[allow(clippy::too_many_arguments)]
fn key_at(c: &mut Canvas, f: &Typography, r: Rect, word: &str, glyph: Option<&str>, tone: Tone, pressed: bool, travel: f32) {
    let (x, y, w, h) = (r.x0 as f32 / fp::SCALE, r.y0 as f32 / fp::SCALE, r.width() as f32 / fp::SCALE, r.height() as f32 / fp::SCALE);
    parts::key_moving(c, f, x, y, w, h, word, glyph, tone, pressed, travel);
}

/// A key that cannot be pressed yet: the key's tone, the print faint (fp-button disabled).
fn key_off(c: &mut Canvas, f: &Typography, r: Rect, word: &str) {
    let (x, y, w, h) = (r.x0 as f32 / fp::SCALE, r.y0 as f32 / fp::SCALE, r.width() as f32 / fp::SCALE, r.height() as f32 / fp::SCALE);
    let bx = fp::b();
    fp::plate(c, fp::bounds(x, y, w, h), bx.key);
    let style = fp::look().key_text();
    f.label_mid(c, style, word, x, x + w, y + (h - style.line) / 2.0, bx.ink_4);
}

/// The Connect key: strong, turning while it joins, faint until the page is complete.
fn connect(c: &mut Canvas, f: &Typography, r: Rect, v: &View, ready: bool) {
    if v.joining.is_some() {
        key_at(c, f, r, "", None, Tone::Strong, false, v.travel(Hit::Connect));
        let b = fp::b();
        let (cx, cy) = ((r.x0 + r.x1) as f32 / 2.0 / fp::SCALE, (r.y0 + r.y1) as f32 / 2.0 / fp::SCALE);
        fpage::spinner(c, cx, cy, size::ICON_MD, b.on_strong, b.strong);
    } else if !ready {
        key_off(c, f, r, "Connect");
    } else {
        let (x, y, w, h) = (r.x0 as f32 / fp::SCALE, r.y0 as f32 / fp::SCALE, r.width() as f32 / fp::SCALE, r.height() as f32 / fp::SCALE);
        let (fill, ink) = parts::key_tones(Tone::Strong, v.pressed == Some(Hit::Connect));
        // down and back on the spring `press`, the tone at once
        let travel = v.travel(Hit::Connect);
        if let Some(fill) = fill {
            fp::plate(c, fp::bounds(x + travel, y + travel, w - 2.0 * travel, h - 2.0 * travel), fill);
        }
        // pressed, the word shrinks with the plate round its middle (parts::key)
        let k = (h - 2.0 * travel) / h;
        let base = fp::look().key_text();
        let style = fp::Style { size: base.size * k, line: base.line * k, ..base };
        f.label_mid(c, style, "Connect", x, x + w, y + (h - style.line) / 2.0, ink);
    }
}

// ---------------------------------------------------------------- the password card (Studio)
//
// (9 Dec, the owner: "typing in the password has weird spacing"; faceplate 240f3f0: handset.js
// `studioPassword`, os/looks.css `.wp-*`, interactions.wifiPassword; reference owner-wifi-password)
// One white card like the Allow card, on the sheet's 12 margins, 12 over the keyboard, the list
// page dimmed behind it: the lock (34), the network's name (17/22) and one line of what to do
// (14/20, the soft ink), centred; 20 under, the field (52, corner 19, the field's grey, the
// password 20 in, Show or Hide as a word 16 from its end, inside it); 8 under, the line under it
// (the hint, or the fault in the one red); 20 under, Join (black; #F0F0F0 with the faint ink
// until the password can be right) over Cancel, 63 high, 4 apart, 8 in from the card's sides and
// foot (corner 19, concentric with the card's 27).
use violet::faceplate::interactions::wifi_password as wp;
const PW_CORNER: f32 = wp::card::CORNER;
const PW_TOP: f32 = wp::card::TOP;
const PW_IN: f32 = wp::card::INSET;
const PW_LOCK: f32 = wp::LOCK;
const PW_FIELD_H: f32 = wp::field::H;
const PW_TEXT_IN: f32 = wp::field::TEXT_IN;
const PW_SHOW_IN: f32 = wp::field::SHOW_IN;
const PW_NOTE_GAP: f32 = wp::NOTE_GAP;
const PW_KEYS_GAP: f32 = wp::KEYS_GAP;
const PW_KEY_H: f32 = wp::key::H;
const PW_KEY_GAP: f32 = wp::key::GAP;
/// The head: 24, the lock, 10, the name (22), 2, the line (20), 2 between them.
const PW_HEAD: f32 = PW_TOP + PW_LOCK + 10.0 + 2.0 + 22.0 + 2.0 + 20.0;
const PW_H: f32 = PW_HEAD + 20.0 + PW_FIELD_H + PW_NOTE_GAP + 20.0 + PW_KEYS_GAP + 2.0 * PW_KEY_H + PW_KEY_GAP + PW_IN;
/// The page behind the card: black at .68 over it (#FFFFFF reads #525252, 82), once the card
/// and the keyboard are up; on their way, that times the share of the way they are up.
const PW_SCRIM: f32 = 0.68;
const PW_FAULT: u32 = 0xFFB04A3C;
/// The card's foot over the keyboard's top.
const PW_GAP: f32 = 12.0;
/// What the keyboard carries on its top edge (`Keyboard::carrying`): the card and the room under
/// it, so the card rises from under the bottom edge with the keyboard and falls with it.
pub const PW_CARRY: f32 = PW_H + PW_GAP;

/// The scrim's darkness over the list while the card and the keyboard are `up` (0 to 1).
pub fn pw_scrim(up: f32) -> f32 {
    PW_SCRIM * up.clamp(0.0, 1.0)
}

/// The card: 12 from the screen's sides, its foot 12 over the keyboard's top edge where it is
/// now (`kb_top`, logical px: `Keyboard::top`), so it rises and falls with the keyboard.
pub fn pw_card(kb_top: f32) -> (f32, f32, f32, f32) {
    let (x, w) = (studio::X, studio::W);
    (x, kb_top - PW_GAP - PW_H, w, PW_H)
}

/// The field, Join and Cancel, in logical px.
fn pw_field(kb_top: f32) -> (f32, f32, f32, f32) {
    let (x, y, w, _) = pw_card(kb_top);
    (x + PW_IN, y + PW_HEAD + 20.0, w - 2.0 * PW_IN, PW_FIELD_H)
}

fn pw_key(i: usize, kb_top: f32) -> (f32, f32, f32, f32) {
    let (x, y, w, _) = pw_card(kb_top);
    let top = y + PW_HEAD + 20.0 + PW_FIELD_H + PW_NOTE_GAP + 20.0 + PW_KEYS_GAP + i as f32 * (PW_KEY_H + PW_KEY_GAP);
    (x + PW_IN, top, w - 2.0 * PW_IN, PW_KEY_H)
}

fn device((x, y, w, h): (f32, f32, f32, f32)) -> Rect {
    Rect::new(px(x), px(y), px(x + w), px(y + h))
}

/// Where a touch on the card lands (Studio): Show (the field's last 76), Join, Cancel; the card
/// where it is drawn, over the keyboard's top edge `kb_top`.
pub fn pw_hit(x: i32, y: i32, kb_top: f32) -> Option<Hit> {
    let (fx, fy, fw, fh) = pw_field(kb_top);
    if device((fx + fw - 76.0, fy, 76.0, fh)).contains(x, y) {
        Some(Hit::Show)
    } else if device(pw_key(0, kb_top)).contains(x, y) {
        Some(Hit::Connect)
    } else if device(pw_key(1, kb_top)).contains(x, y) {
        Some(Hit::Cancel)
    } else {
        None
    }
}

/// The hint under the field, and whether it is a fault.
fn pw_hint(net: &Network, text: &str, error: Option<&str>) -> (String, bool) {
    let n = text.chars().count();
    // WPA3-only networks take shorter passwords; WPA2 (and transition mode, which WPA2 devices
    // join too) at least 8.
    let least = if net.security == Security::Wpa3 { 1 } else { 8 };
    match error {
        Some(e) => (e.to_string(), true),
        None if n < least => (format!("{} more {} at least", least - n, if least - n == 1 { "character" } else { "characters" }), false),
        None if net.security == Security::Wpa3 => ("A WPA3 network: up to 63 characters".to_string(), false),
        None => ("8 to 63 characters".to_string(), false),
    }
}

/// The card's lock: the design's 34 drawing (a body 18 x 14 with a corner of 3.5 at 8, 15; the
/// shackle a half ring of 5 on two posts 4 high), 1.5 thick, in ink on the card's white.
fn pw_lock(c: &mut Canvas, x: f32, y: f32) {
    let s = fp::SCALE;
    let w = 1.5;
    c.round_rect(fp::bounds(x + 8.0 - w / 2.0, y + 15.0 - w / 2.0, 18.0 + w, 14.0 + w), (3.5 + w / 2.0) * s, violet::faceplate::studio::INK);
    c.round_rect(fp::bounds(x + 8.0 + w / 2.0, y + 15.0 + w / 2.0, 18.0 - w, 14.0 - w), (3.5 - w / 2.0) * s, 0xFFFFFFFF);
    let ink = violet::faceplate::studio::INK;
    c.line((x + 12.0) * s, (y + 15.0) * s, (x + 12.0) * s, (y + 11.0) * s, w * s, ink);
    c.line((x + 22.0) * s, (y + 15.0) * s, (x + 22.0) * s, (y + 11.0) * s, w * s, ink);
    c.arc((x + 17.0) * s, (y + 11.0) * s, 5.0 * s, w * s, 0.0, std::f32::consts::PI, ink);
}

#[allow(clippy::too_many_arguments)]
fn password_studio(c: &mut Canvas, f: &Typography, old: &Fonts, v: &View, net: &Network, text: &str, show: bool, error: Option<&str>) {
    use violet::faceplate::studio as st;
    let s = fp::SCALE;
    list_studio(c, f, v);
    let all = c.bounds();
    // (9 Dec) the card rides on the keyboard, 12 over its top, and comes and goes with it on the
    // keyboard's own movement; the scrim darkens with the share of the way they are up (they
    // appeared and went in one frame)
    let kb_top = v.keyboard.top();
    c.round_rect_alpha(all, 0.0, 0xFF000000, pw_scrim(v.keyboard.up()));
    let (x, y, w, h) = pw_card(kb_top);
    // the sheet's grabber, 12 over the card
    c.round_rect(fp::bounds(x + w / 2.0 - 16.0, y - 12.0, 32.0, 4.0), 2.0 * s, st::TILE);
    c.round_rect(fp::bounds(x, y, w, h), PW_CORNER * s, st::GROUND);
    pw_lock(c, x + (w - PW_LOCK) / 2.0, y + PW_TOP);
    let name = fp::t().title;
    let top = y + PW_TOP + PW_LOCK + 10.0 + 2.0;
    parts::one_line_mid(c, f, name, &net.name(), x + 20.0, x + w - 20.0, top, st::INK);
    parts::one_line_mid(c, f, st::text_style(), "Enter the network\u{2019}s password", x + 20.0, x + w - 20.0, top + 22.0 + 2.0, st::SOFT);
    // the field: its grey while typed in, the password 20 in (dots, or the words when shown), the caret, Show at its end
    let (fx, fy, fw, fh) = pw_field(kb_top);
    c.round_rect(fp::bounds(fx, fy, fw, fh), st::KEY_RADIUS * s, st::FIELD);
    let word = if show { "Hide" } else { "Show" };
    let body = st::text_style();
    let ww = f.width(body, word);
    f.label(c, body, word, fx + fw - PW_SHOW_IN - ww, fy + (fh - 20.0) / 2.0, st::INK);
    let typed = fp::Style { size: 15.0, line: 20.0, tracking_em: 0.04, ..body };
    let shown: String = if show { text.to_string() } else { "\u{2022}".repeat(text.chars().count()) };
    let room = fw - PW_TEXT_IN - PW_SHOW_IN - ww - 12.0;
    // keep the end (where the caret is) in view
    let mut chars: Vec<char> = shown.chars().collect();
    while !chars.is_empty() && f.width(typed, &chars.iter().collect::<String>()) > room {
        chars.remove(0);
    }
    let shown: String = chars.into_iter().collect();
    let ty = fy + (fh - 20.0) / 2.0;
    f.label(c, typed, &shown, fx + PW_TEXT_IN, ty, st::INK);
    if v.joining.is_none() {
        let at = fx + PW_TEXT_IN + if shown.is_empty() { 0.0 } else { f.width(typed, &shown) + 1.0 };
        c.fill(fp::bounds(at, ty - 1.0, 1.5, 22.0), st::INK);
    }
    // the line under it
    let (hint, fault) = pw_hint(net, text, error);
    parts::one_line(c, f, body, &hint, fx + 20.0, fy + fh + PW_NOTE_GAP, fw - 40.0, if fault { PW_FAULT } else { st::SOFT });
    // Join over Cancel
    let ready = if net.security == Security::Wpa3 { violet::wifi::valid_sae_password(text) } else { violet::wifi::valid_passphrase(text) };
    let (kx, ky, kw, kh) = pw_key(0, kb_top);
    if v.joining.is_some() {
        st::key(c, f, kx, ky, kw, kh, "Joining\u{2026}", true, false, 0.0, |_, _, _, _, _| {});
    } else if ready {
        st::key(c, f, kx, ky, kw, kh, "Join", true, v.pressed == Some(Hit::Connect), 0.0, |_, _, _, _, _| {});
    } else {
        c.round_rect(fp::bounds(kx, ky, kw, kh), st::KEY_RADIUS * s, st::TILE);
        let style = fp::Style { size: 15.0, line: 20.0, ..body };
        f.label_mid(c, style, "Join", kx, kx + kw, ky + (kh - 20.0) / 2.0, 0x52000000);
    }
    let (kx, ky, kw, kh) = pw_key(1, kb_top);
    st::key(c, f, kx, ky, kw, kh, "Cancel", false, v.pressed == Some(Hit::Cancel), 0.0, |_, _, _, _, _| {});
    v.keyboard.draw(c, old);
}

#[allow(clippy::too_many_arguments)]
fn password(c: &mut Canvas, f: &Typography, old: &Fonts, v: &View, net: &Network, text: &str, show: bool, error: Option<&str>) {
    head(c, f, v, &net.name());
    let x = layout::MARGIN;
    parts::note(c, f, &format!("Password for {}", net.name()), x, FIELD.y0 as f32 / fp::SCALE - parts::caption_style().line - layout::STACK_SM, FULL);
    let shown: String = if show { text.to_string() } else { "\u{2022}".repeat(text.chars().count()) };
    field(c, f, FIELD, &shown, v.joining.is_none());
    let n = text.len();
    // WPA3-only networks take shorter passwords; WPA2 (and transition mode, which WPA2
    // devices join too) at least 8.
    let least = if net.security == Security::Wpa3 { 1 } else { 8 };
    let (hint, fault) = match error {
        Some(e) => (e.to_string(), true),
        None if n < least => (format!("{} more {} at least", least - n, if least - n == 1 { "character" } else { "characters" }), false),
        None if net.security == Security::Wpa3 => ("A WPA3 network: up to 63 characters".to_string(), false),
        None => ("8 to 63 characters".to_string(), false),
    };
    hs_note(c, f, x, FIELD.y1 as f32 / fp::SCALE + layout::SEAM_TIGHT, FULL, &hint, fault);
    key_at(c, f, SHOW, if show { "Hide" } else { "Show" }, None, Tone::Key, v.pressed == Some(Hit::Show), v.travel(Hit::Show));
    let ready = if net.security == Security::Wpa3 { violet::wifi::valid_sae_password(text) } else { violet::wifi::valid_passphrase(text) };
    connect(c, f, connect_rect(), v, ready);
    if keyboard::TOP > connect_rect().y1 {
        v.keyboard.draw(c, old);
    }
}

fn details(c: &mut Canvas, f: &Typography, v: &View, net: &Network) {
    let x = layout::MARGIN;
    let here = v.state.is_joined(net);
    let saved = v.is_saved(&net.ssid);
    let facts = fact_rows(v.state, net, saved);
    let actions = detail_rows(here, saved);
    // (as the list page: the boxes are drawn where the scroll puts them, the words moved with them)
    let off = v.detail_scroll as f32 / fp::SCALE;
    let max = detail_max_scroll(v.state, net, saved) as f32 / fp::SCALE;
    let rows = |c: &mut Canvas| {
        let tops = studio::list_any(c, f, x, facts_top() - off, &facts, None);
        let h = studio::row_span(&tops, 0);
        value_by_lamp(c, f, tops[0], h, &status_words(v.state, net));
        fpage::row_lamp(c, x, FULL, tops[0], h, if here { Lamp::On } else { Lamp::Off });
        if !actions.is_empty() {
            let busy = v.busy.is_some();
            let rows: Vec<Row> = actions
                .iter()
                .map(|(r, hit)| {
                    let r = if *hit == Hit::Disconnect && v.busy == Some("leaving") { Row::new("Disconnecting\u{2026}").icon("close") } else { r.clone() };
                    Row { disabled: busy, ..r }
                })
                .collect();
            let pressed = actions.iter().position(|(_, hit)| v.pressed == Some(*hit));
            studio::list_any(c, f, x, actions_top(f, &facts) - off, &rows, pressed);
        }
    };
    let (top, foot) = detail_window();
    let clip = c.clip();
    c.set_clip(clip.intersect(Rect::new(0, top, px(fp::tokens::device::HANDSET.width), if studio::on() { px(fp::tokens::device::HANDSET.height) } else { foot })));
    if studio::on() {
        // The whole page scrolls under the band, its name with it; the back key floats over it.
        c.shifted(-v.detail_scroll, |c| {
            studio::name(c, f, &f.fit(fp::t().title, &net.name(), studio::W - 2.0 * 56.0), false);
            rows(c);
        });
        c.set_clip(clip);
        studio::edges(c, 0.0, None, off, max);
        studio::back_over(c, v.pressed == Some(Hit::Home), v.travel(Hit::Home), fp::studio::edges(off, max).0);
    } else {
        c.shifted(-v.detail_scroll, |c| rows(c));
        c.set_clip(clip);
        head(c, f, v, &net.name());
    }
    fp::home_indicator(c);
}

#[allow(clippy::too_many_arguments)]
fn enterprise(c: &mut Canvas, f: &Typography, old: &Fonts, v: &View, net: &Network, form: &Form, error: Option<&str>) {
    head(c, f, v, &net.name());
    let name = |i: Option<usize>| i.and_then(|i| form.certs.get(i)).map_or("None installed".to_string(), |c| c.name.clone());
    let bx = fp::b();
    for (i, field) in FIELDS.iter().enumerate() {
        let r = field_rect(i);
        let (x, y, w, h) = (r.x0 as f32 / fp::SCALE, r.y0 as f32 / fp::SCALE, r.width() as f32 / fp::SCALE, r.height() as f32 / fp::SCALE);
        let focused = form.focus == Some(*field);
        let pressed = v.pressed == Some(Hit::Field(i));
        fp::plate(c, fp::bounds(x, y, w, h), if pressed { bx.key_pressed } else { bx.key });
        let (caption, text, typed) = match field {
            Field::Method => ("Method", if form.tls { "EAP-TLS: a certificate that is on this phone".to_string() } else { "PEAP: an identity and a password".to_string() }, false),
            Field::Identity => ("Identity", form.identity.clone(), true),
            Field::Secret if form.tls => ("Client certificate", name(form.client), false),
            Field::Secret => ("Password", "\u{2022}".repeat(form.password.chars().count()), true),
            Field::Server => ("Server name, as it stands on the server\u{2019}s certificate", form.server.clone(), true),
            Field::Authority => ("Certificate authority", name(form.authority), false),
        };
        let cap = parts::caption_style();
        let block = cap.line + fp::t().label.line;
        let top = y + (h - block) / 2.0;
        f.label(c, cap, &f.fit(cap, caption, w - 2.0 * space::S16), x + space::S16, top, bx.ink_2);
        let shown = f.fit(fp::t().label, &text, w - 2.0 * space::S16);
        f.label(c, fp::t().label, &shown, x + space::S16, top + cap.line, bx.ink_1);
        if typed && focused && v.joining.is_none() {
            let at = x + space::S16 + f.width(fp::t().label, &shown);
            c.fill(fp::bounds(at, top + cap.line - 1.0, size::STROKE_MARK / 2.0 + 0.5, fp::t().label.line + 2.0), bx.accent);
        }
    }
    let (hint, fault) = match error {
        Some(e) => (e.to_string(), true),
        None if form.certs.is_empty() => ("Put the network\u{2019}s CA certificate in /data/certificates first".to_string(), true),
        None => ("The server must prove this name and this authority. Certificates are read from /data/certificates.".to_string(), false),
    };
    let x = layout::MARGIN;
    let below = (FORM_TOP + FIELDS.len() as i32 * FORM_ROW) as f32 / fp::SCALE + layout::STACK_SM;
    for (i, l) in parts::wrap(f, parts::caption_style(), &hint, FULL - 2.0 * layout::PAD).iter().take(2).enumerate() {
        let g = fp::g();
        f.label(c, parts::caption_style(), l, x + layout::PAD, below + i as f32 * parts::caption_style().line, if fault { g.fault } else { g.ink_2 });
    }
    connect(c, f, form_connect(), v, form.ready());
    if form.focus.is_some() {
        v.keyboard.draw(c, old);
    }
}

#[cfg(test)]
mod studio_tests {
    use super::*;

    fn studio_worn() {
        fp::look::wear(fp::look::settings_from(&[("form", "studio"), ("look", "Studio"), ("theme", "studio"), ("seam", "4"), ("switchStyle", "soft")]));
    }

    /// (faceplate owner-wifi-password, interactions.wifiPassword) The card 12 from the sides and
    /// 12 over the keyboard, 372 high (top 186); the field 8 in and 134 under the card's top; Join
    /// and Cancel 63 high, 4 apart, 8 from the card's sides and foot.
    #[test]
    fn the_password_card_stands_where_the_design_has_it() {
        let _l = fp::look::hold_worn();
        studio_worn();
        let top = Keyboard::default().top();
        assert_eq!(top, keyboard::TOP as f32 / fp::SCALE);
        let (pw_field, pw_key, pw_hit) = (|| pw_field(top), |i| pw_key(i, top), |x, y| pw_hit(x, y, top));
        let (x, y, w, h) = pw_card(top);
        assert_eq!((x, w, h), (12.0, 336.0, 372.0));
        assert!((y + h + 12.0 - keyboard::TOP as f32 / fp::SCALE).abs() < 0.01, "{y}");
        assert!((y - 186.0).abs() < 1.0, "{y}");
        let (fx, fy, fw, fh) = pw_field();
        assert_eq!((fx, fw, fh, fy - y), (20.0, 320.0, 52.0, 134.0));
        let ((jx, jy, jw, jh), (_, cy, _, ch)) = (pw_key(0), pw_key(1));
        assert_eq!((jx, jw, jh, ch, jy - y), (20.0, 320.0, 63.0, 63.0, 234.0));
        assert_eq!((cy - (jy + jh), y + h - (cy + ch)), (4.0, 8.0));
        // a touch: Show at the field's end, Join, Cancel; nothing on the card's words
        assert_eq!(pw_hit(px(fx + fw - 20.0), px(fy + 26.0)), Some(Hit::Show));
        assert_eq!(pw_hit(px(180.0), px(jy + 30.0)), Some(Hit::Connect));
        assert_eq!(pw_hit(px(180.0), px(cy + 30.0)), Some(Hit::Cancel));
        assert_eq!(pw_hit(px(180.0), px(y + 60.0)), None);
    }

    /// (faceplate owner-settings-wifi; the owner: "weird edges at the top of the scrolling like in
    /// Settings › Wi-Fi") The list page is one page in one window, 146 to 784: the Wi-Fi row 86 at
    /// its top, the first network 24 + 40 under it at 296, 64 high and 4 apart, Scan again 24
    /// under the last; all of it moves with the scroll, nothing stands still over the networks.
    #[test]
    fn the_list_page_scrolls_as_one_page() {
        // (the look is the process's: Studio worn under the lock, or a test of the default look
        // running beside it sees Studio)
        let _l = fp::look::hold_worn();
        studio_worn();
        assert_eq!(window(), (292, 1568));
        assert_eq!(state_rect(0), Rect::new(24, 292, 696, 464));
        assert_eq!(list_top(), 592);
        assert_eq!((row_rect(1, 0).y0, row_rect(1, 0).y1), (592 + 136, 592 + 136 + 128));
        assert_eq!(scan_rect(5, 0).y0, 592 + 5 * 136 - 8 + 48);
        for scroll in [0, 100, 300] {
            assert_eq!(state_rect(scroll).y0, 292 - scroll);
            assert_eq!(row_rect(0, scroll).y0, 592 - scroll);
            assert_eq!(scan_rect(5, scroll).y0, scan_rect(5, 0).y0 - scroll);
        }
        assert_eq!(max_scroll(5), 0, "five networks fit");
        // ten: the page goes as far as Scan again and 32 under it
        assert_eq!(scan_rect(10, max_scroll(10)).y1 + 64, 1568);
    }
}

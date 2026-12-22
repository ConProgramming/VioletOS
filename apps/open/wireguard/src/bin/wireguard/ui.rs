//! Faceplate front end. The same process owns the VPN packet descriptor and
//! keeps its engine running while the phone goes Home or opens another app.
use std::{fs, io, path::Path, sync::{Arc, atomic::{AtomicBool, Ordering}, mpsc::{self, Receiver, RecvTimeoutError, TryRecvError}}, time::{Duration, Instant}};
use violet::{
    Canvas, Screen, Rect, device,
    faceplate::{self as fp, Typography, parts, semantics::{publish, UiElement, UiTreeSnapshot}},
};
use wireguard_violet::engine::{Engine, CARRIER_RETRY};
use super::{DEFAULT_CONFIG, Device, load_profile, prepare_engine};

const IMPORT: &str = "/data/wireguard.import";
const APP: &str = "wireguard";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route { Unsupported, Off, Starting, Routing, Locked, Unknown }

impl Route {
    fn read() -> Self {
        match device::sys("vpn status").trim() {
            "unsupported" => Self::Unsupported,
            "off" => Self::Off,
            "starting" => Self::Starting,
            "routing" => Self::Routing,
            "locked" => Self::Locked,
            _ => Self::Unknown,
        }
    }

    fn can_connect(self) -> bool { matches!(self, Self::Off | Self::Locked) }
    fn can_stop(self) -> bool { matches!(self, Self::Starting | Self::Routing | Self::Locked) }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile { Ready, Missing, Invalid }

impl Profile {
    fn read() -> Self {
        match load_profile(Path::new(DEFAULT_CONFIG)) {
            Ok(_) => Self::Ready,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Self::Missing,
            Err(_) => Self::Invalid,
        }
    }

    fn title(self) -> &'static str {
        match self { Self::Ready => "Profile ready", Self::Missing => "No profile installed", Self::Invalid => "Profile invalid" }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action { Connect, Disconnect, Import, Remove }

impl Action {
    fn rect(self) -> Rect {
        match self {
            Self::Connect => fp::bounds(16.0, 263.0, 160.0, 54.0),
            Self::Disconnect => fp::bounds(184.0, 263.0, 160.0, 54.0),
            Self::Import => fp::bounds(16.0, 436.0, 160.0, 48.0),
            Self::Remove => fp::bounds(184.0, 436.0, 160.0, 48.0),
        }
    }

    fn label(self) -> &'static str {
        match self { Self::Connect => "Connect", Self::Disconnect => "Disconnect", Self::Import => "Import profile", Self::Remove => "Remove profile" }
    }

    fn id(self) -> &'static str {
        match self { Self::Connect => "connect", Self::Disconnect => "disconnect", Self::Import => "import", Self::Remove => "remove-profile" }
    }
}

struct App {
    route: Route,
    profile: Profile,
    staged: bool,
    engine: Option<Engine<Device>>,
    pending: Option<Pending>,
    authenticated: bool,
    notice: String,
    confirm_remove: bool,
}

struct Pending {
    result: Receiver<io::Result<Engine<Device>>>,
    cancelled: Arc<AtomicBool>,
}

impl Drop for Pending {
    fn drop(&mut self) { self.cancelled.store(true, Ordering::Release); }
}

impl App {
    fn new() -> Self {
        Self { route: Route::read(), profile: Profile::read(), staged: Path::new(IMPORT).is_file(),
            engine: None, pending: None, authenticated: false, notice: String::new(), confirm_remove: false }
    }

    fn refresh(&mut self, profile: bool) -> bool {
        let route = Route::read();
        let staged = Path::new(IMPORT).is_file();
        let new_profile = if profile { Profile::read() } else { self.profile };
        let changed = self.route != route || self.staged != staged || self.profile != new_profile;
        self.route = route;
        self.staged = staged;
        self.profile = new_profile;
        changed
    }

    fn enabled(&self, action: Action) -> bool {
        match action {
            Action::Connect => self.pending.is_none() && self.engine.is_none() && self.profile == Profile::Ready && self.route.can_connect(),
            Action::Disconnect => self.pending.is_some() || self.engine.is_some() || self.route.can_stop(),
            Action::Import => self.pending.is_none() && self.engine.is_none() && !matches!(self.route, Route::Starting | Route::Routing),
            Action::Remove => self.profile != Profile::Missing && self.pending.is_none() && self.engine.is_none() && !matches!(self.route, Route::Starting | Route::Routing),
        }
    }

    fn connect(&mut self) -> io::Result<()> {
        let config = load_profile(Path::new(DEFAULT_CONFIG))?;
        // Claim synchronously, then hand the single descriptor to the worker.
        // A subsequent owner STOP revokes this claim, even if DNS is pending.
        let port = Device::open()?;
        let (send, result) = mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = cancelled.clone();
        std::thread::Builder::new().spawn(move || {
            let _ = send.send(prepare_engine(config, port, &worker_cancelled));
        })?;
        self.pending = Some(Pending { result, cancelled });
        Ok(())
    }

    fn activate(&mut self, action: Action) {
        self.refresh(true);
        if !self.enabled(action) { return; }
        if action != Action::Remove { self.confirm_remove = false; }
        self.notice.clear();
        match action {
            Action::Connect => if let Err(error) = self.connect() {
                self.notice = format!("Unable to start VPN. {error}");
            },
            Action::Disconnect => {
                if device::sys("vpn stop").trim() == "ok" {
                    self.pending = None;
                    self.engine = None;
                    self.authenticated = false;
                    self.notice = "VPN disconnected by owner.".into();
                } else {
                    self.notice = "Unable to stop VPN. Keep this app in front and unlock the phone.".into();
                }
            },
            Action::Import => {
                // Both filenames are in the image app's private flat /data
                // namespace. Validate before replacing the active profile.
                match load_profile(Path::new(IMPORT)).and_then(|_| fs::rename(IMPORT, DEFAULT_CONFIG)) {
                    Ok(()) => self.notice = "Profile imported. Tap Connect when ready.".into(),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => self.notice = "Stage an owner-issued WireGuard config first at /data/wireguard.import.".into(),
                    Err(error) => self.notice = format!("Profile import failed. {error}"),
                }
            }
            Action::Remove if !self.confirm_remove => {
                self.confirm_remove = true;
                self.notice = "Tap Confirm removal to delete the saved profile.".into();
            }
            Action::Remove => {
                self.confirm_remove = false;
                match fs::remove_file(DEFAULT_CONFIG) {
                    Ok(()) => self.notice = "Saved profile removed.".into(),
                    Err(_) => self.notice = "Could not remove the saved profile.".into(),
                }
            }
        }
        self.refresh(true);
    }

    fn tick(&mut self) -> (bool, bool) {
        if let Some(pending) = &self.pending {
            match pending.result.try_recv() {
                Ok(result) => {
                    self.pending = None;
                    self.route = Route::read();
                    match result {
                        Ok(engine) => self.engine = Some(engine),
                        Err(error) => self.notice = format!("Unable to start VPN. {error}"),
                    }
                    return (false, true);
                }
                Err(TryRecvError::Disconnected) => {
                    self.pending = None;
                    self.route = Route::read();
                    self.notice = "VPN setup ended. Check the route state and retry.".into();
                    return (false, true);
                }
                Err(TryRecvError::Empty) => return (false, false),
            }
        }
        let Some(engine) = self.engine.as_mut() else { return (false, false); };
        match engine.step() {
            Ok(moved) => {
                let up = engine.handshake_age().is_some();
                let changed = up != self.authenticated;
                self.authenticated = up;
                (moved, changed)
            }
            Err(_) => {
                self.engine = None;
                self.authenticated = false;
                self.route = Route::read();
                self.notice = if self.route == Route::Off {
                    "VPN disconnected by owner.".into()
                } else {
                    "VPN connection ended. Network traffic remains locked until you reconnect or disconnect.".into()
                };
                (false, true)
            }
        }
    }

    fn status(&self) -> (&'static str, &'static str, violet::Color) {
        let roles = fp::g();
        if self.pending.is_some() && self.route == Route::Off {
            return ("Preparing VPN", "The peer is being prepared. Traffic uses its usual route until protection starts.", roles.caution);
        }
        match (self.route, self.authenticated) {
            (Route::Off, _) => ("Disconnected", "Network uses its usual route.", roles.ink_3),
            (Route::Starting, _) => ("Starting", "Violet is preparing the tunnel. Traffic is protected from direct egress.", roles.caution),
            (Route::Routing, true) => ("Connected", "Authenticated WireGuard tunnel. IPv4 traffic and DNS use the VPN.", roles.active),
            (Route::Routing, false) => ("Connecting", "Awaiting authenticated peer. Direct network traffic is blocked.", roles.caution),
            (Route::Locked, _) if self.engine.as_ref().is_some_and(Engine::carrier_down) =>
                ("Waiting for Wi-Fi", "Traffic stays blocked. The tunnel will retry when its carrier returns.", roles.caution),
            (Route::Locked, _) => ("Traffic locked", "VPN stopped or lost its transport. Reconnect or disconnect to restore network access.", roles.fault),
            (Route::Unsupported, _) => ("Unavailable", "This Violet network stack has no native VPN interface.", roles.ink_3),
            (Route::Unknown, _) => ("Unknown", "Unable to read the trusted network status.", roles.caution),
        }
    }

    fn control(&self, canvas: &mut Canvas, fonts: &Typography, action: Action, pressed: Option<Action>) {
        let rect = action.rect();
        let scale = fp::SCALE;
        let enabled = self.enabled(action);
        let tone = if !enabled { parts::Tone::Quiet } else if action == Action::Connect { parts::Tone::Accent } else { parts::Tone::Key };
        parts::key(canvas, fonts, rect.x0 as f32 / scale, rect.y0 as f32 / scale,
            rect.width() as f32 / scale, rect.height() as f32 / scale, self.action_label(action), None, tone, pressed == Some(action) && enabled);
    }

    fn action_label(&self, action: Action) -> &'static str {
        if action == Action::Remove && self.confirm_remove { "Confirm removal" } else { action.label() }
    }

    fn draw(&self, canvas: &mut Canvas, fonts: &Typography, pressed: Option<Action>) {
        let roles = fp::g();
        parts::ground(canvas);
        parts::title(canvas, fonts, "WireGuard", false);
        fp::tile(canvas, fp::bounds(16.0, 103.0, 328.0, 144.0), roles.recess);
        let (status, detail, lamp) = self.status();
        canvas.circle(fp::px(35.0) as f32, fp::px(122.0) as f32, fp::px(5.0) as f32, lamp);
        parts::one_line(canvas, fonts, fp::t().label, "System VPN", 48.0, 115.0, 280.0, roles.ink_2);
        parts::one_line(canvas, fonts, fp::t().readout_md, status, 28.0, 142.0, 300.0, roles.ink_1);
        parts::note(canvas, fonts, detail, 28.0, 185.0, 300.0);
        self.control(canvas, fonts, Action::Connect, pressed);
        self.control(canvas, fonts, Action::Disconnect, pressed);

        parts::group_label(canvas, fonts, "Configuration", 16.0, 360.0, 328.0);
        parts::one_line(canvas, fonts, fp::t().readout_sm, self.profile.title(), 16.0, 384.0, 328.0, roles.ink_1);
        parts::one_line(canvas, fonts, fp::t().label,
            if self.staged { "An owner-staged profile is available." } else { "IPv4 tunnel · IPv6 blocked" },
            16.0, 414.0, 328.0, roles.ink_2);
        self.control(canvas, fonts, Action::Import, pressed);
        self.control(canvas, fonts, Action::Remove, pressed);
        parts::note(canvas, fonts, "Transfer your existing WireGuard configuration using the owner link, then tap Import profile. Key material is hidden.", 16.0, 500.0, 328.0);
        if !self.notice.is_empty() {
            fp::plate(canvas, fp::bounds(16.0, 568.0, 328.0, 112.0), roles.recess);
            parts::note(canvas, fonts, &self.notice, 28.0, 584.0, 300.0);
        }
        fp::home_indicator(canvas);
    }

    fn publish(&self) {
        let (status, _, color) = self.status();
        let mut state = UiElement::from_rect("status", "status", status, fp::bounds(16.0, 103.0, 328.0, 144.0));
        state.color = Some(color);
        state.value = Some(status.into());
        let mut elements = vec![state, UiElement::from_rect("profile", "status", self.profile.title(), fp::bounds(16.0, 384.0, 328.0, 45.0))];
        for action in [Action::Connect, Action::Disconnect, Action::Import, Action::Remove] {
            if self.enabled(action) {
                elements.push(UiElement::from_rect(action.id(), "button", self.action_label(action), action.rect()));
            }
        }
        let _ = publish(&UiTreeSnapshot { app: APP.into(), elements, ..Default::default() });
    }
}

pub fn run() -> io::Result<()> {
    let mut app = App::new();
    let mut screen = Screen::open()?;
    let events = violet::events()?;
    let mut canvas = screen.canvas();
    let fonts = Typography::load();
    let mut active = true;
    let mut pressed = None;
    let mut dirty = true;
    let mut next_refresh = Instant::now();
    loop {
        let (moved, changed) = app.tick();
        dirty |= changed;
        if active && Instant::now() >= next_refresh {
            dirty |= app.refresh(app.engine.is_none() && app.pending.is_none());
            next_refresh = Instant::now() + Duration::from_millis(700);
        }
        if active && dirty {
            app.draw(&mut canvas, &fonts, pressed);
            screen.show_all(&canvas);
            app.publish();
            dirty = false;
        }
        let wait = if moved { Duration::ZERO }
            else if app.engine.as_ref().is_some_and(Engine::carrier_down) { CARRIER_RETRY }
            else if app.engine.is_some() || app.pending.is_some() { Duration::from_millis(10) }
            else { Duration::from_millis(250) };
        let event = match events.recv_timeout(wait) {
            Ok(event) => event,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        };
        if event.kind == device::LIFECYCLE {
            match event.value {
                device::FOCUS_LOST => { active = false; pressed = None; app.confirm_remove = false; }
                device::FOCUS_GAINED => { active = true; fp::refresh(); app.refresh(true); dirty = true; }
                device::QUIT => return Ok(()),
                _ => {}
            }
            continue;
        }
        if !active { continue; }
        match event.kind {
            device::TOUCH_DOWN => {
                pressed = [Action::Connect, Action::Disconnect, Action::Import, Action::Remove].into_iter()
                    .find(|&action| app.enabled(action) && action.rect().contains(event.x, event.y));
                dirty = pressed.is_some();
            }
            device::TOUCH_MOVE if pressed.is_some_and(|action| !action.rect().contains(event.x, event.y)) => {
                pressed = None;
                dirty = true;
            }
            device::TOUCH_UP => {
                if let Some(action) = pressed.take().filter(|action| action.rect().contains(event.x, event.y)) {
                    app.activate(action);
                }
                dirty = true;
            }
            _ => {}
        }
    }
}

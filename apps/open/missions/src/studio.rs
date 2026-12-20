//! Missions in Studio (faceplate os/apps/missions.js, `missionsLook: studio`; the owner-missions,
//! owner-missions-board, owner-missions-built and owner-mission-page pictures): what is open to
//! build in Violet, who has built the most, and what is built already.
//!
//! Every page is in Studio's one order: its name small and centred, one big thin figure and what
//! it counts, then rows of grey tiles 4 apart (both lines in full ink, a line picture or the
//! person's picture at the right). The three places are one grey container at the foot with a
//! white tile inside that slides to the chosen place on a spring (a tap, or the finger carries
//! it along). What scrolls runs on under the foot and the ground comes in over its last (fp::studio::foot_edge, head_edge). A mission's
//! page comes from the right (the one movement, as Settings' pages) and goes back with Not now
//! or the finger from the left edge; Build with Violet takes the mission on and hands it to
//! the agent.
//!
//! (9 Dec, the owner: "how it looks when you tap on a person in the leaderboard ... I want that
//! screen we designed in the OS there"; faceplate missions.js `personPage`, owner-missions-person
//! and owner-missions-person-you) A person on the leaderboard opens their page the same way: their
//! picture 96 across, their name, their place, their points as the figure, and what they shipped
//! (the leaderboard's own record of each, `made`), each a row with the black tick; Back to the
//! leaderboard at the foot, and on your own page Change your GitHub name over it.
//!
//! Drawn once per change: a frame is drawn only while something moves (a scroll, the thumb, a
//! page on its way, the agent's ring in a key, in its own box only).
//!
//! What it shows is the live Missions app's (main.rs): the GitHub issues, the contributors'
//! leaderboard and the missions taken on; Build with Violet hands the mission's brief to the
//! agent as the Mission Board does (model::compose_agent_prompt, which for an Apps mission
//! asks for the build and install flow).
use crate::data::{self, Mission, BUILT, FIRST, KINDS};
use crate::faceplate::Action;
use crate::{pic, MissionsApp};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};
use violet::{
    device::{self, TOUCH_DOWN, TOUCH_MOVE, TOUCH_UP},
    faceplate::{
        self as fp,
        ring::{self, Mode},
        scroll::{self, Scroller},
        spring::{rubberband, Glide, Motion, Tracker},
        studio::{self, GROUND, INK, PRESSED, TILE},
        tokens::{gesture, spring},
        Style, Typography, SCALE,
    },
    Canvas, Color, Rect, Screen,
};

const NAMES: [&str; 3] = ["Missions", "Leaderboard", "Built"];
/// (9 Dec, the owner: "the bottom padding from buttons is not the same as the left and right";
/// faceplate aa0385b, one rule for every foot in Studio) the places and the keys at the foot stand
/// 12 from the screen's sides and 12 from its bottom; keys one over the other 4 apart.
const SIDE: f32 = studio::FOOT_SIDE;
const KEYS_GAP: f32 = 4.0;
/// The places' container: 56 high, 12 over the bottom edge; what scrolls stands above it.
const FOOT: f32 = 800.0 - studio::FOOT_BOTTOM - studio::PLACES_H;
/// A page with keys at its foot: two keys 63 high, 4 apart, 12 over the bottom edge.
const KEYS_TOP: f32 = 800.0 - studio::FOOT_BOTTOM - 63.0 - KEYS_GAP - 63.0;
const KEY_H: f32 = 63.0;
/// How far over its foot what scrolls fades (`--studio-foot-mask`, faceplate e5e53c9).
const FADE: f32 = fp::studio::FOOT_EDGE;
// Studio's translucent inks (black at 56 % and 44 %, the join row's dash at 32 %) as they stand
// on the white and on a tile: the canvas prints text in an opaque colour (its alpha is not
// read), so the shared studio::SOFT and FAINT would print black.
const SOFT_ON_WHITE: Color = 0xFF707070;
const SOFT_ON_TILE: Color = 0xFF6A6A6A;
const FAINT_ON_WHITE: Color = 0xFF8F8F8F;
const FAINTER: Color = 0xFFA3A3A3;
/// The page's header: its name, the figure, what the figure counts; rows begin at 284.
/// (9 Dec, the owner: every first page's name at the Recorder's and Notes' height; faceplate
/// c77c259 interactions.studioTitle) the name 12 lower, and all under it with it (owner-missions,
/// owner-mission-page, owner-missions-board and -built at aa0385b: the figure 132, its line 209,
/// the first row 284)
const NAME_TOP: f32 = 60.0;
const FIGURE_TOP: f32 = 138.0;
const SAY_TOP: f32 = 208.0;
const ROWS_TOP: f32 = 284.0;
/// The scroll's padding at its foot.
const PAD_FOOT: f32 = 56.0;
/// The right of a row: its picture 30 in from the row's edge.
const PIC_X: f32 = 360.0 - studio::EDGE - 30.0;
/// (9 Dec) A person's page (owner-missions-person): their picture 96 across at the top, 60 down
/// (the page's name's own place); their name 10 + 6 under it (`.ms-who-top`: the picture's 10
/// below it, the grid's gap of 6), their place 6 under that; the figure 40 under the place
/// (`margin-top: 40px`). All under the name stands this much lower than on a first page.
const PERSON_PIC: f32 = 96.0;
const PERSON_PIC_TOP: f32 = 60.0;
const PERSON_NAME_TOP: f32 = PERSON_PIC_TOP + PERSON_PIC + 10.0 + 6.0;
const PERSON_LINE_TOP: f32 = PERSON_NAME_TOP + 22.0 + 6.0;
const PERSON_DROP: f32 = PERSON_LINE_TOP + 20.0 + 40.0 - FIGURE_TOP;
/// The one key at the foot of a page that has one (Back to the leaderboard, Back to Missions).
const KEY_TOP: f32 = 800.0 - studio::FOOT_BOTTOM - KEY_H;
/// (9 Dec) The leaderboard's Retry: under its words (the figure's place and the line under it).
const RETRY_TOP: f32 = 262.0;

/// The one plain size, 14/20. The reference sets it at -0.008 em in Inter Variable (whose
/// text cut is a little narrower than the static Inter here); -0.0095 lands its lines' ends
/// where the reference's are (studio::text_style carries the Faceplate body's -0.011).
fn body() -> Style {
    Style { tracking_em: -0.0095, ..studio::text_style() }
}

/// A page's name, 17/22 (-0.005 em).
fn title() -> Style {
    fp::t().title
}

/// The thin figures: the page's big one (64, -0.01 em), a place (34) and points (24) at the
/// row's tracking (-0.112 px, inherited from the 14 of the page).
fn thin(size: f32, line: f32) -> Style {
    let tracking = if size >= 64.0 { -0.01 } else { -0.112 / size };
    Style { size, line, weight: 300, tracking_em: tracking, ..body() }
}

/// The figures are tabular (`font-variant-numeric: tabular-nums`): every digit, and the plus,
/// stands in a cell of Inter's tabular width (0.5948 em, measured on the reference: 38.07 at
/// 64), its glyph in the middle. Other characters keep their own advance.
fn tabular(ch: char) -> bool {
    ch.is_ascii_digit() || ch == '+'
}

fn tab_width(f: &Typography, style: Style, text: &str) -> f32 {
    let track = style.tracking_em * style.size;
    let mut w = 0.0;
    for ch in text.chars() {
        w += if tabular(ch) { 0.5948 * style.size + track } else { f.width(style, ch.encode_utf8(&mut [0; 4])) };
    }
    w
}

fn tab_label(cv: &mut Canvas, f: &Typography, style: Style, text: &str, x: f32, top: f32, ink: Color) -> f32 {
    let track = style.tracking_em * style.size;
    let cell = 0.5948 * style.size;
    let mut at = x;
    for ch in text.chars() {
        let s = ch.encode_utf8(&mut [0; 4]).to_string();
        let w = f.width(style, &s);
        if tabular(ch) {
            f.label(cv, style, &s, at + (cell + track - w) / 2.0, top, ink);
            at += cell + track;
        } else {
            f.label(cv, style, &s, at, top, ink);
            at += w;
        }
    }
    at - x
}

/// Words in the plain size at (x, top): one line, cut with … to `w` (9 Dec, the owner: "long
/// names: instead of wrapping and the pill getting larger, add … at the end").
fn words(cv: &mut Canvas, f: &Typography, text: &str, x: f32, top: f32, w: f32, ink: Color) {
    fp::parts::one_line(cv, f, body(), text, x, top, w, ink);
}

/// The room of a row's words beside its picture (`.ms-row`: 32 in, 30 from its end, 16 to the
/// picture): 344 less those and the picture's width.
fn room(picture: f32) -> f32 {
    360.0 - 2.0 * studio::EDGE - studio::IN - 30.0 - 16.0 - picture
}

/// Words broken into lines no wider than `w` (the browser's greedy break at spaces; two points
/// of room, as the static Inter here sets a line a point or two wider than the reference's).
fn wrap(f: &Typography, style: Style, text: &str, w: f32) -> Vec<String> {
    let w = w + 2.0;
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        let trial = if line.is_empty() { word.to_string() } else { format!("{line} {word}") };
        if !line.is_empty() && f.width(style, &trial) > w {
            lines.push(std::mem::replace(&mut line, word.to_string()));
        } else {
            line = trial;
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// What a touch can press (a mission by its issue's number).
#[derive(Clone, Copy, PartialEq, Debug)]
enum Hit {
    Mission(u64),
    SeeAll(usize),
    Join,
    Take(u64),
    NotNow,
    /// (9 Dec) A person on the leaderboard (their place in it): their page.
    Person(usize),
    /// On your own page: Change your GitHub name.
    ChangeName,
    /// (9 Dec) The leaderboard could not be fetched: fetch it again.
    Retry,
}

enum Body {
    /// A mission: its name, its points and size, its picture.
    Mission(u64),
    /// A person on the board (their place in the leaderboard), you or not.
    Person(usize, bool),
    /// You, with a GitHub name the board does not know yet.
    Off(String),
    /// You, before your GitHub name is known: the field (its words wrapped).
    Join(Vec<String>),
    /// What is built: its name (one line) and kind.
    Done(String, &'static str),
    /// (9 Dec) What a person shipped, on their page: its name (one line), "Completed", both in ink.
    Made(String),
    /// A mission taken on, in progress: the agent's ring.
    Going(u64),
    /// A mission's box: its label in its colour, its words, and the mission's picture.
    Text(&'static str, Color, Vec<String>, Option<&'static str>),
}

struct Row {
    top: f32,
    h: f32,
    body: Body,
    hit: Option<Hit>,
    fill: Color,
}

struct Group {
    /// The group's box (36 high with See all, else 20); its words stand 8 down in the first.
    top: f32,
    text: &'static str,
    see_all: Option<usize>,
}

struct Key {
    y: f32,
    word: &'static str,
    dark: bool,
    ring: bool,
    hit: Hit,
}

/// One page laid out, in points from the top of what scrolls.
struct Page {
    /// (9 Dec) A person's page: whose picture stands over the name, and their place under it.
    person: Option<(String, String)>,
    name: String,
    figure: (String, &'static str),
    /// What the figure counts, in lines no wider than the page (344).
    say: Vec<String>,
    groups: Vec<Group>,
    rows: Vec<Row>,
    height: f32,
    /// How much of the screen scrolls (down to the foot or the keys).
    view: f32,
    keys: Vec<Key>,
    /// A group's name was the last thing laid out: the next row begins right under it.
    fresh: bool,
}

impl Page {
    fn new(f: &Typography, name: String, figure: (String, &'static str), say: String, view: f32) -> Self {
        let say = wrap(f, body(), &say, 360.0 - 2.0 * studio::EDGE);
        let height = ROWS_TOP + 20.0 * (say.len().max(1) - 1) as f32;
        Page { person: None, name, figure, say, groups: Vec::new(), rows: Vec::new(), height, view, keys: Vec::new(), fresh: true }
    }
    /// A person's page: `who`'s picture over the name and `place` under it, and all else lower.
    fn of_person(f: &Typography, who: &str, place: String, name: String, figure: (String, &'static str), say: String, view: f32) -> Self {
        let mut p = Page::new(f, name, figure, say, view);
        p.person = Some((who.to_string(), place));
        p.height += PERSON_DROP;
        p
    }
    /// How much lower than on a first page the figure and all under it stand.
    fn drop(&self) -> f32 {
        if self.person.is_some() { PERSON_DROP } else { 0.0 }
    }
    /// A group's name (and See all) after the last row; the rows that follow begin under it.
    fn group(&mut self, text: &'static str, see_all: Option<usize>) -> f32 {
        let top = if self.rows.is_empty() && self.groups.is_empty() { self.height } else { self.height + 32.0 };
        self.groups.push(Group { top, text, see_all });
        let h = if see_all.is_some() { 36.0 } else { 20.0 };
        self.height = top + h + 10.0;
        self.fresh = true;
        self.height
    }
    fn row(&mut self, h: f32, body: Body, hit: Option<Hit>, fill: Color) {
        let top = if self.fresh { self.height } else { self.height + studio::gap() };
        self.fresh = false;
        self.rows.push(Row { top, h, body, hit, fill });
        self.height = top + h;
    }
    fn end(mut self) -> Self {
        self.height += PAD_FOOT;
        self
    }
    fn max(&self) -> f32 {
        (self.height - self.view).max(0.0)
    }
}

/// What is in front: the places, or a page over them.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Scr {
    Main,
    Mission(u64),
    Kind(usize),
    /// (9 Dec) A person's page (their place on the leaderboard).
    Person(usize),
}

struct Over {
    scr: Scr,
    scroll: Scroller,
}

/// A finger that came down on something.
#[derive(Default)]
struct Down {
    at: (f32, f32),
    /// It came down in what scrolls (else on a key, or the places).
    in_list: bool,
    /// It carries the places' white tile.
    on_places: bool,
    moved: bool,
}

pub struct App {
    place: usize,
    /// Where the white tile stands, in places (a fraction while it slides).
    thumb: Motion,
    lists: [Scroller; 3],
    stack: Vec<Over>,
    pressed: Option<Hit>,
    /// (9 Dec, item 38) the key let go, fading back from its pressed tone (interactions.press)
    fading: fp::parts::Fading<Hit>,
    down: Option<Down>,
    github: String,
    /// The live missions, the leaderboard (name, points), the missions taken on, and what the
    /// fetches say while there is nothing to show (main.rs's AppState).
    missions: Vec<Mission>,
    people: Vec<(String, u32)>,
    /// What each of them shipped (the leaderboard's `made`), in the order of `people`.
    made: Vec<Vec<String>>,
    started: BTreeSet<u64>,
    loading: bool,
    board_loading: bool,
    board_error: Option<String>,
    faces: pic::Faces,
    began: Instant,
}

fn reduced() -> bool {
    fp::look().settings.is("reduce", "on")
}

/// A setting of Missions' own (not one of Appearance's).
fn own(key: &str) -> Option<String> {
    let v = violet::sys(&format!("get fp.{key}"));
    let v = v.trim();
    (!v.is_empty() && !v.starts_with("error")).then(|| v.to_string())
}

impl App {
    pub fn new(state: &crate::faceplate::AppState) -> Self {
        let mut app = App {
            place: 0,
            thumb: Motion::at(0.0),
            lists: [Scroller::new(FOOT, 0.0), Scroller::new(FOOT, 0.0), Scroller::new(FOOT, 0.0)],
            stack: Vec::new(),
            pressed: None,
            fading: Default::default(),
            down: None,
            github: String::new(),
            missions: Vec::new(),
            people: Vec::new(),
            made: Vec::new(),
            started: BTreeSet::new(),
            loading: false,
            board_loading: false,
            board_error: None,
            faces: pic::Faces::new(std::iter::empty::<&str>()),
            began: Instant::now(),
        };
        app.read();
        app.sync(state);
        app
    }

    /// Your GitHub name (the owner's own until another is given; none before it is known).
    fn read(&mut self) {
        self.github = if own("missionsGithubOn").as_deref() == Some("not yet") {
            String::new()
        } else {
            own("missionsGithub").unwrap_or_else(|| "Leanderlorenzo".into()).trim_start_matches('@').to_string()
        };
    }

    /// What the live app knows now: the missions, the leaderboard, what was taken on. A page of
    /// a mission that is no longer there closes.
    pub fn sync(&mut self, state: &crate::faceplate::AppState) {
        self.missions = state.missions.iter().map(Mission::from_model).collect();
        let people = data::people(&state.contributors);
        if people != self.people {
            self.faces = pic::Faces::new(people.iter().map(|(n, _)| n.as_str()));
            // a person's page open stays on that person, wherever the board now has them (gone
            // from it, their page closes)
            let (old, new) = (&self.people, &people);
            self.stack.retain_mut(|o| match o.scr {
                Scr::Person(i) => match old.get(i).and_then(|(n, _)| new.iter().position(|(m, _)| m == n)) {
                    Some(at) => {
                        o.scr = Scr::Person(at);
                        true
                    }
                    None => false,
                },
                _ => true,
            });
            self.people = people;
        }
        self.made = self.people.iter().map(|(n, _)| state.contributors.iter().find(|c| &c.handle == n).map(|c| c.made.clone()).unwrap_or_default()).collect();
        self.started = state.started.clone();
        self.loading = state.loading;
        self.board_loading = state.board_loading;
        self.board_error = state.board_error.clone();
        let missions = &self.missions;
        self.stack.retain(|o| match o.scr {
            Scr::Mission(n) => missions.iter().any(|m| m.number == n),
            _ => true,
        });
    }

    fn get(&self, number: u64) -> Option<&Mission> {
        self.missions.iter().find(|m| m.number == number)
    }

    fn is_taken(&self, m: &Mission) -> bool {
        self.started.contains(&m.number)
    }

    /// The missions still open, of a kind.
    fn open_of<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = &'a Mission> + 'a {
        self.missions.iter().filter(move |m| !m.closed && m.kind == kind)
    }

    fn scr(&self) -> Scr {
        self.stack.last().map_or(Scr::Main, |o| o.scr)
    }

    fn list(&mut self) -> &mut Scroller {
        match self.stack.last_mut() {
            Some(o) => &mut o.scroll,
            None => &mut self.lists[self.place],
        }
    }

    fn list_ref(&self) -> &Scroller {
        match self.stack.last() {
            Some(o) => &o.scroll,
            None => &self.lists[self.place],
        }
    }

    // ------------------------------------------------------------ the pages

    fn page(&self, f: &Typography, scr: Scr) -> Page {
        match scr {
            Scr::Main => match self.place {
                0 => self.missions(f),
                1 => self.board(f),
                _ => self.built(f),
            },
            Scr::Mission(i) => self.mission(f, i),
            Scr::Kind(k) => self.kind(f, k),
            Scr::Person(i) => self.person(f, i),
        }
    }

    /// Your points, and what it takes to pass the one ahead; the open missions by kind (the
    /// first two of each, the featured first: See all has every one).
    fn missions(&self, f: &Typography) -> Page {
        let st = data::standing(&self.people, &self.github);
        let say = if self.github.is_empty() {
            "your points, once the Leaderboard knows your GitHub name".to_string()
        } else if let Some((n, _)) = &st.ahead {
            format!("your points, {} more to pass @{n}", data::pts(st.to_pass))
        } else if self.people.is_empty() {
            "your points".to_string()
        } else {
            "your points: you lead".to_string()
        };
        let mut p = Page::new(f, "Missions".into(), (data::pts(st.mine), "pt"), say, FOOT);
        for (k, kind) in KINDS.iter().enumerate() {
            let list: Vec<u64> = self.open_of(kind).take(FIRST).map(|m| m.number).collect();
            if list.is_empty() {
                continue;
            }
            p.group(kind, Some(k));
            for n in list {
                p.row(studio::ROW_H, Body::Mission(n), Some(Hit::Mission(n)), TILE);
            }
        }
        p.end()
    }

    /// The place first, then the person and their points; you in the chosen tone.
    fn board(&self, f: &Typography) -> Page {
        let people = &self.people;
        let st = data::standing(people, &self.github);
        let h = studio::ROW_H;
        if people.is_empty() {
            // nothing fetched yet (or no network): what the fetch says
            let say = match (&self.board_error, self.board_loading) {
                (_, true) => "the leaderboard is on its way".to_string(),
                (Some(e), false) => e.clone(),
                (None, false) => "no one is on the leaderboard yet".to_string(),
            };
            let failed = self.board_error.is_some() && !self.board_loading;
            let mut p = Page::new(f, "Leaderboard".into(), ("\u{2013}".into(), ""), say, FOOT);
            if failed {
                // (9 Dec, the owner's phone: the words said "tap Retry" and there was nothing to
                // tap) the key the words ask for, under them, a white one as Not now
                p.keys.push(Key { y: RETRY_TOP, word: "Retry", dark: false, ring: false, hit: Hit::Retry });
            }
            return p.end();
        }
        if self.github.is_empty() {
            // (8 Dec) without your GitHub name: the leader at the top, and the fourth row a field
            let say = format!("@{} leads · {} people have built Violet", people[0].0, people.len());
            let mut p = Page::new(f, "Leaderboard".into(), (data::pts(people[0].1), "pt"), say, FOOT);
            for i in 0..people.len().min(3) {
                p.row(h, Body::Person(i, false), Some(Hit::Person(i)), TILE);
            }
            // the words beside the field: 282 in the row, less the place (46), the picture (34: the
            // row's own size for a picture wins over the field's 44) and two gaps
            let lines = wrap(f, body(), "To see your place. It stays on this phone.", 282.0 - 46.0 - 34.0 - 32.0);
            let jh = h.max(20.0 * (lines.len() + 1) as f32);
            p.row(jh, Body::Join(lines), Some(Hit::Join), TILE);
            for i in 3..people.len() {
                p.row(h, Body::Person(i, false), Some(Hit::Person(i)), TILE);
            }
            return p.end();
        }
        let (figure, say) = match &st.ahead {
            Some((n, _)) => (data::pts(st.to_pass), format!("points to pass @{n}")),
            None => ("0".into(), "you lead".into()),
        };
        let mut p = Page::new(f, "Leaderboard".into(), (figure, "pt"), say, FOOT);
        let you = |p: &mut Page, i: usize| p.row(h, Body::Person(i, Some(i) == st.at), Some(Hit::Person(i)), if Some(i) == st.at { studio::CHOSEN } else { TILE });
        match st.at {
            Some(at) if at <= 2 => (0..people.len()).for_each(|i| you(&mut p, i)),
            // (8 Dec, the owner: "1, 2, 3, and then the 4th position is you with your place
            // standing there, and then below it comes place 4")
            _ => {
                (0..people.len().min(3)).for_each(|i| you(&mut p, i));
                match st.at {
                    Some(at) => you(&mut p, at),
                    None => p.row(h, Body::Off(self.github.clone()), None, studio::CHOSEN),
                }
                (3..people.len()).filter(|&i| Some(i) != st.at).for_each(|i| you(&mut p, i));
            }
        }
        p.end()
    }

    /// What is done, each with the black tick (the missions closed on GitHub, then what the
    /// design lists as built); what was taken on, in progress, with the ring.
    fn built(&self, f: &Typography) -> Page {
        let going: Vec<&Mission> = self.missions.iter().filter(|m| !m.closed && self.is_taken(m)).collect();
        let done: Vec<&Mission> = self.missions.iter().filter(|m| m.closed).collect();
        let still: u32 = going.iter().filter_map(|m| m.points).sum();
        let open = self.missions.iter().filter(|m| !m.closed).count();
        let mut p = if going.is_empty() {
            Page::new(f, "Built".into(), ((BUILT.len() + done.len()).to_string(), ""), format!("missions completed, {open} still open"), FOOT)
        } else {
            let n = going.len();
            Page::new(f, "Built".into(), (data::pts(still), "pt"), format!("still to come from {n} {} in progress", if n == 1 { "mission" } else { "missions" }), FOOT)
        };
        if !going.is_empty() {
            p.group("In progress", None);
            for m in &going {
                p.row(studio::ROW_H, Body::Going(m.number), Some(Hit::Mission(m.number)), TILE);
            }
        }
        p.group("Completed", None);
        // (9 Dec) a name too long for its row is cut with …: the row never grows
        let mut row = |name: &str, kind: &'static str| p.row(studio::ROW_H, Body::Done(name.to_string(), kind), None, TILE);
        for m in &done {
            row(&m.name, m.kind);
        }
        for (name, kind) in BUILT {
            row(name, kind);
        }
        p.end()
    }

    /// A mission's page: what it is worth, the problem and the goal, and the two keys.
    fn mission(&self, f: &Typography, number: u64) -> Page {
        let Some(m) = self.get(number) else {
            return Page::new(f, String::new(), (String::new(), ""), String::new(), KEYS_TOP).end();
        };
        let worth = m.points.map_or("\u{2013}".to_string(), |p| format!("+{}", data::pts(p)));
        // (9 Dec, faceplate e5e53c9, the owner: "on Built, when you click Build with Violet it
        // should say Open Violet and take you to that chat where you are building it") a mission
        // already taken on opens the agent. Missions knows only that it was taken on: whether it
        // is being built, failed or never reached the Mac is the agent's to say, so no "Building"
        let going = self.is_taken(m);
        let title = if going { format!("{}.", m.name) } else { format!("Take on {}.", m.name) };
        let about = format!("{} · {}{}", m.kind, m.size, if going { " · taken on" } else { "" });
        // (9 Dec, the owner: "Missions: remove the share key"; faceplate aa0385b) nothing at the top right
        let mut p = Page::new(f, title, (worth, "pt"), about, KEYS_TOP);
        let boxed = |label, ink, text: &str, icon: Option<&'static str>| {
            let w = 282.0 - if icon.is_some() { 34.0 + 16.0 } else { 0.0 };
            let lines = wrap(f, body(), text, w);
            let h = (24.0 + 20.0 + 8.0 + 20.0 * lines.len() as f32 + 24.0).max(studio::ROW_H);
            (h, Body::Text(label, ink, lines, icon))
        };
        let (h, b) = boxed("The problem", studio::PROBLEM, &m.today, Some(m.icon));
        p.row(h, b, None, TILE);
        let (h, b) = boxed("Goal", studio::GOAL, &m.builds, None);
        p.row(h, b, None, TILE);
        p.keys.push(Key { y: KEYS_TOP, word: if going { "Open Violet" } else { "Build with Violet" }, dark: true, ring: true, hit: Hit::Take(number) });
        p.keys.push(Key { y: KEYS_TOP + KEY_H + KEYS_GAP, word: "Not now", dark: false, ring: false, hit: Hit::NotNow });
        p.end()
    }

    /// See all: every open mission of a kind, most points first.
    fn kind(&self, f: &Typography, k: usize) -> Page {
        let mut list: Vec<&Mission> = self.open_of(KINDS[k]).collect();
        list.sort_by_key(|m| std::cmp::Reverse(m.points.unwrap_or(0)));
        let total: u32 = list.iter().filter_map(|m| m.points).sum();
        let top = KEY_TOP;
        let mut p = Page::new(f, KINDS[k].into(), (data::pts(total), "pt"), format!("points open in {} missions", list.len()), top);
        for m in list {
            p.row(studio::ROW_H, Body::Mission(m.number), Some(Hit::Mission(m.number)), TILE);
        }
        p.keys.push(Key { y: top, word: "Back to Missions", dark: true, ring: false, hit: Hit::NotNow });
        p.end()
    }

    /// (9 Dec, missions.js `personPage`) A person's page: their picture, their name (and "· you"
    /// on yours), their place on the board; their points as the figure and how many missions they
    /// completed; then what they shipped, each a row with the black tick. Back to the leaderboard
    /// is the dark key at the foot; on your own page Change your GitHub name stands over it.
    fn person(&self, f: &Typography, i: usize) -> Page {
        let Some((name, points)) = self.people.get(i) else {
            return Page::new(f, String::new(), (String::new(), ""), String::new(), KEY_TOP).end();
        };
        let me = data::standing(&self.people, &self.github).at == Some(i);
        let done = self.made.get(i).map_or(&[][..], |m| &m[..]);
        let view = if me { KEYS_TOP } else { KEY_TOP };
        let title = if me { format!("@{name} · you") } else { format!("@{name}") };
        let say = format!("{} {} completed", done.len(), if done.len() == 1 { "mission" } else { "missions" });
        let mut p = Page::of_person(f, name, format!("{} on the leaderboard", place(i)), title, (data::pts(*points), "pt"), say, view);
        for what in done {
            p.row(studio::ROW_H, Body::Made(what.clone()), None, TILE);
        }
        if me {
            p.keys.push(Key { y: KEYS_TOP, word: "Change your GitHub name", dark: false, ring: false, hit: Hit::ChangeName });
        }
        p.keys.push(Key { y: KEY_TOP, word: "Back to the leaderboard", dark: true, ring: false, hit: Hit::NotNow });
        p.end()
    }

    // ------------------------------------------------------------ drawing

    fn ring_t(&self) -> f64 {
        if reduced() {
            0.0
        } else {
            self.began.elapsed().as_secs_f64()
        }
    }

    /// The screen in front.
    fn draw(&self, cv: &mut Canvas, f: &Typography) {
        // (the key under the finger shows its press at once; let go, it fades back: Fading)
        self.fading.see(self.pressed);
        self.draw_scr(cv, f, self.scr(), self.list_ref().shown(), Some(&self.fading));
    }

    /// The page under the one in front, as it stands (for a page drawn back by the edge).
    fn draw_under(&self, cv: &mut Canvas, f: &Typography) {
        let n = self.stack.len();
        let (scr, off) = if n >= 2 { (self.stack[n - 2].scr, self.stack[n - 2].scroll.shown()) } else { (Scr::Main, self.lists[self.place].shown()) };
        self.draw_scr(cv, f, scr, off, None);
    }

    fn draw_scr(&self, cv: &mut Canvas, f: &Typography, scr: Scr, off: f32, pressed: Option<&fp::parts::Fading<Hit>>) {
        // how much of its press key `h` shows (the page under the one in front shows none)
        let tone = |h: Hit| pressed.map_or(0.0, |p| p.tone(h));
        let p = self.page(f, scr);
        studio::page(cv);
        // (9 Dec, evening, the scroll edge: faceplate 3b48da0) what scrolls runs on under the foot to
        // the screen's bottom edge, the places and the keys float over it; the ground comes in over
        // the last of it, and under the status band once the page is scrolled
        let dy = -fp::px(off);
        let o = dy as f32 / SCALE;
        cv.shifted(dy, |cv| self.content(cv, f, &p, o, &tone));
        let (head, foot) = studio::edges(off, p.max());
        studio::head_edge(cv, 0.0, studio::HEAD_EDGE, head);
        studio::foot_edge(cv, p.view, foot);
        for k in &p.keys {
            self.key(cv, f, k, tone(k.hit));
        }
        if scr == Scr::Main {
            places(cv, f, FOOT, &NAMES, self.thumb.value, self.place);
        }
        fp::home_indicator(cv);
    }

    /// What scrolls, moved by `o` (whole device pixels, in points), down to the screen's bottom
    /// edge (under the foot).
    fn content(&self, cv: &mut Canvas, f: &Typography, p: &Page, o: f32, tone: &dyn Fn(Hit) -> f32) {
        let view = 800.0;
        let (name_top, drop) = (if p.person.is_some() { PERSON_NAME_TOP } else { NAME_TOP }, p.drop());
        if let Some((who, place)) = &p.person {
            // (a person's page) their picture, and their place under their name
            self.faces.draw_big(cv, who, (360.0 - PERSON_PIC) / 2.0, PERSON_PIC_TOP + o);
            let w = f.width(body(), place);
            f.label(cv, body(), place, (180.0 - w / 2.0).round(), PERSON_LINE_TOP + o, SOFT_ON_WHITE);
        }
        let w = f.width(title(), &p.name);
        f.label(cv, title(), &p.name, ((360.0 - w) / 2.0).round(), name_top + o, INK);
        figure(cv, f, &p.figure.0, p.figure.1, FIGURE_TOP + drop + o);
        for (n, line) in p.say.iter().enumerate() {
            let w = f.width(body(), line);
            f.label(cv, body(), line, (180.0 - w / 2.0).round(), SAY_TOP + drop + 20.0 * n as f32 + o, SOFT_ON_WHITE);
        }
        for g in &p.groups {
            let y = g.top + o;
            if y > view || y + 36.0 < 0.0 {
                continue;
            }
            match g.see_all {
                Some(k) => {
                    let t = tone(Hit::SeeAll(k));
                    if t > 0.0 {
                        let w = f.width(body(), "See all") + 24.0;
                        cv.round_rect(studio::rect(360.0 - studio::EDGE - 20.0 - w, y, w, 36.0), studio::KEY_RADIUS * SCALE, studio::pressed_fill(GROUND, TILE, t));
                    }
                    group(cv, f, g.text, true, y + 8.0);
                }
                None => group(cv, f, g.text, false, y),
            }
        }
        for r in &p.rows {
            let y = r.top + o;
            if y > view || y + r.h < 0.0 {
                continue;
            }
            self.row(cv, f, r, y, r.hit.map_or(0.0, tone));
        }
    }

    fn row(&self, cv: &mut Canvas, f: &Typography, r: &Row, y: f32, pressed: f32) {
        let (x, w, h) = (studio::EDGE, 360.0 - 2.0 * studio::EDGE, r.h);
        studio::tile(cv, x, y, w, h, studio::pressed_fill(r.fill, PRESSED, pressed));
        let left = x + studio::IN;
        let lines = |cv: &mut Canvas, list: &[(&str, Color)], at: f32, w: f32| {
            let top = y + ((h - 20.0 * list.len() as f32) / 2.0).round();
            for (n, (text, ink)) in list.iter().enumerate() {
                words(cv, f, text, at, top + 20.0 * n as f32, w, *ink);
            }
        };
        let mid = |side: f32| y + ((h - side) / 2.0).round();
        match &r.body {
            Body::Mission(n) => {
                let Some(m) = self.get(*n) else { return };
                let worth = m.points.map_or(String::new(), |p| format!("+{} pt · ", data::pts(p)));
                let second = format!("{worth}{}{}", m.size, if self.is_taken(m) { " · taken on" } else { "" });
                lines(cv, &[(&m.name, INK), (&second, INK)], left, room(34.0));
                pic::icon(cv, m.icon, PIC_X - 34.0, mid(34.0), 34.0, INK);
            }
            Body::Person(i, you) => {
                let (name, points) = &self.people[*i];
                let (name, points) = (name.as_str(), *points);
                self.place_figure(cv, f, &(i + 1).to_string(), y, INK);
                let who = if *you { format!("@{name} · you") } else { format!("@{name}") };
                words(cv, f, &who, left + 62.0, y + 18.0, 170.0, INK);
                tab_label(cv, f, thin(24.0, 30.0), &format!("{} pt", data::pts(points)), left + 62.0, y + 38.0, INK);
                self.faces.draw(cv, name, PIC_X - 44.0, mid(44.0));
            }
            Body::Off(name) => {
                self.place_figure(cv, f, "\u{2013}", y, INK);
                lines(cv, &[(&format!("@{name}"), INK), ("Your first merge puts you here", INK)], left + 62.0, room(34.0) - 62.0);
                pic::icon(cv, "user", PIC_X - 34.0, mid(34.0), 34.0, INK);
            }
            Body::Join(words) => {
                self.place_figure(cv, f, "\u{2013}", y, FAINTER);
                let mut list = vec![("Your GitHub name", INK)];
                list.extend(words.iter().map(|w| (w.as_str(), SOFT_ON_TILE)));
                lines(cv, &list, left + 62.0, room(34.0) - 62.0);
                pic::icon(cv, "user", PIC_X - 34.0, mid(34.0), 34.0, INK);
            }
            Body::Made(name) => {
                // (a person's page: both lines in ink, `.ms-row` without `.ms-soft`)
                lines(cv, &[(name.as_str(), INK), ("Completed", INK)], left, room(44.0));
                pic::done(cv, PIC_X - 44.0, mid(44.0));
            }
            Body::Done(name, kind) => {
                let second = format!("Completed · {kind}");
                lines(cv, &[(name.as_str(), INK), (&second, SOFT_ON_TILE)], left, room(44.0));
                pic::done(cv, PIC_X - 44.0, mid(44.0));
            }
            Body::Going(n) => {
                let Some(m) = self.get(*n) else { return };
                let second = match m.points {
                    Some(p) => format!("Taken on · +{} pt", data::pts(p)),
                    None => "Taken on".to_string(),
                };
                lines(cv, &[(&m.name, INK), (&second, SOFT_ON_TILE)], left, room(44.0));
                ring::draw(cv, PIC_X - 22.0, y + h / 2.0, 44.0, Mode::Hand, self.ring_t(), INK);
            }
            Body::Text(label, ink, lines_, icon) => {
                words(cv, f, label, left, y + 24.0, 282.0, *ink);
                for (n, w) in lines_.iter().enumerate() {
                    f.label(cv, body(), w, left, y + 52.0 + 20.0 * n as f32, INK);
                }
                if let Some(icon) = icon {
                    pic::icon(cv, icon, PIC_X - 34.0, mid(34.0), 34.0, INK);
                }
            }
        }
    }

    /// A place on the board, large and thin, 32 in.
    fn place_figure(&self, cv: &mut Canvas, f: &Typography, text: &str, y: f32, ink: Color) {
        tab_label(cv, f, thin(34.0, 34.0), text, studio::EDGE + studio::IN, y + 26.0, ink);
    }

    /// A key at the foot: the dark one (with the agent's ring when it hands over to it) or a
    /// tile; its word in the plain size, centred.
    fn key(&self, cv: &mut Canvas, f: &Typography, k: &Key, pressed: f32) {
        let (fill, ink) = match k.dark {
            true => (studio::pressed_fill(studio::KEY, studio::KEY_PRESSED, pressed), studio::ON_KEY),
            false => (studio::pressed_fill(TILE, PRESSED, pressed), INK),
        };
        let (x, w) = (SIDE, 360.0 - 2.0 * SIDE);
        cv.round_rect(studio::rect(x, k.y, w, KEY_H), studio::KEY_RADIUS * SCALE, fill);
        let tw = f.width(body(), k.word);
        let mark = if k.ring { 28.0 + 10.0 } else { 0.0 };
        let left = x + (w - tw - mark) / 2.0;
        if k.ring {
            ring::draw(cv, left + 14.0, k.y + KEY_H / 2.0, 28.0, Mode::Hand, self.ring_t(), ink);
        }
        f.label(cv, body(), k.word, left + mark, k.y + ((KEY_H - 20.0) / 2.0).round(), ink);
    }

    /// Where the agent's ring is drawn now, if it is (device pixels): only those are drawn again
    /// while it turns.
    fn ring_box(&self, f: &Typography) -> Option<Rect> {
        if reduced() {
            return None;
        }
        let p = self.page(f, self.scr());
        let mut out: Option<Rect> = None;
        let mut add = |r: Rect| out = Some(out.map_or(r, |o: Rect| o.union(r)));
        for k in p.keys.iter().filter(|k| k.ring) {
            add(studio::rect(SIDE, k.y, 360.0 - 2.0 * SIDE, KEY_H));
        }
        let off = self.list_ref().shown();
        for r in p.rows.iter().filter(|r| matches!(r.body, Body::Going(_))) {
            let y = r.top - off;
            if y < p.view && y + r.h > 0.0 {
                add(studio::rect(PIC_X - 48.0, y + r.h / 2.0 - 26.0, 52.0, 52.0).intersect(studio::rect(0.0, 0.0, 360.0, p.view - FADE)));
            }
        }
        out.filter(|r| !r.is_empty())
    }

    // ------------------------------------------------------------ touch

    fn hit(&self, f: &Typography, x: f32, y: f32) -> Option<(Hit, bool)> {
        let p = self.page(f, self.scr());
        for k in &p.keys {
            if (SIDE..360.0 - SIDE).contains(&x) && (k.y..k.y + KEY_H).contains(&y) {
                return Some((k.hit, false));
            }
        }
        if y >= p.view {
            return None;
        }
        let cy = y + self.list_ref().shown();
        for g in &p.groups {
            if let Some(k) = g.see_all {
                let w = f.width(body(), "See all") + 24.0;
                let x0 = 360.0 - studio::EDGE - 20.0 - w;
                if (x0..x0 + w).contains(&x) && (g.top..g.top + 36.0).contains(&cy) {
                    return Some((Hit::SeeAll(k), true));
                }
            }
        }
        for r in &p.rows {
            if (studio::EDGE..360.0 - studio::EDGE).contains(&x) && (r.top..r.top + r.h).contains(&cy) {
                return r.hit.map(|h| (h, true));
            }
        }
        None
    }

    /// The white tile under a finger at `x` (in places, 0 … 2).
    fn thumb_at(x: f32) -> f32 {
        let cell = (360.0 - 2.0 * SIDE - 8.0) / 3.0;
        (x - SIDE - 4.0 - cell / 2.0).clamp(0.0, 2.0 * cell) / cell
    }

    fn go_place(&mut self, place: usize) {
        if place != self.place {
            fp::feel::haptic("tick");
            self.place = place;
            // (each place opens at its top, as the design draws it anew)
            self.lists[place].set(0.0);
        }
        self.thumb.to(place as f32, self.thumb.velocity);
    }

    /// A touch on the page in front. What it asks for: a page to open or to close.
    fn touch(&mut self, f: &Typography, kind: u16, x: f32, y: f32, t_us: u64) -> Option<Ask> {
        let now = Instant::now();
        match kind {
            TOUCH_DOWN => {
                self.pressed = None;
                if self.scr() == Scr::Main && (FOOT..FOOT + studio::PLACES_H).contains(&y) && (SIDE..360.0 - SIDE).contains(&x) {
                    self.down = Some(Down { at: (x, y), on_places: true, ..Down::default() });
                    return None;
                }
                let hit = self.hit(f, x, y);
                let view = self.page(f, self.scr()).view;
                let in_list = y < view && !matches!(hit, Some((_, false)));
                let caught = in_list && self.list().down(y, t_us, now);
                if !caught {
                    self.pressed = hit.map(|h| h.0);
                }
                self.down = Some(Down { at: (x, y), in_list, ..Down::default() });
                None
            }
            TOUCH_MOVE => {
                let d = self.down.as_mut()?;
                let (dx, dy) = (x - d.at.0, y - d.at.1);
                if d.on_places {
                    if d.moved || dx.abs() >= 6.0 {
                        d.moved = true;
                        self.thumb.set(Self::thumb_at(x));
                    }
                    return None;
                }
                let in_list = d.in_list;
                if in_list {
                    if self.list_ref().tracking() {
                        self.list().moved(y, t_us);
                    } else if dx.hypot(dy) > gesture::SLOP {
                        self.pressed = None;
                        self.list().moved(y, t_us);
                    } else {
                        self.list().sample(y, t_us);
                    }
                } else if let Some(h) = self.pressed {
                    // a key let go of when the finger leaves it
                    if self.hit(f, x, y).map(|h| h.0) != Some(h) {
                        self.pressed = None;
                    }
                }
                None
            }
            TOUCH_UP => {
                let d = self.down.take()?;
                let pressed = self.pressed.take();
                if d.on_places {
                    let to = if d.moved { Self::thumb_at(x).round() as usize } else { studio::place_at(x, 3) };
                    self.go_place(to);
                    self.fit(f);
                    return None;
                }
                if d.in_list {
                    self.list().up(t_us, now);
                }
                self.act(pressed?)
            }
            _ => None,
        }
    }

    /// A finger came down that draws the page back: nothing it touched is pressed.
    fn cancel_touch(&mut self) {
        self.pressed = None;
        self.down = None;
        self.list().cancel(Instant::now());
    }

    fn act(&mut self, hit: Hit) -> Option<Ask> {
        match hit {
            Hit::Mission(i) => Some(Ask::Open(Scr::Mission(i))),
            Hit::Person(i) => Some(Ask::Open(Scr::Person(i))),
            Hit::SeeAll(k) => Some(Ask::Open(Scr::Kind(k))),
            Hit::NotNow => Some(Ask::Close),
            // already taken on: back to the agent, which knows how its build stands; nothing asked
            // anew (os/apps/missions.js `take`: `os.agent.write()`)
            Hit::Take(n) if self.get(n).is_some_and(|m| self.is_taken(m)) => {
                fp::feel::haptic("tick");
                Some(Ask::OpenAgent)
            }
            Hit::Take(n) => {
                // taken on: it is in progress on Built, and the agent is asked to build it (the
                // Mission Board's own hand-over: main.rs keeps it as started)
                fp::feel::haptic("success");
                Some(Ask::Agent(n))
            }
            // (the invitation sheet and the field you type your name in are not built yet: the
            // design's Change your GitHub name opens that field's sheet, `askName`)
            Hit::Retry => {
                fp::feel::haptic("tick");
                Some(Ask::Retry)
            }
            Hit::Join | Hit::ChangeName => {
                fp::feel::haptic("tick");
                None
            }
        }
    }

    fn open(&mut self, f: &Typography, scr: Scr) {
        let p = self.page(f, scr);
        let mut list = Scroller::new(p.view, 0.0);
        list.resize(p.view, p.max());
        self.stack.push(Over { scr, scroll: list });
    }

    /// The lists know how far they scroll (after a place or a setting changed).
    fn fit(&mut self, f: &Typography) {
        let p = self.page(f, self.scr());
        let (view, max) = (p.view, p.max());
        self.list().resize(view, max);
    }
}

/// What a touch asks of the loop.
enum Ask {
    Open(Scr),
    Close,
    /// Build with Violet: the mission's number.
    Agent(u64),
    /// Open Violet: the agent, as it is (a mission already taken on).
    OpenAgent,
    /// Fetch the leaderboard again.
    Retry,
}

/// A place on the board as words (missions.js `place2`): first, second, third, then 4th, 5th …
fn place(i: usize) -> String {
    match i {
        0 => "first".into(),
        1 => "second".into(),
        2 => "third".into(),
        _ => format!("{}th", i + 1),
    }
}

/// The big thin figure with its unit after it at the same size in the faint ink ("630pt"),
/// centred (studio::figure, in opaque inks).
fn figure(cv: &mut Canvas, f: &Typography, value: &str, unit: &str, top: f32) {
    let style = thin(64.0, 64.0);
    let (wv, wu) = (tab_width(f, style, value), if unit.is_empty() { 0.0 } else { f.width(style, unit) });
    let x = ((360.0 - wv - wu) / 2.0).round();
    tab_label(cv, f, style, value, x, top, INK);
    if !unit.is_empty() {
        f.label(cv, style, unit, x + wv, top, FAINT_ON_WHITE);
    }
}

/// A group's name (faint, 32 in) and See all at its right (studio::group, in opaque inks).
fn group(cv: &mut Canvas, f: &Typography, text: &str, see_all: bool, top: f32) {
    f.label(cv, body(), text, studio::EDGE + studio::IN, top, FAINT_ON_WHITE);
    if see_all {
        let w = f.width(body(), "See all");
        f.label(cv, body(), "See all", 360.0 - studio::EDGE - studio::IN - w, top, INK);
    }
}

/// The places at the foot: the grey container, the white tile 4 in standing at `at` (a
/// fraction while it slides), the chosen word in ink (studio::places, in opaque inks).
fn places(cv: &mut Canvas, f: &Typography, y: f32, names: &[&str], at: f32, chosen: usize) {
    let (x, w) = (SIDE, 360.0 - 2.0 * SIDE);
    studio::tile(cv, x, y, w, studio::PLACES_H, TILE);
    let cell = (w - 8.0) / names.len() as f32;
    cv.round_rect(studio::rect(studio::at(x + 4.0 + cell * at), y + 4.0, cell, studio::PLACES_H - 8.0), studio::KEY_RADIUS * SCALE, GROUND);
    for (i, word) in names.iter().enumerate() {
        let tw = f.width(body(), word);
        let ink = if i == chosen { INK } else { SOFT_ON_TILE };
        f.label(cv, body(), word, (x + 4.0 + cell * i as f32 + (cell - tw) / 2.0).round(), y + ((studio::PLACES_H - 20.0) / 2.0).round(), ink);
    }
}


// ---------------------------------------------------------------- a page from the right
// (as Settings' pages: apps/open/settings/src/main.rs, pane.js in the design)

/// A page drawn back by the finger from the left edge: it follows the finger one to one from
/// where it stood, the slop taken out, the wrong way it resists; let go, it leaves when its
/// momentum points past half the width.
#[derive(Default)]
struct EdgeDrag {
    from: Option<(f32, f32)>,
    at: Option<f32>,
    start: f32,
    ox: Option<f32>,
    caught: bool,
    moved: bool,
    trail: Tracker,
}

impl EdgeDrag {
    fn follow(&mut self, lx: f32, ly: f32, t_us: u64) -> Option<f32> {
        let (sx, sy) = self.from?;
        let (dx, dy) = (lx - sx, ly - sy);
        self.trail.add(t_us, lx, ly);
        self.moved |= dx.hypot(dy) > gesture::SLOP;
        let ox = match self.ox {
            Some(ox) => ox,
            None if dx > gesture::SLOP && dx > dy.abs() => *self.ox.insert(gesture::SLOP.min(dx)),
            None => {
                if dx.hypot(dy) > gesture::SLOP {
                    self.from = None;
                }
                return None;
            }
        };
        let v = self.start / SCALE + dx - ox;
        let v = if v < 0.0 { rubberband(v, violet::W as f32 / SCALE) } else { v };
        self.at = Some(v * SCALE);
        self.at
    }

    fn release(&mut self, at: f32) -> (bool, f32) {
        if self.caught && !self.moved {
            return (false, 0.0);
        }
        // (9 Dec) iOS's rule (faceplate interactions.swipeBack, violet::faceplate::back)
        let w = violet::W as f32 / SCALE;
        violet::faceplate::back::release(&self.trail, at / SCALE / w, w)
    }
}

/// A page on its way from the right or back to it: its left edge (device px) on the one
/// movement, and whether the page on top is the one the app shows.
struct Slide {
    x: Glide,
    on_top: bool,
}

impl Slide {
    fn arrive(from: f32, speed: f32, now: Instant) -> Self {
        let mut x = Glide::at(from);
        x.to(0.0, true, speed, now);
        Slide { x, on_top: true }
    }
    fn leave(from: f32, speed: f32, now: Instant) -> Self {
        let mut x = Glide::at(from);
        x.to(violet::W as f32, false, speed, now);
        Slide { x, on_top: false }
    }
    fn catch(&mut self, lx: f32) -> Option<f32> {
        let left = self.x.value / SCALE;
        (self.on_top && lx >= left && lx < left + violet::faceplate::back::edge()).then(|| {
            self.x.set(self.x.value);
            self.x.value
        })
    }
}

/// The page with its left edge at `split` over the page under it, which gives way by 0.3 of
/// the travel.
fn compose(c: &mut Canvas, page: &Canvas, under: &Canvas, split: f32) {
    let (w, h) = (violet::W, violet::H);
    let split = (split.round().max(0.0) as usize).min(w);
    let shift = ((w - split) as f32 * violet::faceplate::interactions::push::UNDER).round() as usize;
    // (9 Dec) the page under it dimmed and the shadow at the edge, as iOS (fp::back::Shade),
    // in the same pass as the copy
    let shade = violet::faceplate::back::Shade::new(split, w);
    for y in 0..h {
        let row = y * w;
        shade.copy(&mut c.px[row..row + split], &under.px[row + shift..row + shift + split]);
        c.px[row + split..row + w].copy_from_slice(&page.px[row..row + w - split]);
    }
}

/// Missions in Studio until the events end (false) or Studio is no longer the form when the
/// app is seen again (true: main.rs draws the Mission Board instead). `live` is the app the
/// missions, the leaderboard and the hand-over to the agent come from; `fetch` says whether it
/// may fetch (not for a host scene).
pub fn run(scr: &mut Screen, events: &violet::Events, f: &Typography, live: &mut MissionsApp, fetch: bool) -> bool {
    let mut c = scr.canvas();
    let mut app = App::new(&live.state);
    app.fit(f);
    let mut top = Canvas::new(violet::W, violet::H);
    let mut under = Canvas::new(violet::W, violet::H);
    let mut slide: Option<Slide> = None;
    let mut edge = EdgeDrag::default();
    let mut dirty = true;
    let mut active = true;
    // the agent's ring turning in its key: its own box, a few times a second less than the panel
    let mut ring_due = Instant::now();
    loop {
        // what the live app fetched since (the missions, the leaderboard)
        if live.poll_worker() {
            app.sync(&live.state);
            app.fit(f);
            dirty = true;
        }
        let now = violet::frame::time();
        if active {
            if app.thumb.moving() {
                app.thumb.advance(now, &spring::MOVE, 0.002);
                dirty = true;
            }
            if app.list_ref().moving() {
                app.list().step(now);
                dirty = true;
            }
            if app.fading.moving() {
                dirty = true;
            }
            if let Some(s) = slide.as_mut() {
                s.x.advance(now);
                compose(&mut c, &top, &under, s.x.value.clamp(0.0, violet::W as f32));
                scr.show_all(&c);
                if !s.x.moving() {
                    slide = None;
                    dirty = true;
                }
            } else if let Some(at) = edge.at {
                compose(&mut c, &top, &under, at);
                scr.show_all(&c);
            } else if dirty {
                app.draw(&mut c, &f);
                scr.show_all(&c);
                dirty = false;
                ring_due = Instant::now() + Duration::from_millis(33);
            } else if let Some(r) = app.ring_box(&f).filter(|_| Instant::now() >= ring_due) {
                c.set_clip(r);
                app.draw(&mut c, &f);
                c.reset_clip();
                violet::frame::paced();
                scr.show(&c, r);
                ring_due = Instant::now() + Duration::from_millis(33);
            }
        }
        let moving = slide.is_some() || dirty || app.thumb.moving() || app.list_ref().moving() || app.fading.moving();
        let timeout = if !active {
            None
        } else if moving {
            Some(violet::frame::due())
        } else if app.ring_box(&f).is_some() {
            Some(ring_due.saturating_duration_since(Instant::now()))
        } else {
            None
        };
        // (while a fetch runs, its answer is looked for a few times a second)
        let timeout = match (timeout, live.worker_wait()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let mut next = match timeout {
            Some(wait) => match events.recv_timeout(wait) {
                Ok(e) => Some(e),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => None,
                Err(_) => return false,
            },
            None => match events.recv() {
                Ok(e) => Some(e),
                Err(_) => return false,
            },
        };
        while let Some(e) = next {
            next = events.try_recv().ok();
            if e.kind == device::LIFECYCLE && e.value == device::FOCUS_LOST {
                active = false;
                app.pressed = None;
                app.down = None;
                edge = EdgeDrag::default();
            } else if e.focus_gained() {
                active = true;
                live.seen(fetch);
                if !crate::studio_on() {
                    return true;
                }
                app.read();
                app.sync(&live.state);
                app.fit(&f);
                dirty = true;
            } else if active && matches!(e.kind, TOUCH_DOWN | TOUCH_MOVE | TOUCH_UP) {
                let now = Instant::now();
                let t_us = scroll::stamp(e.t_us, now);
                let (lx, ly) = (e.x as f32 / SCALE, e.y as f32 / SCALE);
                let deep = !app.stack.is_empty();
                if e.kind == TOUCH_DOWN {
                    edge = EdgeDrag::default();
                    match slide.as_mut() {
                        // a page on its way in is caught by the strip at its left edge
                        Some(s) if deep => {
                            if let Some(x) = s.catch(lx) {
                                slide = None;
                                app.cancel_touch();
                                edge = EdgeDrag { from: Some((lx, ly)), at: Some(x), start: x, ox: Some(0.0), caught: true, ..EdgeDrag::default() };
                                edge.trail.start(t_us, lx, ly);
                                compose(&mut c, &top, &under, x);
                                scr.show_all(&c);
                                continue;
                            }
                        }
                        Some(_) => continue,
                        None if deep && lx < violet::faceplate::back::edge() => {
                            edge.from = Some((lx, ly));
                            edge.trail.start(t_us, lx, ly);
                            // both pages drawn now, while nothing moves
                            let pressed = app.pressed.take();
                            app.draw(&mut top, &f);
                            app.pressed = pressed;
                            app.draw_under(&mut under, &f);
                        }
                        None => {}
                    }
                }
                if let (TOUCH_MOVE, Some(_)) = (e.kind, edge.from) {
                    let held = edge.at.is_some();
                    if let Some(at) = edge.follow(lx, ly, t_us) {
                        if !held {
                            app.cancel_touch();
                        }
                        compose(&mut c, &top, &under, at);
                        scr.show_all(&c);
                        continue;
                    }
                }
                if let (TOUCH_UP, Some(at)) = (e.kind, edge.at) {
                    edge.trail.add(t_us, lx, ly);
                    let (leave, speed) = edge.release(at);
                    edge = EdgeDrag::default();
                    let now = violet::frame::time();
                    if leave {
                        fp::feel::haptic("tick");
                        app.stack.pop();
                        app.fit(&f);
                        slide = Some(Slide::leave(at, speed * SCALE, now));
                    } else {
                        slide = Some(Slide::arrive(at, speed * SCALE, now));
                    }
                    continue;
                }
                if slide.is_some() {
                    continue;
                }
                let ask = app.touch(&f, e.kind, lx, ly, t_us);
                dirty = true;
                let now = violet::frame::time();
                match ask {
                    Some(Ask::Open(to)) => {
                        app.draw(&mut under, &f);
                        app.open(&f, to);
                        app.draw(&mut top, &f);
                        slide = Some(Slide::arrive(violet::W as f32, 0.0, now));
                    }
                    Some(Ask::Agent(n)) => {
                        if let Some(m) = live.state.missions.iter().find(|m| m.number == n) {
                            let prompt = crate::model::compose_agent_prompt(m, "");
                            live.handle_action(Action::SendToAgent { number: n, prompt });
                            app.sync(&live.state);
                            app.fit(&f);
                        }
                    }
                    Some(Ask::Retry) => {
                        live.handle_action(Action::RefreshBoard);
                        app.sync(&live.state);
                        app.fit(&f);
                    }
                    Some(Ask::OpenAgent) => {
                        // (through Home, as Build with Violet does: `open` itself is for system
                        // apps, and Missions is not one)
                        if let Err(err) = violet::faceplate::request_open("agent") {
                            println!("missions: open agent: {err}");
                        }
                    }
                    Some(Ask::Close) if deep => {
                        app.draw(&mut top, &f);
                        app.stack.pop();
                        app.fit(&f);
                        app.draw(&mut under, &f);
                        slide = Some(Slide::leave(0.0, 0.0, now));
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use violet::faceplate::look::{hold_worn, settings_from, wear};

    /// Keep the ranked rows and line lengths stable for the layout and touch tests.
    /// github::tests::parses_repo_docs_leaderboard_json checks the published data separately.
    fn state() -> crate::faceplate::AppState {
        let missions = crate::github::parse_issues_json(include_bytes!("../../../../docs/missions.json")).unwrap();
        let contributors = crate::github::parse_leaderboard_json(br#"{"contributors":[
            {"handle":"nskpaun","points":26176,"made":["Handset SMP, display layer with M4U, network stack",
                "Close production security gaps & Sentinel hardening","Run the VioletOS component stack on QEMU and Moto",
                "Cut VioletOS over to AArch64 on QEMU and handset"]},
            {"handle":"wonderdawg","points":8836,"made":["Fingerprint service","Camera bring-up"]},
            {"handle":"Leanderlorenzo","points":630,"made":["Moto G: top-edge pull, springs & haptics",
                "Faceplate Round 5: swipe home, layered blur & Meld"]}
        ]}"#).unwrap();
        crate::faceplate::AppState { missions, started: BTreeSet::new(), loading: false, error: None, contributors, board_loading: false, board_error: None, notice: None }
    }

    fn studio() -> (App, Typography) {
        wear(settings_from(&[("form", "studio"), ("look", "Studio"), ("theme", "studio"), ("seam", "4")]));
        let mut app = App::new(&state());
        app.github = "Leanderlorenzo".into();
        (app, Typography::load())
    }

    /// A touch on a row of the leaderboard asks for that person's page.
    fn tap(app: &mut App, f: &Typography, x: f32, y: f32) -> Option<Ask> {
        app.touch(f, TOUCH_DOWN, x, y, 1_000);
        app.touch(f, TOUCH_UP, x, y, 60_000)
    }

    /// (9 Dec, the owner: "if you tap on a profile I want that screen we designed in the OS
    /// there") Every person's row on the leaderboard opens their page, you among them; Back to the
    /// leaderboard closes it.
    #[test]
    fn a_person_on_the_leaderboard_opens_their_page() {
        let _look = hold_worn();
        let (mut app, f) = studio();
        app.go_place(1);
        app.fit(&f);
        // the board's rows from 284, 86 high, 4 apart: nskpaun, wonderdawg, you
        assert_eq!(app.hit(&f, 180.0, 327.0), Some((Hit::Person(0), true)));
        assert_eq!(app.hit(&f, 180.0, 507.0), Some((Hit::Person(2), true)));
        assert!(matches!(tap(&mut app, &f, 180.0, 327.0), Some(Ask::Open(Scr::Person(0)))));
        app.open(&f, Scr::Person(0));
        assert_eq!(app.scr(), Scr::Person(0));
        // Back to the leaderboard: the dark key at the foot
        assert_eq!(app.hit(&f, 180.0, 756.0), Some((Hit::NotNow, false)));
        assert!(matches!(tap(&mut app, &f, 180.0, 756.0), Some(Ask::Close)));
    }

    /// A mission taken on may have failed or never been built: its page must not say it is building.
    #[test]
    fn a_mission_taken_on_does_not_claim_to_be_building() {
        let _look = hold_worn();
        let (mut app, f) = studio();
        let m = app.missions.iter().find(|m| !m.closed).unwrap();
        let (n, name) = (m.number, m.name.clone());
        assert_eq!(app.mission(&f, n).name, format!("Take on {name}."));
        app.started.insert(n);
        let p = app.mission(&f, n);
        assert_eq!(p.name, format!("{name}."));
        assert!(p.say.concat().ends_with("taken on"), "{:?}", p.say);
        assert_eq!(p.keys[0].word, "Open Violet");
        // the runtime refuses `open` from an app without the system capability
        assert!(!include_str!("../manifest.txt").contains("system") && !include_str!("studio.rs").contains(concat!("sys(\"", "open ")));
    }

    /// owner-missions-person.json and -you (faceplate 3c69650): the picture 96 at (132, 60); the
    /// name's line at 172, the place's at 200; the figure's at 260, what it counts at 330; the rows
    /// from 406, 86 high; Back to the leaderboard 63 high at 725, and on your page Change your
    /// GitHub name, grey, at 658 over it.
    #[test]
    fn a_persons_page_stands_where_the_design_measures_it() {
        let _look = hold_worn();
        let (app, f) = studio();
        assert_eq!((PERSON_PIC_TOP, PERSON_NAME_TOP, PERSON_LINE_TOP), (60.0, 172.0, 200.0));
        assert_eq!((FIGURE_TOP + PERSON_DROP, SAY_TOP + PERSON_DROP, ROWS_TOP + PERSON_DROP), (260.0, 330.0, 406.0));
        let p = app.person(&f, 0);
        assert_eq!(p.person, Some(("nskpaun".to_string(), "first on the leaderboard".to_string())));
        assert_eq!((p.name.as_str(), p.figure.0.as_str(), p.figure.1), ("@nskpaun", "26,176", "pt"));
        assert_eq!(p.say, ["4 missions completed"]);
        assert_eq!(p.rows.len(), 4);
        assert_eq!((p.rows[0].top, p.rows[0].h, p.rows[1].top), (406.0, 86.0, 496.0));
        assert!(matches!(&p.rows[0].body, Body::Made(n) if n.starts_with("Handset SMP")));
        assert_eq!(p.keys.iter().map(|k| (k.y, k.word, k.dark)).collect::<Vec<_>>(), [(725.0, "Back to the leaderboard", true)]);
        assert_eq!(p.view, 725.0);
        let me = app.person(&f, 2);
        assert_eq!((me.name.as_str(), me.person.as_ref().unwrap().1.as_str()), ("@Leanderlorenzo · you", "third on the leaderboard"));
        assert_eq!(me.say, ["2 missions completed"]);
        assert_eq!(me.keys.iter().map(|k| (k.y, k.word, k.dark)).collect::<Vec<_>>(), [(658.0, "Change your GitHub name", false), (725.0, "Back to the leaderboard", true)]);
        assert_eq!(me.view, 658.0);
        assert_eq!(place(3), "4th");
    }

    /// Drawn: the person's own picture in its circle (the white page round it), the black tick of
    /// each row, the dark key at the foot.
    #[test]
    fn a_persons_page_is_drawn_with_their_picture() {
        let _look = hold_worn();
        let (mut app, f) = studio();
        app.go_place(1);
        app.open(&f, Scr::Person(0));
        let mut cv = Canvas::new(violet::W, violet::H);
        app.draw(&mut cv, &f);
        let at = |x: f32, y: f32| cv.px[fp::px(y) as usize * violet::W + fp::px(x) as usize] & 0xffffff;
        assert_ne!(at(180.0, 108.0), 0xffffff, "the picture");
        assert_eq!((at(134.0, 62.0), at(226.0, 154.0)), (0xffffff, 0xffffff), "round: its corners are the page");
        assert_eq!(at(288.0, 440.0), 0x000000, "the tick's disc");
        assert_eq!(at(60.0, 756.0), 0x000000, "Back to the leaderboard");
    }

    /// The board fetched again (a new order): the page open stays on its person; gone from the
    /// board, it closes.
    #[test]
    fn a_persons_page_follows_them_when_the_board_changes() {
        let _look = hold_worn();
        let (mut app, f) = studio();
        app.go_place(1);
        app.open(&f, Scr::Person(2));
        let mut s = state();
        s.contributors.iter_mut().find(|c| c.handle == "Leanderlorenzo").unwrap().points = 99_999;
        app.sync(&s);
        assert_eq!(app.people[0].0, "Leanderlorenzo");
        assert_eq!(app.scr(), Scr::Person(0));
        s.contributors.retain(|c| c.handle != "Leanderlorenzo");
        app.sync(&s);
        assert_eq!(app.scr(), Scr::Main);
    }
}

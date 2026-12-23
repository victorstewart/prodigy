//! The Prodigy operator app for iPhone, iPad and Mac.
//!
//! One Oxide app draws every screen; each platform supplies a [`Host`].

#[cfg(target_vendor = "apple")]
pub mod apple;
pub mod client;
pub mod link;
pub mod model;
mod paint;
mod screens;
mod shape;
mod theme;
pub mod worker;

use oxide_platform_api::{
    App, AppEvent, FrameContext, FrameDemand, InitContext, InputEvent, KeyCode, Lifecycle, PointerDevice, PreparedFrame,
    TouchEvent, TouchPhase, UpdateContext, WindowEvent,
};
use oxide_renderer_api::{Color, RectF, RuntimeImageUploader};
use oxide_text::{Font, FontVariation};
use oxide_ui_core::DrawListBuilder;
use oxide_ui_core::vertical_scroll::VerticalScrollSurface;
use paint::{Hit, Kit, Paint, Upload, contains, rect};
use screens::View;
use std::sync::Arc;
use theme::Theme;
use worker::{Command, Worker, now_ms};

/// Something a device should hear about while the app is not in front.
#[derive(Clone, Debug)]
pub struct Note {
    pub id: String,
    pub title: String,
    pub text: String,
}

/// Hears whether the owner confirmed, or why not (no words if they declined).
pub type Confirmed = Box<dyn FnOnce(Result<(), String>) + Send>;

/// What the app needs from the system it runs on. The cluster's thread calls
/// some of these, so none may assume the main thread.
pub trait Host: Send + Sync {
    /// Asks for a new frame.
    fn wake(&self);
    fn load(&self, name: &str) -> Option<String>;
    fn save(&self, name: &str, text: &str);
    fn store_key(&self, name: &str, key: &[u8]) -> Result<(), String>;
    /// May ask the person to unlock it, and then waits for them.
    fn load_key(&self, name: &str) -> Result<Vec<u8>, String>;
    fn delete_key(&self, name: &str);
    fn device_name(&self) -> String;
    /// "iPhone", "iPad" or "Mac".
    fn device_kind(&self) -> &'static str;
    fn notify(&self, note: &Note);
    /// The system font file, and the fixed-width one.
    fn fonts(&self) -> [Option<Vec<u8>>; 2];
    fn dark(&self) -> bool;
    /// Opens the camera. [`Host::take_link`] then gives what it read.
    fn scan(&self);
    /// A link that was scanned, or opened from another app.
    fn take_link(&self) -> Option<String>;
    /// A cluster answered this device, so notifications now make sense.
    fn connected(&self);
    /// Whether [`Host::confirm`] uses Face ID.
    fn asks_face(&self) -> bool;
    /// Makes sure the device's owner is the one asking.
    fn confirm(&self, reason: &str, done: Confirmed);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Page {
    #[default]
    Overview,
    Machines,
    Apps,
    Issues,
    Budgets,
    Devices,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Action {
    Page(Page),
    Machine(String),
    App(u16),
    Group(u16, String),
    Back,
    Retry,
    Review { schema: String, by: i64 },
    Step(i64),
    Raise,
    Clusters,
    Cluster(usize),
    Scan,
    CancelJoin,
    AskLeave,
    Leave,
    Role(i64),
    Invite,
    Approve(String, u32),
    Reject(String),
    AskRevoke(String, String),
    Revoke(String),
    Close,
    Nothing,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Sheet {
    Budget { schema: String, by: i64 },
    Clusters,
    Leave,
    Revoke { id: String, name: String },
}

/// What the person has opened and chosen.
#[derive(Default)]
pub(crate) struct Ui {
    page: Page,
    machine: Option<String>,
    application: Option<u16>,
    group: Option<(u16, String)>,
    sheet: Option<Sheet>,
    role: i64,
    notice: String,
    /// There is room for the detail beside the page.
    beside: bool,
    zone_minutes: i64,
    device_kind: &'static str,
    asks_face: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pane {
    Main,
    Side,
    Sheet,
}

struct Scroll {
    surface: VerticalScrollSurface,
    area: RectF,
}

impl Default for Scroll {
    fn default() -> Self {
        Self { surface: VerticalScrollSurface::new(0.0, 0.0), area: rect(0.0, 0.0, 0.0, 0.0) }
    }
}

struct Press {
    action: Option<Action>,
    pane: Pane,
    from: (f32, f32),
}

const SHEET_SECONDS: f32 = 0.28;
const SIDE_BAR: f32 = 220.0;

pub struct OperatorApp {
    host: Arc<dyn Host>,
    worker: Worker,
    ui: Ui,
    kit: Kit,
    builder: DrawListBuilder,
    hits: Vec<Hit<Action>>,
    press: Option<Press>,
    main: Scroll,
    side: Scroll,
    sheet: Scroll,
    /// The sheet on screen, which outlives `ui.sheet` while it slides away.
    shown: Option<Sheet>,
    shown_part: f32,
    /// Left, top, right and bottom insets.
    safe: [f32; 4],
}

impl OperatorApp {
    pub fn new(host: Arc<dyn Host>) -> Self {
        let worker = Worker::start(Arc::clone(&host));
        let ui = Ui { role: 2, device_kind: host.device_kind(), asks_face: host.asks_face(), ..Ui::default() };
        Self {
            host,
            worker,
            ui,
            kit: Kit::default(),
            builder: DrawListBuilder::default(),
            hits: Vec::new(),
            press: None,
            main: Scroll::default(),
            side: Scroll::default(),
            sheet: Scroll::default(),
            shown: None,
            shown_part: 0.0,
            safe: [0.0; 4],
        }
    }

    fn go(&mut self, change: impl FnOnce(&mut Ui)) {
        change(&mut self.ui);
        self.main.surface.set_offset(0.0);
        let metrics = self.ui.page == Page::Apps || self.ui.group.is_some();
        self.worker.send(Command::WatchMetrics(metrics));
        self.worker.send(Command::WatchDevices(self.ui.page == Page::Devices));
    }

    /// Runs `command` once the device's owner has confirmed.
    fn confirmed(&self, reason: &str, command: Command) {
        let commands = self.worker.commands.clone();
        self.host.confirm(reason, Box::new(move |confirmed| {
            let _ = commands.send(match confirmed {
                Ok(()) => command,
                Err(why) => Command::Unconfirmed(why),
            });
        }));
    }

    fn act(&mut self, action: Action) {
        match action {
            Action::Page(page) => self.go(|ui| {
                (ui.page, ui.machine, ui.application, ui.group, ui.sheet) = (page, None, None, None, None);
            }),
            Action::Machine(id) => {
                let wide = self.wide();
                let change = |ui: &mut Ui| {
                    (ui.machine, ui.application, ui.group) = (Some(id), None, None);
                    if wide {
                        ui.page = Page::Machines;
                    }
                };
                if self.ui.beside && self.ui.page == Page::Machines { change(&mut self.ui) } else { self.go(change) }
                self.side.surface.set_offset(0.0);
            }
            Action::App(id) => {
                let wide = self.wide();
                let change = |ui: &mut Ui| {
                    (ui.application, ui.group) = (Some(id), None);
                    if wide && ui.page == Page::Overview {
                        ui.page = Page::Apps;
                    }
                };
                let stays = self.ui.beside && matches!(self.ui.page, Page::Machines | Page::Apps);
                if stays { change(&mut self.ui) } else { self.go(change) }
                self.side.surface.set_offset(0.0);
            }
            Action::Group(application, name) => self.go(|ui| ui.group = Some((application, name))),
            Action::Back => self.go(|ui| {
                if ui.group.take().is_none() && ui.application.take().is_none() {
                    ui.machine = None;
                }
            }),
            Action::Retry => self.worker.send(Command::Retry),
            Action::Review { schema, by } => {
                self.worker.send(Command::ClearRaise);
                self.open(Sheet::Budget { schema, by });
            }
            Action::Step(step) => {
                let state = self.worker.state();
                if let Some(Sheet::Budget { schema, by }) = &mut self.ui.sheet {
                    let budget = state.live.budgets.iter().find(|budget| budget.schema == *schema);
                    let now = budget.map_or(0, |budget| i64::from(budget.budget));
                    *by = (*by + step).clamp(-now, 99);
                }
            }
            Action::Raise => {
                if let Some(Sheet::Budget { schema, by }) = self.ui.sheet.clone() {
                    let reason = format!("Change the budget for {schema} machines");
                    self.confirmed(&reason, Command::Raise { schema, by });
                }
            }
            Action::Clusters => self.open(Sheet::Clusters),
            Action::Cluster(index) => {
                self.worker.send(Command::Select(index));
                self.go(|ui| (ui.page, ui.machine, ui.application, ui.group, ui.sheet) = (Page::Overview, None, None, None, None));
            }
            Action::Scan => {
                self.ui.sheet = None;
                self.host.scan();
            }
            Action::CancelJoin => self.worker.send(Command::CancelJoin),
            Action::AskLeave => self.open(Sheet::Leave),
            Action::Leave => {
                self.worker.send(Command::Leave);
                self.act(Action::Page(Page::Overview));
            }
            Action::Role(role) => self.ui.role = role,
            Action::Invite => self.worker.send(Command::Invite(self.ui.role)),
            Action::Approve(id, code) => self.confirmed("Approve the new device", Command::Approve { id, code }),
            Action::Reject(id) => self.worker.send(Command::Reject(id)),
            Action::AskRevoke(id, name) => self.open(Sheet::Revoke { id, name }),
            Action::Revoke(id) => {
                self.ui.sheet = None;
                self.confirmed("Revoke the device", Command::Revoke(id));
            }
            Action::Close => self.ui.sheet = None,
            Action::Nothing => {}
        }
    }

    fn open(&mut self, sheet: Sheet) {
        self.sheet.surface.set_offset(0.0);
        self.ui.sheet = Some(sheet);
    }

    fn wide(&self) -> bool {
        self.main.area.x > 0.0
    }

    fn scroll(&mut self, pane: Pane) -> &mut Scroll {
        match pane {
            Pane::Main => &mut self.main,
            Pane::Side => &mut self.side,
            Pane::Sheet => &mut self.sheet,
        }
    }

    fn pane_at(&self, x: f32, y: f32) -> Pane {
        if self.ui.sheet.is_some() {
            Pane::Sheet
        } else if contains(&self.side.area, x, y) {
            Pane::Side
        } else {
            Pane::Main
        }
    }

    fn action_at(&self, x: f32, y: f32) -> Option<Action> {
        self.hits.iter().rev().find(|hit| contains(&hit.rect, x, y)).map(|hit| hit.action.clone())
    }

    fn touch(&mut self, event: &TouchEvent) {
        if event.phase == TouchPhase::Start && self.press.is_none() {
            let pane = self.pane_at(event.x, event.y);
            // A touch that stops a moving list presses nothing.
            let action = if self.scroll(pane).surface.is_settled() { self.action_at(event.x, event.y) } else { None };
            self.press = Some(Press { action, pane, from: (event.x, event.y) });
        }
        let Some(press) = &mut self.press else { return };
        let pane = press.pane;
        let (dx, dy) = (event.x - press.from.0, event.y - press.from.1);
        if dx * dx + dy * dy > 100.0 {
            press.action = None;
        }
        if event.device != PointerDevice::Mouse {
            self.scroll(pane).surface.input_touch(event);
        }
        if matches!(event.phase, TouchPhase::End | TouchPhase::Cancel) {
            let action = self.press.take().and_then(|press| press.action);
            if let (TouchPhase::End, Some(action)) = (event.phase, action)
                && self.action_at(event.x, event.y).as_ref() == Some(&action)
            {
                self.act(action);
            }
        }
    }

    fn joined_by(&mut self, link: &str) {
        match link::parse(link) {
            Some(invitation) if invitation.expires_at_ms <= now_ms() => {
                self.ui.notice = "That code has expired. Ask for a new one.".into();
            }
            Some(invitation) => {
                self.ui.notice.clear();
                self.worker.send(Command::Join(Box::new(invitation)));
            }
            None => self.ui.notice = "That is not a Prodigy code.".into(),
        }
    }

    fn draw(&mut self, ctx: &FrameContext, uploader: &mut dyn RuntimeImageUploader) -> bool {
        let Self { host, worker, ui, kit, builder, hits, press, main, side, sheet, shown, shown_part, safe } = self;
        let theme = Theme::new(host.dark());
        let (width, height) = (ctx.viewport.w, ctx.viewport.h);
        let [_, top, _, bottom] = *safe;
        let state = worker.state();
        ui.zone_minutes = zone_minutes();
        hits.clear();
        builder.clear();
        builder.rrect(rect(0.0, 0.0, width, height), [0.0; 4], theme.bg);
        kit.text.begin_frame_at_scale(ctx.scale);
        let mut upload = Upload(uploader);
        let pressed = press.as_ref().and_then(|press| press.action.clone());
        let wide = width >= 700.0;
        let mut again = false;
        for scroll in [&mut *main, &mut *side, &mut *sheet] {
            scroll.surface.advance_to(ctx.target_timestamp_ns);
        }

        let alone = state.joining.is_some() || state.clusters.is_empty();
        let bar = if wide && !alone { SIDE_BAR } else { 0.0 };
        ui.beside = wide && width >= 1000.0 && matches!(ui.page, Page::Machines | Page::Apps);
        let picked = ui.beside && ui.group.is_none() && (ui.application.is_some() || ui.machine.is_some());
        let inspector = if picked && !alone { 340.0 } else { 0.0 };
        let tabs = if wide || alone { 0.0 } else { 50.0 + bottom };
        let foot = if state.joining.is_some() { 50.0 + 44.0f32.max(bottom + 10.0) } else { 0.0 };
        main.area = rect(bar, if wide { 0.0 } else { top }, width - bar - inspector, height - tabs - foot - if wide { 0.0 } else { top });
        side.area = if inspector > 0.0 { rect(width - inspector, 0.0, inspector, height) } else { rect(0.0, 0.0, 0.0, 0.0) };

        let mut view = View {
            p: Paint::new(builder, kit, &mut upload, theme, ctx.scale, hits, pressed),
            state: &state,
            ui,
            now_ms: now_ms(),
            wide,
        };
        if state.loaded {
            let margin = if wide { 28.0 } else { 20.0 };
            let readable = matches!(ui.page, Page::Issues | Page::Budgets | Page::Apps) || alone;
            let room = main.area.w - margin * 2.0;
            let content = if wide && readable { room.min(if alone { 460.0 } else { 760.0 }) } else { room };
            let left = if alone { main.area.x + (main.area.w - content) * 0.5 } else { main.area.x + margin };
            let start = if wide { top.max(24.0) + 12.0 } else { top + 10.0 };
            view.p.clip(main.area);
            let from = start - main.surface.offset();
            let end = if state.joining.is_some() {
                view.joining(left, from + 26.0, content)
            } else if state.clusters.is_empty() {
                view.welcome(left, from + height * 0.22, content)
            } else {
                view.page(left, from, content)
            };
            view.p.unclip();
            again |= main.surface.update_extents(end - from + start - main.area.y, main.area.h);

            if inspector > 0.0 {
                let (panel, edge) = (theme.panel, theme.line);
                view.p.fill(side.area, 0.0, panel);
                view.p.fill(rect(side.area.x, 0.0, 1.0, height), 0.0, edge);
                view.p.hit(side.area, Action::Nothing);
                view.p.clip(side.area);
                let from = start - side.surface.offset();
                let end = view.inspector(side.area.x + 22.0, from, inspector - 44.0);
                view.p.unclip();
                again |= side.surface.update_extents(end - from + start, height);
            }
            if state.joining.is_some() {
                let y = main.area.y + main.area.h;
                view.p.button(rect(left, y, content, 50.0), "Cancel", 17.0, paint::Kind::Plain, None, Action::CancelJoin);
            } else if bar > 0.0 {
                view.side_bar(top.max(24.0) + 14.0, bar, height, if host.device_kind() == "Mac" { 32.0 } else { 44.0 }, if host.device_kind() == "Mac" { 14.0 } else { 16.0 });
            } else if tabs > 0.0 {
                view.tab_bar(width, height - tabs, bottom);
            }
        }

        // Sheets slide in over everything and slide away before they are gone.
        if ui.sheet.is_some() {
            shown.clone_from(&ui.sheet);
        }
        let step = (ctx.dt_ns as f32 / 1e9).clamp(0.0, 0.034) / SHEET_SECONDS;
        let goal = if ui.sheet.is_some() { 1.0 } else { 0.0 };
        *shown_part = if *shown_part < goal { (*shown_part + step).min(goal) } else { (*shown_part - step).max(goal) };
        again |= *shown_part != goal;
        if *shown_part == 0.0 && goal == 0.0 {
            *shown = None;
        }
        if let Some(open) = shown.as_ref() {
            let ease = 1.0 - (1.0 - *shown_part).powi(3);
            view.p.hits.clear();
            view.p.fill(rect(0.0, 0.0, width, height), 0.0, Color { r: 0.0, g: 0.0, b: 0.0, a: 0.6 * ease });
            let card = if wide { 440.0 } else { width };
            let left = (width - card) * 0.5;
            view.p.mute = true;
            let tall = view.sheet(open, left + 20.0, 0.0, card - 40.0);
            view.p.mute = false;
            let (head, tail) = if wide { (26.0, 24.0) } else { (30.0, bottom + 10.0) };
            let whole = tall + head + tail;
            let shown_height = whole.min(height - top.max(24.0) - 10.0);
            let y = if wide { (height - shown_height) * 0.5 + 24.0 * (1.0 - ease) } else { height - shown_height * ease };
            let panel = theme.panel;
            sheet.area = rect(left, y, card, shown_height);
            if wide {
                view.p.fill(sheet.area, 20.0, panel);
            } else {
                view.p.fill_corners(sheet.area, [28.0, 28.0, 0.0, 0.0], panel);
                let track = theme.line;
                view.p.fill(rect(width * 0.5 - 18.0, y + 10.0, 36.0, 5.0), 2.5, track);
            }
            if goal == 1.0 {
                view.p.hit(rect(0.0, 0.0, width, height), Action::Close);
                view.p.hit(sheet.area, Action::Nothing);
            }
            again |= sheet.surface.update_extents(whole, shown_height);
            view.p.clip(rect(left, y + head - 8.0, card, shown_height - head + 8.0));
            view.sheet(open, left + 20.0, y + head - sheet.surface.offset(), card - 40.0);
            view.p.unclip();
            if goal == 0.0 {
                view.p.hits.clear();
            }
        }
        kit.text.finish_frame(&mut upload, builder);
        again || [&*main, &*side, &*sheet].iter().any(|scroll| scroll.surface.wants_next_frame())
    }
}

/// Minutes east of UTC, now.
fn zone_minutes() -> i64 {
    let now = now_ms() / 1000;
    let mut local = std::mem::MaybeUninit::<libc::tm>::zeroed();
    let filled = unsafe { libc::localtime_r(&now, local.as_mut_ptr()) };
    if filled.is_null() { 0 } else { unsafe { local.assume_init() }.tm_gmtoff / 60 }
}

impl App for OperatorApp {
    fn init(&mut self, _ctx: &mut InitContext) {
        let [text, mono] = self.host.fonts();
        let vary = |weight: f32, size: f32| {
            [FontVariation { tag: *b"wght", value: weight }, FontVariation { tag: *b"opsz", value: size }]
        };
        let fonts = &mut self.kit.text.fonts;
        let text: &'static [u8] = Box::leak(text.unwrap_or_default().into_boxed_slice());
        let cuts = [(400.0, 17.0), (500.0, 17.0), (600.0, 17.0), (700.0, 17.0)];
        for (weight, size) in cuts {
            fonts.add_font(Font::from_static_bytes_with_variations(text, &vary(weight, size)));
        }
        fonts.add_font(mono.map_or_else(|| Font::from_static_bytes(text), Font::from_bytes));
        for (weight, size) in [(600.0, 28.0), (700.0, 28.0)] {
            fonts.add_font(Font::from_static_bytes_with_variations(text, &vary(weight, size)));
        }
    }

    fn event(&mut self, event: AppEvent, _ctx: &mut UpdateContext) {
        match event {
            AppEvent::Lifecycle(Lifecycle::WillEnterForeground) => self.worker.send(Command::Front(true)),
            AppEvent::Lifecycle(Lifecycle::DidEnterBackground) => self.worker.send(Command::Front(false)),
            AppEvent::Window(WindowEvent::Resized { safe, .. }) => {
                self.safe = [safe.left as f32, safe.top as f32, safe.right as f32, safe.bottom as f32];
            }
            AppEvent::Input(InputEvent::Touch(touch)) => self.touch(&touch),
            AppEvent::Input(InputEvent::Pointer(pointer)) if pointer.dy != 0.0 => {
                let pane = self.pane_at(pointer.x, pointer.y);
                let surface = &mut self.scroll(pane).surface;
                surface.set_offset(surface.offset() - pointer.dy);
            }
            AppEvent::Input(InputEvent::Key(key)) if key.code == KeyCode::Escape => self.ui.sheet = None,
            _ => return,
        }
        self.host.wake();
    }

    fn prepare_frame(&mut self, ctx: FrameContext, uploader: &mut dyn RuntimeImageUploader) -> FrameDemand {
        while let Some(link) = self.host.take_link() {
            self.joined_by(&link);
        }
        if self.draw(&ctx, uploader) { FrameDemand::NextVsync } else { FrameDemand::Idle }
    }

    fn prepared_frame(&self) -> Option<PreparedFrame<'_>> {
        Some(PreparedFrame { draw_list: self.builder.drawlist(), damage: &[] })
    }
}

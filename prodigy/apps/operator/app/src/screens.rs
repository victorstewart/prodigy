//! What each page shows. Every function draws from `y` down and returns where
//! it ended.

use crate::desk::DeskState;
use crate::link::Invitation;
use crate::model::{self, Application, Health, Issue, Machine, Metric, Placed};
use crate::paint::{Kind, Paint, Weight, line, rect};
use crate::shape::{Icon, Point};
use crate::theme::{app_color, faded};
use crate::worker::{HISTORY, History, Link, Raise, State};
use crate::{Action, Page, Sheet, Ui};
use oxide_renderer_api::Color;
use oxide_ui_core::elements::Align;
use Weight::{Bold, Medium, Regular, Semibold};

pub struct View<'a, 'u> {
    pub p: Paint<'a, 'u, Action>,
    pub state: &'a State,
    pub ui: &'a Ui,
    /// Set on a Mac that has Mothership.
    pub desk: Option<&'a DeskState>,
    pub now_ms: i64,
    pub wide: bool,
}

pub fn plural(count: usize, one: &str) -> String {
    format!("{count} {one}{}", if count == 1 { "" } else { "s" })
}

/// A round number at or above `value`, for the top of an axis.
fn ceiling(value: f32) -> f32 {
    let value = value.max(1.0);
    let power = 10f32.powf(value.log10().floor());
    [1.0, 2.0, 4.0, 5.0, 10.0].into_iter().map(|step| step * power).find(|top| *top >= value).unwrap_or(value)
}

fn trimmed(value: f32) -> String {
    if value.fract() == 0.0 { model::grouped(f64::from(value)) } else { format!("{value:.1}") }
}

fn thirds(top: f32) -> Vec<(f32, String)> {
    vec![(0.0, "0".into()), (0.5, trimmed(top * 0.5)), (1.0, trimmed(top))]
}

fn percent_ticks() -> Vec<(f32, String)> {
    vec![(0.0, "0".into()), (0.5, "50".into()), (1.0, "100%".into())]
}

fn curve(history: &History, top: f32) -> Vec<Point> {
    let Some((now, _)) = history.back() else { return Vec::new() };
    let across = |at: &std::time::Instant| 1.0 - now.duration_since(*at).as_secs_f32() / HISTORY.as_secs_f32();
    history.iter().map(|(at, value)| [across(at), value / top]).collect()
}

/// Day and month of a time, in the device's own zone.
fn day(ms: i64, zone_minutes: i64) -> String {
    // Howard Hinnant's civil_from_days; the year itself is not needed.
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let days = (ms + zone_minutes * 60_000).div_euclid(86_400_000) + 719_468;
    let of_era = days.rem_euclid(146_097);
    let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let month = (5 * of_year + 2) / 153;
    let date = of_year - (153 * month + 2) / 5 + 1;
    format!("{date} {}", MONTHS[((month + 2) % 12) as usize])
}

/// The six digits, as people compare them.
pub fn code_text(code: u32) -> (String, String) {
    (format!("{:03}", code / 1000), format!("{:03}", code % 1000))
}

fn role_name(role: &str) -> &'static str {
    match role {
        "admin" => "Admin",
        "operator" => "Operator",
        _ => "Viewer",
    }
}

fn role_text(role: &str) -> &'static str {
    match role {
        "admin" => "It can view everything, raise machine budgets and manage devices. It cannot deploy or see credentials.",
        "operator" => "It can view everything and raise machine budgets. It cannot deploy or see credentials.",
        _ => "It can view everything. It cannot change anything.",
    }
}

/// The strip above an open panel on a narrow screen.
pub const PANEL_HEAD: f32 = 44.0;

impl<'a> View<'a, '_> {
    pub fn sub(&self) -> Color {
        self.p.theme.sub
    }

    pub fn ink(&self) -> Color {
        self.p.theme.text
    }

    /// A panel as tall as what `inside` draws.
    pub fn card(&mut self, x: f32, y: f32, w: f32, pad: f32, inside: impl Fn(&mut Self, f32, f32, f32) -> f32) -> f32 {
        let quiet = self.p.mute;
        self.p.mute = true;
        let end = inside(self, x + 16.0, y + pad, w - 32.0) + pad;
        self.p.mute = quiet;
        self.p.panel(rect(x, y, w, end - y));
        inside(self, x + 16.0, y + pad, w - 32.0);
        end
    }

    fn issues(&self) -> Vec<&'a Issue> {
        let state: &'a State = self.state;
        let mut open: Vec<&Issue> = state.live.issues.iter().flatten().filter(|issue| issue.open()).collect();
        open.sort_by_key(|issue| (issue.health() != Health::Bad, std::cmp::Reverse(issue.opened_at_ms)));
        open
    }

    pub fn cluster_name(&self) -> String {
        self.state.cluster().map(|saved| saved.name.clone()).unwrap_or_default()
    }

    /// What pressing an issue's button does, if this role may.
    fn remedy(&self, issue: &Issue) -> Option<(&'static str, Action)> {
        let schema = issue.schema()?;
        self.state.live.operates().then(|| {
            ("Review budget", Action::Review { schema: schema.to_owned(), by: i64::from(issue.needs()) })
        })
    }

    pub fn title(&mut self, x: f32, y: f32, w: f32, text: &str) -> f32 {
        let size = if self.wide { 30.0 } else { 34.0 };
        let ink = self.ink();
        y + self.p.para(x, y, w, text, size, Bold, ink)
    }

    fn heading(&mut self, x: f32, y: f32, w: f32, text: &str) -> f32 {
        let ink = self.ink();
        y + self.p.text(x, y, w, text, 15.0, Semibold, ink)
    }

    pub fn note(&mut self, x: f32, y: f32, w: f32, text: &str) -> f32 {
        let sub = self.sub();
        y + self.p.para(x, y, w, text, 14.0, Regular, sub)
    }

    pub fn back(&mut self, x: f32, y: f32, label: &str) -> f32 {
        let accent = self.p.theme.accent;
        let width = self.p.width(label, 17.0, Regular);
        self.p.icon(Icon::Back, x - 6.0, y - 9.0, 22.0, accent);
        self.p.text(x + 18.0, y - 10.0, width + 4.0, label, 17.0, Regular, accent);
        self.p.hit(rect(x - 12.0, y - 22.0, width + 48.0, 46.0), Action::Back);
        y + 24.0
    }

    /// Words when there is nothing yet to draw.
    fn waiting(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let (sub, ink) = (self.sub(), self.ink());
        match &self.state.live.link {
            Link::Lost(why) => {
                let end = y + self.p.para(x, y, w, "Not connected", 22.0, Semibold, ink) + 6.0;
                let end = end + self.p.para(x, end, w, why, 15.0, Regular, sub) + 16.0;
                self.p.button(rect(x, end, 140.0, 44.0), "Try again", 15.0, Kind::Plain, None, Action::Retry);
                end + 44.0
            }
            _ => y + self.p.para(x, y, w, "Connecting…", 15.0, Regular, sub),
        }
    }

    // Overview

    fn headline(&self) -> (String, String, Option<(&'static str, Action)>) {
        if let Link::Lost(why) = &self.state.live.link {
            return (format!("Can’t reach {}", self.cluster_name()), why.clone(), Some(("Try again", Action::Retry)));
        }
        let (Some(report), Some(_)) = (&self.state.live.report, &self.state.live.issues) else {
            return (format!("Connecting to {}", self.cluster_name()), String::new(), None);
        };
        let (healthy, target) = report.containers_healthy();
        let serving = format!("{healthy} of {target} containers are healthy on {}.", plural(report.machines.len(), "machine"));
        let issues = self.issues();
        match issues.first() {
            Some(first) => {
                let more = match issues.len() - 1 {
                    0 => String::new(),
                    1 => " There is 1 other open issue.".into(),
                    count => format!(" There are {count} other open issues."),
                };
                let action = self.remedy(first).or(Some(("See issues", Action::Page(Page::Issues))));
                (first.title(), format!("{}{more} {serving}", first.text()), action)
            }
            None => ("Everything is healthy".into(), serving, None),
        }
    }

    fn overview_phone(&mut self, x: f32, mut y: f32, w: f32) -> f32 {
        let (accent, sub) = (self.p.theme.accent, self.sub());
        let name = self.cluster_name();
        let width = self.p.width(&name, 15.0, Semibold).min(w - 20.0);
        self.p.text(x, y, width + 2.0, &name, 15.0, Semibold, accent);
        self.p.icon(Icon::Forward, x + width + 3.0, y + 4.0, 13.0, accent);
        self.p.hit(rect(x - 12.0, y - 12.0, width + 44.0, 44.0), Action::Clusters);
        y += 26.0;
        let (title, text, action) = self.headline();
        y = self.title(x, y, w, &title) + 20.0;
        if !text.is_empty() {
            y = self.card(x, y, w, 16.0, |v, x, y, w| {
                let mut y = y + v.p.para(x, y, w, &text, 15.0, Regular, sub);
                if let Some((label, action)) = &action {
                    y += 14.0;
                    v.p.button(rect(x, y, w, 46.0), label, 16.0, Kind::Primary, None, action.clone());
                    y += 46.0;
                }
                y
            }) + 20.0;
        }
        if self.state.live.report.is_none() {
            return y;
        }
        y = self.card(x, y, w, 14.0, |v, x, y, w| {
            let y = v.load_heading(x, y, w, "Cluster load") + 14.0;
            let totals = v.state.live.totals;
            let third = (w - 20.0) / 3.0;
            let shown = |text: String| if v.state.live.cpu.is_empty() { "–".into() } else { text };
            let values = [
                (shown(format!("{:.0}%", totals.cpu)), "CPU"),
                (shown(format!("{:.0}%", totals.memory)), "Memory"),
                (shown(model::bits_per_second(totals.bits)), "Network"),
            ];
            let mut at = x;
            for (index, (value, name)) in values.iter().enumerate() {
                let room = if index == 2 { x + w - at } else { third };
                v.p.big(at, y, room, value, name, 28.0);
                at += third - 6.0 + if index == 0 { 0.0 } else { 6.0 };
            }
            let y = y + 55.0 + 14.0;
            v.p.line_chart(rect(x, y, w, 104.0), &curve(&v.state.live.cpu, 100.0), &percent_ticks(), ("3 min ago", "Now"));
            y + 104.0
        }) + 20.0;
        self.card(x, y, w, 0.0, |v, x, y, w| v.app_rows(x, y, w)) + 20.0
    }

    fn load_heading(&mut self, x: f32, y: f32, w: f32, title: &str) -> f32 {
        let end = self.heading(x, y, w, title);
        let (text, color) = match (&self.state.live.link, self.state.live.cpu.is_empty()) {
            (Link::Lost(_), _) => ("Not live", self.p.theme.warn),
            (_, true) => ("Measuring", self.sub()),
            _ => ("Live", self.p.theme.good),
        };
        let width = self.p.width(text, 13.0, Medium);
        self.p.fill(rect(x + w - width - 14.0, y + 7.0, 7.0, 7.0), 3.5, color);
        self.p.right(x, y + 1.0, w, text, 13.0, Medium, color);
        end
    }

    fn app_rows(&mut self, x: f32, mut y: f32, w: f32) -> f32 {
        let (ink, sub) = (self.ink(), self.sub());
        let state = self.state;
        for (index, application) in state.live.report.iter().flat_map(|report| &report.applications).enumerate() {
            if index > 0 {
                self.p.rule(x, y, w);
            }
            self.p.press(rect(x - 8.0, y, w + 16.0, 48.0), Action::App(application.id));
            let (health, text) = application.health();
            let width = self.p.state_width(&text, 13.0);
            self.swatch(x, y + 18.0, application.id);
            self.p.text(x + 21.0, y + 13.0, w - width - 55.0, &application.name, 16.0, Medium, ink);
            self.p.state(x + w - width - 22.0, y + 15.0, health, &text, 13.0);
            self.p.icon(Icon::Forward, x + w - 14.0, y + 17.0, 14.0, sub);
            y += 48.0;
        }
        y
    }

    fn overview_wide(&mut self, x: f32, mut y: f32, w: f32) -> f32 {
        let (ink, sub) = (self.ink(), self.sub());
        let state = self.state;
        let Some(report) = &state.live.report else { return self.waiting(x, y, w) };
        let totals = state.live.totals;
        let measured = !state.live.cpu.is_empty();
        let shown = |text: String| if measured { text } else { "–".into() };
        let (healthy, target) = report.containers_healthy();
        let stats = [
            (shown(format!("{:.0}%", totals.cpu)), format!("CPU, {} of {} cores", model::cores(totals.cores_used), totals.cores)),
            (shown(format!("{:.0}%", totals.memory)), format!("Memory, {:.0} of {:.0} GB", totals.memory_used_gb, totals.memory_gb)),
            (shown(model::bits_per_second(totals.bits)), "Network in and out".into()),
            (format!("{healthy} of {target}"), "Containers healthy".into()),
        ];
        // Two rows where four in one would be cut off.
        let columns = if w < 760.0 { 2 } else { 4 };
        let column = w / columns as f32;
        for (index, (value, name)) in stats.iter().enumerate() {
            let (row, place) = (index / columns, index % columns);
            self.p.big(x + column * place as f32, y + 76.0 * row as f32, column - 16.0, value, name, 34.0);
        }
        y += 76.0 * (stats.len() / columns - 1) as f32 + 62.0 + 22.0;
        let (title, text, action) = self.headline();
        if !self.issues().is_empty() || matches!(state.live.link, Link::Lost(_)) {
            y = self.card(x, y, w, 14.0, |v, x, y, w| {
                let warn = v.p.theme.warn;
                let button = action.as_ref().map_or(0.0, |(label, _)| v.p.button_width(label, 14.0));
                v.p.icon(Icon::Warning, x, y + 10.0, 22.0, warn);
                let end = y + v.p.text(x + 36.0, y, w - button - 60.0, &title, 16.0, Semibold, ink) + 2.0;
                let end = end + v.p.para(x + 36.0, end, w - button - 60.0, &text, 14.0, Regular, sub);
                if let Some((label, action)) = &action {
                    let top = y + (end - y - 36.0) * 0.5;
                    v.p.button(rect(x + w - button, top, button, 36.0), label, 14.0, Kind::Primary, None, action.clone());
                }
                end.max(y + 42.0)
            }) + 22.0;
        }
        let split = w >= 820.0;
        let side = if split { (w * 0.375).min(416.0) } else { w };
        let main = if split { w - side - 18.0 } else { w };
        let mut left = self.card(x, y, main, 16.0, |v, x, y, w| {
            let y = v.load_heading(x, y, w, "CPU") + 12.0;
            v.p.line_chart(rect(x, y, w, 238.0), &curve(&v.state.live.cpu, 100.0), &percent_ticks(), ("3 min ago", "Now"));
            y + 238.0
        }) + 18.0;
        left = self.card(x, left, main, 4.0, |v, x, y, w| v.app_table(x, y, w));
        let (side_x, side_y) = if split { (x + main + 18.0, y) } else { (x, left + 18.0) };
        let right = self.card(side_x, side_y, side, 14.0, |v, x, y, w| {
            let mut y = v.heading(x, y, w, "Machines") + 2.0;
            for (index, machine) in report.machines.iter().enumerate() {
                if index > 0 {
                    v.p.rule(x, y, w);
                }
                y = v.machine_strip(machine, x, y, w);
            }
            y - 14.0
        });
        left.max(right) + 24.0
    }

    fn app_table(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let (ink, sub) = (self.ink(), self.sub());
        let state = self.state;
        let columns = [x + w - 376.0, x + w - 234.0, x + w - 152.0, x + w - 70.0];
        for (at, name, right) in
            [(x, "App", false), (columns[0], "Containers", false), (columns[1], "Version", false), (columns[2], "CPU cores", true), (columns[3], "Memory", true)]
        {
            let align = if right { Align::Right } else { Align::Left };
            self.p.text_in(rect(at, y + 9.0, 70.0f32.max(if at == columns[0] { 130.0 } else { 70.0 }), 0.0), name, 13.0, Medium, sub, align);
        }
        let mut y = y + 36.0;
        for application in state.live.report.iter().flat_map(|report| &report.applications) {
            self.p.rule(x, y, w);
            self.p.press(rect(x - 8.0, y + 1.0, w + 16.0, 43.0), Action::App(application.id));
            self.swatch(x, y + 16.5, application.id);
            self.p.text(x + 20.0, y + 12.0, w - 412.0, &application.name, 15.0, Medium, ink);
            let (health, text) = application.health();
            self.p.state(columns[0], y + 12.0, health, text.trim_end_matches(" healthy"), 14.0);
            let version = application.current().map_or("–".into(), |now| now.version.to_string());
            self.p.text(columns[1], y + 12.0, 70.0, &version, 14.0, Regular, sub);
            let (cores, memory) = state.live.load.as_ref().map_or((0.0, 0), |load| load.of_application(application));
            self.p.right(columns[2], y + 12.0, 70.0, &model::cores(cores), 14.0, Regular, ink);
            self.p.right(columns[3], y + 12.0, 70.0, &model::bytes(memory), 14.0, Regular, ink);
            y += 44.0;
        }
        y
    }

    // Machines

    fn placed(&self, machine: &Machine) -> Vec<Placed> {
        let live = &self.state.live;
        live.report.as_ref().map_or_else(Vec::new, |report| report.placed(machine, live.load.as_ref()))
    }

    fn app_color(&self, application: u16) -> Color {
        self.state.live.colors.of(application).map_or(self.p.theme.past, app_color)
    }

    /// The app's color beside its name, as on the machines.
    fn swatch(&mut self, x: f32, y: f32, application: u16) {
        let color = self.app_color(application);
        self.p.fill(rect(x, y, 11.0, 11.0), 3.0, color);
    }

    /// The machine's name, then its address if the name is a hostname.
    fn machine_name(&mut self, machine: &Machine, x: f32, y: f32, w: f32, size: f32, weight: Weight) {
        let (ink, sub) = (self.ink(), self.sub());
        let (name, address) = (machine.name(), machine.address());
        if name == address {
            self.p.text(x, y, w, &name, size, weight, ink);
            return;
        }
        let small = size - 2.0;
        let room = (w - self.p.width(&address, small, Regular) - 8.0).max(w * 0.4);
        let width = self.p.width(&name, size, weight).min(room);
        self.p.text(x, y, width + 1.0, &name, size, weight, ink);
        self.p.text(x + width + 8.0, y + line(size) - line(small) - 1.0, w - width - 8.0, &address, small, Regular, sub);
    }

    /// CPU, memory and disk in use, 0 to 1, once measured.
    fn use_of(&self, machine: &Machine) -> Option<[(f32, String); 3]> {
        let load = self.state.live.load.as_ref()?.machines.iter().find(|row| row.id == machine.id)?;
        if load.span_ms == 0 {
            return None;
        }
        let part = |used: u64, total: u64| if total > 0 { used as f32 / total as f32 } else { 0.0 };
        let cpu = load.cpu_permille as f32 / 1000.0;
        let pair = |used: u64, total: u64| {
            let (used, total) = (model::bytes(used), model::bytes(total));
            let used = match (used.split_once(' '), total.split_once(' ')) {
                (Some((number, unit)), Some((_, other))) if unit == other => number.to_owned(),
                _ => used,
            };
            format!("{used} of {total}")
        };
        Some([
            (cpu, format!("{} of {} cores", model::cores(f64::from(cpu) * f64::from(machine.cores)), machine.cores)),
            (part(load.memory_used, load.memory_total), pair(load.memory_used, load.memory_total)),
            (part(load.storage_used, load.storage_total), pair(load.storage_used, load.storage_total)),
        ])
    }

    /// One block for each container, as wide as its share of the memory.
    fn blocks(&mut self, placed: &[Placed], x: f32, y: f32, w: f32, h: f32, size: f32) {
        let (block, ink) = (self.p.theme.block, self.ink());
        let picked = self.ui.application.filter(|_| self.ui.page == Page::Machines);
        let on_color = self.p.theme.on_button;
        if placed.is_empty() {
            let sub = self.sub();
            self.p.fill(rect(x, y, w, h), 6.0, faded(block, 0.45));
            self.p.text(x + 8.0, y + (h - line(size)) * 0.5, w - 16.0, "No containers", size, Regular, sub);
            return;
        }
        let room = w - 2.0 * (placed.len() - 1) as f32;
        let total: f32 = placed.iter().map(|row| row.memory.max(1) as f32).sum();
        let least: Vec<f32> = placed.iter().map(|row| self.p.width(&row.name, size, Medium) + 14.0).collect();
        let mut widths: Vec<f32> = placed.iter().map(|row| room * row.memory.max(1) as f32 / total).collect();
        if least.iter().sum::<f32>() <= room {
            // Give short blocks room for their name out of what the others have to spare.
            let owed: f32 = widths.iter().zip(&least).map(|(width, least)| (least - width).max(0.0)).sum();
            let spare: f32 = widths.iter().zip(&least).map(|(width, least)| (width - least).max(0.0)).sum();
            for (width, least) in widths.iter_mut().zip(&least) {
                *width = if *width < *least { *least } else { *width - (*width - least) * owed / spare.max(1.0) };
            }
        }
        let mut at = x;
        for (row, width) in placed.iter().zip(widths) {
            let dim = picked.is_some_and(|id| id != row.application);
            let color = self.app_color(row.application);
            let area = rect(at, y, width, h);
            self.p.fill(area, 6.0, if dim { faded(color, 0.3) } else { color });
            if width > 26.0 {
                self.p.text(at + 7.0, y + (h - line(size)) * 0.5, width - 12.0, &row.name, size, Medium, if dim { ink } else { on_color });
            }
            if self.wide {
                self.p.hit(area, Action::App(row.application));
            }
            at += width + 2.0;
        }
    }

    fn machine_strip(&mut self, machine: &Machine, x: f32, y: f32, w: f32) -> f32 {
        let sub = self.sub();
        self.p.press(rect(x - 8.0, y + 2.0, w + 16.0, 86.0), Action::Machine(machine.id.clone()));
        let top = y + 14.0;
        let (health, text) = machine.health();
        let right = match self.use_of(machine) {
            _ if health != Health::Good => {
                let width = self.p.state_width(text, 13.0);
                self.p.state(x + w - width, top + 1.0, health, text, 13.0);
                width
            }
            Some([cpu, memory, _]) => {
                let text = format!("{:.0}% CPU, {:.0}% memory", cpu.0 * 100.0, memory.0 * 100.0);
                self.p.right(x, top + 1.0, w, &text, 13.0, Regular, sub);
                self.p.width(&text, 13.0, Regular)
            }
            None => 0.0,
        };
        self.machine_name(machine, x, top, w - right - 10.0, 15.0, Semibold);
        let placed = self.placed(machine);
        self.blocks(&placed, x, top + 29.0, w, 38.0, 12.0);
        top + 81.0
    }

    fn machine_card(&mut self, machine: &Machine, x: f32, y: f32, w: f32) -> f32 {
        let (ink, sub, ring) = (self.ink(), self.sub(), self.p.theme.fill);
        let action = Action::Machine(machine.id.clone());
        let area = rect(x, y, w, 176.0);
        if self.wide && self.ui.machine.as_deref() == Some(machine.id.as_str()) {
            self.p.fill(rect(x - 2.0, y - 2.0, w + 4.0, 180.0), 16.0, ring);
        }
        self.p.panel(area);
        self.p.hit(area, action);
        let (x, w, top) = (x + 16.0, w - 32.0, y + 16.0);
        let (health, text) = machine.health();
        let width = if health == Health::Good {
            self.p.right(x, top + 2.0, w, machine.place(), 13.0, Regular, sub);
            self.p.width(machine.place(), 13.0, Regular)
        } else {
            let width = self.p.state_width(text, 13.0);
            self.p.state(x + w - width, top + 2.0, health, text, 13.0);
            width
        };
        self.machine_name(machine, x, top, w - width - 10.0, 16.0, Semibold);
        let measured = self.use_of(machine);
        for (index, name) in ["CPU", "Memory"].into_iter().enumerate() {
            let y = top + 36.0 + 24.0 * index as f32;
            self.p.text(x, y, 56.0, name, 13.0, Regular, sub);
            let part = measured.as_ref().map(|parts| parts[index].0);
            self.p.meter(x + 62.0, y + 6.0, w - 106.0, part.unwrap_or(0.0));
            let text = part.map_or("–".into(), |part| format!("{:.0}%", part * 100.0));
            self.p.right(x + w - 40.0, y, 40.0, &text, 13.0, Semibold, ink);
        }
        let placed = self.placed(machine);
        self.blocks(&placed, x, top + 100.0, w, 44.0, 13.0);
        y + 176.0
    }

    fn machines(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let state = self.state;
        let mut y = self.title(x, y, w, "Machines");
        let Some(report) = &state.live.report else { return self.waiting(x, y + 14.0, w) };
        let totals = state.live.totals;
        let mut text = plural(report.machines.len(), "machine");
        if !state.live.cpu.is_empty() {
            text += &format!(", {:.0}% of CPU and {:.0}% of memory in use", totals.cpu, totals.memory);
        }
        y = self.note(x, y + 6.0, w, &format!("{text}. Each block is a container, colored by app; wider means more memory.")) + 20.0;
        let columns = if w >= 620.0 { 2 } else { 1 };
        let width = (w - 14.0 * (columns - 1) as f32) / columns as f32;
        for row in report.machines.chunks(columns) {
            for (index, machine) in row.iter().enumerate() {
                self.machine_card(machine, x + index as f32 * (width + 14.0), y, width);
            }
            y += 190.0;
        }
        y + 10.0
    }

    fn machine(&mut self, id: &str, x: f32, y: f32, w: f32, narrow: bool) -> f32 {
        let (ink, sub) = (self.ink(), self.sub());
        let state = self.state;
        let Some(machine) = state.live.report.iter().flat_map(|report| &report.machines).find(|machine| machine.id == id) else {
            return self.note(x, y, w, "This machine is no longer in the cluster.");
        };
        let mut y = if narrow {
            y + self.p.para(x, y, w, &machine.name(), 22.0, Semibold, ink)
        } else {
            self.title(x, y, w, &machine.name())
        } + 6.0;
        let (health, text) = machine.health();
        let width = self.p.state(x, y, health, text, 14.0) + 12.0;
        if machine.uptime_ms > 0 {
            let named = if machine.hostname.is_empty() { String::new() } else { format!("{}, ", machine.address()) };
            self.p.text(x + width, y, w - width, &format!("{named}up {}", model::span(machine.uptime_ms)), 14.0, Regular, sub);
        }
        y += 19.0 + 18.0;
        let measured = self.use_of(machine);
        let meters = |v: &mut Self, x: f32, y: f32, w: f32| {
            let mut y = y;
            for (index, name) in ["CPU", "Memory", "Disk"].into_iter().enumerate() {
                let (part, text) = measured.as_ref().map_or((0.0, "Measuring".into()), |parts| parts[index].clone());
                v.p.text(x, y, 80.0, name, 15.0, Regular, ink);
                v.p.right(x + 80.0, y, w - 80.0, &text, 15.0, Semibold, ink);
                v.p.meter(x, y + 27.0, w, part);
                y += 33.0 + 16.0;
            }
            y - 16.0
        };
        y = if narrow { meters(self, x, y, w) } else { self.card(x, y, w, 16.0, meters) } + 20.0;
        self.heading(x, y, w, "Containers");
        self.p.right(x + 90.0, y + 1.0, w - 90.0, "CPU and memory in use", 13.0, Regular, sub);
        y += 30.0;
        let placed = self.placed(machine);
        let rows = |v: &mut Self, x: f32, y: f32, w: f32| {
            let mut y = y;
            for (index, row) in placed.iter().enumerate() {
                if index > 0 {
                    v.p.rule(x, y, w);
                }
                v.p.press(rect(x - 8.0, y, w + 16.0, 44.0), Action::App(row.application));
                v.swatch(x, y + 16.0, row.application);
                v.p.text(x + 21.0, y + 11.0, w - 171.0, &row.name, 16.0, Medium, ink);
                let cores = row.cpu_millis.map_or(String::new(), |cpu| format!("{} cores", model::cores(f64::from(cpu) / 1000.0)));
                v.p.right(x + w - 146.0, y + 12.0, 80.0, &cores, 14.0, Regular, sub);
                v.p.right(x + w - 60.0, y + 12.0, 60.0, &model::bytes(row.memory), 14.0, Regular, sub);
                y += 44.0;
            }
            if placed.is_empty() {
                v.p.text(x, y + 11.0, w, "None", 15.0, Regular, sub);
                y += 44.0;
            }
            y
        };
        y = if narrow { rows(self, x, y, w) } else { self.card(x, y, w, 0.0, rows) } + 20.0;
        y = self.heading(x, y, w, "Hardware") + 10.0;
        let hardware = machine.hardware_text();
        let mut facts = vec![hardware];
        facts.extend((!machine.place().is_empty()).then(|| format!("In {}", machine.place())));
        facts.push(format!("Address {}", machine.addresses.join(", ")));
        facts.extend((!machine.version.is_empty()).then(|| format!("Prodigy {}", machine.version)));
        let text = |v: &mut Self, x: f32, y: f32, w: f32| {
            facts.iter().fold(y, |y, fact| y + v.p.para(x, y, w, fact, 15.0, Regular, sub) + 6.0) - 6.0
        };
        let y = if narrow { text(self, x, y, w) } else { self.card(x, y, w, 14.0, text) };
        y + 24.0
    }

    // Apps and their metrics

    fn groups(&self) -> Vec<(u16, String)> {
        let mut groups: Vec<(u16, String)> = Vec::new();
        for (application, metrics) in &self.state.live.metrics {
            for metric in &metrics.metrics {
                if !groups.iter().any(|(known, name)| known == application && *name == metric.group) {
                    groups.push((*application, metric.group.clone()));
                }
            }
        }
        groups
    }

    /// What is under an open panel: its name on a narrow screen, and words
    /// while it is not there.
    fn panel(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let state = self.state;
        let (ink, sub) = (self.ink(), self.sub());
        let Some(panel) = crate::panels::open(self.ui.page, self.ui.panel.as_ref(), &state.live.panels) else { return self.waiting(x, y, w) };
        if !self.wide {
            self.back(x, y + 12.0, "Apps");
            self.p.text_in(rect(x + 70.0, y, w - 140.0, 0.0), &panel.title, 17.0, Semibold, ink, Align::Center);
        }
        let y = y + 120.0;
        let Some(why) = &self.ui.panel_failure else {
            self.p.text_in(rect(x, y, w, 0.0), &format!("Loading {}", panel.title), 15.0, Regular, sub, Align::Center);
            return y;
        };
        let room = w.min(420.0);
        let left = x + (w - room) * 0.5;
        let y = y + self.p.para(left, y, room, &format!("{} could not open", panel.title), 20.0, Semibold, ink) + 6.0;
        let y = y + self.p.para(left, y, room, why, 15.0, Regular, sub) + 18.0;
        self.p.button(rect(left, y, 130.0, 42.0), "Try again", 15.0, Kind::Primary, None, Action::ReloadPanel);
        y + 42.0
    }

    /// Rows that open the panels on a narrow screen, which has no side bar.
    fn panel_rows(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let state = self.state;
        if self.wide || state.live.panels.is_empty() {
            return y;
        }
        let (ink, sub, accent) = (self.ink(), self.sub(), self.p.theme.accent);
        let y = self.heading(x, y, w, "Panels") + 10.0;
        self.card(x, y, w, 0.0, |v, x, y, w| {
            let mut y = y;
            for (index, panel) in state.live.panels.iter().enumerate() {
                if index > 0 {
                    v.p.rule(x, y, w);
                }
                v.p.press(rect(x - 8.0, y, w + 16.0, 48.0), Action::Panel(panel.application, panel.path.clone()));
                v.p.icon(Icon::Globe, x, y + 14.0, 20.0, accent);
                v.p.text(x + 32.0, y + 13.0, w - 60.0, &panel.title, 16.0, Medium, ink);
                v.p.icon(Icon::Forward, x + w - 14.0, y + 17.0, 14.0, sub);
                y += 48.0;
            }
            y
        }) + 20.0
    }

    fn apps(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let (ink, sub) = (self.ink(), self.sub());
        let mut y = self.title(x, y, w, "Apps") + 20.0;
        if self.state.live.report.is_none() {
            return self.waiting(x, y, w);
        }
        y = self.panel_rows(x, y, w);
        let groups = self.groups();
        if groups.is_empty() && !self.wide && !self.state.live.panels.is_empty() {
            y = self.heading(x, y, w, "Running") + 10.0;
        }
        if !groups.is_empty() {
            y = self.heading(x, y, w, "Metrics") + 10.0;
            y = self.card(x, y, w, 0.0, |v, x, y, w| {
                let mut y = y;
                for (index, (application, name)) in groups.iter().enumerate() {
                    if index > 0 {
                        v.p.rule(x, y, w);
                    }
                    v.p.press(rect(x - 8.0, y, w + 16.0, 48.0), Action::Group(*application, name.clone()));
                    let first = v.state.live.metrics.get(application).and_then(|all| all.metrics.iter().find(|metric| metric.group == *name));
                    let text = first.map_or(String::new(), |metric| format!("{} {}", metric.text(), metric.name.to_lowercase()));
                    let width = v.p.width(&text, 13.0, Regular).min(w * 0.6);
                    v.p.text(x, y + 13.0, w - width - 34.0, name, 16.0, Medium, ink);
                    v.p.right(x + w - width - 24.0, y + 15.0, width + 2.0, &text, 13.0, Regular, sub);
                    v.p.icon(Icon::Forward, x + w - 14.0, y + 17.0, 14.0, sub);
                    y += 48.0;
                }
                y
            }) + 20.0;
            y = self.heading(x, y, w, "Running") + 10.0;
        }
        self.card(x, y, w, 0.0, |v, x, y, w| v.app_rows(x, y, w)) + 20.0
    }

    fn fact(&mut self, x: f32, y: f32, w: f32, name: &str, value: &str) -> f32 {
        let (ink, sub) = (self.ink(), self.sub());
        let width = self.p.width(name, 15.0, Regular);
        self.p.text(x, y + 10.0, width + 2.0, name, 15.0, Regular, sub);
        self.p.right(x + width + 12.0, y + 10.0, w - width - 12.0, value, 15.0, Medium, ink);
        y + 40.0
    }

    fn application(&mut self, id: u16, x: f32, y: f32, w: f32, narrow: bool) -> f32 {
        let (ink, sub) = (self.ink(), self.sub());
        let state = self.state;
        let live = &state.live;
        let Some(report) = &live.report else { return self.waiting(x, y, w) };
        let Some(application) = report.applications.iter().find(|application| application.id == id) else {
            return self.note(x, y, w, "This app is no longer in the cluster.");
        };
        let mut y = if narrow {
            y + self.p.para(x, y, w, &application.name, 22.0, Semibold, ink)
        } else {
            self.title(x, y, w, &application.name)
        } + 6.0;
        let (health, text) = application.health();
        self.p.state(x, y, health, &text, 14.0);
        y += 19.0 + 18.0;
        let issues = self.issues();
        if let Some(issue) = issues.iter().find(|issue| issue.application == id) {
            y += self.p.para(x, y, w, &issue.text(), 15.0, Regular, sub) + 12.0;
            if let Some((label, action)) = self.remedy(issue) {
                self.p.button(rect(x, y, w, 44.0), label, 15.0, Kind::Primary, None, action);
                y += 44.0 + 20.0;
            }
        }
        let (cores, memory) = live.load.as_ref().map_or((0.0, 0), |load| load.of_application(application));
        let history = live.application_cpu.get(&id);
        let top = ceiling(history.map_or(1.0, |history| history.iter().fold(1.0, |top, (_, value)| f32::max(top, *value))));
        let use_card = |v: &mut Self, x: f32, y: f32, w: f32| {
            let y = v.load_heading(x, y, w, "In use") + 12.0;
            let shown = |text: String| if history.is_none() { "–".into() } else { text };
            v.p.big(x, y, w * 0.5 - 8.0, &shown(model::cores(cores)), "CPU cores", 28.0);
            v.p.big(x + w * 0.5, y, w * 0.5, &shown(model::bytes(memory)), "Memory", 28.0);
            let y = y + 55.0 + 14.0;
            let points = history.map_or_else(Vec::new, |history| curve(history, top));
            v.p.line_chart(rect(x, y, w, 120.0), &points, &thirds(top), ("3 min ago", "Now"));
            y + 120.0
        };
        y = if narrow { use_card(self, x, y, w) } else { self.card(x, y, w, 14.0, use_card) } + 20.0;
        let facts = self.deployment_facts(application);
        let rows = |v: &mut Self, x: f32, y: f32, w: f32| {
            let mut y = y;
            for (index, (name, value)) in facts.iter().enumerate() {
                if index > 0 {
                    v.p.rule(x, y, w);
                }
                y = v.fact(x, y, w, name, value);
            }
            y
        };
        y = if narrow { rows(self, x, y, w) } else { self.card(x, y, w, 4.0, rows) } + 20.0;
        let hold = application.current().map_or("", |now| now.hold.as_str());
        if !hold.is_empty() {
            y = self.note(x, y, w, hold) + 20.0;
        }
        let homes: Vec<(&Machine, usize)> = report
            .machines
            .iter()
            .map(|machine| (machine, self.placed(machine).iter().filter(|row| row.application == id).count()))
            .filter(|(_, count)| *count > 0)
            .collect();
        if !homes.is_empty() {
            y = self.heading(x, y, w, "Runs on") + 10.0;
            let rows = |v: &mut Self, x: f32, y: f32, w: f32| {
                let mut y = y;
                for (index, (machine, count)) in homes.iter().enumerate() {
                    if index > 0 {
                        v.p.rule(x, y, w);
                    }
                    v.p.press(rect(x - 8.0, y, w + 16.0, 44.0), Action::Machine(machine.id.clone()));
                    v.machine_name(machine, x, y + 11.0, w - 110.0, 16.0, Medium);
                    v.p.right(x + w - 104.0, y + 12.0, 104.0, &plural(*count, "container"), 14.0, Regular, sub);
                    y += 44.0;
                }
                y
            };
            y = if narrow { rows(self, x, y, w) } else { self.card(x, y, w, 0.0, rows) } + 20.0;
        }
        y + 4.0
    }

    fn deployment_facts(&self, application: &Application) -> Vec<(&'static str, String)> {
        let Some(now) = application.current() else { return Vec::new() };
        let mut facts = vec![("Version", now.version.to_string())];
        if now.since_ms > 0 {
            facts.push(("In this state for", model::span(self.now_ms - now.since_ms)));
        }
        facts.push(("Wants", plural(now.target as usize, "container")));
        if let Some(first) = now.containers.first() {
            facts.push(("Each container", format!("{}, {}", plural(first.cores as usize, "core"), model::megabytes(first.memory_mb))));
        }
        if now.crashes > 0 {
            facts.push(("Crashes", now.crashes.to_string()));
        }
        for other in application.deployments.iter().filter(|other| other.id != now.id) {
            facts.push(("Also deployed", format!("{}, {}", other.version, other.state)));
        }
        facts
    }

    fn group(&mut self, application: u16, name: &str, x: f32, y: f32, w: f32) -> f32 {
        let (ink, sub) = (self.ink(), self.sub());
        let live = &self.state.live;
        let mut y = self.title(x, y, w, name) + 6.0;
        let Some(all) = live.metrics.get(&application) else { return self.waiting(x, y, w) };
        let source = live.report.iter().flat_map(|report| &report.applications).find(|known| known.id == application);
        let source = source.map_or("its companion app", |known| known.name.as_str());
        let age = if all.age_ms < 60_000 { plural((all.age_ms.max(0) / 1000) as usize, "second") } else { model::span(all.age_ms) };
        y = self.note(x, y, w, &format!("Reported by {source}, {age} ago")) + 20.0;
        let metrics: Vec<&Metric> = all.metrics.iter().filter(|metric| metric.group == name).collect();
        for metric in metrics.iter().filter(|metric| !metric.history.is_empty()) {
            y = self.card(x, y, w, 16.0, |v, x, y, w| {
                v.p.text(x, y, w, &metric.text(), 40.0, Semibold, ink);
                v.p.text(x, y + 50.0, w, &metric.name, 13.0, Regular, sub);
                let y = y + 82.0;
                // The history ends just before the value itself.
                let all = metric.history.iter().chain([&metric.value]).map(|value| *value as f32);
                let top = ceiling(all.clone().fold(1.0, f32::max));
                let values: Vec<f32> = all.map(|value| value / top).collect();
                let back = i64::from(metric.step_seconds) * 1000 * (values.len() as i64 - 1);
                let (from, to) = if metric.step_seconds == 86_400 {
                    (day(v.now_ms - back, v.ui.zone_minutes), "Today")
                } else {
                    (format!("{} ago", model::span(back)), "Now")
                };
                v.p.bar_chart(rect(x, y, w, 132.0), &values, &thirds(top), (&from, to));
                y + 132.0
            }) + 10.0;
        }
        let tiles: Vec<&&Metric> = metrics.iter().filter(|metric| metric.history.is_empty()).collect();
        let columns = if w >= 620.0 { 4 } else { 2 };
        let width = (w - 10.0 * (columns - 1) as f32) / columns as f32;
        for row in tiles.chunks(columns) {
            for (index, metric) in row.iter().enumerate() {
                let left = x + index as f32 * (width + 10.0);
                self.p.panel(rect(left, y, width, 78.0));
                self.p.big(left + 16.0, y + 13.0, width - 24.0, &metric.text(), &metric.name, 24.0);
            }
            y += 88.0;
        }
        y + 10.0
    }

    // Issues

    fn issue_list(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let (ink, sub, warn, bad, good) = (self.ink(), self.sub(), self.p.theme.warn, self.p.theme.bad, self.p.theme.good);
        let state = self.state;
        let mut y = self.title(x, y, w, "Issues") + 20.0;
        let Some(all) = &state.live.issues else { return self.waiting(x, y, w) };
        let open = self.issues();
        y = self.heading(x, y, w, "Open") + 10.0;
        y = self.card(x, y, w, 0.0, |v, x, y, w| {
            let mut y = y;
            if open.is_empty() {
                v.p.icon(Icon::Check, x, y + 15.0, 20.0, good);
                v.p.text(x + 30.0, y + 14.0, w - 30.0, "Nothing needs attention", 16.0, Medium, ink);
                y += 50.0;
            }
            for (index, issue) in open.iter().enumerate() {
                if index > 0 {
                    v.p.rule(x, y, w);
                }
                y += 14.0;
                let when = model::span(v.now_ms - issue.opened_at_ms);
                let width = v.p.width(&when, 13.0, Regular);
                v.p.icon(Icon::Warning, x, y + 1.0, 20.0, if issue.health() == Health::Bad { bad } else { warn });
                v.p.right(x, y + 2.0, w, &when, 13.0, Regular, sub);
                y += v.p.para(x + 28.0, y, w - width - 40.0, &issue.title(), 16.0, Semibold, ink) + 2.0;
                y += v.p.para(x + 28.0, y, w - 28.0, &issue.text(), 15.0, Regular, sub);
                if let Some((label, action)) = v.remedy(issue) {
                    let width = v.p.button_width(label, 15.0);
                    v.p.button(rect(x + 28.0, y + 10.0, width, 44.0), label, 15.0, Kind::Primary, None, action);
                    y += 54.0;
                }
                y += 14.0;
            }
            y
        }) + 20.0;
        let mut resolved: Vec<&Issue> = all.iter().filter(|issue| !issue.open()).collect();
        resolved.sort_by_key(|issue| std::cmp::Reverse(issue.resolved_at_ms));
        if resolved.is_empty() {
            return y;
        }
        y = self.heading(x, y, w, "Resolved") + 10.0;
        self.card(x, y, w, 0.0, |v, x, y, w| {
            let mut y = y;
            for (index, issue) in resolved.iter().enumerate() {
                if index > 0 {
                    v.p.rule(x, y, w);
                }
                y += 11.0;
                v.p.icon(Icon::Check, x, y + 10.0, 20.0, good);
                y += v.p.para(x + 30.0, y, w - 30.0, &issue.title(), 16.0, Medium, ink) + 1.0;
                let ago = model::span(v.now_ms - issue.resolved_at_ms);
                let lasted = model::span(issue.resolved_at_ms - issue.opened_at_ms);
                y += v.p.text(x + 30.0, y, w - 30.0, &format!("Ended {ago} ago, lasted {lasted}"), 13.0, Regular, sub) + 11.0;
            }
            y
        }) + 20.0
    }

    // Budgets and devices

    fn budgets(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let (ink, sub) = (self.ink(), self.sub());
        let mut y = self.title(x, y, w, "Machine budgets") + 6.0;
        y = self.note(x, y, w, "Prodigy adds machines when apps need them, up to these budgets.") + 20.0;
        let live = &self.state.live;
        if live.report.is_none() {
            return self.waiting(x, y, w);
        }
        if live.budgets.is_empty() {
            let text = if live.operates() { "This cluster adds no machines by itself, so it has no budgets." } else { "Only operators and admins see budgets." };
            return self.note(x, y, w, text);
        }
        self.card(x, y, w, 2.0, |v, x, y, w| {
            let mut y = y;
            for (index, budget) in live.budgets.iter().enumerate() {
                if index > 0 {
                    v.p.rule(x, y, w);
                }
                let label = "Change";
                let button = v.p.button_width(label, 14.0);
                v.p.text(x, y + 12.0, w - button - 12.0, &title_case(&budget.schema), 16.0, Medium, ink);
                let used = format!("{} of {} in use", budget.machines, budget.budget);
                v.p.text(x, y + 35.0, w - button - 12.0, &format!("{used}, {}", budget.kind), 13.0, Regular, sub);
                v.p.button(rect(x + w - button, y + 15.0, button, 36.0), label, 14.0, Kind::Plain, None, Action::Review { schema: budget.schema.clone(), by: 1 });
                y += 66.0;
            }
            y
        }) + 20.0
    }

    fn devices(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let state = self.state;
        let start = y;
        let y = self.title(x, y, w, "Devices") + 20.0;
        if !state.live.administers() {
            return self.note(x, y, w, "Only an admin can add or remove devices.");
        }
        let split = w >= 860.0;
        let (list, add) = if split { (w - 480.0 - 36.0, 480.0) } else { (w, w) };
        let left = self.device_list(x, y, list);
        if split {
            return self.device_adding(x + list + 36.0, start, add).max(left) + 24.0;
        }
        self.device_adding(x, left + 20.0, add) + 24.0
    }

    fn device_list(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let (ink, sub) = (self.ink(), self.sub());
        let state = self.state;
        let devices = state.live.access.iter().flat_map(|access| &access.devices).collect::<Vec<_>>();
        let mut y = self.card(x, y, w, 2.0, |v, x, y, w| {
            let mut y = y;
            if devices.is_empty() {
                y += v.p.text(x, y + 14.0, w, "Loading…", 15.0, Regular, sub) + 28.0;
            }
            for (index, device) in devices.iter().enumerate() {
                if index > 0 {
                    v.p.rule(x, y, w);
                }
                let me = device.id == state.live.device;
                let button = if me { v.p.width("This device", 13.0, Regular) } else { v.p.button_width("Revoke", 13.0) };
                v.p.icon(Icon::Phone, x, y + 20.0, 20.0, sub);
                v.p.text(x + 32.0, y + 10.0, w - button - 44.0, &device.name, 15.0, Medium, ink);
                let added = day(device.enrolled_at_ms, v.ui.zone_minutes);
                v.p.text(x + 32.0, y + 31.0, w - button - 44.0, &format!("{}, added {added}", role_name(&device.role)), 13.0, Regular, sub);
                if me {
                    v.p.right(x + w - button - 2.0, y + 21.0, button + 2.0, "This device", 13.0, Regular, sub);
                } else {
                    v.p.button(rect(x + w - button, y + 12.0, button, 36.0), "Revoke", 13.0, Kind::Plain, None, Action::AskRevoke(device.id.clone(), device.name.clone()));
                }
                y += 60.0;
            }
            y
        }) + 14.0;
        if !state.live.notice.is_empty() {
            let bad = self.p.theme.bad;
            y += self.p.para(x, y, w, &state.live.notice, 14.0, Medium, bad) + 10.0;
        }
        self.note(x, y, w, "A revoked device is disconnected at once. Each device has its own key.")
    }

    /// The link for the invitation that is open now.
    fn invitation(&self) -> Option<Invitation> {
        let (saved, access) = (self.state.cluster()?, self.state.live.access.as_ref()?);
        let bytes = |text: &str, out: &mut [u8]| {
            text.len() == out.len() * 2
                && out.iter_mut().enumerate().all(|(at, byte)| {
                    text.get(at * 2..at * 2 + 2).and_then(|pair| u8::from_str_radix(pair, 16).ok()).map(|value| *byte = value).is_some()
                })
        };
        let (mut id, mut secret) = ([0u8; 16], [0u8; 32]);
        (access.expires_at_ms > self.now_ms && bytes(&access.id, &mut id) && bytes(&access.secret, &mut secret)).then(|| Invitation {
            cluster: saved.cluster,
            cluster_key: saved.cluster_key,
            id,
            secret,
            expires_at_ms: access.expires_at_ms,
            name: saved.name.clone(),
            addresses: saved.addresses.clone(),
        })
    }

    fn device_adding(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let (ink, sub) = (self.ink(), self.sub());
        let state = self.state;
        let invitation = self.invitation();
        let open_id = state.live.access.as_ref().map_or("", |access| access.id.as_str());
        self.card(x, y, w, 20.0, |v, x, y, w| {
            let mut y = y;
            for waiting in state.live.access.iter().flat_map(|access| &access.waiting).filter(|waiting| waiting.state == "claimed") {
                let title = format!("{} wants to join as {}", waiting.name, role_name(&waiting.role));
                y += v.p.para(x, y, w, &title, 16.0, Semibold, ink) + 3.0;
                y = v.note(x, y, w, "Does it show this code?") + 14.0;
                y = v.code(x, y, w, waiting.code, 44.0, Align::Left) + 16.0;
                let approve = "Codes match, approve";
                let width = v.p.button_width(approve, 15.0).min(w - 100.0);
                v.p.button(rect(x, y, width, 44.0), approve, 15.0, Kind::Primary, None, Action::Approve(waiting.id.clone(), waiting.code));
                v.p.button(rect(x + width + 10.0, y, 90.0, 44.0), "Reject", 15.0, Kind::Plain, None, Action::Reject(waiting.id.clone()));
                y += 44.0 + 20.0;
                v.p.rule(x, y, w);
                y += 20.0;
            }
            y += v.p.para(x, y, w, "Add a device", 20.0, Semibold, ink) + 14.0;
            let claimed = state.live.access.iter().flat_map(|access| &access.waiting).any(|waiting| waiting.id == open_id && waiting.state == "claimed");
            let third = (w - 16.0) / 3.0;
            for (index, (name, text)) in [("Viewer", "See everything"), ("Operator", "Also raise budgets"), ("Admin", "Also manage devices")].into_iter().enumerate() {
                let role = index as i64 + 1;
                let on = v.ui.role == role;
                let area = rect(x + index as f32 * (third + 8.0), y, third, 62.0);
                let (back, front, below) = if on {
                    (v.p.theme.button, v.p.theme.on_button, v.p.theme.on_button)
                } else {
                    (v.p.theme.raised, ink, sub)
                };
                v.p.fill(area, 10.0, back);
                v.p.text(area.x + 10.0, y + 9.0, third - 16.0, name, 14.0, Semibold, front);
                v.p.text(area.x + 10.0, y + 32.0, third - 14.0, text, 12.0, Regular, below);
                v.p.hit(area, Action::Role(role));
            }
            y += 62.0 + 18.0;
            match invitation.as_ref().filter(|_| !claimed) {
                Some(invitation) => {
                    let side = if w >= 400.0 { 228.0 } else { w.min(260.0) };
                    v.p.qr(x, y, side, &invitation.link());
                    let expires = format!("It works once and expires in {}. Scanning alone does not give access.", model::span(invitation.expires_at_ms - v.now_ms));
                    if w >= 400.0 {
                        let (left, room) = (x + side + 18.0, w - side - 18.0);
                        let end = y + v.p.para(left, y, room, "Scan this with the Prodigy app", 15.0, Semibold, ink) + 6.0;
                        v.note(left, end, room, &expires);
                        y + side
                    } else {
                        let end = y + side + 14.0;
                        let end = end + v.p.para(x, end, w, "Scan this with the Prodigy app", 15.0, Semibold, ink) + 4.0;
                        v.note(x, end, w, &expires)
                    }
                }
                None => {
                    v.p.button(rect(x, y, w.min(200.0), 44.0), "Show a code", 15.0, Kind::Primary, None, Action::Invite);
                    y + 44.0
                }
            }
        })
    }

    pub fn code(&mut self, x: f32, y: f32, w: f32, code: u32, size: f32, align: Align) -> f32 {
        let ink = self.ink();
        let (first, second) = code_text(code);
        let gap = size / 2.2;
        let widths = [self.p.width(&first, size, Semibold), self.p.width(&second, size, Semibold)];
        let left = if matches!(align, Align::Center) { x + (w - widths[0] - widths[1] - gap) * 0.5 } else { x };
        self.p.text(left, y, widths[0] + 4.0, &first, size, Semibold, ink);
        self.p.text(left + widths[0] + gap, y, widths[1] + 4.0, &second, size, Semibold, ink);
        y + line(size)
    }

    // Pages and their frames

    /// The page that is open, or the detail opened on a narrow screen.
    pub fn page(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let ui = self.ui;
        if let Some(end) = self.desk_page(x, y, w) {
            return end;
        }
        let detail = !self.wide || !ui.beside;
        if detail {
            let label = match ui.page {
                Page::Overview => "Overview",
                Page::Machines => "Machines",
                _ => "Apps",
            };
            if let Some((application, name)) = &ui.group {
                let y = self.back(x, y, label);
                return self.group(*application, name, x, y, w);
            }
            if let Some(id) = ui.application {
                let label = if ui.machine.is_some() { "Machine" } else { label };
                let y = self.back(x, y, label);
                return self.application(id, x, y, w, false);
            }
            if let Some(id) = &ui.machine {
                let y = self.back(x, y, label);
                return self.machine(id, x, y, w, false);
            }
        } else if let Some((application, name)) = &ui.group {
            let y = self.back(x, y + 8.0, "Apps");
            return self.group(*application, name, x, y, w);
        }
        match ui.page {
            Page::Overview if self.wide => self.overview_wide(x, y, w),
            Page::Overview => self.overview_phone(x, y, w),
            Page::Machines => self.machines(x, y, w),
            Page::Apps => self.apps(x, y, w),
            Page::Issues => self.issue_list(x, y, w),
            Page::Budgets => self.budgets(x, y, w),
            Page::Devices => self.devices(x, y, w),
            Page::Panel => self.panel(x, y, w),
            Page::Clusters | Page::Deploy | Page::Domains | Page::Credentials | Page::Update | Page::Operations => y,
        }
    }

    /// What was picked, beside the page on a wide screen.
    pub fn inspector(&mut self, x: f32, y: f32, w: f32) -> f32 {
        match (self.ui.application, &self.ui.machine) {
            (Some(id), _) => self.application(id, x, y, w, true),
            (None, Some(id)) => self.machine(id, x, y, w, true),
            _ => y,
        }
    }

    pub fn pages(&self) -> Vec<(Page, &'static str, Icon)> {
        vec![
            (Page::Overview, "Overview", Icon::Overview),
            (Page::Machines, "Machines", Icon::Machines),
            (Page::Apps, "Apps", Icon::Apps),
            (Page::Issues, "Issues", Icon::Issues),
        ]
    }

    pub fn tab_bar(&mut self, width: f32, y: f32, bottom: f32) {
        let (panel, warn, accent, sub, ground) = (self.p.theme.panel, self.p.theme.warn, self.p.theme.accent, self.sub(), self.p.theme.bg);
        self.p.fill(rect(0.0, y, width, 50.0 + bottom), 0.0, panel);
        self.p.rule(0.0, y, width);
        let open = self.issues().len();
        let each = width / 4.0;
        for (index, (page, name, icon)) in self.pages().into_iter().enumerate() {
            let on = page == self.ui.page;
            let color = if on { accent } else { sub };
            let (left, middle) = (each * index as f32, each * (index as f32 + 0.5));
            self.p.icon(icon, middle - 12.0, y + 9.0, 24.0, color);
            if page == Page::Issues && open > 0 {
                self.p.fill(rect(middle + 5.0, y + 4.0, 17.0, 17.0), 8.5, warn);
                let ink = if self.p.theme.dark { ground } else { self.p.theme.on_button };
                self.p.text_in(rect(middle + 5.0, y + 5.0, 17.0, 0.0), &open.to_string(), 11.0, Bold, ink, Align::Center);
            }
            let weight = if on { Semibold } else { Medium };
            self.p.text_in(rect(left, y + 34.0, each, 0.0), name, 11.0, weight, color, Align::Center);
            self.p.hit(rect(left, y, each, 50.0 + bottom), Action::Page(page));
        }
    }

    pub fn side_bar(&mut self, top: f32, w: f32, h: f32, row: f32, size: f32) {
        let (panel, accent, sub, ink, raised, warn, edge) =
            (self.p.theme.panel, self.p.theme.accent, self.sub(), self.ink(), self.p.theme.raised, self.p.theme.warn, self.p.theme.line);
        self.p.fill(rect(0.0, 0.0, w, h), 0.0, panel);
        self.p.fill(rect(w - 1.0, 0.0, 1.0, h), 0.0, edge);
        let name = if self.state.cluster().is_some() { self.cluster_name() } else { "Prodigy".into() };
        self.p.press(rect(12.0, top - 8.0, w - 24.0, 40.0), Action::Clusters);
        self.p.text(22.0, top, w - 64.0, &name, 17.0, Bold, ink);
        self.p.icon(Icon::Forward, w - 36.0, top + 5.0, 14.0, sub);
        let mut y = top + 40.0;
        let open = self.issues().len();
        struct Item<'a> {
            action: Action,
            on: bool,
            name: &'a str,
            icon: Icon,
        }
        let state = self.state;
        let current = self.ui.page;
        let to = |(page, name, icon)| Item { action: Action::Page(page), on: page == current, name, icon };
        let mut groups: Vec<(&str, Vec<Item>)> = Vec::new();
        let mac = self.desk.is_some();
        if self.state.cluster().is_some() {
            groups.push((if mac { "Cluster" } else { "" }, self.pages().into_iter().map(to).collect()));
            let chosen = crate::panels::open(current, self.ui.panel.as_ref(), &state.live.panels);
            groups.push(("Panels", state.live.panels.iter().map(|panel| Item {
                action: Action::Panel(panel.application, panel.path.clone()),
                on: chosen == Some(panel),
                name: &panel.title,
                icon: Icon::Globe,
            }).collect()));
            let mut manage = Vec::new();
            if mac {
                manage.push((Page::Deploy, "Deploy", Icon::Up));
            }
            if self.state.live.operates() {
                manage.push((Page::Budgets, if mac { "Machine budgets" } else { "Budgets" }, Icon::Plus));
            }
            if mac {
                manage.push((Page::Domains, "Domains and TLS", Icon::Globe));
            }
            if self.state.live.administers() {
                manage.push((Page::Devices, "Devices", Icon::Phone));
            }
            if mac {
                manage.push((Page::Update, "Update Prodigy", Icon::Document));
            }
            groups.push(("Manage", manage.into_iter().map(to).collect()));
        }
        if mac {
            groups.push(("Mothership", [
                (Page::Clusters, "Clusters", Icon::Machines),
                (Page::Credentials, "Credentials", Icon::Key),
                (Page::Operations, "All operations", Icon::Terminal),
            ].into_iter().map(to).collect()));
        }
        let working = Self::working(self.desk);
        for (group, item) in groups.into_iter().flat_map(|(group, items)| {
            items.into_iter().enumerate().map(move |(at, item)| (if at == 0 { group } else { "" }, item))
        }) {
            let Item { action, on, name, icon } = item;
            if !group.is_empty() {
                y += self.p.text(22.0, y + 14.0, w - 40.0, group, 12.0, Semibold, sub) + 18.0;
            }
            let area = rect(12.0, y, w - 24.0, row);
            if on {
                self.p.fill(area, 8.0, raised);
            }
            let page = if let Action::Page(page) = action { page } else { Page::Panel };
            self.p.press(area, action);
            self.p.icon(icon, 22.0, y + (row - 18.0) * 0.5, 18.0, if on { accent } else { sub });
            let weight = if on { Semibold } else { Regular };
            self.p.text(50.0, y + (row - line(size)) * 0.5, w - 90.0, name, size, weight, ink);
            if page == Page::Issues && open > 0 {
                self.p.right(w - 60.0, y + (row - line(13.0)) * 0.5, 38.0, &open.to_string(), 13.0, Semibold, warn);
            }
            if page == Page::Operations && working {
                self.p.fill(rect(w - 32.0, y + row * 0.5 - 3.5, 7.0, 7.0), 3.5, accent);
            }
            y += row + 2.0;
        }
    }

    // Before a cluster is there

    pub fn welcome(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let (ink, sub) = (self.ink(), self.sub());
        let mut y = y + self.p.para(x, y, w, "Connect to a cluster", 34.0, Bold, ink) + 10.0;
        y += self.p.para(x, y, w, "In Prodigy on the Mac, open Devices and choose Add a device. Then scan the code it shows.", 16.0, Regular, sub) + 24.0;
        self.p.button(rect(x, y, w, 50.0), "Scan the code", 17.0, Kind::Primary, Some(Icon::Scan), Action::Scan);
        y += 50.0;
        if !self.ui.notice.is_empty() {
            let bad = self.p.theme.bad;
            y += 16.0;
            y += self.p.para(x, y, w, &self.ui.notice, 14.0, Medium, bad);
        }
        y
    }

    pub fn joining(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let (ink, sub, good, accent, bad) = (self.ink(), self.sub(), self.p.theme.good, self.p.theme.accent, self.p.theme.bad);
        let state = self.state;
        let Some(joining) = &state.joining else { return y };
        if !joining.failure.is_empty() {
            let y = y + self.p.para(x, y, w, &format!("Couldn’t join {}", joining.cluster), 34.0, Bold, ink) + 10.0;
            return y + self.p.para(x, y, w, &joining.failure, 16.0, Medium, bad);
        }
        let mut y = y + self.p.para(x, y, w, "Compare this code on your Mac", 34.0, Bold, ink) + 10.0;
        y += self.p.para(x, y, w, "Approve only if both show the same six digits.", 16.0, Regular, sub) + 20.0;
        y = self.card(x, y, w, 34.0, |v, x, y, w| {
            let y = v.code(x, y, w, joining.code.unwrap_or(0), 54.0, Align::Center) + 8.0;
            let left = format!("Expires in {}", model::span(joining.expires_at_ms - v.now_ms));
            y + v.p.text_in(rect(x, y, w, 0.0), &left, 14.0, Regular, sub, Align::Center)
        }) + 20.0;
        let device = self.ui.device_kind;
        y = self.card(x, y, w, 4.0, |v, x, y, w| {
            let steps = [
                (joining.connected, format!("Connected to {}", joining.cluster)),
                (true, format!("Key made for this {device} only")),
                (false, "Waiting for approval on the Mac".into()),
            ];
            let mut y = y;
            for (index, (done, text)) in steps.iter().enumerate() {
                if index > 0 {
                    v.p.rule(x, y, w);
                }
                if *done {
                    v.p.icon(Icon::Check, x, y + 12.0, 20.0, good);
                } else {
                    let panel = v.p.theme.panel;
                    v.p.fill(rect(x + 2.0, y + 14.0, 16.0, 16.0), 8.0, accent);
                    v.p.fill(rect(x + 4.0, y + 16.0, 12.0, 12.0), 6.0, panel);
                }
                let (weight, color) = if *done { (Regular, sub) } else { (Medium, ink) };
                v.p.text(x + 32.0, y + 11.0, w - 32.0, text, 16.0, weight, color);
                y += 44.0;
            }
            y
        }) + 20.0;
        if joining.role.is_empty() {
            return y;
        }
        let role = role_name(&joining.role);
        let article = if role == "Viewer" { "a" } else { "an" };
        self.note(x, y, w, &format!("This {device} will be {article} {role}. {}", role_text(&joining.role)))
    }

    // Sheets

    pub fn sheet(&mut self, sheet: &Sheet, x: f32, y: f32, w: f32) -> f32 {
        let (ink, sub, bad) = (self.ink(), self.sub(), self.p.theme.bad);
        let state = self.state;
        match sheet {
            Sheet::Budget { schema, by } => {
                let budget = state.live.budgets.iter().find(|budget| budget.schema == *schema);
                let now = budget.map_or(0, |budget| i64::from(budget.budget));
                let next = now + by;
                let machines = title_case(schema);
                match &state.live.raise {
                    Some(Raise::Done(budget)) => {
                        let y = y + self.p.para(x, y, w, &format!("The budget is {budget}"), 26.0, Bold, ink) + 6.0;
                        let text = if *by < 0 { "Machines already running stay until they are no longer needed." } else { "Prodigy adds machines as apps need them. An app starts on a new machine as soon as it is ready." };
                        let y = y + self.p.para(x, y, w, text, 15.0, Regular, sub) + 20.0;
                        self.p.button(rect(x, y, w, 50.0), "Done", 17.0, Kind::Primary, None, Action::Close);
                        return y + 50.0;
                    }
                    Some(Raise::Asking { .. }) => {
                        let y = y + self.p.para(x, y, w, "Changing the budget…", 26.0, Bold, ink) + 6.0;
                        return y + self.p.para(x, y, w, &format!("{machines} machines, from {now} to {next}."), 15.0, Regular, sub) + 40.0;
                    }
                    _ => {}
                }
                let lowering = *by < 0;
                let mut y = y + self.p.para(x, y, w, if lowering { "Lower the budget?" } else { "Raise the budget?" }, 26.0, Bold, ink) + 6.0;
                let wanted = self.issues().into_iter().find(|issue| issue.schema() == Some(schema)).map(|issue| (issue.title(), issue.needs()));
                let text = match &wanted {
                    Some((title, _)) => format!("{title}. Prodigy adds it as soon as the budget allows."),
                    None if lowering => "Machines already running stay until they are no longer needed.".into(),
                    None => "Prodigy adds machines only when apps need them.".into(),
                };
                y += self.p.para(x, y, w, &text, 15.0, Regular, sub) + 18.0;
                self.p.text(x, y + 1.0, w - 150.0, &format!("{machines} machines"), 16.0, Semibold, ink);
                self.p.text(x, y + 24.0, w - 150.0, budget.map_or("", |budget| &budget.kind), 13.0, Regular, sub);
                self.p.icon_button(rect(x + w - 146.0, y, 44.0, 44.0), Icon::Minus, Action::Step(-1));
                self.p.text_in(rect(x + w - 102.0, y + 3.0, 58.0, 0.0), &next.to_string(), 28.0, Semibold, ink, Align::Center);
                self.p.icon_button(rect(x + w - 44.0, y, 44.0, 44.0), Icon::Plus, Action::Step(1));
                y += 44.0 + 16.0;
                let used = budget.map_or(0, |budget| budget.machines);
                let mut facts = vec![("Budget now", now.to_string()), ("In use", plural(used as usize, "machine"))];
                if let Some((_, needs)) = &wanted {
                    facts.push(("Needed now", format!("{needs} more")));
                }
                for (name, value) in &facts {
                    self.p.rule(x, y, w);
                    y = self.fact(x, y, w, name, value) + 2.0;
                }
                self.p.rule(x, y, w);
                y += 18.0;
                if let Some(Raise::Failed(why)) = &state.live.raise {
                    y += self.p.para(x, y, w, why, 14.0, Medium, bad) + 12.0;
                }
                if *by != 0 {
                    let verb = if lowering { "Lower" } else { "Raise" };
                    let icon = self.ui.asks_face.then_some(Icon::Face);
                    self.p.button(rect(x, y, w, 52.0), &format!("{verb} to {next}"), 17.0, Kind::Primary, icon, Action::Raise);
                    y += 52.0 + 10.0;
                }
                self.p.button(rect(x, y, w, 48.0), "Not now", 16.0, Kind::Plain, None, Action::Close);
                y + 48.0
            }
            Sheet::Clusters => {
                let mut y = y + self.p.para(x, y, w, "Clusters", 26.0, Bold, ink) + 8.0;
                for (index, saved) in state.clusters.iter().enumerate() {
                    self.p.press(rect(x - 8.0, y, w + 16.0, 50.0), Action::Cluster(index));
                    self.p.text(x, y + 14.0, w - 40.0, &saved.name, 17.0, Medium, ink);
                    if index == state.selected {
                        let accent = self.p.theme.accent;
                        self.p.icon(Icon::Check, x + w - 22.0, y + 15.0, 20.0, accent);
                    }
                    y += 50.0;
                    self.p.rule(x, y, w);
                }
                y += 16.0;
                if !self.wide && state.live.operates() {
                    self.p.button(rect(x, y, w, 48.0), "Budgets", 16.0, Kind::Plain, None, Action::Page(Page::Budgets));
                    y += 58.0;
                }
                if !self.wide && state.live.administers() {
                    self.p.button(rect(x, y, w, 48.0), "Devices", 16.0, Kind::Plain, None, Action::Page(Page::Devices));
                    y += 58.0;
                }
                let join = if self.desk.is_some() { "Join with a link" } else { "Join another cluster" };
                if self.desk.is_some() {
                    self.p.button(rect(x, y, w, 48.0), "Clusters on this Mac", 16.0, Kind::Plain, None, Action::Page(Page::Clusters));
                    y += 58.0;
                }
                self.p.button(rect(x, y, w, 48.0), join, 16.0, Kind::Plain, None, Action::Scan);
                y += 58.0;
                if state.clusters.is_empty() {
                    return y - 10.0;
                }
                let text = format!("Remove {} from this {}", self.cluster_name(), self.ui.device_kind);
                self.p.button(rect(x, y, w, 48.0), &text, 16.0, Kind::Plain, None, Action::AskLeave);
                y + 48.0
            }
            Sheet::Leave if matches!(state.live.raise, Some(Raise::Asking { .. })) => {
                let y = y + self.p.para(x, y, w, "A budget change is not finished", 26.0, Bold, ink) + 6.0;
                let text = "Its outcome can be asked for only with this device’s key. This takes two minutes at most.";
                let y = y + self.p.para(x, y, w, text, 15.0, Regular, sub) + 20.0;
                self.p.button(rect(x, y, w, 50.0), "Close", 17.0, Kind::Primary, None, Action::Close);
                y + 50.0
            }
            Sheet::Leave => {
                let title = format!("Remove {}?", self.cluster_name());
                let text = format!("This {}’s key is deleted. To come back it must join again. An admin should also revoke it under Devices.", self.ui.device_kind);
                self.ask(x, y, w, &title, &text, "Remove", Action::Leave)
            }
            Sheet::Revoke { id, name } => {
                let text = "It is disconnected at once and can join again only with a new code.";
                self.ask(x, y, w, &format!("Revoke {name}?"), text, "Revoke", Action::Revoke(id.clone()))
            }
        }
    }

    fn ask(&mut self, x: f32, y: f32, w: f32, title: &str, text: &str, verb: &str, action: Action) -> f32 {
        let (ink, sub) = (self.ink(), self.sub());
        let y = y + self.p.para(x, y, w, title, 26.0, Bold, ink) + 6.0;
        let y = y + self.p.para(x, y, w, text, 15.0, Regular, sub) + 20.0;
        self.p.button(rect(x, y, w, 50.0), verb, 17.0, Kind::Primary, None, action);
        self.p.button(rect(x, y + 60.0, w, 48.0), "Cancel", 16.0, Kind::Plain, None, Action::Close);
        y + 108.0
    }
}

fn title_case(text: &str) -> String {
    let mut letters = text.chars();
    letters.next().map_or(String::new(), |first| first.to_uppercase().collect::<String>() + letters.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_and_axes() {
        assert_eq!(day(1_766_448_000_000, 0), "23 Dec");
        assert_eq!(day(1_766_448_000_000, -60), "22 Dec");
        assert_eq!(day(1_709_164_800_000, 0), "29 Feb");
        assert_eq!((ceiling(330.0), ceiling(27.0), ceiling(0.2), ceiling(450.0)), (400.0, 40.0, 1.0, 500.0));
        assert_eq!(code_text(41_207), ("041".into(), "207".into()));
    }
}

//! Draws text, icons, controls and charts, and remembers what can be pressed.

use crate::model::Health;
use crate::shape::{self, Icon, Point};
use crate::theme::{Theme, faded};
use oxide_renderer_api::{Color, ImageHandle, RectF, RectI, RuntimeImageUploader};
use oxide_ui_core::DrawListBuilder;
use oxide_ui_core::elements::{Align, ImageUploader, Label, TextCtx};
use std::collections::HashMap;

/// Font slots, in the order the app adds them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Weight {
    Regular,
    Medium,
    Semibold,
    Bold,
    Mono,
}

pub struct Upload<'a>(pub &'a mut dyn RuntimeImageUploader);

impl ImageUploader for Upload<'_> {
    fn create_a8(&mut self, w: u32, h: u32, data: &[u8], row_bytes: usize) -> ImageHandle {
        self.0.create_a8(w, h, data, row_bytes)
    }

    fn update_a8(&mut self, handle: ImageHandle, x: u32, y: u32, w: u32, h: u32, data: &[u8], row_bytes: usize) {
        self.0.update_a8(handle, x, y, w, h, data, row_bytes);
    }

    fn append_a8(&mut self, handle: ImageHandle, x: u32, y: u32, w: u32, h: u32, data: &[u8], row_bytes: usize) {
        self.0.append_a8(handle, x, y, w, h, data, row_bytes);
    }

    fn release_a8(&mut self, handle: ImageHandle) {
        self.0.release_a8(handle);
    }
}

/// A part of the screen that does `action` when pressed.
pub struct Hit<A> {
    pub rect: RectF,
    pub action: A,
}

/// Resources that outlive one frame.
#[derive(Default)]
pub struct Kit {
    pub text: TextCtx,
    icons: HashMap<Icon, Vec<Vec<Point>>>,
}

pub struct Paint<'a, 'u, A> {
    pub builder: &'a mut DrawListBuilder,
    pub kit: &'a mut Kit,
    pub upload: &'a mut Upload<'u>,
    pub theme: Theme,
    pub scale: f32,
    pub hits: &'a mut Vec<Hit<A>>,
    pub pressed: Option<A>,
    /// Lays out without drawing, to learn a height.
    pub mute: bool,
    clips: Vec<RectF>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Primary,
    Plain,
}

pub fn rect(x: f32, y: f32, w: f32, h: f32) -> RectF {
    RectF::new(x, y, w, h)
}

pub fn contains(area: &RectF, x: f32, y: f32) -> bool {
    x >= area.x && x < area.x + area.w && y >= area.y && y < area.y + area.h
}

fn overlap(a: &RectF, b: &RectF) -> RectF {
    let (x, y) = (a.x.max(b.x), a.y.max(b.y));
    let (right, bottom) = ((a.x + a.w).min(b.x + b.w), (a.y + a.h).min(b.y + b.h));
    rect(x, y, (right - x).max(0.0), (bottom - y).max(0.0))
}

/// Height of one line of text.
pub fn line(size: f32) -> f32 {
    (size * 1.35).round()
}

impl<'a, 'u, A: Clone + PartialEq> Paint<'a, 'u, A> {
    pub fn new(
        builder: &'a mut DrawListBuilder,
        kit: &'a mut Kit,
        upload: &'a mut Upload<'u>,
        theme: Theme,
        scale: f32,
        hits: &'a mut Vec<Hit<A>>,
        pressed: Option<A>,
    ) -> Self {
        Self { builder, kit, upload, theme, scale, hits, pressed, mute: false, clips: Vec::new() }
    }

    pub fn clip(&mut self, area: RectF) {
        let area = self.clips.last().map_or(area, |outer| overlap(outer, &area));
        self.clips.push(area);
        self.builder.clip_push(RectI {
            x: area.x.round() as i32,
            y: area.y.round() as i32,
            w: area.w.round() as i32,
            h: area.h.round() as i32,
        });
    }

    pub fn unclip(&mut self) {
        self.clips.pop();
        self.builder.clip_pop();
    }

    fn visible(&self, area: &RectF) -> bool {
        !self.mute && self.clips.last().is_none_or(|clip| {
            let seen = overlap(clip, area);
            seen.w > 0.0 && seen.h > 0.0
        })
    }

    pub fn hit(&mut self, area: RectF, action: A) {
        let area = self.clips.last().map_or(area, |clip| overlap(clip, &area));
        if !self.mute && area.w > 0.0 && area.h > 0.0 {
            self.hits.push(Hit { rect: area, action });
        }
    }

    pub fn held(&self, action: &A) -> bool {
        self.pressed.as_ref() == Some(action)
    }

    pub fn fill(&mut self, area: RectF, radius: f32, color: Color) {
        if area.w > 0.0 && area.h > 0.0 && self.visible(&area) {
            self.builder.rrect(area, [radius.min(area.w * 0.5).min(area.h * 0.5); 4], color);
        }
    }

    pub fn fill_corners(&mut self, area: RectF, radii: [f32; 4], color: Color) {
        if self.visible(&area) {
            self.builder.rrect(area, radii, color);
        }
    }

    pub fn panel(&mut self, area: RectF) {
        let color = self.theme.panel;
        self.fill(area, 14.0, color);
    }

    pub fn rule(&mut self, x: f32, y: f32, w: f32) {
        let color = self.theme.line;
        self.fill(rect(x, y, w, 1.0), 0.0, color);
    }

    fn label(&self, text: &str, size: f32, weight: Weight, color: Color, align: Align, wrap: bool) -> Label {
        // Large sizes use the display cut of each heavy weight.
        let slot = weight as usize + if size >= 20.0 && matches!(weight, Weight::Semibold | Weight::Bold) { 3 } else { 0 };
        Label { text: text.to_owned(), color, align, wrap, font_id: slot, font_px: size }
    }

    pub fn width(&mut self, text: &str, size: f32, weight: Weight) -> f32 {
        let label = self.label(text, size, weight, self.theme.text, Align::Left, false);
        label.measure(f32::INFINITY, &mut self.kit.text).map_or(0.0, |extent| extent[0].ceil())
    }

    /// One line, shortened to fit `w`. Returns its height.
    pub fn text_in(&mut self, area: RectF, text: &str, size: f32, weight: Weight, color: Color, align: Align) -> f32 {
        let height = line(size);
        if text.is_empty() || !self.visible(&rect(area.x, area.y, area.w, height)) {
            return height;
        }
        let mut shown = text.to_owned();
        if self.width(text, size, weight) > area.w + 1.0 {
            let mut letters: Vec<char> = text.chars().collect();
            while !letters.is_empty() {
                letters.pop();
                shown = letters.iter().collect::<String>().trim_end().to_owned() + "…";
                if self.width(&shown, size, weight) <= area.w {
                    break;
                }
            }
        }
        let label = self.label(&shown, size, weight, color, align, false);
        let content = label.measure(f32::INFINITY, &mut self.kit.text).map_or(height, |extent| extent[1]);
        let top = area.y + (height - content) * 0.5;
        label.encode(rect(area.x, top, area.w, height), self.scale, &mut self.kit.text, self.upload, self.builder);
        height
    }

    pub fn text(&mut self, x: f32, y: f32, w: f32, text: &str, size: f32, weight: Weight, color: Color) -> f32 {
        self.text_in(rect(x, y, w, 0.0), text, size, weight, color, Align::Left)
    }

    pub fn right(&mut self, x: f32, y: f32, w: f32, text: &str, size: f32, weight: Weight, color: Color) -> f32 {
        self.text_in(rect(x, y, w, 0.0), text, size, weight, color, Align::Right)
    }

    /// Wrapped text. Returns its height.
    pub fn para(&mut self, x: f32, y: f32, w: f32, text: &str, size: f32, weight: Weight, color: Color) -> f32 {
        self.para_in(x, y, w, text, size, weight, color, Align::Left)
    }

    pub fn para_height(&mut self, w: f32, text: &str, size: f32, weight: Weight) -> f32 {
        if text.is_empty() {
            return 0.0;
        }
        let label = self.label(text, size, weight, self.theme.text, Align::Left, true);
        let content = label.measure(w, &mut self.kit.text).map_or(0.0, |extent| extent[1]);
        (content + size * 0.15).ceil()
    }

    pub fn para_in(&mut self, x: f32, y: f32, w: f32, text: &str, size: f32, weight: Weight, color: Color, align: Align) -> f32 {
        let height = self.para_height(w, text, size, weight);
        if height > 0.0 && self.visible(&rect(x, y, w, height)) {
            let label = self.label(text, size, weight, color, align, true);
            let area = rect(x, y + size * 0.075, w, height);
            label.encode(area, self.scale, &mut self.kit.text, self.upload, self.builder);
        }
        height
    }

    pub fn icon(&mut self, name: Icon, x: f32, y: f32, size: f32, color: Color) {
        if !self.visible(&rect(x, y, size, size)) {
            return;
        }
        let flat = self.kit.icons.entry(name).or_insert_with(|| shape::path(shape::icon(name)));
        let zoom = size / 24.0;
        let placed: Vec<Vec<Point>> =
            flat.iter().map(|line| line.iter().map(|at| [x + at[0] * zoom, y + at[1] * zoom]).collect()).collect();
        shape::stroke(self.builder, &placed, 1.8 * zoom, color, self.scale);
    }

    /// An icon and words, both in the state's color. Returns the width.
    pub fn state(&mut self, x: f32, y: f32, health: Health, text: &str, size: f32) -> f32 {
        let (color, icon) = match health {
            Health::Good => (self.theme.good, Icon::Check),
            Health::Warn => (self.theme.warn, Icon::Warning),
            Health::Bad => (self.theme.bad, Icon::Warning),
        };
        let side = size + 3.0;
        let width = self.width(text, size, Weight::Medium);
        self.icon(icon, x, y + (line(size) - side) * 0.5, side, color);
        self.text(x + side + 5.0, y, width + 2.0, text, size, Weight::Medium, color);
        side + 5.0 + width
    }

    pub fn state_width(&mut self, text: &str, size: f32) -> f32 {
        size + 8.0 + self.width(text, size, Weight::Medium)
    }

    pub fn button(&mut self, area: RectF, text: &str, size: f32, kind: Kind, icon: Option<Icon>, action: A) {
        let (back, front) = match kind {
            Kind::Primary => (self.theme.button, self.theme.on_button),
            Kind::Plain => (self.theme.raised, self.theme.text),
        };
        let held = self.held(&action);
        self.fill(area, 12.0, if held { faded(back, 0.7) } else { back });
        let icon_width = if icon.is_some() { size + 13.0 } else { 0.0 };
        let width = self.width(text, size, Weight::Semibold).min(area.w - icon_width - 16.0);
        let mut x = area.x + (area.w - width - icon_width) * 0.5;
        if let Some(icon) = icon {
            self.icon(icon, x, area.y + (area.h - size - 5.0) * 0.5, size + 5.0, front);
            x += icon_width;
        }
        self.text(x, area.y + (area.h - line(size)) * 0.5, width + 2.0, text, size, Weight::Semibold, front);
        self.hit(area, action);
    }

    /// Room a button needs for its words.
    pub fn button_width(&mut self, text: &str, size: f32) -> f32 {
        self.width(text, size, Weight::Semibold) + size * 2.2
    }

    pub fn icon_button(&mut self, area: RectF, icon: Icon, action: A) {
        let (back, front) = (self.theme.raised, self.theme.text);
        let held = self.held(&action);
        self.fill(area, 12.0, if held { faded(back, 0.6) } else { back });
        self.icon(icon, area.x + (area.w - 20.0) * 0.5, area.y + (area.h - 20.0) * 0.5, 20.0, front);
        self.hit(area, action);
    }

    /// Shades a row that is being pressed.
    pub fn press(&mut self, area: RectF, action: A) {
        if self.held(&action) {
            let color = self.theme.raised;
            self.fill(area, 8.0, color);
        }
        self.hit(area, action);
    }

    pub fn meter(&mut self, x: f32, y: f32, w: f32, part: f32) {
        let (track, fill) = (self.theme.line, self.theme.fill);
        self.fill(rect(x, y, w, 6.0), 3.0, track);
        let part = part.clamp(0.0, 1.0);
        if part > 0.0 {
            self.fill(rect(x, y, (w * part).max(4.0), 6.0), 3.0, fill);
        }
    }

    /// A number over its name. Returns the wider of the two.
    pub fn big(&mut self, x: f32, y: f32, w: f32, value: &str, name: &str, size: f32) -> f32 {
        let (text, sub) = (self.theme.text, self.theme.sub);
        self.text(x, y, w, value, size, Weight::Semibold, text);
        self.text(x, y + (size * 1.2).round() + 3.0, w, name, 13.0, Weight::Regular, sub);
        self.width(value, size, Weight::Semibold).max(self.width(name, 13.0, Weight::Regular))
    }

    fn axis(&mut self, area: RectF, left: f32, ticks: &[(f32, String)], ends: (&str, &str)) -> RectF {
        let (grid, sub) = (self.theme.line, self.theme.sub);
        let plot = rect(area.x + left, area.y + 6.0, area.w - left, area.h - 26.0);
        for (at, name) in ticks {
            let y = plot.y + plot.h * (1.0 - at);
            self.fill(rect(plot.x, y - 0.5, plot.w, 1.0), 0.0, grid);
            self.right(area.x, y - 7.5, left - 8.0, name, 11.0, Weight::Regular, sub);
        }
        let below = area.y + area.h - 15.0;
        self.text(plot.x, below, plot.w * 0.5, ends.0, 11.0, Weight::Regular, sub);
        self.right(plot.x + plot.w * 0.5, below, plot.w * 0.5, ends.1, 11.0, Weight::Regular, sub);
        plot
    }

    /// One line. `points` are 0 to 1 across and up.
    pub fn line_chart(&mut self, area: RectF, points: &[Point], ticks: &[(f32, String)], ends: (&str, &str)) {
        let plot = self.axis(area, 42.0, ticks, ends);
        let plot = rect(plot.x, plot.y, plot.w - 8.0, plot.h);
        let (fill, ring) = (self.theme.fill, self.theme.panel);
        let place = |at: &Point| [plot.x + plot.w * at[0], plot.y + plot.h * (1.0 - at[1].clamp(0.0, 1.0))];
        let line: Vec<Point> = points.iter().map(place).collect();
        let Some(last) = line.last().copied() else { return };
        if self.visible(&area) {
            shape::stroke(self.builder, &[line], 2.0, fill, self.scale);
        }
        self.fill(rect(last[0] - 6.5, last[1] - 6.5, 13.0, 13.0), 6.5, ring);
        self.fill(rect(last[0] - 4.5, last[1] - 4.5, 9.0, 9.0), 4.5, fill);
    }

    /// Bars from zero, the last one still filling.
    pub fn bar_chart(&mut self, area: RectF, values: &[f32], ticks: &[(f32, String)], ends: (&str, &str)) {
        let plot = self.axis(area, 42.0, ticks, ends);
        let step = plot.w / values.len().max(1) as f32;
        let width = (step - 2.0).max(1.0);
        for (index, value) in values.iter().enumerate() {
            let height = plot.h * value.clamp(0.0, 1.0);
            let round = 3.0f32.min(width * 0.5).min(height);
            let bar = rect(plot.x + index as f32 * step + 1.0, plot.y + plot.h - height, width, height);
            let color = if index + 1 == values.len() { self.theme.accent } else { self.theme.past };
            if height > 0.0 && self.visible(&bar) {
                self.fill_corners(bar, [round, round, 0.0, 0.0], color);
            }
        }
    }

    /// A QR code on the white square that scanners need.
    pub fn qr(&mut self, x: f32, y: f32, side: f32, text: &str) {
        self.fill(rect(x, y, side, side), 14.0, Color::from_srgba8(255, 255, 255, 255));
        let Ok(code) = qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Medium) else { return };
        let count = code.size();
        let unit = ((side - 32.0) * self.scale / count as f32).floor() / self.scale;
        let inset = ((side - unit * count as f32) * 0.5 * self.scale).round() / self.scale;
        let ink = Color::from_srgba8(15, 10, 11, 255);
        for row in 0..count {
            let mut column = 0;
            while column < count {
                let start = column;
                while column < count && code.get_module(column, row) {
                    column += 1;
                }
                if column > start {
                    let run = (column - start) as f32 * unit;
                    self.fill(rect(x + inset + start as f32 * unit, y + inset + row as f32 * unit, run, unit), 0.0, ink);
                }
                column += 1;
            }
        }
    }
}

//! Smooth strokes for icons and chart lines.
//!
//! The renderer draws one sample per pixel and smooths only rounded rectangles
//! and glyphs, so a stroke carries its own one-pixel fade at each edge.

use oxide_renderer_api::{Color, IndexSpan, Vertex, VertexSpan};
use oxide_ui_core::DrawListBuilder;

pub type Point = [f32; 2];

struct Mesh<'a> {
    vertices: &'a mut Vec<Vertex>,
    indices: &'a mut Vec<u16>,
    first: usize,
    solid: u32,
    clear: u32,
}

impl Mesh<'_> {
    fn vertex(&mut self, at: Point, color: u32) -> u16 {
        self.vertices.push(Vertex { x: at[0], y: at[1], u: 0.0, v: 0.0, rgba: color });
        (self.vertices.len() - 1 - self.first) as u16
    }

    fn triangle(&mut self, a: u16, b: u16, c: u16) {
        self.indices.extend([a, b, c]);
    }

    /// A band from one point to the next, fading out over `fade` at its sides.
    fn band(&mut self, from: Point, to: Point, inner: f32, fade: f32) {
        let (dx, dy) = (to[0] - from[0], to[1] - from[1]);
        let length = (dx * dx + dy * dy).sqrt();
        if length < 1e-4 {
            return;
        }
        let (nx, ny) = (-dy / length, dx / length);
        let (solid, clear) = (self.solid, self.clear);
        let mut rows = [[0u16; 2]; 4];
        for (row, (offset, color)) in
            [(inner + fade, clear), (inner, solid), (-inner, solid), (-inner - fade, clear)].into_iter().enumerate()
        {
            rows[row][0] = self.vertex([from[0] + nx * offset, from[1] + ny * offset], color);
            rows[row][1] = self.vertex([to[0] + nx * offset, to[1] + ny * offset], color);
        }
        for pair in rows.windows(2) {
            self.triangle(pair[0][0], pair[0][1], pair[1][0]);
            self.triangle(pair[0][1], pair[1][1], pair[1][0]);
        }
    }

    fn dot(&mut self, center: Point, inner: f32, fade: f32) {
        const SIDES: u16 = 12;
        let (solid, clear) = (self.solid, self.clear);
        let middle = self.vertex(center, solid);
        let mut ring = [[0u16; 2]; SIDES as usize];
        for (side, pair) in ring.iter_mut().enumerate() {
            let (sin, cos) = (side as f32 / f32::from(SIDES) * std::f32::consts::TAU).sin_cos();
            pair[0] = self.vertex([center[0] + cos * inner, center[1] + sin * inner], solid);
            pair[1] = self.vertex([center[0] + cos * (inner + fade), center[1] + sin * (inner + fade)], clear);
        }
        for side in 0..SIDES as usize {
            let (a, b) = (ring[side], ring[(side + 1) % SIDES as usize]);
            self.triangle(middle, a[0], b[0]);
            self.triangle(a[0], a[1], b[0]);
            self.triangle(a[1], b[1], b[0]);
        }
    }
}

/// Strokes each line with round ends and joins.
pub fn stroke(builder: &mut DrawListBuilder, lines: &[Vec<Point>], width: f32, color: Color, scale: f32) {
    let list = builder.drawlist_mut();
    let (first, first_index) = (list.vertices.len(), list.indices.len());
    let solid = color.pack_srgba8();
    let fade = 1.0 / scale;
    let inner = (width * 0.5 - fade * 0.5).max(0.05);
    let mut mesh = Mesh { vertices: &mut list.vertices, indices: &mut list.indices, first, solid, clear: (solid & 0x00ff_ffff) | 1 };
    for line in lines {
        for pair in line.windows(2) {
            mesh.band(pair[0], pair[1], inner, fade);
        }
        for point in line {
            mesh.dot(*point, inner, fade);
        }
    }
    let vertices = VertexSpan { offset: first as u32, len: (list.vertices.len() - first) as u32 };
    let indices = IndexSpan { offset: first_index as u32, len: (list.indices.len() - first_index) as u32 };
    builder.solid(vertices, indices, color);
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn skip(&mut self) {
        while self.bytes.get(self.at).is_some_and(|byte| matches!(byte, b' ' | b',')) {
            self.at += 1;
        }
    }

    fn number(&mut self) -> f32 {
        self.skip();
        let start = self.at;
        let mut dotted = false;
        while let Some(byte) = self.bytes.get(self.at) {
            match byte {
                b'0'..=b'9' => {}
                b'-' if self.at == start => {}
                b'.' if !dotted => dotted = true,
                _ => break,
            }
            self.at += 1;
        }
        std::str::from_utf8(&self.bytes[start..self.at]).ok().and_then(|text| text.parse().ok()).unwrap_or(0.0)
    }

    fn flag(&mut self) -> bool {
        self.skip();
        self.at += 1;
        self.bytes[self.at - 1] == b'1'
    }

    fn more(&mut self) -> bool {
        self.skip();
        self.bytes.get(self.at).is_some_and(|byte| byte.is_ascii_digit() || matches!(byte, b'-' | b'.'))
    }
}

/// A circular arc as short lines (SVG's `a`, with equal radii).
fn arc(line: &mut Vec<Point>, from: Point, to: Point, radius: f32, large: bool, sweep: bool) {
    let (hx, hy) = ((from[0] - to[0]) * 0.5, (from[1] - to[1]) * 0.5);
    let half = hx * hx + hy * hy;
    let radius = radius.max(half.sqrt());
    let mut reach = ((radius * radius - half).max(0.0) / half.max(1e-6)).sqrt();
    if large == sweep {
        reach = -reach;
    }
    let center = [(from[0] + to[0]) * 0.5 + reach * hy, (from[1] + to[1]) * 0.5 - reach * hx];
    let start = (from[1] - center[1]).atan2(from[0] - center[0]);
    let mut turn = (to[1] - center[1]).atan2(to[0] - center[0]) - start;
    if sweep && turn < 0.0 {
        turn += std::f32::consts::TAU;
    } else if !sweep && turn > 0.0 {
        turn -= std::f32::consts::TAU;
    }
    let steps = ((turn.abs() / 0.35).ceil() as usize).max(1);
    for step in 1..=steps {
        let (sin, cos) = (start + turn * step as f32 / steps as f32).sin_cos();
        line.push([center[0] + cos * radius, center[1] + sin * radius]);
    }
}

/// Flattens the SVG path commands the icons use.
pub fn path(text: &str) -> Vec<Vec<Point>> {
    let mut reader = Reader { bytes: text.as_bytes(), at: 0 };
    let mut lines: Vec<Vec<Point>> = Vec::new();
    let mut at = [0.0f32; 2];
    while let Some(command) = reader.bytes.get(reader.at).copied() {
        reader.at += 1;
        let relative = command.is_ascii_lowercase();
        loop {
            let base = if relative { at } else { [0.0, 0.0] };
            let line = lines.last_mut();
            match (command.to_ascii_uppercase(), line) {
                (b'M', _) => {
                    at = [base[0] + reader.number(), base[1] + reader.number()];
                    lines.push(vec![at]);
                }
                (b'L', Some(line)) => {
                    at = [base[0] + reader.number(), base[1] + reader.number()];
                    line.push(at);
                }
                (b'H', Some(line)) => {
                    at[0] = base[0] + reader.number();
                    line.push(at);
                }
                (b'V', Some(line)) => {
                    at[1] = base[1] + reader.number();
                    line.push(at);
                }
                (b'C', Some(line)) => {
                    let mut points = [at, at, at, at];
                    for point in &mut points[1..] {
                        *point = [base[0] + reader.number(), base[1] + reader.number()];
                    }
                    for step in 1..=10 {
                        let t = step as f32 / 10.0;
                        let weights = [(1.0 - t).powi(3), 3.0 * t * (1.0 - t).powi(2), 3.0 * t * t * (1.0 - t), t.powi(3)];
                        let sum = |axis: usize| (0..4).map(|index| weights[index] * points[index][axis]).sum();
                        line.push([sum(0), sum(1)]);
                    }
                    at = points[3];
                }
                (b'A', Some(line)) => {
                    let radius = reader.number();
                    let _ = (reader.number(), reader.number());
                    let (large, sweep) = (reader.flag(), reader.flag());
                    let to = [base[0] + reader.number(), base[1] + reader.number()];
                    arc(line, at, to, radius, large, sweep);
                    at = to;
                }
                (b'Z', Some(line)) => {
                    at = line[0];
                    line.push(at);
                }
                _ => break,
            }
            // After a move, further pairs would be lines; no icon has them.
            if !reader.more() {
                break;
            }
        }
        reader.skip();
    }
    lines
}

/// Icons drawn on a 24-point square.
pub fn icon(name: Icon) -> &'static str {
    match name {
        Icon::Overview => "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z",
        Icon::Machines => "M4 6h16v5H4zM4 13h16v5H4zM7 8.5h.01M7 15.5h.01",
        Icon::Apps => "M12 3l8 4.5v9L12 21l-8-4.5v-9zM4 7.5l8 4.5l8-4.5M12 12v9",
        Icon::Issues => "M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15zM10 20.5h4",
        Icon::Warning => "M12 4l9 16H3zM12 10v4.5M12 17.5h.01",
        Icon::Check => "M5 12.5l4.5 4.5L19 7.5",
        Icon::Forward => "M9 5l7 7l-7 7",
        Icon::Back => "M15 5l-7 7l7 7",
        Icon::Key => "M12 11a4 4 0 1 0 -4 4a4 4 0 0 0 4 -4zM11 13.500l8 0M16 13.500v3M19 13.500v2.500",
        Icon::Phone => {
            "M8 3h8a1.5 1.5 0 0 1 1.5 1.5v15a1.5 1.5 0 0 1 -1.5 1.5h-8a1.5 1.5 0 0 1 -1.5 -1.5v-15a1.5 1.5 0 0 1 1.5 -1.5M11 18h2"
        }
        Icon::Up => "M12 19V6M6 11.5L12 5.5l6 6",
        Icon::Globe => "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0 -18M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18",
        Icon::Plus => "M12 5v14M5 12h14",
        Icon::Minus => "M5 12h14",
        Icon::Document => "M7 3h7l4 4v14H7zM10 12h5M10 16h5",
        Icon::Face => {
            "M4 8V5.5a1.5 1.5 0 0 1 1.5 -1.5H8M16 4h2.5a1.5 1.5 0 0 1 1.5 1.5V8M20 16v2.5a1.5 1.5 0 0 1 -1.5 1.5H16M8 20H5.5a1.5 1.5 0 0 1 -1.5 -1.5V16M9 9.5v1M15 9.5v1M9.5 15c1.5 1.2 3.5 1.2 5 0"
        }
        Icon::Close => "M6 6l12 12M18 6l-12 12",
        Icon::Terminal => "M4 5h16v14H4zM8 10l3 2.500l-3 2.500M13 15h3",
        Icon::Scan => "M4 8V4h4M16 4h4v4M20 16v4h-4M8 20H4v-4M4 12h16",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Icon {
    Overview,
    Machines,
    Apps,
    Issues,
    Warning,
    Check,
    Forward,
    Back,
    Key,
    Phone,
    Up,
    Globe,
    Plus,
    Minus,
    Document,
    Face,
    Close,
    Terminal,
    Scan,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_flatten_to_their_ends() {
        let lines = path("M4 8V5.5a1.5 1.5 0 0 1 1.5 -1.5H8zM1 1");
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].last(), Some(&[4.0, 8.0]));
        assert!(lines[0].iter().any(|point| (point[0] - 5.5).abs() < 1e-3 && (point[1] - 4.0).abs() < 1e-3));
        // The corner bulges outward, towards 4,4.
        assert!(lines[0].iter().any(|point| point[0] < 4.7 && point[1] < 4.7));
        for icon_name in [Icon::Issues, Icon::Globe, Icon::Key, Icon::Phone, Icon::Face] {
            for point in path(icon(icon_name)).iter().flatten() {
                assert!((0.0..=24.0).contains(&point[0]) && (0.0..=24.0).contains(&point[1]), "{icon_name:?} {point:?}");
            }
        }
    }
}

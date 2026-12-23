//! The approved red and black palette.

use oxide_renderer_api::Color;

#[derive(Clone, Copy)]
pub struct Theme {
    pub dark: bool,
    pub bg: Color,
    pub panel: Color,
    pub raised: Color,
    pub line: Color,
    pub text: Color,
    pub sub: Color,
    /// Selected and linked text, and today's bar.
    pub accent: Color,
    /// Meters and chart lines.
    pub fill: Color,
    pub button: Color,
    pub on_button: Color,
    pub block: Color,
    pub past: Color,
    pub good: Color,
    pub warn: Color,
    pub bad: Color,
}

/// The apps' colors, the same in light and dark. White text reads on each, and
/// every pair stays apart for color-blind people too. The gray comes last.
pub fn app_color(index: usize) -> Color {
    const COLORS: [u32; crate::model::APP_COLORS] = [0x9e1b32, 0x1f44a0, 0xaa641f, 0x337e65, 0xad4e9a, 0x5375be, 0x6a1a72, 0x095412, 0x5a5355];
    hex(COLORS[index % COLORS.len()])
}

fn hex(value: u32) -> Color {
    Color::from_srgba8((value >> 16) as u8, (value >> 8) as u8, value as u8, 255)
}

pub fn faded(color: Color, alpha: f32) -> Color {
    Color { a: color.a * alpha, ..color }
}

impl Theme {
    pub fn new(dark: bool) -> Self {
        if dark {
            Self {
                dark,
                bg: hex(0x0a0708),
                panel: hex(0x171112),
                raised: hex(0x271c1e),
                line: hex(0x33262a),
                text: hex(0xf6f0f0),
                sub: hex(0xb3a4a6),
                accent: hex(0xee7085),
                fill: hex(0xd23a52),
                button: hex(0x9e1b32),
                on_button: hex(0xffffff),
                block: hex(0x33272a),
                past: hex(0x96304a),
                good: hex(0xcbbcbe),
                warn: hex(0xe9b44c),
                bad: hex(0xff8a80),
            }
        } else {
            Self {
                dark,
                bg: hex(0xf7f3f3),
                panel: hex(0xffffff),
                raised: hex(0xefe6e7),
                line: hex(0xe4d8da),
                text: hex(0x1c1213),
                sub: hex(0x6a585b),
                accent: hex(0x8f1730),
                fill: hex(0xa81c37),
                button: hex(0x8a1529),
                on_button: hex(0xffffff),
                block: hex(0xece1e3),
                past: hex(0xcf8595),
                good: hex(0x5c4b4e),
                warn: hex(0x7a5000),
                bad: hex(0xb3241a),
            }
        }
    }
}

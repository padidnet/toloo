//! Dark palette for the Toloo desktop client.
//!
//! Colors are returned as `Hsla` values so they can be passed directly to
//! GPUI style methods. Keeping the palette in one module makes the UI code
//! read as intent instead of hex literals.

use gpui_kit::{Hsla, rgb};

fn color(hex: u32) -> Hsla {
    rgb(hex).into()
}

pub fn canvas() -> Hsla {
    color(0x0A0F15)
}

pub fn sidebar() -> Hsla {
    color(0x0D141D)
}

pub fn sidebar_hover() -> Hsla {
    color(0x121D29)
}

pub fn sidebar_active() -> Hsla {
    color(0x152A32)
}

pub fn header() -> Hsla {
    color(0x0D151E)
}

pub fn border() -> Hsla {
    color(0x1D2B39)
}

pub fn border_strong() -> Hsla {
    color(0x2A3D50)
}

pub fn pill_bg() -> Hsla {
    color(0x15212D)
}

pub fn chip_bg() -> Hsla {
    color(0x172532)
}

pub fn input_bg() -> Hsla {
    color(0x101A24)
}

pub fn text_primary() -> Hsla {
    color(0xEAF1F8)
}

pub fn text_soft() -> Hsla {
    color(0xD3DFEA)
}

pub fn text_secondary() -> Hsla {
    color(0xA7B8C9)
}

pub fn text_muted() -> Hsla {
    color(0x7F92A7)
}

pub fn text_dim() -> Hsla {
    color(0x5F7287)
}

pub fn accent() -> Hsla {
    color(0x42D9C8)
}

pub fn accent_hover() -> Hsla {
    color(0x66E8D9)
}

pub fn accent_ink() -> Hsla {
    color(0x05231F)
}

pub fn accent_soft() -> Hsla {
    color(0x123B3B)
}

pub fn warm() -> Hsla {
    color(0xF2B36B)
}

pub fn warm_soft() -> Hsla {
    color(0x3C2B1A)
}

pub fn message_hover() -> Hsla {
    color(0x0F1923)
}

pub fn message_selected() -> Hsla {
    color(0x103238)
}

pub fn message_selected_hover() -> Hsla {
    color(0x143C42)
}

pub fn selection_bar() -> Hsla {
    color(0x0B2026)
}

pub fn checkbox_bg() -> Hsla {
    color(0x0B141D)
}

pub fn text_selection() -> Hsla {
    accent().opacity(0.38)
}

pub fn danger() -> Hsla {
    color(0xE5484D)
}

pub fn bubble_other() -> Hsla {
    color(0x172431)
}

pub fn bubble_other_border() -> Hsla {
    color(0x233446)
}

pub fn bubble_own() -> Hsla {
    color(0x0E5A57)
}

pub fn bubble_own_border() -> Hsla {
    color(0x1C7C76)
}

pub fn bubble_own_text() -> Hsla {
    color(0xF2FFFC)
}

pub fn bubble_own_meta() -> Hsla {
    color(0xB4E9E2)
}

pub fn avatar_text() -> Hsla {
    color(0xF6FBFF)
}

/// Six deep avatar background tones used for rooms and message senders.
pub fn avatar(index: usize) -> Hsla {
    const TONES: [u32; 6] = [0x1F5F6B, 0x5B3E8C, 0x8A4B2A, 0x2D5C3B, 0x7A3550, 0x2F4C7A];
    color(TONES[index % TONES.len()])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avatar_palette_wraps() {
        for index in 0..18 {
            let expected = avatar(index % 6);
            assert_eq!(avatar(index), expected);
        }
    }
}

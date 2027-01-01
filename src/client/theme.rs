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
    color(0x0B0F14)
}

pub fn sidebar() -> Hsla {
    color(0x0F131A)
}

pub fn sidebar_hover() -> Hsla {
    color(0x171D26)
}

pub fn sidebar_active() -> Hsla {
    color(0x1A2630)
}

pub fn header() -> Hsla {
    color(0x0F131A)
}

pub fn border() -> Hsla {
    color(0x202731)
}

pub fn border_strong() -> Hsla {
    color(0x2A3442)
}

pub fn pill_bg() -> Hsla {
    color(0x171D26)
}

pub fn chip_bg() -> Hsla {
    color(0x1A2330)
}

pub fn input_bg() -> Hsla {
    color(0x141A22)
}

pub fn text_primary() -> Hsla {
    color(0xF1F5F9)
}

pub fn text_soft() -> Hsla {
    color(0xD8E0EA)
}

pub fn text_secondary() -> Hsla {
    color(0xB0BDCC)
}

pub fn text_muted() -> Hsla {
    color(0x8492A3)
}

pub fn text_dim() -> Hsla {
    color(0x617083)
}

pub fn accent() -> Hsla {
    color(0x2DD4BF)
}

pub fn accent_hover() -> Hsla {
    color(0x5EEAD4)
}

pub fn accent_ink() -> Hsla {
    color(0x04211D)
}

pub fn accent_soft() -> Hsla {
    color(0x123833)
}

pub fn warm() -> Hsla {
    color(0xF5B56B)
}

pub fn warm_soft() -> Hsla {
    color(0x3A2A18)
}

pub fn message_hover() -> Hsla {
    color(0x11161E)
}

pub fn message_selected() -> Hsla {
    color(0x123238)
}

pub fn message_selected_hover() -> Hsla {
    color(0x174149)
}

pub fn selection_bar() -> Hsla {
    color(0x0D1B20)
}

pub fn checkbox_bg() -> Hsla {
    color(0x111820)
}

pub fn text_selection() -> Hsla {
    accent().opacity(0.38)
}

pub fn danger() -> Hsla {
    color(0xF0646A)
}

pub fn bubble_other() -> Hsla {
    color(0x1A222D)
}

pub fn bubble_other_border() -> Hsla {
    color(0x27313F)
}

pub fn bubble_own() -> Hsla {
    color(0x0F6F68)
}

pub fn bubble_own_border() -> Hsla {
    color(0x1A8F86)
}

pub fn bubble_own_text() -> Hsla {
    color(0xF0FFFD)
}

pub fn bubble_own_meta() -> Hsla {
    color(0xBDEBE6)
}

pub fn avatar_text() -> Hsla {
    color(0xF6FBFF)
}

/// Six deep avatar background tones used for rooms and message senders.
pub fn avatar(index: usize) -> Hsla {
    const TONES: [u32; 6] = [0x245B66, 0x55408A, 0x7D4B2F, 0x2E5A40, 0x713850, 0x304D73];
    color(TONES[index % TONES.len()])
}

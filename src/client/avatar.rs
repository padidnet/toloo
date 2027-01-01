//! Deterministic public-key identicons rendered with native GPUI SVG shapes.
//!
//! Every avatar is derived solely from the 32-byte public key, so the same
//! identity keeps the same icon and background across messages, profiles,
//! private chats, and app launches without any server round-trip.

use gpui_kit::{Hsla, SharedString, rgb};

const PALETTE: [u32; 12] = [
    0x1F5F6B, 0x5B3E8C, 0x8A4B2A, 0x2D5C3B, 0x7A3550, 0x2F4C7A, 0x4A5D23, 0x6A3E2B, 0x2C6E63,
    0x6B3F7A, 0x3B5A6B, 0x7A5A2B,
];

/// Cached rendering data for one public-key identicon.
#[derive(Clone, Debug)]
pub struct Identicon {
    /// 5x5 symmetric alpha-mask SVG tinted by the renderer.
    pub svg: SharedString,
    /// Deterministic background colour derived from the public key.
    pub background: Hsla,
}

/// Deterministic 32-byte avatar key for a room/thread label.
pub fn identicon_key_for_label(label: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"fanak-room-identicon-v1:");
    hasher.update(label.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Derive the deterministic identicon for a room/thread label.
pub fn identicon_for_label(label: &str) -> Identicon {
    identicon(&identicon_key_for_label(label))
}

/// Derive the deterministic identicon for `public_key`.
pub fn identicon(public_key: &[u8; 32]) -> Identicon {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-identicon-v1:");
    hasher.update(public_key);
    let hash = *hasher.finalize().as_bytes();
    let background = rgb(PALETTE[(hash[0] as usize) % PALETTE.len()]).into();

    let mut grid = [[false; 5]; 5];
    let mut bit_index = 0usize;
    for row in &mut grid {
        for col in 0..3 {
            let byte = hash[1 + (bit_index / 8)];
            let bit = (byte >> (bit_index % 8)) & 1 == 1;
            row[col] = bit;
            row[4 - col] = bit;
            bit_index += 1;
        }
    }
    if !grid.iter().flatten().any(|cell| *cell) {
        grid[2][2] = true;
    }

    let mut cells = String::with_capacity(512);
    for (row, columns) in grid.iter().enumerate() {
        for (col, filled) in columns.iter().enumerate() {
            if *filled {
                cells.push_str(&format!(
                    r#"<rect x="{col}" y="{row}" width="1" height="1"/>"#
                ));
            }
        }
    }
    let svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 5 5" fill="#fff">{cells}</svg>"##
    );
    Identicon {
        svg: SharedString::from(svg),
        background,
    }
}

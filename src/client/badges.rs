//! Embedded, GPUI-ready identity and affiliation badge SVG assets.
//!
//! Icons are monochrome (`currentColor`) so GPUI can tint them from
//! `src/client/theme.rs` for light/dark contrast without runtime disk I/O.

use crate::protocol::identity::IdentityKind;

/// Personal verified seal badge.
pub const PERSONAL_BADGE_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 16 16" fill="none"><path d="M8 1L9.9 2.4L12.3 2.3L13.1 4.6L15 6.1L14.3 8.4L15 10.7L13.1 12.2L12.3 14.5L9.9 14.4L8 15.8L6.1 14.4L3.7 14.5L2.9 12.2L1 10.7L1.7 8.4L1 6.1L2.9 4.6L3.7 2.3L6.1 2.4L8 1Z" fill="currentColor"/><path d="M5.4 8.3L7.1 10L10.7 6.3" stroke="#FFFFFF" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;
/// Organization verified badge.
pub const ORGANIZATION_BADGE_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 16 16" fill="none"><rect x="1.5" y="1.5" width="13" height="13" rx="3.2" fill="currentColor"/><path d="M5.3 8.2L7.1 10L10.8 6.2" stroke="#FFFFFF" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;
/// Community / non-profit badge.
pub const COMMUNITY_BADGE_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 16 16" fill="none"><path d="M8 1.2L14 4.6V11.4L8 14.8L2 11.4V4.6L8 1.2Z" fill="currentColor"/><path d="M8 10.7C8 10.7 4.8 8.7 4.8 6.6C4.8 5.6 5.6 4.9 6.5 4.9C7.1 4.9 7.7 5.2 8 5.7C8.3 5.2 8.9 4.9 9.5 4.9C10.4 4.9 11.2 5.6 11.2 6.6C11.2 8.7 8 10.7 8 10.7Z" fill="#FFFFFF"/></svg>"##;
/// Government / official instance badge.
pub const GOVERNMENT_BADGE_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 16 16" fill="none"><path d="M8 1.5L14.2 5.2V6.5H1.8V5.2L8 1.5Z" fill="currentColor"/><rect x="3" y="7.5" width="1.8" height="4.5" rx="0.4" fill="currentColor"/><rect x="7.1" y="7.5" width="1.8" height="4.5" rx="0.4" fill="currentColor"/><rect x="11.2" y="7.5" width="1.8" height="4.5" rx="0.4" fill="currentColor"/><rect x="1.8" y="13" width="12.4" height="1.6" rx="0.6" fill="currentColor"/></svg>"##;
/// Unofficial fan/parody/commentary badge.
pub const UNOFFICIAL_BADGE_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 16 16" fill="none"><circle cx="8" cy="8" r="6.5" fill="currentColor"/><path d="M5.2 6.6C5.6 6.1 6.3 6.1 6.7 6.6M9.3 6.6C9.7 6.1 10.4 6.1 10.8 6.6" stroke="#FFFFFF" stroke-width="1.3" stroke-linecap="round"/><path d="M5.4 9.5C6.1 10.7 7.0 11.2 8 11.2C9.0 11.2 9.9 10.7 10.6 9.5" stroke="#FFFFFF" stroke-width="1.4" stroke-linecap="round"/></svg>"##;
/// Depth-3 member affiliation mini-badge overlay.
pub const AFFILIATE_MINI_BADGE_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="12" height="12" viewBox="0 0 12 12" fill="none"><rect x="1" y="1" width="10" height="10" rx="2.5" fill="#0F172A" stroke="#FFFFFF" stroke-width="1"/><path d="M4.2 6.8L6.8 4.2M5.2 4H7V5.8" stroke="#38BDF8" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;
/// Badge text for Message with the `AD_SPONSORED` flag.
pub const AD_SPONSORED_LABEL: &str = "Ad / Sponsored";

/// Suggested personal seal color.
pub const PERSONAL_BADGE_COLOR: u32 = 0x1D9BF0;
/// Suggested organization badge color.
pub const ORGANIZATION_BADGE_COLOR: u32 = 0xF59E0B;
/// Suggested community badge color.
pub const COMMUNITY_BADGE_COLOR: u32 = 0x10B981;
/// Suggested government badge color.
pub const GOVERNMENT_BADGE_COLOR: u32 = 0x64748B;
/// Suggested unofficial badge color.
pub const UNOFFICIAL_BADGE_COLOR: u32 = 0x71717A;

/// Return the embedded SVG badge for a verified IdentityKind.
pub const fn badge_svg(kind: IdentityKind) -> Option<&'static str> {
    match kind {
        IdentityKind::Standard => None,
        IdentityKind::Personal => Some(PERSONAL_BADGE_SVG),
        IdentityKind::Organization => Some(ORGANIZATION_BADGE_SVG),
        IdentityKind::Community => Some(COMMUNITY_BADGE_SVG),
        IdentityKind::Government => Some(GOVERNMENT_BADGE_SVG),
        IdentityKind::Unofficial => Some(UNOFFICIAL_BADGE_SVG),
    }
}

/// Suggested tint color for a badge kind.
pub const fn badge_color(kind: IdentityKind) -> Option<u32> {
    match kind {
        IdentityKind::Standard => None,
        IdentityKind::Personal => Some(PERSONAL_BADGE_COLOR),
        IdentityKind::Organization => Some(ORGANIZATION_BADGE_COLOR),
        IdentityKind::Community => Some(COMMUNITY_BADGE_COLOR),
        IdentityKind::Government => Some(GOVERNMENT_BADGE_COLOR),
        IdentityKind::Unofficial => Some(UNOFFICIAL_BADGE_COLOR),
    }
}

/// Compact glyph used in text-only/GPUI badge slots.
pub const fn badge_symbol(kind: IdentityKind) -> &'static str {
    match kind {
        IdentityKind::Standard => "",
        IdentityKind::Personal => "✓",
        IdentityKind::Organization => "◆",
        IdentityKind::Community => "⬢",
        IdentityKind::Government => "▣",
        IdentityKind::Unofficial => "?",
    }
}

/// Accessible badge label.
pub const fn badge_label(kind: IdentityKind) -> &'static str {
    match kind {
        IdentityKind::Standard => "Standard",
        IdentityKind::Personal => "Personal",
        IdentityKind::Organization => "Organization",
        IdentityKind::Community => "Community",
        IdentityKind::Government => "Government",
        IdentityKind::Unofficial => "Unofficial",
    }
}

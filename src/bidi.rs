//! Small, dependency-free Unicode helpers for text direction and emoji
//! classification.
//!
//! GPUI's text system handles the actual bidirectional shaping and line
//! breaking. These helpers only answer the presentation questions the chat UI
//! asks before painting: which way does a message lean, and is this message a
//! lone emoji?

/// The dominant direction of a piece of text, based on its first strong
/// character.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Direction {
    #[default]
    Ltr,
    Rtl,
}

impl Direction {
    /// True for right-to-left text.
    pub const fn is_rtl(self) -> bool {
        matches!(self, Self::Rtl)
    }

    /// Short label used in room metadata and badges.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ltr => "LTR",
            Self::Rtl => "RTL",
        }
    }
}

/// Returns true for characters in right-to-left scripts (Hebrew, Arabic,
/// Syriac, Thaana, NKo, Arabic Supplement/Extended, presentation forms, and
/// Adlam).
pub fn is_rtl_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x0590..=0x05FF
            | 0x0600..=0x07BF
            | 0x07C0..=0x08FF
            | 0xFB1D..=0xFDFF
            | 0xFE70..=0xFEFF
            | 0x1E900..=0x1E95F
    )
}

/// Returns true for emoji-like pictographs that Toloo treats as emoji.
///
/// The corpus uses single-scalar emoji, so this deliberately checks the
/// character ranges rather than pulling in a grapheme library. Variation
/// selectors and joiners are not required for the current mock data.
pub fn is_emoji_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x2300..=0x23FF | 0x2600..=0x27BF | 0x2B00..=0x2BFF | 0x1F300..=0x1FAFF
    )
}

/// Returns the direction of the first strong character in `text`, skipping
/// whitespace, digits, punctuation, and emoji. Text with no strong character
/// defaults to left-to-right.
pub fn first_strong_direction(text: &str) -> Direction {
    for ch in text.chars() {
        if is_rtl_char(ch) {
            return Direction::Rtl;
        }
        if ch.is_alphabetic() {
            return Direction::Ltr;
        }
    }
    Direction::Ltr
}

/// True when `text` contains at least one right-to-left character.
pub fn contains_rtl(text: &str) -> bool {
    text.chars().any(is_rtl_char)
}

/// True when `text` contains at least one left-to-right letter.
pub fn contains_ltr_letter(text: &str) -> bool {
    text.chars()
        .any(|ch| !is_rtl_char(ch) && ch.is_alphabetic())
}

/// True when `text` mixes right-to-left characters with left-to-right
/// alphabetic text.
pub fn is_mixed_direction(text: &str) -> bool {
    contains_rtl(text) && contains_ltr_letter(text)
}

/// True when `text` consists of exactly one emoji scalar.
pub fn is_single_emoji(text: &str) -> bool {
    let trimmed = text.trim();
    let mut chars = trimmed.chars();
    matches!((chars.next(), chars.next()), (Some(ch), None) if is_emoji_char(ch))
}

/// True when `text` contains at least one emoji character.
pub fn contains_emoji(text: &str) -> bool {
    text.chars().any(is_emoji_char)
}

/// True when `text` contains an emoji together with other content.
pub fn has_inline_emoji(text: &str) -> bool {
    contains_emoji(text) && !is_single_emoji(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_first_strong_direction() {
        assert_eq!(first_strong_direction("Hello world"), Direction::Ltr);
        assert_eq!(first_strong_direction("سلام دنیا"), Direction::Rtl);
        assert_eq!(first_strong_direction("שלום לכולם"), Direction::Rtl);
        assert_eq!(first_strong_direction("中文消息"), Direction::Ltr);
        assert_eq!(first_strong_direction("日本語のテキスト"), Direction::Ltr);
    }

    #[test]
    fn skips_neutral_prefixes_and_emoji() {
        assert_eq!(first_strong_direction("123 - سلام"), Direction::Rtl);
        assert_eq!(first_strong_direction("🚀 سلام"), Direction::Rtl);
        assert_eq!(first_strong_direction("123 hello"), Direction::Ltr);
        assert_eq!(first_strong_direction("🚀🔥"), Direction::Ltr);
        assert_eq!(first_strong_direction(""), Direction::Ltr);
    }

    #[test]
    fn uses_first_strong_character_for_mixed_text() {
        assert_eq!(
            first_strong_direction("Toloo سلام دنیا"),
            Direction::Ltr
        );
        assert_eq!(
            first_strong_direction("سلام Toloo"),
            Direction::Rtl
        );
        assert_eq!(
            first_strong_direction("نسخهٔ Toloo 2.0 روی macOS"),
            Direction::Rtl
        );
    }

    #[test]
    fn detects_mixed_direction_text() {
        assert!(is_mixed_direction("نسخهٔ Toloo 2.0 روی macOS"));
        assert!(is_mixed_direction("hello مرحبا"));
        assert!(!is_mixed_direction("hello world"));
        assert!(!is_mixed_direction("سلام دنیا"));
        assert!(!is_mixed_direction("123 سلام"));
    }

    #[test]
    fn classifies_single_and_inline_emoji() {
        assert!(is_single_emoji("🚀"));
        assert!(is_single_emoji(" ✅ "));
        assert!(!is_single_emoji("🚀🔥"));
        assert!(!is_single_emoji("🚀 launch"));
        assert!(has_inline_emoji("Launch day 🚀"));
        assert!(has_inline_emoji("سلام دنیا 🌍"));
        assert!(!has_inline_emoji("🚀"));
        assert!(!has_inline_emoji("plain text"));
    }

    #[test]
    fn direction_labels_match_variants() {
        assert_eq!(Direction::Ltr.label(), "LTR");
        assert_eq!(Direction::Rtl.label(), "RTL");
        assert!(!Direction::Ltr.is_rtl());
        assert!(Direction::Rtl.is_rtl());
    }
}

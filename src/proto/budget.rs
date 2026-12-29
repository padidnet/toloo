//! Live message byte-budget accounting.
//!
//! Public room messages have a 3,800-byte UTF-8 payload budget. Encrypted DMs
//! add 80 bytes of fixed crypto overhead (salt, recipient hint, Poly1305 tag),
//! leaving 3,720 plaintext bytes per part. The arithmetic here is integer-only
//! and designed to stay well under 500 ns on every Input change.

use crate::proto::dm::{DM_MAX_PLAINTEXT_BYTES as DM_PLAINTEXT_MAX, DM_OVERHEAD};
use crate::proto::envelope::MAX_PAYLOAD_BYTES;

/// Maximum unencrypted public-room payload bytes per message.
pub const PUBLIC_MAX_BYTES: usize = MAX_PAYLOAD_BYTES;
/// Maximum encrypted-DM plaintext bytes per message.
pub const DM_MAX_PLAINTEXT_BYTES: usize = DM_PLAINTEXT_MAX;
/// Warning threshold for the circular composer ring (88%).
pub const WARNING_RATIO: f32 = 0.88;

/// Whether the message is a public room message or an encrypted DM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatMode {
    /// Public room: plain UTF-8 bytes count directly against 3,800 bytes.
    PublicRoom,
    /// Private DM: plaintext bytes count against 3,720 bytes and add 80 bytes
    /// of encrypted payload overhead per part.
    PrivateDm,
}

/// Live budget result for the current composer text.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BudgetStatus {
    /// UTF-8 byte length of the current text.
    pub text_bytes: usize,
    /// Encrypted wire payload bytes for the current part (includes DM overhead).
    pub payload_bytes: usize,
    /// Maximum wire payload bytes in one envelope.
    pub max_payload_bytes: usize,
    /// Maximum plaintext bytes in one part.
    pub max_plaintext_bytes: usize,
    /// Number of message parts this text will be sent as (minimum 1).
    pub parts: usize,
    /// Fill ratio of the current part in `0.0..=1.0`.
    pub ratio: f32,
    /// Whether the text exceeds a single message part.
    pub exceeded: bool,
}

impl BudgetStatus {
    /// Percentage fill for a progress ring (`0.0..=100.0`).
    pub fn percent(&self) -> f32 {
        (self.ratio * 100.0).clamp(0.0, 100.0)
    }

    /// Ring colour should be amber above 88% capacity.
    pub fn is_warning(&self) -> bool {
        self.ratio >= WARNING_RATIO
    }

    /// Ring colour should be red once the message exceeds one part.
    pub fn is_exceeded(&self) -> bool {
        self.exceeded || self.ratio >= 1.0
    }

    /// Human-readable part count, e.g. `1 message` or `3 messages`.
    pub fn parts_label(&self) -> String {
        if self.parts == 1 {
            "1 message".to_string()
        } else {
            format!("{} messages", self.parts)
        }
    }
}

/// Measure the UTF-8 byte budget for `text` in `mode`.
pub fn measure_message_budget(text: &str, mode: ChatMode) -> BudgetStatus {
    let text_bytes = text.len();
    let (max_plaintext_bytes, overhead) = match mode {
        ChatMode::PublicRoom => (PUBLIC_MAX_BYTES, 0usize),
        ChatMode::PrivateDm => (DM_MAX_PLAINTEXT_BYTES, DM_OVERHEAD),
    };

    let parts = if text_bytes == 0 {
        1
    } else {
        text_bytes.div_ceil(max_plaintext_bytes)
    };
    let current_plaintext = if text_bytes == 0 {
        0
    } else {
        let remainder = text_bytes % max_plaintext_bytes;
        if remainder == 0 {
            max_plaintext_bytes
        } else {
            remainder
        }
    };
    let payload_bytes = if text_bytes == 0 {
        0
    } else {
        current_plaintext + overhead
    };
    let ratio = (payload_bytes as f32 / PUBLIC_MAX_BYTES as f32).clamp(0.0, 1.0);

    BudgetStatus {
        text_bytes,
        payload_bytes,
        max_payload_bytes: PUBLIC_MAX_BYTES,
        max_plaintext_bytes,
        parts,
        ratio,
        exceeded: parts > 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_public_budget_vectors() {
        let empty = measure_message_budget("", ChatMode::PublicRoom);
        assert_eq!(empty.text_bytes, 0);
        assert_eq!(empty.parts, 1);
        assert_eq!(empty.payload_bytes, 0);
        assert_eq!(empty.ratio, 0.0);

        let ascii = "a".repeat(PUBLIC_MAX_BYTES);
        let full = measure_message_budget(&ascii, ChatMode::PublicRoom);
        assert_eq!(full.text_bytes, 3800);
        assert_eq!(full.parts, 1);
        assert_eq!(full.payload_bytes, 3800);
        assert_eq!(full.ratio, 1.0);
        assert!(!full.exceeded);
        assert!(full.is_warning());
        assert!(full.is_exceeded());

        let over = format!("{ascii}b");
        let split = measure_message_budget(&over, ChatMode::PublicRoom);
        assert_eq!(split.parts, 2);
        assert_eq!(split.payload_bytes, 1);
        assert!(split.exceeded);
        assert_eq!(split.parts_label(), "2 messages");
    }

    #[test]
    fn utf8_emoji_counts_as_four_bytes() {
        let status = measure_message_budget("🚀", ChatMode::PublicRoom);
        assert_eq!(status.text_bytes, 4);
        assert_eq!(status.payload_bytes, 4);
    }

    #[test]
    fn golden_dm_budget_vectors_include_crypto_overhead() {
        let one = "a".repeat(100);
        let status = measure_message_budget(&one, ChatMode::PrivateDm);
        assert_eq!(status.text_bytes, 100);
        assert_eq!(status.payload_bytes, 180);
        assert_eq!(status.parts, 1);
        assert_eq!(status.max_plaintext_bytes, 3720);

        let full = "a".repeat(3720);
        let full = measure_message_budget(&full, ChatMode::PrivateDm);
        assert_eq!(full.parts, 1);
        assert_eq!(full.payload_bytes, 3800);
        assert_eq!(full.ratio, 1.0);

        let over = "a".repeat(3721);
        let over = measure_message_budget(&over, ChatMode::PrivateDm);
        assert_eq!(over.parts, 2);
        assert!(over.exceeded);
        assert_eq!(over.payload_bytes, 1 + 80);
    }

    #[test]
    fn warning_threshold_is_eighty_eight_percent() {
        let below = measure_message_budget(
            &"a".repeat((PUBLIC_MAX_BYTES as f32 * 0.87) as usize),
            ChatMode::PublicRoom,
        );
        assert!(!below.is_warning());
        let above = measure_message_budget(
            &"a".repeat((PUBLIC_MAX_BYTES as f32 * 0.89) as usize),
            ChatMode::PublicRoom,
        );
        assert!(above.is_warning());
    }
}

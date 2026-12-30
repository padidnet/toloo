//! Live message byte-budget accounting.
//!
//! Public `Message` payloads have a 3,800-byte wire budget and a 4-byte framing
//! header (`text_len` u16 + `entity_count` u8 + `has_media` u8), leaving 3,796
//! UTF-8 bytes for plain text. Private DMs wrap that same Message payload in a
//! 5-byte inner header and 80 bytes of crypto overhead, leaving 3,711 bytes of
//! plain UTF-8 text. The arithmetic here is integer-only and designed to stay
//! well under 500 ns on every Input change.

use crate::protocol::envelope::MAX_PAYLOAD_BYTES;
use crate::protocol::events::MESSAGE_FRAMING_BYTES;
use crate::protocol::private::{
    MAX_PRIVATE_INNER_BYTES, PRIVATE_INNER_HEADER_LEN, PRIVATE_OVERHEAD,
};

/// Maximum unencrypted public-room wire payload bytes per message.
pub const PUBLIC_MAX_PAYLOAD_BYTES: usize = MAX_PAYLOAD_BYTES;
/// Maximum plain UTF-8 text bytes in one public-room `Message`.
pub const PUBLIC_MAX_PLAINTEXT_BYTES: usize = PUBLIC_MAX_PAYLOAD_BYTES - MESSAGE_FRAMING_BYTES;
/// Maximum plain UTF-8 text bytes in one private `Message`.
pub const DM_MAX_PLAINTEXT_BYTES: usize = MAX_PRIVATE_INNER_BYTES - MESSAGE_FRAMING_BYTES;
/// Warning threshold for the circular composer ring (88%).
pub const WARNING_RATIO: f32 = 0.88;

const _: () = assert!(PUBLIC_MAX_PLAINTEXT_BYTES == 3796);
const _: () = assert!(DM_MAX_PLAINTEXT_BYTES == 3711);

/// Whether the message is a public room message or an encrypted DM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatMode {
    /// Public room: plain UTF-8 bytes count against 3,796 bytes plus 4 B framing.
    PublicRoom,
    /// Private DM: plain UTF-8 bytes count against 3,711 bytes plus 4 B Message
    /// framing, 5 B private inner header, and 80 B crypto overhead.
    PrivateDm,
}

/// Live budget result for the current composer text.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BudgetStatus {
    /// UTF-8 byte length of the current text.
    pub text_bytes: usize,
    /// Wire payload bytes for the current part (includes framing and, for DMs,
    /// inner-header and crypto overhead).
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
        ChatMode::PublicRoom => (PUBLIC_MAX_PLAINTEXT_BYTES, MESSAGE_FRAMING_BYTES),
        ChatMode::PrivateDm => (
            DM_MAX_PLAINTEXT_BYTES,
            MESSAGE_FRAMING_BYTES + PRIVATE_INNER_HEADER_LEN + PRIVATE_OVERHEAD,
        ),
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
    let ratio = (payload_bytes as f32 / PUBLIC_MAX_PAYLOAD_BYTES as f32).clamp(0.0, 1.0);

    BudgetStatus {
        text_bytes,
        payload_bytes,
        max_payload_bytes: PUBLIC_MAX_PAYLOAD_BYTES,
        max_plaintext_bytes,
        parts,
        ratio,
        exceeded: parts > 1,
    }
}

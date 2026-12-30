//! Private/allowlisted relay envelope policy.
//!
//! With `--allowed-pks`, relays keep only envelopes whose signer/author key is
//! in the allowlist and reject ad-bearing events with one bit test
//! (`flags & FLAG_AD_SPONSORED != 0`) instead of parsing payloads or adding an
//! event type.

use std::collections::BTreeSet;

use crate::protocol::envelope::FLAG_AD_SPONSORED;
use crate::protocol::types::EnvelopeClass;

/// Relay-side allowlist and ad-filter policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrivateRelayPolicy {
    allowed_pks: Option<BTreeSet<[u8; 32]>>,
}

impl PrivateRelayPolicy {
    /// Open relay policy (all valid envelopes accepted).
    pub fn public() -> Self {
        Self { allowed_pks: None }
    }

    /// Build a policy from an already-parsed allowlist.
    pub fn with_allowed(allowed_pks: BTreeSet<[u8; 32]>) -> Self {
        Self {
            allowed_pks: Some(allowed_pks),
        }
    }

    /// Parse comma-separated 64-hex public keys for `--allowed-pks`.
    pub fn parse_allowed(value: &str) -> Result<BTreeSet<[u8; 32]>, String> {
        let mut keys = BTreeSet::new();
        for raw in value.split(',') {
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            keys.insert(parse_pk_hex(raw)?);
        }
        if keys.is_empty() {
            return Err("--allowed-pks requires at least one public key".to_owned());
        }
        Ok(keys)
    }

    /// Whether the relay is configured as a private/allowlisted relay.
    pub fn is_private(&self) -> bool {
        self.allowed_pks.is_some()
    }

    /// Whether an envelope is accepted by this relay policy.
    pub fn admits(&self, envelope: &[u8]) -> bool {
        if envelope.len() < 2 {
            return false;
        }
        let type_id = u16::from_le_bytes([envelope[0], envelope[1]]);
        let class = EnvelopeClass::from_type_id(type_id);
        if class == Some(EnvelopeClass::Event) {
            if envelope.len() < 4 {
                return false;
            }
            let flags = u16::from_le_bytes([envelope[2], envelope[3]]);
            if flags & FLAG_AD_SPONSORED != 0 {
                return false;
            }
        }
        let Some(allowed) = &self.allowed_pks else {
            return true;
        };
        let signer = match class {
            Some(EnvelopeClass::Event) => {
                envelope.get(EVENT_SENDER_OFFSET..EVENT_SENDER_OFFSET + 32)
            }
            Some(_) => envelope.get(NON_EVENT_SIGNER_OFFSET..NON_EVENT_SIGNER_OFFSET + 32),
            None => None,
        };
        let Some(signer) = signer else {
            return false;
        };
        allowed.iter().any(|pk| pk.as_slice() == signer)
    }
}

fn parse_pk_hex(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 {
        return Err(format!(
            "invalid public key `{value}`: expected 64 hex chars"
        ));
    }
    let mut out = [0u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = nibble(pair[0]).ok_or_else(|| format!("invalid public key `{value}`"))?;
        let low = nibble(pair[1]).ok_or_else(|| format!("invalid public key `{value}`"))?;
        out[index] = (high << 4) | low;
    }
    Ok(out)
}

fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Non-EVENT signer/subject public key offset after the shell.
pub const NON_EVENT_SIGNER_OFFSET: usize = 2;
/// EVENT author public key offset in the EVENT header.
pub const EVENT_SENDER_OFFSET: usize = 54;

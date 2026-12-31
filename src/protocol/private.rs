//! Private (`0x0001`) universal end-to-end encrypted envelope wrapper.
//!
//! Both sender and recipient derive the same X25519 shared secret:
//! `X25519(sender_priv, recipient_pub) == X25519(recipient_priv, sender_pub)`.
//! The outer payload is `salt || recipient_hint || ChaCha20-Poly1305(inner)`
//! and fits inside the fixed 3800-byte envelope payload budget.

use core::fmt;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

use crate::protocol::envelope::{
    FLAG_EPHEMERAL_NO_STORE, INNER_FLAG_BURN_AFTER_READ, MAX_FUTURE_SKEW_MS, MAX_PAYLOAD_BYTES,
};
use crate::protocol::types::{FlagError, TypeId, validate_flags};

/// Random per-message salt length.
pub const PRIVATE_SALT_LEN: usize = 32;
/// Recipient hint length.
pub const PRIVATE_HINT_LEN: usize = 32;
/// Poly1305 authentication tag length.
pub const PRIVATE_TAG_LEN: usize = 16;
/// Fixed crypto overhead in an outer Private payload.
pub const PRIVATE_OVERHEAD: usize = PRIVATE_SALT_LEN + PRIVATE_HINT_LEN + PRIVATE_TAG_LEN;
/// Decrypted inner header: `inner_event_type` u16 + `inner_flags` u16 + `burn_after_sec` u16.
pub const PRIVATE_INNER_HEADER_LEN: usize = 6;
/// Maximum decrypted plaintext passed to ChaCha20-Poly1305.
pub const MAX_PRIVATE_PLAINTEXT_BYTES: usize = MAX_PAYLOAD_BYTES - PRIVATE_OVERHEAD;
/// Maximum `inner_payload` bytes after the 5-byte inner header.
pub const MAX_PRIVATE_INNER_BYTES: usize = MAX_PRIVATE_PLAINTEXT_BYTES - PRIVATE_INNER_HEADER_LEN;
/// Minimum complete Private wrapper payload length.
pub const MIN_PRIVATE_PAYLOAD_BYTES: usize = PRIVATE_OVERHEAD + PRIVATE_INNER_HEADER_LEN;
/// Milliseconds in one rotating DM tag day epoch.
pub const DM_TAG_EPOCH_MS: u64 = 86_400_000;

const _: () = assert!(PRIVATE_OVERHEAD == 80);
const _: () = assert!(MAX_PRIVATE_PLAINTEXT_BYTES == 3720);
const _: () = assert!(MAX_PRIVATE_INNER_BYTES == 3714);

/// Decrypted 5-byte inner header carried inside every Private wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivateInnerHeader {
    /// Inner event type (`>= 0x0002`; Private nesting is rejected).
    pub inner_event_type: u16,
    /// Inner flag bitmask using the frozen header flag bits (u16).
    pub inner_flags: u16,
    /// Seconds before local wipe when `BURN_AFTER_READ` is set.
    pub burn_after_sec: u16,
}

impl PrivateInnerHeader {
    /// Encode the frozen 6-byte little-endian inner header.
    pub fn encode(&self) -> [u8; PRIVATE_INNER_HEADER_LEN] {
        let event = self.inner_event_type.to_le_bytes();
        let flags = self.inner_flags.to_le_bytes();
        let burn = self.burn_after_sec.to_le_bytes();
        [event[0], event[1], flags[0], flags[1], burn[0], burn[1]]
    }

    /// Decode the frozen 6-byte little-endian inner header.
    pub fn decode(bytes: &[u8]) -> Result<Self, PrivateError> {
        if bytes.len() < PRIVATE_INNER_HEADER_LEN {
            return Err(PrivateError::InvalidInnerHeader);
        }
        Ok(Self {
            inner_event_type: u16::from_le_bytes([bytes[0], bytes[1]]),
            inner_flags: u16::from_le_bytes([bytes[2], bytes[3]]),
            burn_after_sec: u16::from_le_bytes([bytes[4], bytes[5]]),
        })
    }

    /// Validate inner event type, flags, and burn-after-read duration rules.
    pub fn validate(&self) -> Result<(), PrivateError> {
        let Some(ty) = TypeId::from_u16(self.inner_event_type) else {
            return Err(PrivateError::InvalidInnerEvent);
        };
        if ty.is_private() || ty.class() != crate::protocol::types::EnvelopeClass::Event {
            return Err(PrivateError::InvalidInnerEvent);
        }
        validate_flags(self.inner_event_type, self.inner_flags, false, true)
            .map_err(PrivateError::InvalidInnerFlags)?;
        if self.inner_flags & INNER_FLAG_BURN_AFTER_READ != 0 {
            if self.burn_after_sec == 0 {
                return Err(PrivateError::InvalidBurnAfterRead);
            }
        } else if self.burn_after_sec != 0 {
            return Err(PrivateError::InvalidBurnAfterRead);
        }
        Ok(())
    }
}

/// Successfully decrypted Private wrapper contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptedPrivate {
    /// Decoded and validated 5-byte inner header.
    pub header: PrivateInnerHeader,
    /// Exact inner payload bytes for `header.inner_event_type`.
    pub inner_payload: Vec<u8>,
}

/// Enforce outer Private flag propagation for encapsulated inner events.
///
/// In particular, a CallSignal wrapped inside Private MUST set
/// EPHEMERAL_NO_STORE on both inner_flags and outer Private flags so relays
/// never write SDP/ICE payloads to disk.
pub fn validate_private_flag_propagation(
    outer_flags: u16,
    header: &PrivateInnerHeader,
) -> Result<(), PrivateError> {
    header.validate()?;
    if header.inner_event_type == crate::protocol::types::TYPE_CALL_SIGNAL
        && (header.inner_flags & FLAG_EPHEMERAL_NO_STORE == 0
            || outer_flags & FLAG_EPHEMERAL_NO_STORE == 0)
    {
        return Err(PrivateError::InnerFlagsPropagation);
    }
    if outer_flags & INNER_FLAG_BURN_AFTER_READ != 0 {
        return Err(PrivateError::OuterBurnAfterRead);
    }
    Ok(())
}

/// Errors from Private encryption, decryption, and inner-header validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivateError {
    /// Inner payload does not fit one Private wrapper.
    InnerPayloadTooLarge,
    /// Payload is too short or has an invalid layout.
    InvalidPayload,
    /// Decrypted plaintext is shorter than the 5-byte inner header.
    InvalidInnerHeader,
    /// Inner event type is unregistered or nests Private.
    InvalidInnerEvent,
    /// Inner flags violate frozen flag semantics.
    InvalidInnerFlags(FlagError),
    /// Burn flag and duration are inconsistent.
    InvalidBurnAfterRead,
    /// AEAD decryption failed.
    DecryptionFailed,
    /// Encryption failed.
    EncryptionFailed,
    /// Required EPHEMERAL_NO_STORE propagation flag is missing.
    InnerFlagsPropagation,
    /// BURN_AFTER_READ must not appear on the outer Private header.
    OuterBurnAfterRead,
}

impl fmt::Display for PrivateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InnerPayloadTooLarge => f.write_str("private inner payload exceeds 3715 bytes"),
            Self::InvalidPayload => f.write_str("invalid Private wrapper payload"),
            Self::InvalidInnerHeader => f.write_str("truncated Private inner header"),
            Self::InvalidInnerEvent => {
                f.write_str("Private inner event must be a registered non-Private event")
            }
            Self::InvalidInnerFlags(error) => {
                write!(f, "invalid Private inner flags: {error}")
            }
            Self::InvalidBurnAfterRead => {
                f.write_str("BURN_AFTER_READ flag and burn_after_sec are inconsistent")
            }
            Self::DecryptionFailed => f.write_str("Private message authentication failed"),
            Self::EncryptionFailed => f.write_str("Private message encryption failed"),
            Self::InnerFlagsPropagation => {
                f.write_str("Private CallSignal must propagate EPHEMERAL_NO_STORE to both flags")
            }
            Self::OuterBurnAfterRead => f.write_str("BURN_AFTER_READ is valid only in inner_flags"),
        }
    }
}

impl std::error::Error for PrivateError {}

/// Compute the commutative static-static X25519 pair key.
pub fn derive_pair_key(my_private_key: &[u8; 32], their_public_key: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*my_private_key, *their_public_key)
}

/// Derive the X25519 public key for a raw 32-byte private key.
pub fn public_key_for(private_key: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*private_key, x25519_dalek::X25519_BASEPOINT_BYTES)
}

/// Derive the symmetric Private key from the pair key and per-message salt.
pub fn derive_private_key(pair_key: &[u8; 32], salt: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("toloo-v1-dm");
    hasher.update(pair_key);
    hasher.update(salt);
    *hasher.finalize().as_bytes()
}

fn hint_mask(sender_private_key: &[u8; 32], salt: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-v1-hint");
    hasher.update(sender_private_key);
    hasher.update(salt);
    *hasher.finalize().as_bytes()
}

/// Compute the 32-byte recipient hint stored in the Private payload.
pub fn recipient_hint(
    sender_private_key: &[u8; 32],
    salt: &[u8; 32],
    recipient_public_key: &[u8; 32],
) -> [u8; 32] {
    let mask = hint_mask(sender_private_key, salt);
    let mut hint = [0u8; 32];
    for index in 0..32 {
        hint[index] = recipient_public_key[index] ^ mask[index];
    }
    hint
}

/// Recover the recipient public key from a sender's own sent-message hint.
pub fn recover_recipient_pub(
    sender_private_key: &[u8; 32],
    salt: &[u8; 32],
    hint: &[u8; 32],
) -> [u8; 32] {
    let mask = hint_mask(sender_private_key, salt);
    let mut public_key = [0u8; 32];
    for index in 0..32 {
        public_key[index] = hint[index] ^ mask[index];
    }
    public_key
}

/// Convert a Unix millisecond timestamp into its UTC day epoch.
pub fn day_epoch(timestamp_ms: u64) -> u64 {
    timestamp_ms / DM_TAG_EPOCH_MS
}

/// Compute the 8-byte rotating DM tag zero-padded into `room_or_tag`.
///
/// The tag is `BLAKE3(pair_key || day_epoch_le)[..8]` followed by 24 zero bytes.
pub fn rotating_dm_tag(pair_key: &[u8; 32], day: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(pair_key);
    hasher.update(&day.to_le_bytes());
    let digest = hasher.finalize();
    let mut tag = [0u8; 32];
    tag[..8].copy_from_slice(&digest.as_bytes()[..8]);
    tag
}

/// Return the day_epoch-1, day_epoch, and day_epoch+1 rotating DM tags to
/// tolerate midnight clock skew within MAX_FUTURE_SKEW_MS (300s).
pub fn dm_tag_candidates(pair_key: &[u8; 32], timestamp_ms: u64) -> [[u8; 32]; 3] {
    let day = day_epoch(timestamp_ms);
    [
        rotating_dm_tag(pair_key, day.saturating_sub(1)),
        rotating_dm_tag(pair_key, day),
        rotating_dm_tag(pair_key, day.saturating_add(1)),
    ]
}

/// Check room_or_tag against the +/-1 day rotating DM tag window.
pub fn rotating_dm_tag_matches(
    pair_key: &[u8; 32],
    room_or_tag: &[u8; 32],
    timestamp_ms: u64,
) -> bool {
    let _ = MAX_FUTURE_SKEW_MS;
    dm_tag_candidates(pair_key, timestamp_ms)
        .iter()
        .any(|candidate| candidate == room_or_tag)
}

/// Derive the 96-bit AEAD nonce from the random per-message salt. Because the
/// key is also derived from the salt, each message gets a unique nonce/key pair
/// without storing an extra nonce field.
fn nonce_for_salt(salt: &[u8; 32]) -> Nonce {
    Nonce::from_slice(&salt[..12]).to_owned()
}

/// Encrypt a Private (`0x0001`) wrapper payload for `recipient_public_key`.
pub fn encrypt_private(
    sender_private_key: &[u8; 32],
    recipient_public_key: &[u8; 32],
    salt: &[u8; 32],
    header: PrivateInnerHeader,
    inner_payload: &[u8],
) -> Result<Vec<u8>, PrivateError> {
    header.validate()?;
    if inner_payload.len() > MAX_PRIVATE_INNER_BYTES {
        return Err(PrivateError::InnerPayloadTooLarge);
    }

    let mut plaintext = Vec::with_capacity(PRIVATE_INNER_HEADER_LEN + inner_payload.len());
    plaintext.extend_from_slice(&header.encode());
    plaintext.extend_from_slice(inner_payload);

    let pair_key = derive_pair_key(sender_private_key, recipient_public_key);
    let key = derive_private_key(&pair_key, salt);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let ciphertext = cipher
        .encrypt(&nonce_for_salt(salt), plaintext.as_slice())
        .map_err(|_| PrivateError::EncryptionFailed)?;
    let hint = recipient_hint(sender_private_key, salt, recipient_public_key);

    let mut payload = Vec::with_capacity(PRIVATE_OVERHEAD + plaintext.len());
    payload.extend_from_slice(salt);
    payload.extend_from_slice(&hint);
    payload.extend_from_slice(&ciphertext);
    Ok(payload)
}

/// Decrypt a Private (`0x0001`) wrapper payload and parse its inner header.
pub fn decrypt_private(
    my_private_key: &[u8; 32],
    other_public_key: &[u8; 32],
    payload: &[u8],
) -> Result<DecryptedPrivate, PrivateError> {
    if payload.len() < MIN_PRIVATE_PAYLOAD_BYTES {
        return Err(PrivateError::InvalidPayload);
    }

    let salt: &[u8; 32] = payload[..PRIVATE_SALT_LEN]
        .try_into()
        .map_err(|_| PrivateError::InvalidPayload)?;
    let pair_key = derive_pair_key(my_private_key, other_public_key);
    let key = derive_private_key(&pair_key, salt);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let ciphertext = &payload[PRIVATE_SALT_LEN + PRIVATE_HINT_LEN..];
    let plaintext = cipher
        .decrypt(&nonce_for_salt(salt), ciphertext)
        .map_err(|_| PrivateError::DecryptionFailed)?;
    if plaintext.len() < PRIVATE_INNER_HEADER_LEN {
        return Err(PrivateError::InvalidInnerHeader);
    }
    let header = PrivateInnerHeader::decode(&plaintext[..PRIVATE_INNER_HEADER_LEN])?;
    header.validate()?;
    Ok(DecryptedPrivate {
        header,
        inner_payload: plaintext[PRIVATE_INNER_HEADER_LEN..].to_vec(),
    })
}

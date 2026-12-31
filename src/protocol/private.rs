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
    validate_flags,
};
use crate::protocol::types::{
    FlagError, TYPE_CALL_SIGNAL, TYPE_MESSAGE, TYPE_POLL_VOTE, TYPE_PRIVATE, TYPE_REACTION,
    TYPE_TOMBSTONE, TypeId,
};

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
/// Maximum `inner_payload` bytes after the 6-byte inner header.
pub const MAX_PRIVATE_INNER_BYTES: usize = MAX_PRIVATE_PLAINTEXT_BYTES - PRIVATE_INNER_HEADER_LEN;
/// Minimum complete Private wrapper payload length.
pub const MIN_PRIVATE_PAYLOAD_BYTES: usize = PRIVATE_OVERHEAD + PRIVATE_INNER_HEADER_LEN;
/// Milliseconds in one rotating DM tag day epoch.
pub const DM_TAG_EPOCH_MS: u64 = 86_400_000;
/// Retired X25519 private keys remain decrypt-capable for seven days.
pub const KEY_ROTATION_GRACE_MS: u64 = 7 * DM_TAG_EPOCH_MS;

const _: () = assert!(PRIVATE_OVERHEAD == 80);
const _: () = assert!(MAX_PRIVATE_PLAINTEXT_BYTES == 3720);
const _: () = assert!(MAX_PRIVATE_INNER_BYTES == 3714);

/// Decrypted 6-byte inner header carried inside every Private wrapper.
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

    /// Validate inner event type whitelist, flags, and burn-after-read rules.
    pub fn validate(&self) -> Result<(), PrivateError> {
        let Some(_ty) = TypeId::from_u16(self.inner_event_type) else {
            return Err(PrivateError::InvalidInnerEvent);
        };
        if !matches!(
            self.inner_event_type,
            TYPE_MESSAGE | TYPE_REACTION | TYPE_TOMBSTONE | TYPE_POLL_VOTE | TYPE_CALL_SIGNAL
        ) {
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
    /// Decoded and validated 6-byte inner header.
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
    if outer_flags & INNER_FLAG_BURN_AFTER_READ != 0 {
        return Err(PrivateError::OuterBurnAfterRead);
    }
    validate_flags(TYPE_PRIVATE, outer_flags, false, false)
        .map_err(PrivateError::InvalidOuterFlags)?;
    if header.inner_event_type == TYPE_CALL_SIGNAL
        && (header.inner_flags & FLAG_EPHEMERAL_NO_STORE == 0
            || outer_flags & FLAG_EPHEMERAL_NO_STORE == 0)
    {
        return Err(PrivateError::InnerFlagsPropagation);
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
    /// Decrypted plaintext is shorter than the 6-byte inner header.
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
    /// Outer Private header may only set EPHEMERAL_NO_STORE.
    InvalidOuterFlags(FlagError),
    /// Decrypted inner payload failed strict parsing against inner_flags.
    InvalidInnerPayload,
    /// Recovered recipient X25519 public key is not a valid non-zero point.
    InvalidRecipientPublicKey,
}

impl fmt::Display for PrivateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InnerPayloadTooLarge => f.write_str("private inner payload exceeds 3714 bytes"),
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
            Self::InvalidOuterFlags(error) => {
                write!(f, "invalid outer Private flags: {error}")
            }
            Self::InvalidInnerPayload => {
                f.write_str("Private inner payload does not match inner_event_type/inner_flags")
            }
            Self::InvalidRecipientPublicKey => {
                f.write_str("recipient_hint did not recover a valid X25519 public key")
            }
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

/// Domain-separated KDF binding sender, recipient, timestamp, and salt.
pub fn derive_private_key(
    pair_key: &[u8; 32],
    sender_pk: &[u8; 32],
    recipient_pub: &[u8; 32],
    timestamp_ms: u64,
    salt: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("toloo-v1-dm");
    hasher.update(pair_key);
    hasher.update(sender_pk);
    hasher.update(recipient_pub);
    hasher.update(&timestamp_ms.to_le_bytes());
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

/// Validate a non-zero X25519 public key (reject zero and low-order points).
pub fn validate_x25519_public_key(public_key: &[u8; 32]) -> Result<(), PrivateError> {
    if *public_key == [0u8; 32] {
        return Err(PrivateError::InvalidRecipientPublicKey);
    }
    // X25519 with a non-zero fixed scalar maps low-order points to all-zero.
    if x25519_dalek::x25519([0x42; 32], *public_key) == [0u8; 32] {
        return Err(PrivateError::InvalidRecipientPublicKey);
    }
    Ok(())
}

/// Sender-side self-recovery with validation of the recovered recipient key.
pub fn recover_recipient_pub_checked(
    sender_private_key: &[u8; 32],
    salt: &[u8; 32],
    hint: &[u8; 32],
) -> Result<[u8; 32], PrivateError> {
    let public_key = recover_recipient_pub(sender_private_key, salt, hint);
    validate_x25519_public_key(&public_key)?;
    Ok(public_key)
}

/// Convert a Unix millisecond timestamp into its UTC day epoch.
pub fn day_epoch(timestamp_ms: u64) -> u64 {
    timestamp_ms / DM_TAG_EPOCH_MS
}

/// Compute the 8-byte rotating DM tag zero-padded into `room_or_tag`.
///
/// The tag is `BLAKE3("toloo-v1-dm-tag" || pair_key || day_epoch_le)[..8]`
/// followed by 24 zero bytes.
pub fn rotating_dm_tag(pair_key: &[u8; 32], day: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-v1-dm-tag");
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
    timestamp_ms: u64,
    header: PrivateInnerHeader,
    inner_payload: &[u8],
) -> Result<Vec<u8>, PrivateError> {
    header.validate()?;
    validate_x25519_public_key(recipient_public_key)?;
    if inner_payload.len() > MAX_PRIVATE_INNER_BYTES {
        return Err(PrivateError::InnerPayloadTooLarge);
    }

    let mut plaintext = Vec::with_capacity(PRIVATE_INNER_HEADER_LEN + inner_payload.len());
    plaintext.extend_from_slice(&header.encode());
    plaintext.extend_from_slice(inner_payload);

    let sender_pk = public_key_for(sender_private_key);
    let pair_key = derive_pair_key(sender_private_key, recipient_public_key);
    let key = derive_private_key(
        &pair_key,
        &sender_pk,
        recipient_public_key,
        timestamp_ms,
        salt,
    );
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

fn decrypt_raw_with_role(
    pair_key: &[u8; 32],
    sender_pk: &[u8; 32],
    recipient_pub: &[u8; 32],
    timestamp_ms: u64,
    salt: &[u8; 32],
    ciphertext: &[u8],
) -> Result<Vec<u8>, PrivateError> {
    let key = derive_private_key(pair_key, sender_pk, recipient_pub, timestamp_ms, salt);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    cipher
        .decrypt(&nonce_for_salt(salt), ciphertext)
        .map_err(|_| PrivateError::DecryptionFailed)
}

fn parse_decrypted(plaintext: Vec<u8>) -> Result<DecryptedPrivate, PrivateError> {
    if plaintext.len() < PRIVATE_INNER_HEADER_LEN {
        return Err(PrivateError::InvalidInnerHeader);
    }
    let header = PrivateInnerHeader::decode(&plaintext[..PRIVATE_INNER_HEADER_LEN])?;
    header.validate()?;
    let inner_payload = &plaintext[PRIVATE_INNER_HEADER_LEN..];
    crate::protocol::payload::validate_event_payload(
        header.inner_event_type,
        header.inner_flags,
        inner_payload,
    )
    .map_err(|_| PrivateError::InvalidInnerPayload)?;
    Ok(DecryptedPrivate {
        header,
        inner_payload: inner_payload.to_vec(),
    })
}

/// Decrypt a Private (`0x0001`) wrapper payload, parse its inner header, and
/// strictly validate the inner payload against `inner_event_type/inner_flags`.
/// Works from either endpoint: the recipient supplies the sender public key,
/// while the sender supplies the recipient public key.
pub fn decrypt_private(
    my_private_key: &[u8; 32],
    other_public_key: &[u8; 32],
    payload: &[u8],
    timestamp_ms: u64,
) -> Result<DecryptedPrivate, PrivateError> {
    if payload.len() < MIN_PRIVATE_PAYLOAD_BYTES {
        return Err(PrivateError::InvalidPayload);
    }

    let salt: &[u8; 32] = payload[..PRIVATE_SALT_LEN]
        .try_into()
        .map_err(|_| PrivateError::InvalidPayload)?;
    let ciphertext = &payload[PRIVATE_SALT_LEN + PRIVATE_HINT_LEN..];
    let my_pub = public_key_for(my_private_key);
    let pair_key = derive_pair_key(my_private_key, other_public_key);

    // Try recipient role first (other is sender), then sender self-decrypt role.
    let plaintext = match decrypt_raw_with_role(
        &pair_key,
        other_public_key,
        &my_pub,
        timestamp_ms,
        salt,
        ciphertext,
    ) {
        Ok(plaintext) => plaintext,
        Err(_) => decrypt_raw_with_role(
            &pair_key,
            &my_pub,
            other_public_key,
            timestamp_ms,
            salt,
            ciphertext,
        )?,
    };
    parse_decrypted(plaintext)
}

/// Sender multi-device self-recovery: recover `recipient_pub` from the hint,
/// validate it as a non-zero X25519 point, derive shared, and decrypt an own
/// sent Private envelope during sync.
pub fn decrypt_private_sent(
    sender_private_key: &[u8; 32],
    payload: &[u8],
    timestamp_ms: u64,
) -> Result<DecryptedPrivate, PrivateError> {
    if payload.len() < MIN_PRIVATE_PAYLOAD_BYTES {
        return Err(PrivateError::InvalidPayload);
    }
    let salt: &[u8; 32] = payload[..PRIVATE_SALT_LEN]
        .try_into()
        .map_err(|_| PrivateError::InvalidPayload)?;
    let hint: &[u8; 32] = payload[PRIVATE_SALT_LEN..PRIVATE_SALT_LEN + PRIVATE_HINT_LEN]
        .try_into()
        .map_err(|_| PrivateError::InvalidPayload)?;
    let recipient_pub = recover_recipient_pub_checked(sender_private_key, salt, hint)?;
    let ciphertext = &payload[PRIVATE_SALT_LEN + PRIVATE_HINT_LEN..];
    let sender_pk = public_key_for(sender_private_key);
    let pair_key = derive_pair_key(sender_private_key, &recipient_pub);
    let plaintext = decrypt_raw_with_role(
        &pair_key,
        &sender_pk,
        &recipient_pub,
        timestamp_ms,
        salt,
        ciphertext,
    )?;
    parse_decrypted(plaintext)
}

/// Local X25519 private-key ring with a seven-day grace window for keys
/// rotated out during live DM sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct X25519KeyRing {
    current: [u8; 32],
    retired: Vec<([u8; 32], u64)>,
}

impl X25519KeyRing {
    pub fn new(current: [u8; 32]) -> Self {
        Self {
            current,
            retired: Vec::new(),
        }
    }

    pub fn current(&self) -> &[u8; 32] {
        &self.current
    }

    /// Rotate to a new private key, retaining the old key from `now_ms`.
    pub fn rotate(&mut self, new_private: [u8; 32], now_ms: u64) {
        let old = std::mem::replace(&mut self.current, new_private);
        self.retired.push((old, now_ms));
    }

    /// Purge keys retired more than seven days ago.
    pub fn purge(&mut self, now_ms: u64) -> usize {
        let before = self.retired.len();
        self.retired.retain(|(_, retired_at_ms)| {
            now_ms.saturating_sub(*retired_at_ms) <= KEY_ROTATION_GRACE_MS
        });
        before - self.retired.len()
    }

    /// All decryption keys valid at `now_ms` (current first, then retained
    /// rotated-out keys within the grace window).
    pub fn candidates(&self, now_ms: u64) -> Vec<[u8; 32]> {
        let mut keys = vec![self.current];
        for (key, retired_at_ms) in &self.retired {
            if now_ms.saturating_sub(*retired_at_ms) <= KEY_ROTATION_GRACE_MS {
                keys.push(*key);
            }
        }
        keys
    }

    pub fn retired_count(&self) -> usize {
        self.retired.len()
    }
}

//! Frozen 296-byte fixed-header binary envelope (protocol version 3).
//!
//! Layout:
//! - `0x0000..0x00A0`: immutable author block (160 bytes, including the
//!   8-byte zeroed `reserved` field at `0x0098..0x00A0`)
//! - `0x00A0..0x0128`: mutable lifecycle block (136 bytes)
//! - `0x0128..`: payload (`0..=3800` bytes), so a full envelope fits in one
//!   4096-byte OS memory page.

use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zerocopy::byteorder::little_endian::{U16, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::protocol::events::{EVENT_TYPE_MESSAGE, EventType, FlagError, validate_flags};

/// Protocol version stored at byte `0x0000`.
pub const PROTOCOL_VERSION: u8 = 0x03;
/// Size of the frozen fixed header (`0x0128` bytes).
pub const HEADER_LEN: usize = 296;
/// Alias matching the specification constant name for the fixed header size.
pub const HEADER_BYTES: usize = HEADER_LEN;
/// A complete envelope must fit in a single 4 KiB physical page.
pub const MAX_ENVELOPE_BYTES: usize = 4096;
/// Maximum payload bytes (`4096 - 296 = 3800`).
pub const MAX_PAYLOAD_BYTES: usize = MAX_ENVELOPE_BYTES - HEADER_LEN;
/// End offset of the author-selected header prefix hashed before `sig_depth1`.
pub const EID_HEADER_END: usize = 0x58;
/// BLAKE3 eid length.
pub const EID_LEN: usize = 32;
/// Offset of the frozen 8-byte reserved field inside the author block.
pub const RESERVED_OFFSET: usize = 0x0098;
/// Length of the frozen reserved author-block field.
pub const RESERVED_LEN: usize = 8;
/// Maximum allowed clock skew into the future for `timestamp_ms`.
pub const MAX_TIMESTAMP_SKEW_MS: u64 = 300_000;
/// Specification name for the maximum future clock skew.
pub const MAX_FUTURE_SKEW_MS: u64 = MAX_TIMESTAMP_SKEW_MS;

/// Bit 0: payload starts with a 36-byte `ReplyHeader`.
pub const FLAG_HAS_REPLY: u8 = 0x01;
/// Bit 1: voluntary automated-account marker.
pub const FLAG_IS_BOT_SENDER: u8 = 0x02;
/// Bit 2: forward in RAM only; never persist to `pool.dat`.
pub const FLAG_EPHEMERAL_NO_STORE: u8 = 0x04;
/// Bit 3: wipe after view; valid only inside a Private inner header.
pub const FLAG_BURN_AFTER_READ: u8 = 0x08;
/// Bit 4: room-authority-approved sponsored Message.
pub const FLAG_SPONSORED: u8 = 0x10;
/// Bits 5..7 are reserved and must be zero.
pub const FLAG_RESERVED_MASK: u8 = 0xE0;

/// Frozen 296-byte envelope header.
///
/// The 8-byte `reserved` field at `0x0098..0x00A0` completes the 160-byte
/// immutable author block. It is zero on the wire and included in both the
/// eid and Depth 1 signature inputs.
#[repr(C)]
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned,
)]
pub struct EnvelopeHeader {
    /// `0x0000`: protocol version (`0x03`).
    pub version: u8,
    /// `0x0001`: flag bitmask.
    pub flags: u8,
    /// `0x0002`: payload length in bytes (`0..=3800`).
    pub payload_len: U16,
    /// `0x0004`: event type (`0x0001`, `0x0002`, ...).
    pub event_type: U16,
    /// `0x0006`: room channel (`0` default `#general`, `0..=0xFFFF`; `0` for Private).
    pub channel_id: U16,
    /// `0x0008`: Unix timestamp in milliseconds.
    pub timestamp_ms: U64,
    /// `0x0010`: BLAKE3 leading-zero-bit PoW nonce.
    pub pow_nonce: U64,
    /// `0x0018`: room public key or rotating DM routing tag (zero-padded).
    pub room_or_tag: [u8; 32],
    /// `0x0038`: author Ed25519 public key.
    pub sender_pk: [u8; 32],
    /// `0x0058`: Depth 1 signature (64 bytes).
    pub sig_depth1: [u8; 64],
    /// `0x0098`: reserved for future author-block fields; zero on the wire.
    pub reserved: [u8; 8],
    /// `0x00A0`: commit timestamp in milliseconds (`0` if uncommitted or Private).
    pub commit_ts_ms: U64,
    /// `0x00A8`: Depth 2 room-authority signature (zero for DMs / drafts).
    pub sig_depth2: [u8; 64],
    /// `0x00E8`: Depth 3 author/recipient terminal acknowledgement.
    pub sig_depth3: [u8; 64],
}

const _: () = assert!(core::mem::size_of::<EnvelopeHeader>() == HEADER_LEN);

impl Default for EnvelopeHeader {
    fn default() -> Self {
        Self {
            version: PROTOCOL_VERSION,
            flags: 0,
            payload_len: U16::new(0),
            event_type: U16::new(EVENT_TYPE_MESSAGE),
            channel_id: U16::new(0),
            timestamp_ms: U64::new(0),
            pow_nonce: U64::new(0),
            room_or_tag: [0; 32],
            sender_pk: [0; 32],
            sig_depth1: [0; 64],
            reserved: [0; 8],
            commit_ts_ms: U64::new(0),
            sig_depth2: [0; 64],
            sig_depth3: [0; 64],
        }
    }
}

impl EnvelopeHeader {
    /// Payload length as a native `usize`.
    pub fn payload_len(&self) -> usize {
        self.payload_len.get() as usize
    }

    /// Room channel ID (`0` default, `0x0001..=0xFFFF` sub-channels).
    pub fn channel_id(&self) -> u16 {
        self.channel_id.get()
    }

    /// Unix timestamp in milliseconds.
    pub fn timestamp_ms(&self) -> u64 {
        self.timestamp_ms.get()
    }

    /// PoW nonce.
    pub fn pow_nonce(&self) -> u64 {
        self.pow_nonce.get()
    }

    /// Commit timestamp in milliseconds.
    pub fn commit_ts_ms(&self) -> u64 {
        self.commit_ts_ms.get()
    }
}

/// Errors returned while parsing or verifying an envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeError {
    /// Input is shorter than the fixed header.
    TooShort,
    /// Input exceeds [`MAX_ENVELOPE_BYTES`].
    TooLong,
    /// Header bytes could not be interpreted as an [`EnvelopeHeader`].
    InvalidHeader,
    /// Envelope declares an unsupported protocol version.
    UnsupportedVersion,
    /// Declared payload length exceeds [`MAX_PAYLOAD_BYTES`].
    PayloadTooLarge,
    /// Byte slice length does not match `296 + payload_len`.
    LengthMismatch,
    /// The reserved author-block bytes are not all zero.
    ReservedBytesNotZero,
    /// The event type is not in the frozen v0.3 registry.
    InvalidEventType,
    /// Private wrapper carries a non-zero `channel_id`.
    InvalidChannel,
    /// Header flag bits are invalid for the event/depth combination.
    InvalidFlagCombination(FlagError),
    /// Lifecycle depth signatures are inconsistent.
    InvalidDepth,
    /// Commit timestamp must be zero when uncommitted/Private and non-zero when committed.
    InvalidCommitTimestamp,
    /// Timestamp is too far in the future.
    TimestampTooFarInFuture,
    /// The PoW digest does not have enough leading zero bits.
    PowNotMet,
    /// Sender public key is not a valid Ed25519 key.
    InvalidPublicKey,
    /// Depth 1 signature is invalid.
    InvalidSignature,
    /// Depth 2 signature is absent.
    MissingDepth2Signature,
    /// Depth 2 signature is invalid.
    InvalidDepth2Signature,
    /// Depth 3 signature is absent.
    MissingDepth3Signature,
    /// Depth 3 signature is invalid.
    InvalidDepth3Signature,
    /// Batch verification failed.
    BatchVerificationFailed,
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => f.write_str("envelope shorter than 296-byte header"),
            Self::TooLong => f.write_str("envelope exceeds 4096-byte page limit"),
            Self::InvalidHeader => f.write_str("invalid envelope header"),
            Self::UnsupportedVersion => f.write_str("unsupported envelope protocol version"),
            Self::PayloadTooLarge => f.write_str("payload exceeds 3800-byte limit"),
            Self::LengthMismatch => f.write_str("envelope length does not match payload_len"),
            Self::ReservedBytesNotZero => {
                f.write_str("envelope reserved author-block bytes must be zero")
            }
            Self::InvalidEventType => f.write_str("unregistered envelope event type"),
            Self::InvalidChannel => f.write_str("Private envelope channel_id must be zero"),
            Self::InvalidFlagCombination(error) => {
                write!(f, "invalid envelope flag combination: {error}")
            }
            Self::InvalidDepth => f.write_str("inconsistent envelope depth signatures"),
            Self::InvalidCommitTimestamp => f.write_str("inconsistent envelope commit timestamp"),
            Self::TimestampTooFarInFuture => {
                f.write_str("envelope timestamp is too far in the future")
            }
            Self::PowNotMet => f.write_str("envelope proof-of-work target not met"),
            Self::InvalidPublicKey => f.write_str("invalid Ed25519 public key"),
            Self::InvalidSignature => f.write_str("invalid Ed25519 signature"),
            Self::MissingDepth2Signature => f.write_str("missing Depth 2 envelope signature"),
            Self::InvalidDepth2Signature => f.write_str("invalid Depth 2 envelope signature"),
            Self::MissingDepth3Signature => f.write_str("missing Depth 3 envelope signature"),
            Self::InvalidDepth3Signature => f.write_str("invalid Depth 3 envelope signature"),
            Self::BatchVerificationFailed => f.write_str("batch signature verification failed"),
        }
    }
}

impl std::error::Error for EnvelopeError {}

/// Parsed view over a fixed-header envelope and its payload.
#[derive(Clone, Copy, Debug)]
pub struct Envelope<'a> {
    /// Borrowed fixed header.
    pub header: &'a EnvelopeHeader,
    /// Borrowed payload bytes.
    pub payload: &'a [u8],
}

/// Parse and length-check an envelope without copying it.
pub fn parse_envelope(bytes: &[u8]) -> Result<Envelope<'_>, EnvelopeError> {
    if bytes.len() < HEADER_LEN {
        return Err(EnvelopeError::TooShort);
    }
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(EnvelopeError::TooLong);
    }

    let (header_bytes, payload) = bytes.split_at(HEADER_LEN);
    let header =
        EnvelopeHeader::ref_from_bytes(header_bytes).map_err(|_| EnvelopeError::InvalidHeader)?;
    let payload_len = header.payload_len();
    if payload_len > MAX_PAYLOAD_BYTES {
        return Err(EnvelopeError::PayloadTooLarge);
    }
    if payload.len() != payload_len {
        return Err(EnvelopeError::LengthMismatch);
    }

    Ok(Envelope { header, payload })
}

impl<'a> Envelope<'a> {
    /// Borrow the raw header bytes.
    pub fn header_bytes(&self) -> &'a [u8] {
        self.header.as_bytes()
    }

    /// Derived lifecycle depth: 3 if `sig_depth3` is set, 2 if `sig_depth2` is
    /// set, otherwise 1.
    pub fn depth(&self) -> u8 {
        if self.header.sig_depth3 != [0; 64] {
            3
        } else if self.header.sig_depth2 != [0; 64] {
            2
        } else {
            1
        }
    }

    /// Validate version, registry, flags, reserved bytes, and lifecycle layout.
    pub fn validate_static(&self) -> Result<(), EnvelopeError> {
        let header = self.header;
        if header.payload_len() > MAX_PAYLOAD_BYTES {
            return Err(EnvelopeError::PayloadTooLarge);
        }
        if header.version != PROTOCOL_VERSION {
            return Err(EnvelopeError::UnsupportedVersion);
        }
        if header.reserved != [0u8; RESERVED_LEN] {
            return Err(EnvelopeError::ReservedBytesNotZero);
        }
        let raw_event = header.event_type.get();
        let event = EventType::from_u16(raw_event).ok_or(EnvelopeError::InvalidEventType)?;
        if event.is_private() && header.channel_id() != 0 {
            return Err(EnvelopeError::InvalidChannel);
        }

        let sig2_zero = header.sig_depth2 == [0; 64];
        let sig3_zero = header.sig_depth3 == [0; 64];
        if event.is_private() {
            if !sig2_zero {
                return Err(EnvelopeError::InvalidDepth);
            }
            if header.commit_ts_ms() != 0 {
                return Err(EnvelopeError::InvalidCommitTimestamp);
            }
        } else if sig2_zero {
            if !sig3_zero {
                return Err(EnvelopeError::InvalidDepth);
            }
            if header.commit_ts_ms() != 0 {
                return Err(EnvelopeError::InvalidCommitTimestamp);
            }
        } else if header.commit_ts_ms() == 0 {
            return Err(EnvelopeError::InvalidCommitTimestamp);
        }

        validate_flags(raw_event, header.flags, !sig2_zero, false)
            .map_err(EnvelopeError::InvalidFlagCombination)?;
        Ok(())
    }

    /// Validate static header rules plus payload length and timestamp against `now_ms`.
    pub fn validate(&self, now_ms: u64) -> Result<(), EnvelopeError> {
        if self.payload.len() > MAX_PAYLOAD_BYTES {
            return Err(EnvelopeError::PayloadTooLarge);
        }
        if self.payload.len() != self.header.payload_len() {
            return Err(EnvelopeError::LengthMismatch);
        }
        self.validate_static()?;
        let timestamp = self.header.timestamp_ms();
        if timestamp > now_ms.saturating_add(MAX_FUTURE_SKEW_MS) {
            return Err(EnvelopeError::TimestampTooFarInFuture);
        }
        Ok(())
    }

    /// Content-addressed event ID:
    /// `BLAKE3(header[0x0000..0x0058] || reserved[0x0098..0x00A0] || payload)`.
    pub fn eid(&self) -> [u8; 32] {
        compute_eid(self.header.as_bytes(), self.payload)
    }

    /// Verify the leading-zero-bit PoW target against the eid digest.
    pub fn verify_pow(&self, min_leading_zero_bits: u32) -> bool {
        pow_leading_zero_bits(&self.eid()) >= min_leading_zero_bits
    }

    /// Verify the Depth 1 author signature.
    pub fn verify_depth1(&self) -> Result<(), EnvelopeError> {
        let verifying_key = VerifyingKey::from_bytes(&self.header.sender_pk)
            .map_err(|_| EnvelopeError::InvalidPublicKey)?;
        let signature = Signature::from_bytes(&self.header.sig_depth1);
        let digest = depth1_digest(self.header.as_bytes(), self.payload);
        verifying_key
            .verify_strict(&digest, &signature)
            .map_err(|_| EnvelopeError::InvalidSignature)
    }

    /// Verify the Depth 2 room-authority signature against `room_or_tag`.
    pub fn verify_depth2(&self) -> Result<(), EnvelopeError> {
        if self.header.sig_depth2 == [0; 64] {
            return Err(EnvelopeError::MissingDepth2Signature);
        }
        if self.header.event_type.get() == crate::protocol::events::EVENT_TYPE_PRIVATE {
            return Err(EnvelopeError::InvalidDepth);
        }
        let verifying_key = VerifyingKey::from_bytes(&self.header.room_or_tag)
            .map_err(|_| EnvelopeError::InvalidPublicKey)?;
        let signature = Signature::from_bytes(&self.header.sig_depth2);
        let digest = depth2_digest(&self.eid(), self.header.commit_ts_ms());
        verifying_key
            .verify_strict(&digest, &signature)
            .map_err(|_| EnvelopeError::InvalidDepth2Signature)
    }

    /// Verify the Depth 3 terminal acknowledgement with `signer_pk`.
    pub fn verify_depth3(&self, signer_pk: &[u8; 32]) -> Result<(), EnvelopeError> {
        if self.header.sig_depth3 == [0; 64] {
            return Err(EnvelopeError::MissingDepth3Signature);
        }
        let verifying_key =
            VerifyingKey::from_bytes(signer_pk).map_err(|_| EnvelopeError::InvalidPublicKey)?;
        let signature = Signature::from_bytes(&self.header.sig_depth3);
        let digest = depth3_digest(&self.eid(), self.header.commit_ts_ms());
        verifying_key
            .verify_strict(&digest, &signature)
            .map_err(|_| EnvelopeError::InvalidDepth3Signature)
    }

    /// Validate metadata, verify PoW before Ed25519, then verify Depth 1.
    pub fn verify(&self, now_ms: u64, min_pow_bits: u32) -> Result<(), EnvelopeError> {
        self.validate(now_ms)?;
        if !self.verify_pow(min_pow_bits) {
            return Err(EnvelopeError::PowNotMet);
        }
        self.verify_depth1()
    }
}

fn update_author_fields(hasher: &mut blake3::Hasher, header_bytes: &[u8]) {
    debug_assert!(header_bytes.len() >= RESERVED_OFFSET + RESERVED_LEN);
    hasher.update(&header_bytes[..EID_HEADER_END]);
    hasher.update(&header_bytes[RESERVED_OFFSET..RESERVED_OFFSET + RESERVED_LEN]);
}

/// `BLAKE3(header[0x0000..0x0058] || reserved[0x0098..0x00A0] || payload)`.
pub fn compute_eid(header_bytes: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    update_author_fields(&mut hasher, header_bytes);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// `BLAKE3("toloo-v3-d1" || header[0x0000..0x0058] || reserved[0x0098..0x00A0] || payload)`.
pub fn depth1_digest(header_bytes: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-v3-d1");
    update_author_fields(&mut hasher, header_bytes);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// `BLAKE3("toloo-v3-d2" || eid || commit_ts_ms_le)`.
pub fn depth2_digest(eid: &[u8; 32], commit_ts_ms: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-v3-d2");
    hasher.update(eid);
    hasher.update(&commit_ts_ms.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// `BLAKE3("toloo-v3-d3" || eid || commit_ts_ms_le)`.
pub fn depth3_digest(eid: &[u8; 32], commit_ts_ms: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-v3-d3");
    hasher.update(eid);
    hasher.update(&commit_ts_ms.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Count leading zero bits in a BLAKE3 digest.
pub fn pow_leading_zero_bits(digest: &[u8; 32]) -> u32 {
    let mut bits = 0;
    for byte in digest {
        if *byte == 0 {
            bits += 8;
        } else {
            bits += byte.leading_zeros();
            break;
        }
    }
    bits
}

/// Mine `pow_nonce` until the eid has at least `leading_zero_bits` leading zeros.
pub fn mine_pow(header: &mut EnvelopeHeader, payload: &[u8], leading_zero_bits: u32) -> u64 {
    let target = leading_zero_bits.min(256);
    let mut nonce = 0u64;
    loop {
        header.pow_nonce = U64::new(nonce);
        let eid = compute_eid(header.as_bytes(), payload);
        if pow_leading_zero_bits(&eid) >= target {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// Fill the Depth 1 author public key and signature.
pub fn sign_depth1(header: &mut EnvelopeHeader, payload: &[u8], signing_key: &SigningKey) {
    header.sender_pk = signing_key.verifying_key().to_bytes();
    let digest = depth1_digest(header.as_bytes(), payload);
    header.sig_depth1 = signing_key.sign(&digest).to_bytes();
}

/// Sign the Depth 2 room-authority statement for `eid` and `commit_ts_ms`.
pub fn sign_depth2(header: &mut EnvelopeHeader, eid: &[u8; 32], room_authority: &SigningKey) {
    let commit_ts = header.commit_ts_ms();
    let digest = depth2_digest(eid, commit_ts);
    header.sig_depth2 = room_authority.sign(&digest).to_bytes();
}

/// Sign the Depth 3 terminal acknowledgement for `eid` and `commit_ts_ms`.
pub fn sign_depth3(header: &mut EnvelopeHeader, eid: &[u8; 32], signer: &SigningKey) {
    let commit_ts = header.commit_ts_ms();
    let digest = depth3_digest(eid, commit_ts);
    header.sig_depth3 = signer.sign(&digest).to_bytes();
}

/// Verify a batch of Depth 1 signatures using Ed25519 batch verification.
pub fn verify_depth1_batch(envelopes: &[Envelope<'_>]) -> Result<(), EnvelopeError> {
    if envelopes.is_empty() {
        return Ok(());
    }

    let digests: Vec<[u8; 32]> = envelopes
        .iter()
        .map(|envelope| depth1_digest(envelope.header.as_bytes(), envelope.payload))
        .collect();
    let messages: Vec<&[u8]> = digests.iter().map(|digest| digest.as_slice()).collect();
    let signatures: Vec<Signature> = envelopes
        .iter()
        .map(|envelope| Signature::from_bytes(&envelope.header.sig_depth1))
        .collect();
    let mut keys = Vec::with_capacity(envelopes.len());
    for envelope in envelopes {
        keys.push(
            VerifyingKey::from_bytes(&envelope.header.sender_pk)
                .map_err(|_| EnvelopeError::InvalidPublicKey)?,
        );
    }

    ed25519_dalek::verify_batch(&messages, &signatures, &keys)
        .map_err(|_| EnvelopeError::BatchVerificationFailed)
}

/// Finalize a Depth 1 envelope draft and return its serialized bytes.
pub fn build_depth1_envelope(
    header: &mut EnvelopeHeader,
    payload: &[u8],
    signing_key: &SigningKey,
    pow_bits: u32,
) -> Result<Vec<u8>, EnvelopeError> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(EnvelopeError::PayloadTooLarge);
    }
    header.version = PROTOCOL_VERSION;
    header.payload_len = U16::new(payload.len() as u16);
    header.reserved = [0; RESERVED_LEN];
    header.commit_ts_ms = U64::new(0);
    header.sig_depth2 = [0; 64];
    header.sig_depth3 = [0; 64];
    header.sender_pk = signing_key.verifying_key().to_bytes();
    mine_pow(header, payload, pow_bits);
    sign_depth1(header, payload, signing_key);

    let mut envelope = Vec::with_capacity(HEADER_LEN + payload.len());
    envelope.extend_from_slice(header.as_bytes());
    envelope.extend_from_slice(payload);
    Ok(envelope)
}

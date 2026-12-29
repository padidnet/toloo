//! Frozen 296-byte fixed-header binary envelope (protocol version 3).
//!
//! Layout:
//! - `0x0000..0x00A0`: immutable author block (160 bytes, with 8 reserved bytes)
//! - `0x00A0..0x0128`: mutable lifecycle block (136 bytes)
//! - `0x0128..`: payload (`0..=3800` bytes), so a full envelope fits in one
//!   4096-byte OS memory page.

use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zerocopy::byteorder::little_endian::{U16, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

/// Protocol version stored at byte `0x0000`.
pub const PROTOCOL_VERSION: u8 = 0x03;
/// Size of the frozen fixed header (`0x0128` bytes).
pub const HEADER_LEN: usize = 296;
/// A complete envelope must fit in a single 4 KiB physical page.
pub const MAX_ENVELOPE_BYTES: usize = 4096;
/// Maximum payload bytes (`4096 - 296 = 3800`).
pub const MAX_PAYLOAD_BYTES: usize = MAX_ENVELOPE_BYTES - HEADER_LEN;
/// End offset of the author-selected header prefix used by the eid and PoW.
pub const EID_HEADER_END: usize = 0x58;
/// BLAKE3 eid length.
pub const EID_LEN: usize = 32;
/// Maximum allowed clock skew into the future for `timestamp_ms`.
pub const MAX_TIMESTAMP_SKEW_MS: u64 = 300_000;

/// Bit 0: payload is an encrypted DM.
pub const FLAG_IS_ENCRYPTED_DM: u8 = 1 << 0;
/// Bit 1: payload is zstd-compressed.
pub const FLAG_IS_ZSTD_COMPRESSED: u8 = 1 << 1;
/// Bit 2: sender is a bot.
pub const FLAG_BOT_SENDER: u8 = 1 << 2;
/// Bit 3: ephemeral event that should not be stored.
pub const FLAG_EPHEMERAL_NO_STORE: u8 = 1 << 3;
/// Bit 4: burn after read.
pub const FLAG_BURN_AFTER_READ: u8 = 1 << 4;
/// Bit 5: sponsored event.
pub const FLAG_SPONSORED: u8 = 1 << 5;

/// `0x0001` plain UTF-8 text.
pub const EVENT_TYPE_TEXT: u16 = 0x0001;
/// `0x0002` encrypted private message.
pub const EVENT_TYPE_ENCRYPTED_DM: u16 = 0x0002;
/// `0x0003` reply.
pub const EVENT_TYPE_REPLY: u16 = 0x0003;
/// `0x0004` reaction.
pub const EVENT_TYPE_REACTION: u16 = 0x0004;
/// `0x0010` video/media manifest.
pub const EVENT_TYPE_VIDEO_MANIFEST: u16 = 0x0010;
/// `0x0020` poll.
pub const EVENT_TYPE_POLL: u16 = 0x0020;
/// `0x0101` node metadata / Gravatar.
pub const EVENT_TYPE_BOT_META: u16 = 0x0101;
/// `0x0102` trust vouch.
pub const EVENT_TYPE_TRUST_VOUCH: u16 = 0x0102;
/// `0x0103` trust flag.
pub const EVENT_TYPE_TRUST_FLAG: u16 = 0x0103;
/// `0x0104` trust list.
pub const EVENT_TYPE_TRUST_LIST: u16 = 0x0104;
/// `0x0200` mini-app card.
pub const EVENT_TYPE_MINI_APP_CARD: u16 = 0x0200;
/// `0x0300` signed ad.
pub const EVENT_TYPE_SIGNED_AD: u16 = 0x0300;
/// Start of custom app extension event IDs (`0x8000..=0xFFFF`).
pub const EVENT_TYPE_CUSTOM_EXTENSION_START: u16 = 0x8000;

/// Frozen 296-byte envelope header.
///
/// The 8-byte `reserved` field at `0x0098..0x00A0` completes the 160-byte
/// immutable author block. It is zero on the wire.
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
    /// `0x0006`: expiry minutes or burn-after-read seconds.
    pub ttl_or_sub: U16,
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
    /// `0x00A0`: commit timestamp in milliseconds (`0` if uncommitted).
    pub commit_ts_ms: U64,
    /// `0x00A8`: Depth 2 room-authority signature (zero for DMs).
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
            event_type: U16::new(EVENT_TYPE_TEXT),
            ttl_or_sub: U16::new(0),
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
    /// Timestamp is too far in the future.
    TimestampTooFarInFuture,
    /// The PoW digest does not have enough leading zero bits.
    PowNotMet,
    /// Sender public key is not a valid Ed25519 key.
    InvalidPublicKey,
    /// Depth 1 signature is invalid.
    InvalidSignature,
    /// Batch verification failed.
    BatchVerificationFailed,
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooShort => "envelope shorter than 296-byte header",
            Self::TooLong => "envelope exceeds 4096-byte page limit",
            Self::InvalidHeader => "invalid envelope header",
            Self::UnsupportedVersion => "unsupported envelope protocol version",
            Self::PayloadTooLarge => "payload exceeds 3800-byte limit",
            Self::LengthMismatch => "envelope length does not match payload_len",
            Self::TimestampTooFarInFuture => "envelope timestamp is too far in the future",
            Self::PowNotMet => "envelope proof-of-work target not met",
            Self::InvalidPublicKey => "invalid Ed25519 public key",
            Self::InvalidSignature => "invalid Ed25519 signature",
            Self::BatchVerificationFailed => "batch signature verification failed",
        })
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

    /// Validate version, length, and timestamp against `now_ms`.
    pub fn validate(&self, now_ms: u64) -> Result<(), EnvelopeError> {
        if self.header.version != PROTOCOL_VERSION {
            return Err(EnvelopeError::UnsupportedVersion);
        }
        if self.payload.len() > MAX_PAYLOAD_BYTES {
            return Err(EnvelopeError::PayloadTooLarge);
        }
        let timestamp = self.header.timestamp_ms();
        if timestamp > now_ms.saturating_add(MAX_TIMESTAMP_SKEW_MS) {
            return Err(EnvelopeError::TimestampTooFarInFuture);
        }
        Ok(())
    }

    /// Content-addressed event ID: `BLAKE3(header[0..0x58] || payload)`.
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

    /// Validate metadata, verify PoW before Ed25519, then verify Depth 1.
    pub fn verify(&self, now_ms: u64, min_pow_bits: u32) -> Result<(), EnvelopeError> {
        self.validate(now_ms)?;
        if !self.verify_pow(min_pow_bits) {
            return Err(EnvelopeError::PowNotMet);
        }
        self.verify_depth1()
    }
}

/// `BLAKE3(header[0x0000..0x0058] || payload)`.
pub fn compute_eid(header_bytes: &[u8], payload: &[u8]) -> [u8; 32] {
    debug_assert!(header_bytes.len() >= EID_HEADER_END);
    let mut hasher = blake3::Hasher::new();
    hasher.update(&header_bytes[..EID_HEADER_END]);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// `BLAKE3("toloo-v3-d1" || header[0x0000..0x0058] || payload)`.
pub fn depth1_digest(header_bytes: &[u8], payload: &[u8]) -> [u8; 32] {
    debug_assert!(header_bytes.len() >= EID_HEADER_END);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-v3-d1");
    hasher.update(&header_bytes[..EID_HEADER_END]);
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

/// Finalize a Depth 1 envelope and return its serialized bytes.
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
    header.reserved = [0; 8];
    header.sender_pk = signing_key.verifying_key().to_bytes();
    mine_pow(header, payload, pow_bits);
    sign_depth1(header, payload, signing_key);

    let mut envelope = Vec::with_capacity(HEADER_LEN + payload.len());
    envelope.extend_from_slice(header.as_bytes());
    envelope.extend_from_slice(payload);
    Ok(envelope)
}

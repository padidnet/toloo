//! Toloo Protocol 1.0 envelope shell, class profiles, IDs, and signatures.
//!
//! Every envelope starts with a 2-byte global type ID. The type block determines
//! the envelope class and therefore the body profile:
//! - EVENT: 286-byte header (including shell) + up to 3,800-byte payload
//! - USER/TRUST/ROOM/DIRECTORY: signed statement profile (114 + payload bytes)
//! - REPORT: encrypted report profile (156 + sealed body bytes)

use core::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use getrandom::getrandom;

use crate::protocol::identity::IdentityRecord;
use crate::protocol::report::MAX_REPORT_AGE_MS;
use crate::protocol::types::{
    EnvelopeClass, FlagError, TYPE_IDENTITY, TYPE_MESSAGE, TYPE_PRIVATE, TypeId, validate_flags,
    validate_unknown_event_flags,
};

/// Toloo Protocol 1.0 wire version.
pub const PROTOCOL_VERSION: u16 = 1;
/// Common envelope shell size in bytes (global type ID).
pub const ENVELOPE_SHELL_BYTES: usize = 2;
/// Maximum total size for EVENT, USER, TRUST, ROOM, and DIRECTORY envelopes.
pub const MAX_ENVELOPE_BYTES: usize = 4096;
/// Maximum total size for REPORT envelopes.
pub const MAX_REPORT_ENVELOPE_BYTES: usize = 65536;
/// Maximum EVENT payload bytes.
pub const EVENT_MAX_PAYLOAD_BYTES: usize = 3800;
/// Alias for the EVENT payload ceiling.
pub const MAX_PAYLOAD_BYTES: usize = EVENT_MAX_PAYLOAD_BYTES;
/// EVENT fixed header size including the 2-byte shell.
pub const EVENT_HEADER_BYTES: usize = 286;
/// Signed statement prefix size including the 2-byte shell.
pub const STATEMENT_PREFIX_BYTES: usize = 114;
/// REPORT fixed header size including the 2-byte shell.
pub const REPORT_PREFIX_BYTES: usize = 156;
/// BLAKE3 digest length.
pub const EID_LEN: usize = 32;
/// Maximum allowed author timestamp ahead of receiver clock.
pub const MAX_FUTURE_SKEW_MS: u64 = 300_000;
/// Alias for maximum future timestamp skew.
pub const MAX_TIMESTAMP_SKEW_MS: u64 = MAX_FUTURE_SKEW_MS;
/// Maximum statement payload bytes.
pub const STATEMENT_MAX_PAYLOAD_BYTES: usize = MAX_ENVELOPE_BYTES - STATEMENT_PREFIX_BYTES;

/// EVENT flags (`u16` at event body offset 2).
pub const FLAG_HAS_REPLY: u16 = 0x0001;
/// Automated account marker.
pub const FLAG_IS_BOT_SENDER: u16 = 0x0002;
/// Forward only in RAM; never persist.
pub const FLAG_EPHEMERAL_NO_STORE: u16 = 0x0004;
/// Inner Private burn-after-read flag.
pub const FLAG_BURN_AFTER_READ: u16 = 0x0008;
/// Inner Private burn-after-read flag as u8.
pub const INNER_FLAG_BURN_AFTER_READ: u16 = 0x0008;
/// Sponsored Message flag.
pub const FLAG_SPONSORED: u16 = 0x0010;
/// Ad / Sponsored badge flag for the existing Message type.
///
/// Premium/private relays can filter ad-bearing messages with a single
/// `flags & FLAG_AD_SPONSORED != 0` test without adding a separate event type.
pub const FLAG_AD_SPONSORED: u16 = 0x0020;
/// Unassigned flag bits that must be zero.
pub const FLAG_RESERVED_MASK: u16 = 0xFFC0;

/// Single-instruction ad/sponsored flag test for relay filtering.
pub const fn has_ad_sponsored_flag(flags: u16) -> bool {
    flags & FLAG_AD_SPONSORED != 0
}

const EVENT_AUTHOR_PREFIX_BYTES: usize = 0x56;
/// REPORT flag: anonymous submission.
pub const REPORT_FLAG_ANONYMOUS: u16 = 1 << 0;
/// REPORT flag: reporter-signed submission.
pub const REPORT_FLAG_SIGNED: u16 = 1 << 1;
const REPORT_SEALED_MIN_BYTES: usize = 32 + 12 + 16;

/// EVENT fixed header (286 bytes including the 2-byte global type shell).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventHeader {
    pub event_type: u16,
    pub flags: u16,
    pub channel_id: u16,
    pub timestamp_ms: u64,
    pub pow_nonce: u64,
    pub room_or_tag: [u8; 32],
    pub sender_pk: [u8; 32],
    pub sig_depth1: [u8; 64],
    pub commit_ts_ms: u64,
    pub sig_depth2: [u8; 64],
    pub sig_depth3: [u8; 64],
}

impl Default for EventHeader {
    fn default() -> Self {
        Self {
            event_type: TYPE_MESSAGE,
            flags: 0,
            channel_id: 0,
            timestamp_ms: 0,
            pow_nonce: 0,
            room_or_tag: [0; 32],
            sender_pk: [0; 32],
            sig_depth1: [0; 64],
            commit_ts_ms: 0,
            sig_depth2: [0; 64],
            sig_depth3: [0; 64],
        }
    }
}

impl EventHeader {
    /// Encode this header into its fixed 286-byte wire layout.
    pub fn encode(&self) -> [u8; EVENT_HEADER_BYTES] {
        let mut bytes = [0u8; EVENT_HEADER_BYTES];
        put_u16(&mut bytes[0..2], self.event_type);
        put_u16(&mut bytes[2..4], self.flags);
        put_u16(&mut bytes[4..6], self.channel_id);
        put_u64(&mut bytes[6..14], self.timestamp_ms);
        put_u64(&mut bytes[14..22], self.pow_nonce);
        bytes[22..54].copy_from_slice(&self.room_or_tag);
        bytes[54..86].copy_from_slice(&self.sender_pk);
        bytes[86..150].copy_from_slice(&self.sig_depth1);
        put_u64(&mut bytes[150..158], self.commit_ts_ms);
        bytes[158..222].copy_from_slice(&self.sig_depth2);
        bytes[222..286].copy_from_slice(&self.sig_depth3);
        bytes
    }

    /// Decode a fixed 286-byte EVENT header.
    pub fn decode(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        if bytes.len() < EVENT_HEADER_BYTES {
            return Err(EnvelopeError::TooShort);
        }
        let header = Self {
            event_type: get_u16(&bytes[0..2]),
            flags: get_u16(&bytes[2..4]),
            channel_id: get_u16(&bytes[4..6]),
            timestamp_ms: get_u64(&bytes[6..14]),
            pow_nonce: get_u64(&bytes[14..22]),
            room_or_tag: bytes[22..54].try_into().unwrap(),
            sender_pk: bytes[54..86].try_into().unwrap(),
            sig_depth1: bytes[86..150].try_into().unwrap(),
            commit_ts_ms: get_u64(&bytes[150..158]),
            sig_depth2: bytes[158..222].try_into().unwrap(),
            sig_depth3: bytes[222..286].try_into().unwrap(),
        };
        Ok(header)
    }

    pub fn timestamp_ms(&self) -> u64 {
        self.timestamp_ms
    }
    pub fn pow_nonce(&self) -> u64 {
        self.pow_nonce
    }
    pub fn channel_id(&self) -> u16 {
        self.channel_id
    }
    pub fn commit_ts_ms(&self) -> u64 {
        self.commit_ts_ms
    }

    pub const fn is_ad_sponsored(&self) -> bool {
        has_ad_sponsored_flag(self.flags)
    }
}

fn put_u16(dst: &mut [u8], value: u16) {
    dst.copy_from_slice(&value.to_le_bytes());
}
fn put_u64(dst: &mut [u8], value: u64) {
    dst.copy_from_slice(&value.to_le_bytes());
}
fn get_u16(src: &[u8]) -> u16 {
    u16::from_le_bytes(src.try_into().unwrap())
}
fn get_u64(src: &[u8]) -> u64 {
    u64::from_le_bytes(src.try_into().unwrap())
}

/// Errors returned while parsing or verifying envelopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeError {
    TooShort,
    TooLong,
    InvalidType,
    InvalidClass,
    PayloadTooLarge,
    InvalidEventType,
    InvalidChannel,
    InvalidFlagCombination(FlagError),
    InvalidDepth,
    InvalidCommitTimestamp,
    TimestampTooFarInFuture,
    PowNotMet,
    InvalidPublicKey,
    InvalidSignature,
    MissingDepth2Signature,
    InvalidDepth2Signature,
    MissingDepth3Signature,
    InvalidDepth3Signature,
    BatchVerificationFailed,
    InvalidStatement,
    InvalidReport,
    ReportTooOld,
    InvalidReportFlags,
    InvalidReportSignature,
    InvalidIdentity,
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => f.write_str("envelope is shorter than its class header"),
            Self::TooLong => f.write_str("envelope exceeds class size ceiling"),
            Self::InvalidType => f.write_str("unassigned or invalid global type ID"),
            Self::InvalidClass => f.write_str("envelope class does not match body profile"),
            Self::PayloadTooLarge => f.write_str("envelope payload exceeds class limit"),
            Self::InvalidEventType => f.write_str("invalid EVENT type"),
            Self::InvalidChannel => f.write_str("Private envelope channel_id must be zero"),
            Self::InvalidFlagCombination(error) => {
                write!(f, "invalid flag combination: {error}")
            }
            Self::InvalidDepth => f.write_str("inconsistent envelope depth signatures"),
            Self::InvalidCommitTimestamp => f.write_str("inconsistent commit timestamp"),
            Self::TimestampTooFarInFuture => f.write_str("envelope timestamp is too far in future"),
            Self::PowNotMet => f.write_str("envelope proof-of-work target not met"),
            Self::InvalidPublicKey => f.write_str("invalid Ed25519 public key"),
            Self::InvalidSignature => f.write_str("invalid Ed25519 signature"),
            Self::MissingDepth2Signature => f.write_str("missing Depth 2 signature"),
            Self::InvalidDepth2Signature => f.write_str("invalid Depth 2 signature"),
            Self::MissingDepth3Signature => f.write_str("missing Depth 3 signature"),
            Self::InvalidDepth3Signature => f.write_str("invalid Depth 3 signature"),
            Self::BatchVerificationFailed => f.write_str("batch signature verification failed"),
            Self::InvalidStatement => f.write_str("invalid signed statement envelope"),
            Self::InvalidReport => f.write_str("invalid report envelope"),
            Self::ReportTooOld => f.write_str("report timestamp is older than 24 hours"),
            Self::InvalidReportFlags => f.write_str("invalid report flags/reporter combination"),
            Self::InvalidReportSignature => f.write_str("invalid report reporter signature"),
            Self::InvalidIdentity => f.write_str("invalid Identity envelope"),
        }
    }
}

impl std::error::Error for EnvelopeError {}

/// Parsed EVENT envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventEnvelope<'a> {
    pub header: EventHeader,
    pub payload: &'a [u8],
}

impl<'a> EventEnvelope<'a> {
    /// EVENT id: `BLAKE3("toloo-event-id" || author_prefix || payload)`.
    pub fn eid(&self) -> [u8; 32] {
        let header = self.header.encode();
        compute_eid(&header, self.payload)
    }

    pub fn depth(&self) -> u8 {
        if self.header.sig_depth3 != [0; 64] {
            3
        } else if self.header.sig_depth2 != [0; 64] {
            2
        } else {
            1
        }
    }

    pub fn validate_static(&self) -> Result<(), EnvelopeError> {
        if EnvelopeClass::from_type_id(self.header.event_type) != Some(EnvelopeClass::Event) {
            return Err(EnvelopeError::InvalidEventType);
        }
        if self.payload.len() > EVENT_MAX_PAYLOAD_BYTES {
            return Err(EnvelopeError::PayloadTooLarge);
        }
        let sig2_zero = self.header.sig_depth2 == [0; 64];
        let sig3_zero = self.header.sig_depth3 == [0; 64];
        let is_private = self.header.event_type == TYPE_PRIVATE;
        if is_private {
            if self.header.channel_id != 0 {
                return Err(EnvelopeError::InvalidChannel);
            }
            if !sig2_zero {
                return Err(EnvelopeError::InvalidDepth);
            }
            if self.header.commit_ts_ms != 0 {
                return Err(EnvelopeError::InvalidCommitTimestamp);
            }
        } else {
            if !sig3_zero {
                return Err(EnvelopeError::InvalidDepth);
            }
            if sig2_zero && self.header.commit_ts_ms != 0 {
                return Err(EnvelopeError::InvalidCommitTimestamp);
            }
            if !sig2_zero && self.header.commit_ts_ms == 0 {
                return Err(EnvelopeError::InvalidCommitTimestamp);
            }
        }
        if TypeId::from_u16(self.header.event_type).is_some() {
            validate_flags(self.header.event_type, self.header.flags, !sig2_zero, false)
                .map_err(EnvelopeError::InvalidFlagCombination)?;
        } else {
            validate_unknown_event_flags(self.header.flags)
                .map_err(EnvelopeError::InvalidFlagCombination)?;
        }
        Ok(())
    }

    pub fn validate(&self, now_ms: u64) -> Result<(), EnvelopeError> {
        self.validate_static()?;
        if self.header.timestamp_ms > now_ms.saturating_add(MAX_FUTURE_SKEW_MS) {
            return Err(EnvelopeError::TimestampTooFarInFuture);
        }
        Ok(())
    }

    pub fn verify_pow(&self, min_leading_zero_bits: u32) -> bool {
        pow_leading_zero_bits(&self.eid()) >= min_leading_zero_bits
    }

    pub fn verify_depth1(&self) -> Result<(), EnvelopeError> {
        let verifying_key = VerifyingKey::from_bytes(&self.header.sender_pk)
            .map_err(|_| EnvelopeError::InvalidPublicKey)?;
        let signature = Signature::from_bytes(&self.header.sig_depth1);
        let digest = depth1_digest(&self.eid());
        verifying_key
            .verify_strict(&digest, &signature)
            .map_err(|_| EnvelopeError::InvalidSignature)
    }

    pub fn verify_depth2(&self) -> Result<(), EnvelopeError> {
        self.verify_depth2_with_room_key(&self.header.room_or_tag)
    }

    /// Verify Depth-2 against the room's current authority public key. This
    /// may differ from the immutable genesis `room_or_tag` after RoomRotate.
    pub fn verify_depth2_with_room_key(&self, room_pk: &[u8; 32]) -> Result<(), EnvelopeError> {
        if self.header.sig_depth2 == [0; 64] {
            return Err(EnvelopeError::MissingDepth2Signature);
        }
        if self.header.event_type == TYPE_PRIVATE {
            return Err(EnvelopeError::InvalidDepth);
        }
        let verifying_key =
            VerifyingKey::from_bytes(room_pk).map_err(|_| EnvelopeError::InvalidPublicKey)?;
        let signature = Signature::from_bytes(&self.header.sig_depth2);
        let digest = depth2_digest(&self.eid(), self.header.commit_ts_ms);
        verifying_key
            .verify_strict(&digest, &signature)
            .map_err(|_| EnvelopeError::InvalidDepth2Signature)
    }

    pub fn verify_depth3(&self, signer_pk: &[u8; 32]) -> Result<(), EnvelopeError> {
        if self.header.event_type != TYPE_PRIVATE {
            return Err(EnvelopeError::InvalidDepth);
        }
        if self.header.sig_depth3 == [0; 64] {
            return Err(EnvelopeError::MissingDepth3Signature);
        }
        let verifying_key =
            VerifyingKey::from_bytes(signer_pk).map_err(|_| EnvelopeError::InvalidPublicKey)?;
        let signature = Signature::from_bytes(&self.header.sig_depth3);
        let digest = depth3_digest(&self.eid(), self.header.commit_ts_ms);
        verifying_key
            .verify_strict(&digest, &signature)
            .map_err(|_| EnvelopeError::InvalidDepth3Signature)
    }

    pub fn verify(&self, now_ms: u64, min_pow_bits: u32) -> Result<(), EnvelopeError> {
        self.validate(now_ms)?;
        if !self.verify_pow(min_pow_bits) {
            return Err(EnvelopeError::PowNotMet);
        }
        self.verify_depth1()
    }
}

/// Signed statement header for USER, TRUST, ROOM, and DIRECTORY classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatementHeader {
    pub signer_pk: [u8; 32],
    pub revision: u64,
    pub timestamp_ms: u64,
    pub signature: [u8; 64],
}

/// Parsed signed statement envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementEnvelope<'a> {
    pub type_id: u16,
    pub class: EnvelopeClass,
    pub header: StatementHeader,
    pub payload: &'a [u8],
}

impl<'a> StatementEnvelope<'a> {
    /// Statement content ID.
    pub fn content_id(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"toloo-statement-id");
        hasher.update(&self.type_id.to_le_bytes());
        hasher.update(&self.header.signer_pk);
        hasher.update(&self.header.revision.to_le_bytes());
        hasher.update(&self.header.timestamp_ms.to_le_bytes());
        hasher.update(self.payload);
        *hasher.finalize().as_bytes()
    }

    pub fn validate_static(&self) -> Result<(), EnvelopeError> {
        let ty = TypeId::from_u16(self.type_id).ok_or(EnvelopeError::InvalidType)?;
        if ty.class() != self.class
            || self.class == EnvelopeClass::Event
            || self.class == EnvelopeClass::Report
        {
            return Err(EnvelopeError::InvalidClass);
        }
        if self.payload.len() > STATEMENT_MAX_PAYLOAD_BYTES {
            return Err(EnvelopeError::PayloadTooLarge);
        }
        Ok(())
    }

    pub fn validate(&self, now_ms: u64) -> Result<(), EnvelopeError> {
        self.validate_static()?;
        if self.header.timestamp_ms > now_ms.saturating_add(MAX_FUTURE_SKEW_MS) {
            return Err(EnvelopeError::TimestampTooFarInFuture);
        }
        Ok(())
    }

    pub fn verify(&self) -> Result<(), EnvelopeError> {
        self.validate_static()?;
        let verifying_key = VerifyingKey::from_bytes(&self.header.signer_pk)
            .map_err(|_| EnvelopeError::InvalidPublicKey)?;
        let signature = Signature::from_bytes(&self.header.signature);
        let digest = crate::protocol::envelope::statement_signature_digest(&self.content_id());
        verifying_key
            .verify_strict(&digest, &signature)
            .map_err(|_| EnvelopeError::InvalidSignature)
    }
}

/// Parsed REPORT envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportEnvelope<'a> {
    pub type_id: u16,
    pub issuer_pk: [u8; 32],
    pub report_id: [u8; 16],
    pub created_at_ms: u64,
    pub report_flags: u16,
    pub reporter_pk: [u8; 32],
    pub reporter_signature: [u8; 64],
    pub sealed_body: &'a [u8],
}

impl<'a> ReportEnvelope<'a> {
    pub fn validate_static(&self) -> Result<(), EnvelopeError> {
        let ty = TypeId::from_u16(self.type_id).ok_or(EnvelopeError::InvalidType)?;
        if ty.class() != EnvelopeClass::Report {
            return Err(EnvelopeError::InvalidClass);
        }
        if self.sealed_body.len() < REPORT_SEALED_MIN_BYTES {
            return Err(EnvelopeError::InvalidReport);
        }
        let anonymous = self.report_flags & REPORT_FLAG_ANONYMOUS != 0;
        let signed = self.report_flags & REPORT_FLAG_SIGNED != 0;
        if self.report_flags & !(REPORT_FLAG_ANONYMOUS | REPORT_FLAG_SIGNED) != 0 {
            return Err(EnvelopeError::InvalidReportFlags);
        }
        match (anonymous, signed) {
            (true, false) => {
                if self.reporter_pk != [0; 32] || self.reporter_signature != [0; 64] {
                    return Err(EnvelopeError::InvalidReportFlags);
                }
            }
            (false, true) => {
                if self.reporter_pk == [0; 32] {
                    return Err(EnvelopeError::InvalidReportFlags);
                }
            }
            _ => return Err(EnvelopeError::InvalidReportFlags),
        }
        Ok(())
    }

    pub fn validate(&self, now_ms: u64) -> Result<(), EnvelopeError> {
        self.validate_static()?;
        if self.created_at_ms > now_ms.saturating_add(MAX_FUTURE_SKEW_MS) {
            return Err(EnvelopeError::TimestampTooFarInFuture);
        }
        if self.created_at_ms < now_ms.saturating_sub(MAX_REPORT_AGE_MS) {
            return Err(EnvelopeError::ReportTooOld);
        }
        Ok(())
    }

    pub fn verify_reporter_signature(&self) -> Result<(), EnvelopeError> {
        self.validate_static()?;
        if self.report_flags & REPORT_FLAG_SIGNED == 0 {
            return Ok(());
        }
        let verifying_key = VerifyingKey::from_bytes(&self.reporter_pk)
            .map_err(|_| EnvelopeError::InvalidPublicKey)?;
        let signature = Signature::from_bytes(&self.reporter_signature);
        let digest = report_signature_digest(
            self.type_id,
            &self.issuer_pk,
            &self.report_id,
            self.created_at_ms,
            self.report_flags,
            &self.reporter_pk,
            self.sealed_body,
        );
        verifying_key
            .verify_strict(&digest, &signature)
            .map_err(|_| EnvelopeError::InvalidReportSignature)
    }

    pub fn id(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"toloo-report-id");
        hasher.update(&self.type_id.to_le_bytes());
        hasher.update(&self.issuer_pk);
        hasher.update(&self.report_id);
        hasher.update(&self.created_at_ms.to_le_bytes());
        hasher.update(&self.report_flags.to_le_bytes());
        hasher.update(&self.reporter_pk);
        hasher.update(self.sealed_body);
        *hasher.finalize().as_bytes()
    }
}

/// Parsed envelope of any Protocol 1.0 class.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Envelope<'a> {
    Event(EventEnvelope<'a>),
    Identity(IdentityRecord),
    Statement(StatementEnvelope<'a>),
    Report(ReportEnvelope<'a>),
}

impl<'a> Envelope<'a> {
    pub fn type_id(&self) -> u16 {
        match self {
            Self::Event(envelope) => envelope.header.event_type,
            Self::Identity(_) => TYPE_IDENTITY,
            Self::Statement(envelope) => envelope.type_id,
            Self::Report(envelope) => envelope.type_id,
        }
    }

    pub fn class(&self) -> EnvelopeClass {
        match self {
            Self::Event(_) => EnvelopeClass::Event,
            Self::Identity(_) => EnvelopeClass::User,
            Self::Statement(envelope) => envelope.class,
            Self::Report(_) => EnvelopeClass::Report,
        }
    }

    pub fn id(&self) -> [u8; 32] {
        match self {
            Self::Event(envelope) => envelope.eid(),
            Self::Identity(identity) => identity.content_id(),
            Self::Statement(envelope) => envelope.content_id(),
            Self::Report(envelope) => envelope.id(),
        }
    }

    pub fn validate_static(&self) -> Result<(), EnvelopeError> {
        match self {
            Self::Event(envelope) => envelope.validate_static(),
            Self::Identity(identity) => identity
                .validate_static()
                .map_err(|_| EnvelopeError::InvalidIdentity),
            Self::Statement(envelope) => envelope.validate_static(),
            Self::Report(envelope) => envelope.validate_static(),
        }
    }

    pub fn validate(&self, now_ms: u64) -> Result<(), EnvelopeError> {
        match self {
            Self::Event(envelope) => envelope.validate(now_ms),
            Self::Identity(identity) => identity
                .validate_at(now_ms)
                .map_err(|_| EnvelopeError::InvalidIdentity),
            Self::Statement(envelope) => envelope.validate(now_ms),
            Self::Report(envelope) => envelope.validate(now_ms),
        }
    }

    pub fn as_event(&self) -> Option<&EventEnvelope<'a>> {
        match self {
            Self::Event(envelope) => Some(envelope),
            _ => None,
        }
    }
}

/// Parse an envelope from an exact envelope slice.
pub fn parse_envelope(bytes: &[u8]) -> Result<Envelope<'_>, EnvelopeError> {
    if bytes.len() < ENVELOPE_SHELL_BYTES {
        return Err(EnvelopeError::TooShort);
    }
    let type_id = get_u16(&bytes[..2]);
    let ty = TypeId::from_u16(type_id).ok_or(EnvelopeError::InvalidType)?;
    let class = ty.class();
    let max = if class == EnvelopeClass::Report {
        MAX_REPORT_ENVELOPE_BYTES
    } else {
        MAX_ENVELOPE_BYTES
    };
    if bytes.len() > max {
        return Err(EnvelopeError::TooLong);
    }
    if type_id == TYPE_IDENTITY {
        return Ok(Envelope::Identity(parse_identity_envelope(bytes)?));
    }
    match class {
        EnvelopeClass::Event => Ok(Envelope::Event(parse_event_envelope(bytes)?)),
        EnvelopeClass::Report => Ok(Envelope::Report(parse_report_envelope(bytes)?)),
        EnvelopeClass::User
        | EnvelopeClass::Trust
        | EnvelopeClass::Room
        | EnvelopeClass::Directory => Ok(Envelope::Statement(parse_statement_envelope(bytes)?)),
    }
}

/// Parse an EVENT envelope.
pub fn parse_event_envelope(bytes: &[u8]) -> Result<EventEnvelope<'_>, EnvelopeError> {
    if bytes.len() < EVENT_HEADER_BYTES {
        return Err(EnvelopeError::TooShort);
    }
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(EnvelopeError::TooLong);
    }
    let header = EventHeader::decode(bytes)?;
    let ty = TypeId::from_u16(header.event_type).ok_or(EnvelopeError::InvalidEventType)?;
    if ty.class() != EnvelopeClass::Event {
        return Err(EnvelopeError::InvalidClass);
    }
    let payload = &bytes[EVENT_HEADER_BYTES..];
    if payload.len() > EVENT_MAX_PAYLOAD_BYTES {
        return Err(EnvelopeError::PayloadTooLarge);
    }
    Ok(EventEnvelope { header, payload })
}

/// Parse an EVENT-class envelope whose type ID may be dynamically registered
/// or still unknown. The caller must validate payload semantics with the
/// accepted registry or quarantine the envelope.
pub fn parse_event_envelope_any(bytes: &[u8]) -> Result<EventEnvelope<'_>, EnvelopeError> {
    if bytes.len() < EVENT_HEADER_BYTES {
        return Err(EnvelopeError::TooShort);
    }
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(EnvelopeError::TooLong);
    }
    let header = EventHeader::decode(bytes)?;
    if EnvelopeClass::from_type_id(header.event_type) != Some(EnvelopeClass::Event) {
        return Err(EnvelopeError::InvalidEventType);
    }
    let payload = &bytes[EVENT_HEADER_BYTES..];
    if payload.len() > EVENT_MAX_PAYLOAD_BYTES {
        return Err(EnvelopeError::PayloadTooLarge);
    }
    Ok(EventEnvelope { header, payload })
}

/// Parse a unified Identity envelope (`USER` type `0x0101`).
pub fn parse_identity_envelope(bytes: &[u8]) -> Result<IdentityRecord, EnvelopeError> {
    IdentityRecord::parse(bytes).map_err(|_| EnvelopeError::InvalidIdentity)
}

/// Parse a signed statement envelope.
pub fn parse_statement_envelope(bytes: &[u8]) -> Result<StatementEnvelope<'_>, EnvelopeError> {
    if bytes.len() < STATEMENT_PREFIX_BYTES {
        return Err(EnvelopeError::TooShort);
    }
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(EnvelopeError::TooLong);
    }
    let type_id = get_u16(&bytes[..2]);
    if type_id == TYPE_IDENTITY {
        return Err(EnvelopeError::InvalidClass);
    }
    let ty = TypeId::from_u16(type_id).ok_or(EnvelopeError::InvalidType)?;
    let class = ty.class();
    if !matches!(
        class,
        EnvelopeClass::User | EnvelopeClass::Trust | EnvelopeClass::Room | EnvelopeClass::Directory
    ) {
        return Err(EnvelopeError::InvalidClass);
    }
    let header = StatementHeader {
        signer_pk: bytes[2..34].try_into().unwrap(),
        revision: get_u64(&bytes[34..42]),
        timestamp_ms: get_u64(&bytes[42..50]),
        signature: bytes[50..114].try_into().unwrap(),
    };
    let payload = &bytes[STATEMENT_PREFIX_BYTES..];
    if payload.len() > STATEMENT_MAX_PAYLOAD_BYTES {
        return Err(EnvelopeError::PayloadTooLarge);
    }
    Ok(StatementEnvelope {
        type_id,
        class,
        header,
        payload,
    })
}

/// Parse a REPORT envelope.
pub fn parse_report_envelope(bytes: &[u8]) -> Result<ReportEnvelope<'_>, EnvelopeError> {
    if bytes.len() < REPORT_PREFIX_BYTES {
        return Err(EnvelopeError::TooShort);
    }
    if bytes.len() > MAX_REPORT_ENVELOPE_BYTES {
        return Err(EnvelopeError::TooLong);
    }
    let type_id = get_u16(&bytes[..2]);
    let ty = TypeId::from_u16(type_id).ok_or(EnvelopeError::InvalidType)?;
    if ty.class() != EnvelopeClass::Report {
        return Err(EnvelopeError::InvalidClass);
    }
    let sealed_body = &bytes[REPORT_PREFIX_BYTES..];
    if sealed_body.len() < REPORT_SEALED_MIN_BYTES {
        return Err(EnvelopeError::InvalidReport);
    }
    Ok(ReportEnvelope {
        type_id,
        issuer_pk: bytes[2..34].try_into().unwrap(),
        report_id: bytes[34..50].try_into().unwrap(),
        created_at_ms: get_u64(&bytes[50..58]),
        report_flags: get_u16(&bytes[58..60]),
        reporter_pk: bytes[60..92].try_into().unwrap(),
        reporter_signature: bytes[92..156].try_into().unwrap(),
        sealed_body,
    })
}

/// `BLAKE3("toloo-event-id" || author_prefix[0..0x56] || payload)`.
pub fn compute_eid(header_bytes: &[u8], payload: &[u8]) -> [u8; 32] {
    debug_assert!(header_bytes.len() >= EVENT_AUTHOR_PREFIX_BYTES);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-event-id");
    hasher.update(&header_bytes[..EVENT_AUTHOR_PREFIX_BYTES]);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// `BLAKE3("toloo-event-d1" || eid)`.
pub fn depth1_digest(eid: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-event-d1");
    hasher.update(eid);
    *hasher.finalize().as_bytes()
}

/// `BLAKE3("toloo-event-d2" || eid || commit_ts_ms_le)`.
pub fn depth2_digest(eid: &[u8; 32], commit_ts_ms: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-event-d2");
    hasher.update(eid);
    hasher.update(&commit_ts_ms.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// `BLAKE3("toloo-event-d3" || eid || commit_ts_ms_le)`.
pub fn depth3_digest(eid: &[u8; 32], commit_ts_ms: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-event-d3");
    hasher.update(eid);
    hasher.update(&commit_ts_ms.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// `BLAKE3("toloo-statement-sig" || content_id)`.
pub fn statement_signature_digest(content_id: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-statement-sig");
    hasher.update(content_id);
    *hasher.finalize().as_bytes()
}

/// Report reporter signature digest.
pub fn report_signature_digest(
    type_id: u16,
    issuer_pk: &[u8; 32],
    report_id: &[u8; 16],
    created_at_ms: u64,
    report_flags: u16,
    reporter_pk: &[u8; 32],
    sealed_body: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-report-sig");
    hasher.update(&type_id.to_le_bytes());
    hasher.update(issuer_pk);
    hasher.update(report_id);
    hasher.update(&created_at_ms.to_le_bytes());
    hasher.update(&report_flags.to_le_bytes());
    hasher.update(reporter_pk);
    hasher.update(sealed_body);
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

/// Mine `pow_nonce` until the EVENT eid has at least `leading_zero_bits` zeros.
pub fn mine_pow(header: &mut EventHeader, payload: &[u8], leading_zero_bits: u32) -> u64 {
    let target = leading_zero_bits.min(256);
    let mut nonce = 0u64;
    loop {
        header.pow_nonce = nonce;
        let header_bytes = header.encode();
        let eid = compute_eid(&header_bytes, payload);
        if pow_leading_zero_bits(&eid) >= target {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// Fill the Depth 1 author public key and signature.
pub fn sign_depth1(header: &mut EventHeader, payload: &[u8], signing_key: &SigningKey) {
    header.sender_pk = signing_key.verifying_key().to_bytes();
    let header_bytes = header.encode();
    let eid = compute_eid(&header_bytes, payload);
    let digest = depth1_digest(&eid);
    header.sig_depth1 = signing_key.sign(&digest).to_bytes();
}

/// Sign the Depth 2 room-authority statement for `eid` and `commit_ts_ms`.
pub fn sign_depth2(header: &mut EventHeader, eid: &[u8; 32], room_authority: &SigningKey) {
    let digest = depth2_digest(eid, header.commit_ts_ms);
    header.sig_depth2 = room_authority.sign(&digest).to_bytes();
}

/// Sign the Depth 3 terminal acknowledgement for `eid` and `commit_ts_ms`.
pub fn sign_depth3(header: &mut EventHeader, eid: &[u8; 32], signer: &SigningKey) {
    let digest = depth3_digest(eid, header.commit_ts_ms);
    header.sig_depth3 = signer.sign(&digest).to_bytes();
}

/// Verify a batch of Depth 1 signatures strictly and sequentially so every
/// check uses `verify_strict` (no malleable/small-order acceptance).
pub fn verify_depth1_batch(envelopes: &[EventEnvelope<'_>]) -> Result<(), EnvelopeError> {
    for envelope in envelopes {
        envelope.verify_depth1()?;
    }
    Ok(())
}

/// Deterministic room/stream identifier for a non-EVENT signed statement
/// (including unified `Identity` records). Shared by server indexing and
/// client bootstrap verification.
pub fn statement_stream_id(signer_pk: [u8; 32], type_id: u16) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-statement-stream-v1:");
    hasher.update(&type_id.to_le_bytes());
    hasher.update(&signer_pk);
    *hasher.finalize().as_bytes()
}

/// Build a signed Depth 1 EVENT envelope draft.
pub fn build_depth1_envelope(
    header: &mut EventHeader,
    payload: &[u8],
    signing_key: &SigningKey,
    pow_bits: u32,
) -> Result<Vec<u8>, EnvelopeError> {
    if payload.len() > EVENT_MAX_PAYLOAD_BYTES {
        return Err(EnvelopeError::PayloadTooLarge);
    }
    header.commit_ts_ms = 0;
    header.sig_depth2 = [0; 64];
    header.sig_depth3 = [0; 64];
    header.sender_pk = signing_key.verifying_key().to_bytes();
    mine_pow(header, payload, pow_bits);
    sign_depth1(header, payload, signing_key);
    let header_bytes = header.encode();
    let mut out = Vec::with_capacity(EVENT_HEADER_BYTES + payload.len());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Build and sign a non-EVENT statement envelope.
pub fn build_statement_envelope(
    type_id: u16,
    revision: u64,
    timestamp_ms: u64,
    payload: &[u8],
    signing_key: &SigningKey,
) -> Result<Vec<u8>, EnvelopeError> {
    let ty = TypeId::from_u16(type_id).ok_or(EnvelopeError::InvalidType)?;
    let class = ty.class();
    if !matches!(
        class,
        EnvelopeClass::User | EnvelopeClass::Trust | EnvelopeClass::Room | EnvelopeClass::Directory
    ) {
        return Err(EnvelopeError::InvalidClass);
    }
    if payload.len() > STATEMENT_MAX_PAYLOAD_BYTES {
        return Err(EnvelopeError::PayloadTooLarge);
    }
    let signer_pk = signing_key.verifying_key().to_bytes();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-statement-id");
    hasher.update(&type_id.to_le_bytes());
    hasher.update(&signer_pk);
    hasher.update(&revision.to_le_bytes());
    hasher.update(&timestamp_ms.to_le_bytes());
    hasher.update(payload);
    let content_id: [u8; 32] = *hasher.finalize().as_bytes();
    let signature = signing_key
        .sign(&statement_signature_digest(&content_id))
        .to_bytes();
    let mut out = Vec::with_capacity(STATEMENT_PREFIX_BYTES + payload.len());
    out.extend_from_slice(&type_id.to_le_bytes());
    out.extend_from_slice(&signer_pk);
    out.extend_from_slice(&revision.to_le_bytes());
    out.extend_from_slice(&timestamp_ms.to_le_bytes());
    out.extend_from_slice(&signature);
    out.extend_from_slice(payload);
    debug_assert_eq!(out.len(), STATEMENT_PREFIX_BYTES + payload.len());
    Ok(out)
}

/// Seal a report plaintext body to an issuer X25519 public key. The 2-byte
/// REPORT shell (`type_id` u16 LE) is bound as AEAD AAD.
pub fn seal_report_body(
    type_id: u16,
    issuer_pk: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    let mut ephemeral_seed = [0u8; 32];
    getrandom(&mut ephemeral_seed).map_err(|_| EnvelopeError::InvalidReport)?;
    let ephemeral_pk = x25519_dalek::x25519(ephemeral_seed, x25519_dalek::X25519_BASEPOINT_BYTES);
    let shared = x25519_dalek::x25519(ephemeral_seed, *issuer_pk);
    let mut nonce = [0u8; 12];
    getrandom(&mut nonce).map_err(|_| EnvelopeError::InvalidReport)?;
    let mut key_hasher = blake3::Hasher::new_derive_key("toloo-report");
    key_hasher.update(&shared);
    key_hasher.update(&ephemeral_pk);
    key_hasher.update(issuer_pk);
    let key = key_hasher.finalize();
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_bytes()));
    let aad = type_id.to_le_bytes();
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| EnvelopeError::InvalidReport)?;
    let mut sealed = Vec::with_capacity(32 + 12 + ciphertext.len());
    sealed.extend_from_slice(&ephemeral_pk);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

/// Open a sealed report body with the issuer X25519 private key and public key,
/// authenticating the 2-byte REPORT shell as AEAD AAD.
pub fn open_report_body(
    type_id: u16,
    issuer_private: &[u8; 32],
    issuer_pk: &[u8; 32],
    sealed: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    if sealed.len() < REPORT_SEALED_MIN_BYTES {
        return Err(EnvelopeError::InvalidReport);
    }
    let ephemeral_pk: &[u8; 32] = sealed[..32]
        .try_into()
        .map_err(|_| EnvelopeError::InvalidReport)?;
    let nonce = &sealed[32..44];
    let ciphertext = &sealed[44..];
    let shared = x25519_dalek::x25519(*issuer_private, *ephemeral_pk);
    let mut key_hasher = blake3::Hasher::new_derive_key("toloo-report");
    key_hasher.update(&shared);
    key_hasher.update(ephemeral_pk);
    key_hasher.update(issuer_pk);
    let key = key_hasher.finalize();
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_bytes()));
    let aad = type_id.to_le_bytes();
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| EnvelopeError::InvalidReport)
}

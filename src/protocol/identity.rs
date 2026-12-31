//! Unified USER identity envelope (`0x0101`) on the 114-byte signed statement header.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::protocol::asset::{ASSET_FORMAT_GENERIC, AssetSource};
use crate::protocol::envelope::{
    ENVELOPE_SHELL_BYTES, STATEMENT_PREFIX_BYTES, statement_signature_digest,
};
use crate::protocol::primitives::{
    EntityProfile, PrimitiveError, VerificationBadge, badge_affiliate_digest, badge_issuer_digest,
};
use crate::protocol::types::{EnvelopeClass, TYPE_IDENTITY, TypeId};

/// Identity signed statement prefix size.
pub const IDENTITY_HEADER_BYTES: usize = STATEMENT_PREFIX_BYTES;
/// Maximum UTF-8 handle length.
pub const MAX_IDENTITY_HANDLE_BYTES: usize = 64;
/// Maximum UTF-8 display-name length (kept for compatibility).
pub const MAX_IDENTITY_DISPLAY_NAME_BYTES: usize = 255;
/// Minimum issuer-signed identity term (one year).
pub const IDENTITY_YEAR_MS: u64 = 365 * 24 * 60 * 60 * 1000;
pub const IDENTITY_MIN_TERM_MS: u64 = IDENTITY_YEAR_MS;
pub const IDENTITY_MAX_TERM_MS: u64 = 5 * IDENTITY_YEAR_MS;
/// Maximum metadata entries.
pub const MAX_IDENTITY_META_ENTRIES: usize = 255;

const DOMAIN_ID: &[u8] = b"toloo-identity-id-v1";

/// Identity verification badge kinds carried in `Identity.kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum IdentityKind {
    Standard = 0x00,
    Personal = 0x01,
    Organization = 0x02,
    Community = 0x03,
    Government = 0x04,
    Unofficial = 0x05,
}

impl IdentityKind {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Standard),
            0x01 => Some(Self::Personal),
            0x02 => Some(Self::Organization),
            0x03 => Some(Self::Community),
            0x04 => Some(Self::Government),
            0x05 => Some(Self::Unofficial),
            _ => None,
        }
    }
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
    pub const fn name(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Personal => "Personal",
            Self::Organization => "Organization",
            Self::Community => "Community",
            Self::Government => "Government",
            Self::Unofficial => "Unofficial",
        }
    }
    pub const fn grants_premium_access(self) -> bool {
        !matches!(self, Self::Standard)
    }
    pub const fn requires_documents(self) -> bool {
        matches!(
            self,
            Self::Organization | Self::Community | Self::Government
        )
    }
    pub const fn requires_kyc(self) -> bool {
        self.requires_documents()
    }
    pub const fn can_affiliate(self) -> bool {
        matches!(
            self,
            Self::Organization | Self::Community | Self::Government
        )
    }
}

/// Identity envelope / chain validation errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityError {
    InvalidLength,
    InvalidType,
    InvalidKind(u8),
    InvalidUtf8,
    InvalidField(&'static str),
    InvalidSignature,
    InvalidIssuer,
    InvalidParent,
    InvalidParentKind,
    InvalidTerm,
    Expired,
    AffiliateSlotOutOfRange,
    AffiliateExpiresAfterParent,
    AffiliateExpired,
    StaleSequence,
    Equivocation,
    SlotConflict,
    UnknownParent,
    InvalidPrimitive,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("invalid Identity envelope length"),
            Self::InvalidType => f.write_str("envelope is not Identity type 0x0101"),
            Self::InvalidKind(value) => write!(f, "invalid IdentityKind value 0x{value:02x}"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in Identity field"),
            Self::InvalidField(field) => write!(f, "invalid Identity field: {field}"),
            Self::InvalidSignature => f.write_str("Identity signature is invalid"),
            Self::InvalidIssuer => f.write_str("IdentityIssuer signature/key mismatch"),
            Self::InvalidParent => f.write_str("affiliation parent identity is invalid"),
            Self::InvalidParentKind => {
                f.write_str("affiliation parent must be verified Organization/Community/Government")
            }
            Self::InvalidTerm => {
                f.write_str("Identity term must be 1..=5 years from original issuance")
            }
            Self::Expired => f.write_str("Identity or affiliation has expired"),
            Self::AffiliateSlotOutOfRange => {
                f.write_str("affiliate slot is outside parent max_affiliates")
            }
            Self::AffiliateExpiresAfterParent => {
                f.write_str("affiliate expiry exceeds parent identity expiry")
            }
            Self::AffiliateExpired => f.write_str("affiliation has expired"),
            Self::StaleSequence => f.write_str("Identity sequence is older than stored state"),
            Self::Equivocation => f.write_str("conflicting Identity at the same sequence"),
            Self::SlotConflict => f.write_str("conflicting affiliation assigned to the same slot"),
            Self::UnknownParent => f.write_str("affiliation parent identity is not known yet"),
            Self::InvalidPrimitive => f.write_str("invalid Identity primitive"),
        }
    }
}
impl std::error::Error for IdentityError {}

impl From<PrimitiveError> for IdentityError {
    fn from(_: PrimitiveError) -> Self {
        Self::InvalidPrimitive
    }
}

/// Parsed unified Identity envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityRecord {
    pub subject_pk: [u8; 32],
    pub sequence: u64,
    pub issued_at_ms: u64,
    pub kind: IdentityKind,
    pub badge: VerificationBadge,
    pub handle: String,
    pub profile: EntityProfile,
    pub enc_pk: [u8; 32],
    pub meta_entries: Vec<(String, String)>,
    pub user_sig: [u8; 64],
}

impl IdentityRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new_draft(
        subject_pk: [u8; 32],
        sequence: u64,
        issued_at_ms: u64,
        kind: IdentityKind,
        handle: impl Into<String>,
        display_name: impl Into<String>,
        avatar_hash: [u8; 32],
    ) -> Self {
        let avatar = if avatar_hash == [0; 32] {
            None
        } else {
            let mut url = String::from("tl/avatar/");
            for byte in avatar_hash {
                url.push_str(&format!("{byte:02x}"));
            }
            AssetSource::new(avatar_hash, ASSET_FORMAT_GENERIC, Vec::new(), vec![url]).ok()
        };
        let mut profile = EntityProfile::new(display_name, "");
        profile.avatar = avatar;
        Self {
            subject_pk,
            sequence,
            issued_at_ms,
            kind,
            badge: VerificationBadge::default(),
            handle: handle.into(),
            profile,
            enc_pk: [0u8; 32],
            meta_entries: Vec::new(),
            user_sig: [0u8; 64],
        }
    }

    pub fn new_with_profile(
        subject_pk: [u8; 32],
        sequence: u64,
        issued_at_ms: u64,
        kind: IdentityKind,
        handle: impl Into<String>,
        profile: EntityProfile,
    ) -> Self {
        Self {
            subject_pk,
            sequence,
            issued_at_ms,
            kind,
            badge: VerificationBadge::default(),
            handle: handle.into(),
            profile,
            enc_pk: [0u8; 32],
            meta_entries: Vec::new(),
            user_sig: [0u8; 64],
        }
    }

    pub fn display_name(&self) -> &str {
        &self.profile.name
    }
    pub fn has_issuer(&self) -> bool {
        self.badge.has_issuer_sig
    }
    pub fn has_affiliation(&self) -> bool {
        self.badge.has_org_sig
    }
    pub fn depth(&self) -> u8 {
        self.badge.depth()
    }
    pub fn expires_at_ms(&self) -> u64 {
        self.badge.expires_at_ms
    }
    pub fn max_affiliates(&self) -> u16 {
        self.badge.max_affiliates
    }
    pub fn issuer_pk(&self) -> [u8; 32] {
        self.badge.issuer_pk
    }
    pub fn org_pk(&self) -> [u8; 32] {
        self.badge.org_pk
    }
    pub fn affiliate_slot(&self) -> u16 {
        self.badge.affiliate_slot
    }
    pub fn affiliate_expires_at_ms(&self) -> u64 {
        self.badge.affiliate_expires_at_ms
    }
    pub fn affiliate_issued_at_ms(&self) -> u64 {
        self.badge.affiliate_issued_at_ms
    }
    pub fn is_verified_at(&self, now_ms: u64) -> bool {
        self.badge.issuer_active_at(now_ms)
    }
    pub fn effective_kind_at(&self, now_ms: u64) -> IdentityKind {
        if self.is_verified_at(now_ms) {
            self.kind
        } else {
            IdentityKind::Standard
        }
    }
    pub fn affiliation_active_at(&self, now_ms: u64) -> bool {
        self.badge.org_active_at(now_ms)
    }

    fn encode_header_and_meta(&self) -> Result<Vec<u8>, IdentityError> {
        if self.handle.is_empty()
            || self.handle.len() > MAX_IDENTITY_HANDLE_BYTES
            || self
                .handle
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b' ')
        {
            return Err(IdentityError::InvalidField("handle"));
        }
        self.profile.validate()?;
        self.badge.validate()?;
        if self.meta_entries.len() > MAX_IDENTITY_META_ENTRIES {
            return Err(IdentityError::InvalidField("meta_count"));
        }
        let mut out = Vec::with_capacity(128);
        out.push(self.handle.len() as u8);
        out.extend_from_slice(self.handle.as_bytes());
        out.extend_from_slice(&self.profile.encode()?);
        out.extend_from_slice(&self.enc_pk);
        out.push(self.meta_entries.len() as u8);
        for (key, value) in &self.meta_entries {
            if key.is_empty() || key.len() > 255 {
                return Err(IdentityError::InvalidField("meta key"));
            }
            out.push(key.len() as u8);
            out.extend_from_slice(key.as_bytes());
            if value.len() > u16::MAX as usize {
                return Err(IdentityError::InvalidField("meta value"));
            }
            out.extend_from_slice(&(value.len() as u16).to_le_bytes());
            out.extend_from_slice(value.as_bytes());
        }
        Ok(out)
    }

    fn encode_payload_with_badge(
        &self,
        badge: &VerificationBadge,
    ) -> Result<Vec<u8>, IdentityError> {
        let rest = self.encode_header_and_meta()?;
        let mut out = Vec::with_capacity(1 + 230 + rest.len());
        out.push(self.kind.as_u8());
        out.extend_from_slice(&badge.encode()?);
        out.extend_from_slice(&rest);
        Ok(out)
    }

    fn encode_payload(&self) -> Result<Vec<u8>, IdentityError> {
        self.encode_payload_with_badge(&self.badge)
    }

    /// Envelope body with the badge block omitted (universal badge issuer scope).
    fn encode_body_without_badge(&self) -> Result<Vec<u8>, IdentityError> {
        let rest = self.encode_header_and_meta()?;
        let mut out = Vec::with_capacity(1 + rest.len());
        out.push(self.kind.as_u8());
        out.extend_from_slice(&rest);
        Ok(out)
    }

    fn decode_payload(payload: &[u8]) -> Result<(Self, usize), IdentityError> {
        if payload.is_empty() {
            return Err(IdentityError::InvalidLength);
        }
        let kind =
            IdentityKind::from_u8(payload[0]).ok_or(IdentityError::InvalidKind(payload[0]))?;
        let mut pos = 1usize;
        let (badge, used) = VerificationBadge::parse_prefix(&payload[pos..])?;
        pos += used;
        if pos >= payload.len() {
            return Err(IdentityError::InvalidLength);
        }
        let handle_len = payload[pos] as usize;
        pos += 1;
        if handle_len == 0
            || handle_len > MAX_IDENTITY_HANDLE_BYTES
            || pos + handle_len > payload.len()
        {
            return Err(IdentityError::InvalidField("handle"));
        }
        let handle = core::str::from_utf8(&payload[pos..pos + handle_len])
            .map_err(|_| IdentityError::InvalidUtf8)?
            .to_owned();
        pos += handle_len;
        let (profile, used) = EntityProfile::parse_prefix(&payload[pos..])?;
        pos += used;
        if pos + 32 + 1 > payload.len() {
            return Err(IdentityError::InvalidLength);
        }
        let enc_pk: [u8; 32] = payload[pos..pos + 32].try_into().unwrap();
        pos += 32;
        let meta_count = payload[pos] as usize;
        pos += 1;
        let mut meta_entries = Vec::with_capacity(meta_count);
        for _ in 0..meta_count {
            if pos >= payload.len() {
                return Err(IdentityError::InvalidLength);
            }
            let key_len = payload[pos] as usize;
            pos += 1;
            if key_len == 0 || pos + key_len + 2 > payload.len() {
                return Err(IdentityError::InvalidField("meta key"));
            }
            let key = core::str::from_utf8(&payload[pos..pos + key_len])
                .map_err(|_| IdentityError::InvalidUtf8)?
                .to_owned();
            pos += key_len;
            let value_len = u16::from_le_bytes([payload[pos], payload[pos + 1]]) as usize;
            pos += 2;
            if pos + value_len > payload.len() {
                return Err(IdentityError::InvalidLength);
            }
            let value = core::str::from_utf8(&payload[pos..pos + value_len])
                .map_err(|_| IdentityError::InvalidUtf8)?
                .to_owned();
            pos += value_len;
            meta_entries.push((key, value));
        }
        let record = Self {
            subject_pk: [0u8; 32],
            sequence: 0,
            issued_at_ms: 0,
            kind,
            badge,
            handle,
            profile,
            enc_pk,
            meta_entries,
            user_sig: [0u8; 64],
        };
        Ok((record, pos))
    }

    pub fn validate_static(&self) -> Result<(), IdentityError> {
        let _ = self.encode_payload()?;
        if self.subject_pk == [0u8; 32] || self.issued_at_ms == 0 {
            return Err(IdentityError::InvalidField("subject/timestamp"));
        }
        if self.user_sig == [0; 64] {
            return Err(IdentityError::InvalidSignature);
        }
        if self.badge.has_issuer_sig {
            if self.kind == IdentityKind::Standard {
                return Err(IdentityError::InvalidField("verified Standard identity"));
            }
            if self.badge.expires_at_ms <= self.badge.issued_at_ms {
                return Err(IdentityError::InvalidTerm);
            }
            let term = self.badge.expires_at_ms - self.badge.issued_at_ms;
            if !(IDENTITY_MIN_TERM_MS..=IDENTITY_MAX_TERM_MS).contains(&term) {
                return Err(IdentityError::InvalidTerm);
            }
            if !self.kind.can_affiliate() && self.badge.max_affiliates != 0 {
                return Err(IdentityError::InvalidField("max_affiliates"));
            }
        } else if self.badge.expires_at_ms != 0 || self.badge.max_affiliates != 0 {
            return Err(IdentityError::InvalidField("issuer fields on draft"));
        }
        Ok(())
    }

    /// Structural validation only; expired badges remain valid as Standard
    /// (graceful badge expiry) and are projected by `effective_kind_at`.
    pub fn validate_at(&self, _now_ms: u64) -> Result<(), IdentityError> {
        self.validate_static()
    }

    fn content_id_with_payload(&self, payload: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"toloo-statement-id");
        hasher.update(&TYPE_IDENTITY.to_le_bytes());
        hasher.update(&self.subject_pk);
        hasher.update(&self.sequence.to_le_bytes());
        hasher.update(&self.issued_at_ms.to_le_bytes());
        hasher.update(payload);
        *hasher.finalize().as_bytes()
    }

    fn payload_for_user_signature(&self) -> Result<Vec<u8>, IdentityError> {
        self.encode_payload_with_badge(&VerificationBadge::default())
    }

    /// Digest signed by the subject (Depth 1 statement signature).
    pub fn user_sig_digest(&self) -> [u8; 32] {
        let payload = self.payload_for_user_signature().unwrap_or_default();
        let content = self.content_id_with_payload(&payload);
        statement_signature_digest(&content)
    }

    pub fn content_id(&self) -> [u8; 32] {
        match self.encode_payload() {
            Ok(payload) => self.content_id_with_payload(&payload),
            Err(_) => [0u8; 32],
        }
    }

    pub fn issuer_sig_digest(&self) -> [u8; 32] {
        let body = self.encode_body_without_badge().unwrap_or_default();
        badge_issuer_digest(
            TYPE_IDENTITY,
            &self.subject_pk,
            self.sequence,
            &body,
            &self.badge,
        )
    }

    pub fn identity_id(&self) -> [u8; 32] {
        let mut clone = self.clone();
        clone.badge.org_sig = [0u8; 64];
        let payload = clone.encode_payload().unwrap_or_default();
        let content = self.content_id_with_payload(&payload);
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_ID);
        hasher.update(&content);
        hasher.update(&self.user_sig);
        hasher.update(&self.badge.issuer_pk);
        hasher.update(&self.badge.issuer_sig);
        hasher.update(&self.badge.expires_at_ms.to_le_bytes());
        hasher.update(&self.badge.max_affiliates.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    pub fn affiliate_sig_digest(&self, parent_pk: &[u8; 32]) -> [u8; 32] {
        badge_affiliate_digest(
            TYPE_IDENTITY,
            &self.subject_pk,
            parent_pk,
            self.badge.affiliate_slot,
            self.badge.affiliate_issued_at_ms,
            self.badge.affiliate_expires_at_ms,
        )
    }

    pub fn sign_user(&mut self, subject_key: &SigningKey) -> Result<(), IdentityError> {
        if subject_key.verifying_key().to_bytes() != self.subject_pk {
            return Err(IdentityError::InvalidSignature);
        }
        self.issued_at_ms = self.issued_at_ms.max(1);
        let _ = self.encode_payload()?;
        let digest = self.user_sig_digest();
        self.user_sig = subject_key.sign(&digest).to_bytes();
        Ok(())
    }

    pub fn cosign_issuer(
        &mut self,
        issuer_key: &SigningKey,
        expires_at_ms: u64,
        max_affiliates: u16,
    ) -> Result<(), IdentityError> {
        if self.has_issuer() || self.has_affiliation() {
            return Err(IdentityError::InvalidField("already cosigned"));
        }
        self.verify_user_signature()?;
        if self.kind == IdentityKind::Standard {
            return Err(IdentityError::InvalidField("verified Standard identity"));
        }
        if expires_at_ms <= self.issued_at_ms {
            return Err(IdentityError::InvalidTerm);
        }
        let term = expires_at_ms - self.issued_at_ms;
        if !(IDENTITY_MIN_TERM_MS..=IDENTITY_MAX_TERM_MS).contains(&term) {
            return Err(IdentityError::InvalidTerm);
        }
        if !self.kind.can_affiliate() && max_affiliates != 0 {
            return Err(IdentityError::InvalidField("max_affiliates"));
        }
        let body = self.encode_body_without_badge()?;
        self.badge.sign_issuer(
            TYPE_IDENTITY,
            &self.subject_pk,
            self.sequence,
            &body,
            issuer_key,
            self.issued_at_ms,
            expires_at_ms,
            max_affiliates,
        )?;
        self.validate_static()
    }

    pub fn cosign_affiliation(
        &mut self,
        parent_key: &SigningKey,
        affiliate_slot: u16,
        affiliate_expires_at_ms: u64,
    ) -> Result<(), IdentityError> {
        self.cosign_affiliation_at(
            parent_key,
            affiliate_slot,
            self.issued_at_ms,
            affiliate_expires_at_ms,
        )
    }

    pub fn cosign_affiliation_at(
        &mut self,
        parent_key: &SigningKey,
        affiliate_slot: u16,
        affiliate_issued_at_ms: u64,
        affiliate_expires_at_ms: u64,
    ) -> Result<(), IdentityError> {
        if self.has_affiliation() || self.badge.affiliate_expires_at_ms != 0 {
            return Err(IdentityError::InvalidField("already affiliated"));
        }
        self.verify_user_signature()?;
        if self.has_issuer() {
            self.verify_issuer_signature(&self.badge.issuer_pk)?;
        }
        if affiliate_issued_at_ms == 0 || affiliate_expires_at_ms <= affiliate_issued_at_ms {
            return Err(IdentityError::InvalidField("affiliate term"));
        }
        self.badge.sign_affiliation(
            TYPE_IDENTITY,
            &self.subject_pk,
            parent_key,
            affiliate_slot,
            affiliate_issued_at_ms,
            affiliate_expires_at_ms,
        )?;
        self.validate_static()
    }

    pub fn verify_user_signature(&self) -> Result<(), IdentityError> {
        let key = VerifyingKey::from_bytes(&self.subject_pk)
            .map_err(|_| IdentityError::InvalidSignature)?;
        let signature = Signature::from_bytes(&self.user_sig);
        key.verify_strict(&self.user_sig_digest(), &signature)
            .map_err(|_| IdentityError::InvalidSignature)
    }

    pub fn verify_issuer_signature(&self, expected_issuer: &[u8; 32]) -> Result<(), IdentityError> {
        if !self.has_issuer() || self.badge.issuer_pk != *expected_issuer {
            return Err(IdentityError::InvalidIssuer);
        }
        let body = self
            .encode_body_without_badge()
            .map_err(|_| IdentityError::InvalidIssuer)?;
        self.badge
            .verify_issuer(
                TYPE_IDENTITY,
                &self.subject_pk,
                self.sequence,
                &body,
                Some(expected_issuer),
            )
            .map_err(|_| IdentityError::InvalidIssuer)
    }

    pub fn verify_org_signature(&self, parent_pk: &[u8; 32]) -> Result<(), IdentityError> {
        if !self.has_affiliation() || self.badge.org_pk != *parent_pk {
            return Err(IdentityError::InvalidSignature);
        }
        self.badge
            .verify_affiliation(TYPE_IDENTITY, &self.subject_pk, Some(parent_pk))
            .map_err(|_| IdentityError::InvalidSignature)
    }

    pub fn encode(&self) -> Result<Vec<u8>, IdentityError> {
        self.validate_static()?;
        let payload = self.encode_payload()?;
        let mut out = Vec::with_capacity(STATEMENT_PREFIX_BYTES + payload.len());
        out.extend_from_slice(&TYPE_IDENTITY.to_le_bytes());
        out.extend_from_slice(&self.subject_pk);
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out.extend_from_slice(&self.issued_at_ms.to_le_bytes());
        out.extend_from_slice(&self.user_sig);
        out.extend_from_slice(&payload);
        Ok(out)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() < STATEMENT_PREFIX_BYTES + 1 {
            return Err(IdentityError::InvalidLength);
        }
        let type_id = u16::from_le_bytes([bytes[0], bytes[1]]);
        if type_id != TYPE_IDENTITY {
            return Err(IdentityError::InvalidType);
        }
        let subject_pk: [u8; 32] = bytes[2..34].try_into().unwrap();
        let sequence = u64::from_le_bytes(bytes[34..42].try_into().unwrap());
        let issued_at_ms = u64::from_le_bytes(bytes[42..50].try_into().unwrap());
        let user_sig: [u8; 64] = bytes[50..114].try_into().unwrap();
        let payload = &bytes[STATEMENT_PREFIX_BYTES..];
        let (mut record, used) = Self::decode_payload(payload)?;
        if used != payload.len() {
            return Err(IdentityError::InvalidLength);
        }
        record.subject_pk = subject_pk;
        record.sequence = sequence;
        record.issued_at_ms = issued_at_ms;
        record.user_sig = user_sig;
        record.validate_static()?;
        Ok(record)
    }
}

/// Verified affiliation slot holder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AffiliationRecord {
    pub parent_pk: [u8; 32],
    pub slot: u16,
    pub member_pk: [u8; 32],
    pub expires_at_ms: u64,
    pub issued_at_ms: u64,
    pub identity_id: [u8; 32],
}

/// Result of ingesting an Identity envelope into an offline directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityVerdict {
    pub subject_pk: [u8; 32],
    pub kind: IdentityKind,
    pub verified: bool,
    pub expires_at_ms: u64,
    pub max_affiliates: u16,
    pub affiliation: Option<AffiliationRecord>,
}

/// Offline identity/affiliation directory implementing Depth 1/2/3 checks.
#[derive(Clone, Debug, Default)]
pub struct IdentityDirectory {
    identities: BTreeMap<[u8; 32], IdentityRecord>,
    slots: BTreeMap<([u8; 32], u16), AffiliationRecord>,
    member_slot: BTreeMap<[u8; 32], ([u8; 32], u16)>,
    revoked: BTreeSet<[u8; 32]>,
}

impl IdentityDirectory {
    pub fn ingest(
        &mut self,
        record: IdentityRecord,
        identity_issuer: &[u8; 32],
        now_ms: u64,
    ) -> Result<IdentityVerdict, IdentityError> {
        record.validate_at(now_ms)?;
        record.verify_user_signature()?;
        if record.has_issuer() {
            record.verify_issuer_signature(identity_issuer)?;
        }
        let verified = record.is_verified_at(now_ms) && !self.revoked.contains(&record.subject_pk);
        if let Some(existing) = self.identities.get(&record.subject_pk) {
            if record.sequence < existing.sequence {
                return Err(IdentityError::StaleSequence);
            }
            if record.sequence == existing.sequence && *existing != record {
                return Err(IdentityError::Equivocation);
            }
        }
        let mut affiliation_record = None;
        if record.has_affiliation() {
            let parent = self
                .identities
                .get(&record.badge.org_pk)
                .ok_or(IdentityError::UnknownParent)?;
            if !parent.has_issuer()
                || parent.verify_issuer_signature(identity_issuer).is_err()
                || !parent.kind.can_affiliate()
                || !parent.is_verified_at(now_ms)
                || self.revoked.contains(&parent.subject_pk)
            {
                return Err(IdentityError::InvalidParentKind);
            }
            if record.badge.affiliate_slot >= parent.badge.max_affiliates {
                return Err(IdentityError::AffiliateSlotOutOfRange);
            }
            if record.badge.affiliate_expires_at_ms > parent.badge.expires_at_ms {
                return Err(IdentityError::AffiliateExpiresAfterParent);
            }
            record.verify_org_signature(&parent.subject_pk)?;
            let slot_key = (record.badge.org_pk, record.badge.affiliate_slot);
            if let Some(existing) = self.slots.get(&slot_key)
                && existing.member_pk != record.subject_pk
            {
                if record.badge.affiliate_issued_at_ms <= existing.issued_at_ms {
                    return Err(IdentityError::SlotConflict);
                }
                let old_member = existing.member_pk;
                if self
                    .member_slot
                    .get(&old_member)
                    .is_some_and(|entry| *entry == slot_key)
                {
                    self.member_slot.remove(&old_member);
                }
            }
            if let Some((old_parent, old_slot)) = self.member_slot.get(&record.subject_pk).copied()
                && (old_parent != record.badge.org_pk || old_slot != record.badge.affiliate_slot)
            {
                self.slots.remove(&(old_parent, old_slot));
            }
            let info = AffiliationRecord {
                parent_pk: record.badge.org_pk,
                slot: record.badge.affiliate_slot,
                member_pk: record.subject_pk,
                expires_at_ms: record.badge.affiliate_expires_at_ms,
                issued_at_ms: record.badge.affiliate_issued_at_ms,
                identity_id: record.identity_id(),
            };
            self.slots.insert(slot_key, info.clone());
            self.member_slot.insert(
                record.subject_pk,
                (record.badge.org_pk, record.badge.affiliate_slot),
            );
            affiliation_record = Some(info);
        } else if let Some((old_parent, old_slot)) = self.member_slot.remove(&record.subject_pk) {
            self.slots.remove(&(old_parent, old_slot));
        }
        let verdict = IdentityVerdict {
            subject_pk: record.subject_pk,
            kind: if verified {
                record.kind
            } else {
                IdentityKind::Standard
            },
            verified,
            expires_at_ms: record.badge.expires_at_ms,
            max_affiliates: record.badge.max_affiliates,
            affiliation: affiliation_record,
        };
        self.identities.insert(record.subject_pk, record);
        Ok(verdict)
    }

    pub fn identity(&self, subject_pk: &[u8; 32]) -> Option<&IdentityRecord> {
        self.identities.get(subject_pk)
    }
    pub fn slot_holder(&self, parent_pk: &[u8; 32], slot: u16) -> Option<&AffiliationRecord> {
        self.slots.get(&(*parent_pk, slot))
    }
    pub fn affiliation_for_member(&self, member_pk: &[u8; 32]) -> Option<&AffiliationRecord> {
        let (parent, slot) = self.member_slot.get(member_pk)?;
        self.slots.get(&(*parent, *slot))
    }
    /// Immediately revoke a verified badge before its expiry.
    pub fn revoke_verification(&mut self, subject_pk: &[u8; 32]) -> bool {
        self.revoked.insert(*subject_pk)
    }

    pub fn is_verification_revoked(&self, subject_pk: &[u8; 32]) -> bool {
        self.revoked.contains(subject_pk)
    }

    /// Effective kind projected through graceful expiry and revocation.
    pub fn effective_kind_at(&self, subject_pk: &[u8; 32], now_ms: u64) -> IdentityKind {
        if self.revoked.contains(subject_pk) {
            return IdentityKind::Standard;
        }
        self.identities
            .get(subject_pk)
            .map(|record| record.effective_kind_at(now_ms))
            .unwrap_or(IdentityKind::Standard)
    }

    pub fn verify_affiliation(
        &self,
        parent_pk: &[u8; 32],
        slot: u16,
        member_pk: &[u8; 32],
        now_ms: u64,
    ) -> bool {
        self.identities.contains_key(member_pk)
            && !self.revoked.contains(member_pk)
            && self.slots.get(&(*parent_pk, slot)).is_some_and(|record| {
                record.member_pk == *member_pk && record.expires_at_ms > now_ms
            })
    }
}

pub const IDENTITY_ENVELOPE_CLASS: EnvelopeClass = EnvelopeClass::User;
pub const fn identity_type_id() -> u16 {
    TYPE_IDENTITY
}
pub const fn identity_type() -> Option<TypeId> {
    TypeId::from_u16(TYPE_IDENTITY)
}

const _: () = assert!(IDENTITY_HEADER_BYTES == 114);
const _: () = assert!(ENVELOPE_SHELL_BYTES == 2);

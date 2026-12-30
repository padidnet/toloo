//! Signed and cosigned Identity envelopes (USER type `0x0103`).
//!
//! Depth 1 (`user_sig`) is always signed by the subject's Ed25519 key.
//! Depth 2 (`issuer_sig`) is cosigned by a hard-coded `IdentityIssuer` and
//! grants verified status/premium access until `expires_at_ms`.
//! Depth 3 (`org_sig`) is an affiliation overlay signed by an approved
//! Organization/Community/Government parent identity, bound to a numbered
//! seat slot below the parent's signed `max_affiliates` quota.

use core::fmt;
use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::protocol::envelope::ENVELOPE_SHELL_BYTES;
use crate::protocol::types::{EnvelopeClass, TYPE_IDENTITY, TypeId};

/// Identity envelope fixed header size before variable profile bytes.
pub const IDENTITY_HEADER_BYTES: usize = 0x147;
/// Maximum UTF-8 handle length.
pub const MAX_IDENTITY_HANDLE_BYTES: usize = 64;
/// Maximum UTF-8 display-name length.
pub const MAX_IDENTITY_DISPLAY_NAME_BYTES: usize = 256;
/// Minimum issuer-signed identity term (one year).
pub const IDENTITY_YEAR_MS: u64 = 365 * 24 * 60 * 60 * 1000;
/// Minimum issuer-signed term.
pub const IDENTITY_MIN_TERM_MS: u64 = IDENTITY_YEAR_MS;
/// Maximum total issuer-signed term from original issuance (five years).
pub const IDENTITY_MAX_TERM_MS: u64 = 5 * IDENTITY_YEAR_MS;

const DOMAIN_USER: &[u8] = b"toloo-identity-user-v1";
const DOMAIN_ISSUER: &[u8] = b"toloo-identity-issuer-v1";
const DOMAIN_ID: &[u8] = b"toloo-identity-id-v1";
const DOMAIN_AFFILIATE: &[u8] = b"toloo-identity-affiliate-v1";

/// Identity verification badge kinds carried in `Identity.kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum IdentityKind {
    /// Default unverified self-signed user.
    Standard = 0x00,
    /// Verified/paid individual account.
    Personal = 0x01,
    /// Vetted commercial company, brand, or media outlet.
    Organization = 0x02,
    /// Vetted open-source project, non-profit, NGO, or public group.
    Community = 0x03,
    /// Vetted public institution, ministry, municipality, or agency.
    Government = 0x04,
    /// Self-declared fan, parody, satire, or commentary account.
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

    /// Verified / paid identity kinds that unlock premium relay access.
    pub const fn grants_premium_access(self) -> bool {
        !matches!(self, Self::Standard)
    }

    /// Documents are required for Organization, Community, and Government.
    pub const fn requires_documents(self) -> bool {
        matches!(
            self,
            Self::Organization | Self::Community | Self::Government
        )
    }

    /// KYC is required for Organization, Community, and Government.
    pub const fn requires_kyc(self) -> bool {
        self.requires_documents()
    }

    /// Only these kinds may act as Depth-3 affiliation parents.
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
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("invalid Identity envelope length"),
            Self::InvalidType => f.write_str("envelope is not Identity type 0x0103"),
            Self::InvalidKind(value) => write!(f, "invalid IdentityKind value 0x{value:02x}"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in Identity field"),
            Self::InvalidField(field) => write!(f, "invalid Identity field: {field}"),
            Self::InvalidSignature => f.write_str("Identity signature is invalid"),
            Self::InvalidIssuer => f.write_str("IdentityIssuer signature/key mismatch"),
            Self::InvalidParent => f.write_str("affiliation parent identity is invalid"),
            Self::InvalidParentKind => f.write_str(
                "affiliation parent must be a verified Organization/Community/Government",
            ),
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
        }
    }
}

impl std::error::Error for IdentityError {}

/// Parsed Identity envelope with owned variable fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityRecord {
    pub subject_pk: [u8; 32],
    pub sequence: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub kind: IdentityKind,
    pub max_affiliates: u16,
    pub affiliate_slot: u16,
    pub affiliate_expires_at_ms: u64,
    pub user_sig: [u8; 64],
    pub issuer_pk: [u8; 32],
    pub issuer_sig: [u8; 64],
    pub org_pk: [u8; 32],
    pub org_sig: [u8; 64],
    pub handle: String,
    pub display_name: String,
    pub avatar_hash: [u8; 32],
}

impl IdentityRecord {
    /// Build an unsigned user draft.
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
        Self {
            subject_pk,
            sequence,
            issued_at_ms,
            expires_at_ms: 0,
            kind,
            max_affiliates: 0,
            affiliate_slot: 0,
            affiliate_expires_at_ms: 0,
            user_sig: [0; 64],
            issuer_pk: [0; 32],
            issuer_sig: [0; 64],
            org_pk: [0; 32],
            org_sig: [0; 64],
            handle: handle.into(),
            display_name: display_name.into(),
            avatar_hash,
        }
    }

    pub fn has_issuer(&self) -> bool {
        self.issuer_sig != [0; 64]
    }

    pub fn has_affiliation(&self) -> bool {
        self.org_sig != [0; 64]
    }

    pub fn depth(&self) -> u8 {
        if self.has_affiliation() {
            3
        } else if self.has_issuer() {
            2
        } else {
            1
        }
    }

    /// Validate field shapes and signature-presence consistency.
    pub fn validate_static(&self) -> Result<(), IdentityError> {
        if self.handle.is_empty()
            || self.handle.len() > MAX_IDENTITY_HANDLE_BYTES
            || self
                .handle
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b' ')
        {
            return Err(IdentityError::InvalidField("handle"));
        }
        if self.display_name.len() > MAX_IDENTITY_DISPLAY_NAME_BYTES
            || self.display_name.chars().any(char::is_control)
        {
            return Err(IdentityError::InvalidField("display_name"));
        }
        if self.issued_at_ms == 0 {
            return Err(IdentityError::InvalidField("issued_at_ms"));
        }
        if self.user_sig == [0; 64] {
            return Err(IdentityError::InvalidSignature);
        }
        let issuer_pk_present = self.issuer_pk != [0; 32];
        if issuer_pk_present != self.has_issuer() {
            return Err(IdentityError::InvalidField("issuer presence"));
        }
        if self.has_issuer() {
            if self.kind == IdentityKind::Standard {
                return Err(IdentityError::InvalidField("verified Standard identity"));
            }
            if self.expires_at_ms <= self.issued_at_ms {
                return Err(IdentityError::InvalidTerm);
            }
            let term = self.expires_at_ms - self.issued_at_ms;
            if !(IDENTITY_MIN_TERM_MS..=IDENTITY_MAX_TERM_MS).contains(&term) {
                return Err(IdentityError::InvalidTerm);
            }
            if !self.kind.can_affiliate() && self.max_affiliates != 0 {
                return Err(IdentityError::InvalidField("max_affiliates"));
            }
        } else {
            if self.expires_at_ms != 0 || self.max_affiliates != 0 {
                return Err(IdentityError::InvalidField("issuer fields on draft"));
            }
        }
        let org_pk_present = self.org_pk != [0; 32];
        if org_pk_present != self.has_affiliation() {
            return Err(IdentityError::InvalidField("org presence"));
        }
        if self.has_affiliation() && self.affiliate_expires_at_ms == 0 {
            return Err(IdentityError::InvalidField("affiliate_expires_at_ms"));
        }
        if !self.has_affiliation()
            && (self.affiliate_slot != 0 || self.affiliate_expires_at_ms != 0)
        {
            return Err(IdentityError::InvalidField(
                "affiliate fields on unaffiliated identity",
            ));
        }
        Ok(())
    }

    /// Validate structural rules and expiration relative to `now_ms`.
    pub fn validate_at(&self, now_ms: u64) -> Result<(), IdentityError> {
        self.validate_static()?;
        if self.has_issuer() && self.expires_at_ms <= now_ms {
            return Err(IdentityError::Expired);
        }
        Ok(())
    }

    fn hash_user_fields(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&TYPE_IDENTITY.to_le_bytes());
        hasher.update(&self.subject_pk);
        hasher.update(&self.sequence.to_le_bytes());
        hasher.update(&self.issued_at_ms.to_le_bytes());
        hasher.update(&[self.kind.as_u8()]);
        hasher.update(&(self.handle.len() as u8).to_le_bytes());
        hasher.update(self.handle.as_bytes());
        hasher.update(&(self.display_name.len() as u16).to_le_bytes());
        hasher.update(self.display_name.as_bytes());
        hasher.update(&self.avatar_hash);
    }

    /// Digest signed by the subject (Depth 1).
    pub fn user_sig_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_USER);
        self.hash_user_fields(&mut hasher);
        *hasher.finalize().as_bytes()
    }

    /// Digest signed by the IdentityIssuer (Depth 2).
    pub fn issuer_sig_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_ISSUER);
        self.hash_user_fields(&mut hasher);
        hasher.update(&self.user_sig);
        hasher.update(&self.issuer_pk);
        hasher.update(&self.expires_at_ms.to_le_bytes());
        hasher.update(&self.max_affiliates.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Stable identity ID covering the self-signed leaf and issuer cosignature.
    pub fn identity_id(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_ID);
        self.hash_user_fields(&mut hasher);
        hasher.update(&self.user_sig);
        hasher.update(&self.issuer_pk);
        hasher.update(&self.issuer_sig);
        hasher.update(&self.expires_at_ms.to_le_bytes());
        hasher.update(&self.max_affiliates.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Digest signed by the affiliation parent (Depth 3).
    pub fn affiliate_sig_digest(&self, parent_pk: &[u8; 32]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_AFFILIATE);
        hasher.update(&self.identity_id());
        hasher.update(parent_pk);
        hasher.update(&self.affiliate_slot.to_le_bytes());
        hasher.update(&self.affiliate_expires_at_ms.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Sign the user draft with the subject's Ed25519 key.
    pub fn sign_user(&mut self, subject_key: &SigningKey) -> Result<(), IdentityError> {
        if subject_key.verifying_key().to_bytes() != self.subject_pk {
            return Err(IdentityError::InvalidSignature);
        }
        self.validate_fields_before_signing()?;
        let digest = self.user_sig_digest();
        self.user_sig = subject_key.sign(&digest).to_bytes();
        Ok(())
    }

    fn validate_fields_before_signing(&self) -> Result<(), IdentityError> {
        if self.handle.is_empty()
            || self.handle.len() > MAX_IDENTITY_HANDLE_BYTES
            || self
                .handle
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b' ')
        {
            return Err(IdentityError::InvalidField("handle"));
        }
        if self.display_name.len() > MAX_IDENTITY_DISPLAY_NAME_BYTES
            || self.display_name.chars().any(char::is_control)
        {
            return Err(IdentityError::InvalidField("display_name"));
        }
        if self.issued_at_ms == 0 {
            return Err(IdentityError::InvalidField("issued_at_ms"));
        }
        Ok(())
    }

    /// Cosign a user-signed draft as the hard-coded IdentityIssuer.
    pub fn cosign_issuer(
        &mut self,
        issuer_key: &SigningKey,
        expires_at_ms: u64,
        max_affiliates: u16,
    ) -> Result<(), IdentityError> {
        if self.has_issuer() || self.has_affiliation() {
            return Err(IdentityError::InvalidField("already cosigned"));
        }
        self.validate_static()?;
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
        self.expires_at_ms = expires_at_ms;
        self.max_affiliates = max_affiliates;
        self.issuer_pk = issuer_key.verifying_key().to_bytes();
        let digest = self.issuer_sig_digest();
        self.issuer_sig = issuer_key.sign(&digest).to_bytes();
        self.validate_static()
    }

    /// Cosign a member affiliation for a parent Organization/Community/Government.
    pub fn cosign_affiliation(
        &mut self,
        parent_key: &SigningKey,
        affiliate_slot: u16,
        affiliate_expires_at_ms: u64,
    ) -> Result<(), IdentityError> {
        if self.has_affiliation() || self.affiliate_expires_at_ms != 0 {
            return Err(IdentityError::InvalidField("already affiliated"));
        }
        self.validate_static()?;
        self.verify_user_signature()?;
        if self.has_issuer() {
            self.verify_issuer_signature(&self.issuer_pk)?;
        }
        if affiliate_expires_at_ms == 0 {
            return Err(IdentityError::InvalidField("affiliate_expires_at_ms"));
        }
        self.org_pk = parent_key.verifying_key().to_bytes();
        self.affiliate_slot = affiliate_slot;
        self.affiliate_expires_at_ms = affiliate_expires_at_ms;
        let digest = self.affiliate_sig_digest(&self.org_pk);
        self.org_sig = parent_key.sign(&digest).to_bytes();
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
        if !self.has_issuer() || self.issuer_pk != *expected_issuer {
            return Err(IdentityError::InvalidIssuer);
        }
        let key =
            VerifyingKey::from_bytes(expected_issuer).map_err(|_| IdentityError::InvalidIssuer)?;
        let signature = Signature::from_bytes(&self.issuer_sig);
        key.verify_strict(&self.issuer_sig_digest(), &signature)
            .map_err(|_| IdentityError::InvalidIssuer)
    }

    pub fn verify_org_signature(&self, parent_pk: &[u8; 32]) -> Result<(), IdentityError> {
        if !self.has_affiliation() || self.org_pk != *parent_pk {
            return Err(IdentityError::InvalidSignature);
        }
        let key =
            VerifyingKey::from_bytes(parent_pk).map_err(|_| IdentityError::InvalidSignature)?;
        let signature = Signature::from_bytes(&self.org_sig);
        key.verify_strict(&self.affiliate_sig_digest(parent_pk), &signature)
            .map_err(|_| IdentityError::InvalidSignature)
    }

    /// Encode to the exact envelope wire layout.
    pub fn encode(&self) -> Result<Vec<u8>, IdentityError> {
        self.validate_static()?;
        let handle = self.handle.as_bytes();
        let display = self.display_name.as_bytes();
        let mut out =
            Vec::with_capacity(IDENTITY_HEADER_BYTES + 1 + handle.len() + 2 + display.len() + 32);
        out.extend_from_slice(&TYPE_IDENTITY.to_le_bytes());
        out.extend_from_slice(&self.subject_pk);
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out.extend_from_slice(&self.issued_at_ms.to_le_bytes());
        out.extend_from_slice(&self.expires_at_ms.to_le_bytes());
        out.push(self.kind.as_u8());
        out.extend_from_slice(&self.max_affiliates.to_le_bytes());
        out.extend_from_slice(&self.affiliate_slot.to_le_bytes());
        out.extend_from_slice(&self.affiliate_expires_at_ms.to_le_bytes());
        out.extend_from_slice(&self.user_sig);
        out.extend_from_slice(&self.issuer_pk);
        out.extend_from_slice(&self.issuer_sig);
        out.extend_from_slice(&self.org_pk);
        out.extend_from_slice(&self.org_sig);
        out.extend_from_slice(&[handle.len() as u8]);
        out.extend_from_slice(handle);
        out.extend_from_slice(&(display.len() as u16).to_le_bytes());
        out.extend_from_slice(display);
        out.extend_from_slice(&self.avatar_hash);
        debug_assert_eq!(
            out.len(),
            IDENTITY_HEADER_BYTES + 1 + handle.len() + 2 + display.len() + 32
        );
        Ok(out)
    }

    /// Parse and statically validate an Identity envelope slice.
    pub fn parse(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() < IDENTITY_HEADER_BYTES + 1 + 2 + 32 {
            return Err(IdentityError::InvalidLength);
        }
        let type_id = u16::from_le_bytes([bytes[0], bytes[1]]);
        if type_id != TYPE_IDENTITY {
            return Err(IdentityError::InvalidType);
        }
        let mut cursor = 2usize;
        let mut take = |len: usize| -> Result<&[u8], IdentityError> {
            let end = cursor
                .checked_add(len)
                .ok_or(IdentityError::InvalidLength)?;
            let slice = bytes.get(cursor..end).ok_or(IdentityError::InvalidLength)?;
            cursor = end;
            Ok(slice)
        };
        let subject_pk: [u8; 32] = take(32)?.try_into().unwrap();
        let sequence = u64::from_le_bytes(take(8)?.try_into().unwrap());
        let issued_at_ms = u64::from_le_bytes(take(8)?.try_into().unwrap());
        let expires_at_ms = u64::from_le_bytes(take(8)?.try_into().unwrap());
        let kind_raw = take(1)?[0];
        let kind = IdentityKind::from_u8(kind_raw).ok_or(IdentityError::InvalidKind(kind_raw))?;
        let max_affiliates = u16::from_le_bytes(take(2)?.try_into().unwrap());
        let affiliate_slot = u16::from_le_bytes(take(2)?.try_into().unwrap());
        let affiliate_expires_at_ms = u64::from_le_bytes(take(8)?.try_into().unwrap());
        let user_sig: [u8; 64] = take(64)?.try_into().unwrap();
        let issuer_pk: [u8; 32] = take(32)?.try_into().unwrap();
        let issuer_sig: [u8; 64] = take(64)?.try_into().unwrap();
        let org_pk: [u8; 32] = take(32)?.try_into().unwrap();
        let org_sig: [u8; 64] = take(64)?.try_into().unwrap();
        let handle_len = take(1)?[0] as usize;
        if handle_len == 0 || handle_len > MAX_IDENTITY_HANDLE_BYTES {
            return Err(IdentityError::InvalidField("handle"));
        }
        let handle_bytes = take(handle_len)?;
        let handle = core::str::from_utf8(handle_bytes)
            .map_err(|_| IdentityError::InvalidUtf8)?
            .to_owned();
        let display_len = u16::from_le_bytes(take(2)?.try_into().unwrap()) as usize;
        if display_len > MAX_IDENTITY_DISPLAY_NAME_BYTES {
            return Err(IdentityError::InvalidField("display_name"));
        }
        let display_bytes = take(display_len)?;
        let display_name = core::str::from_utf8(display_bytes)
            .map_err(|_| IdentityError::InvalidUtf8)?
            .to_owned();
        let avatar_hash: [u8; 32] = take(32)?.try_into().unwrap();
        if cursor != bytes.len() {
            return Err(IdentityError::InvalidLength);
        }
        let record = Self {
            subject_pk,
            sequence,
            issued_at_ms,
            expires_at_ms,
            kind,
            max_affiliates,
            affiliate_slot,
            affiliate_expires_at_ms,
            user_sig,
            issuer_pk,
            issuer_sig,
            org_pk,
            org_sig,
            handle,
            display_name,
            avatar_hash,
        };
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
}

impl IdentityDirectory {
    /// Verify and ingest an Identity record. Parents must be ingested before
    /// children that reference them. The issuer key is a hard-coded config
    /// constant; no network lookup is performed.
    pub fn ingest(
        &mut self,
        record: IdentityRecord,
        identity_issuer: &[u8; 32],
        now_ms: u64,
    ) -> Result<IdentityVerdict, IdentityError> {
        record.validate_at(now_ms)?;
        record.verify_user_signature()?;
        let verified = record.has_issuer();
        if verified {
            record.verify_issuer_signature(identity_issuer)?;
        }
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
                .get(&record.org_pk)
                .ok_or(IdentityError::UnknownParent)?;
            if !parent.has_issuer()
                || parent.verify_issuer_signature(identity_issuer).is_err()
                || !parent.kind.can_affiliate()
            {
                return Err(IdentityError::InvalidParentKind);
            }
            if record.affiliate_slot >= parent.max_affiliates {
                return Err(IdentityError::AffiliateSlotOutOfRange);
            }
            if record.affiliate_expires_at_ms > parent.expires_at_ms {
                return Err(IdentityError::AffiliateExpiresAfterParent);
            }
            if record.affiliate_expires_at_ms <= now_ms {
                return Err(IdentityError::AffiliateExpired);
            }
            record.verify_org_signature(&parent.subject_pk)?;
            let slot_key = (record.org_pk, record.affiliate_slot);
            if let Some(existing) = self.slots.get(&slot_key)
                && existing.member_pk != record.subject_pk
            {
                if record.issued_at_ms <= existing.issued_at_ms {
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
                && (old_parent != record.org_pk || old_slot != record.affiliate_slot)
            {
                self.slots.remove(&(old_parent, old_slot));
            }
            let info = AffiliationRecord {
                parent_pk: record.org_pk,
                slot: record.affiliate_slot,
                member_pk: record.subject_pk,
                expires_at_ms: record.affiliate_expires_at_ms,
                issued_at_ms: record.issued_at_ms,
                identity_id: record.identity_id(),
            };
            self.slots.insert(slot_key, info.clone());
            self.member_slot
                .insert(record.subject_pk, (record.org_pk, record.affiliate_slot));
            affiliation_record = Some(info);
        } else if let Some((old_parent, old_slot)) = self.member_slot.remove(&record.subject_pk) {
            self.slots.remove(&(old_parent, old_slot));
        }

        let verdict = IdentityVerdict {
            subject_pk: record.subject_pk,
            kind: record.kind,
            verified,
            expires_at_ms: record.expires_at_ms,
            max_affiliates: record.max_affiliates,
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

    pub fn verify_affiliation(
        &self,
        parent_pk: &[u8; 32],
        slot: u16,
        member_pk: &[u8; 32],
        now_ms: u64,
    ) -> bool {
        self.identities.contains_key(member_pk)
            && self.slots.get(&(*parent_pk, slot)).is_some_and(|record| {
                record.member_pk == *member_pk && record.expires_at_ms > now_ms
            })
    }
}

/// Envelope class helper for Identity type ID documentation/tests.
pub const IDENTITY_ENVELOPE_CLASS: EnvelopeClass = EnvelopeClass::User;

/// Confirm Identity type mapping remains in the USER class block.
pub const fn identity_type_id() -> u16 {
    TYPE_IDENTITY
}

/// Confirm the Identity type resolves to the expected core type enum.
pub const fn identity_type() -> Option<TypeId> {
    TypeId::from_u16(TYPE_IDENTITY)
}

const _: () = assert!(IDENTITY_HEADER_BYTES == 327);
const _: () = assert!(ENVELOPE_SHELL_BYTES == 2);

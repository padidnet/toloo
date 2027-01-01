//! Shared Section 6 payload primitives: EntityProfile, VerificationBadge,
//! MediaAttachment, unified Message attachment union, and DirectoryCatalog.

use core::fmt;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::protocol::asset::{
    ASSET_FORMAT_JSON, ASSET_FORMAT_TGS, ASSET_FORMAT_WEBP, AssetSource, ParsedText,
};

/// Maximum UTF-8 bytes in a display name / title / profile name.
pub const MAX_PROFILE_NAME_BYTES: usize = 255;
/// Maximum UTF-8 bytes in an about/topic/description field.
pub const MAX_PROFILE_ABOUT_BYTES: usize = 1024;

/// Message attach_kind values.
pub const ATTACH_KIND_NONE: u8 = 0x00;
/// Unified media attachment (Photo/Video/Audio/Document/Sticker).
pub const ATTACH_KIND_MEDIA: u8 = 0x01;
/// Static coordinates location attachment.
pub const ATTACH_KIND_LOCATION: u8 = 0x02;
/// Contact card attachment.
pub const ATTACH_KIND_CONTACT_CARD: u8 = 0x03;
/// Poll attachment.
pub const ATTACH_KIND_POLL: u8 = 0x04;

/// Poll option: allow multiple selections.
pub const POLL_FLAG_MULTIPLE_CHOICE: u8 = 1 << 0;
/// Poll option: anonymous votes.
pub const POLL_FLAG_ANONYMOUS: u8 = 1 << 1;
/// All defined poll flag bits.
pub const POLL_FLAG_MASK: u8 = POLL_FLAG_MULTIPLE_CHOICE | POLL_FLAG_ANONYMOUS;

/// Primitive parse/validation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrimitiveError {
    Truncated,
    TrailingBytes,
    Invalid(&'static str),
    InvalidUtf8,
    InvalidAsset,
    InvalidText,
}

impl fmt::Display for PrimitiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated primitive"),
            Self::TrailingBytes => f.write_str("trailing bytes after primitive"),
            Self::Invalid(field) => write!(f, "invalid primitive field: {field}"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in primitive"),
            Self::InvalidAsset => f.write_str("invalid AssetSource in primitive"),
            Self::InvalidText => f.write_str("invalid Text in primitive"),
        }
    }
}

impl std::error::Error for PrimitiveError {}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }
    fn take(&mut self, len: usize) -> Result<&'a [u8], PrimitiveError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(PrimitiveError::Truncated)?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, PrimitiveError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, PrimitiveError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, PrimitiveError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn i32(&mut self) -> Result<i32, PrimitiveError> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, PrimitiveError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn bool(&mut self) -> Result<bool, PrimitiveError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(PrimitiveError::Invalid("boolean")),
        }
    }
    fn utf8_u8(&mut self) -> Result<String, PrimitiveError> {
        let len = self.u8()? as usize;
        let bytes = self.take(len)?;
        Ok(core::str::from_utf8(bytes)
            .map_err(|_| PrimitiveError::InvalidUtf8)?
            .to_owned())
    }
    fn utf8_u16(&mut self) -> Result<String, PrimitiveError> {
        let len = self.u16()? as usize;
        let bytes = self.take(len)?;
        Ok(core::str::from_utf8(bytes)
            .map_err(|_| PrimitiveError::InvalidUtf8)?
            .to_owned())
    }
    fn finish(&self) -> Result<(), PrimitiveError> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(PrimitiveError::TrailingBytes)
        }
    }
}

/// Shared profile/icon block (Section 6.4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntityProfile {
    pub name: String,
    pub about: String,
    pub avatar: Option<AssetSource>,
}

impl EntityProfile {
    pub fn new(name: impl Into<String>, about: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            about: about.into(),
            avatar: None,
        }
    }

    pub fn validate(&self) -> Result<(), PrimitiveError> {
        if self.name.is_empty()
            || self.name.len() > MAX_PROFILE_NAME_BYTES
            || self.name.chars().any(char::is_control)
        {
            return Err(PrimitiveError::Invalid("profile.name"));
        }
        if self.about.len() > MAX_PROFILE_ABOUT_BYTES {
            return Err(PrimitiveError::Invalid("profile.about"));
        }
        if let Some(avatar) = &self.avatar {
            avatar
                .validate()
                .map_err(|_| PrimitiveError::InvalidAsset)?;
            if avatar.asset_format == ASSET_FORMAT_JSON {
                return Err(PrimitiveError::Invalid("avatar format"));
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        self.validate()?;
        let mut out = Vec::with_capacity(1 + self.name.len() + 2 + self.about.len() + 1 + 80);
        out.push(self.name.len() as u8);
        out.extend_from_slice(self.name.as_bytes());
        out.extend_from_slice(&(self.about.len() as u16).to_le_bytes());
        out.extend_from_slice(self.about.as_bytes());
        match &self.avatar {
            Some(avatar) => {
                out.push(1);
                out.extend_from_slice(&avatar.encode().map_err(|_| PrimitiveError::InvalidAsset)?);
            }
            None => out.push(0),
        }
        Ok(out)
    }

    pub fn parse_prefix(bytes: &[u8]) -> Result<(Self, usize), PrimitiveError> {
        let mut cursor = Cursor::new(bytes);
        let name_len = cursor.u8()? as usize;
        if name_len == 0 {
            return Err(PrimitiveError::Invalid("profile.name"));
        }
        let name = core::str::from_utf8(cursor.take(name_len)?)
            .map_err(|_| PrimitiveError::InvalidUtf8)?
            .to_owned();
        let about_len = cursor.u16()? as usize;
        if about_len > MAX_PROFILE_ABOUT_BYTES {
            return Err(PrimitiveError::Invalid("profile.about"));
        }
        let about = core::str::from_utf8(cursor.take(about_len)?)
            .map_err(|_| PrimitiveError::InvalidUtf8)?
            .to_owned();
        let avatar = if cursor.bool()? {
            let (avatar, used) = AssetSource::parse_prefix(&bytes[cursor.pos..])
                .map_err(|_| PrimitiveError::InvalidAsset)?;
            cursor.take(used)?;
            Some(avatar)
        } else {
            None
        };
        let profile = Self {
            name,
            about,
            avatar,
        };
        profile.validate()?;
        Ok((profile, cursor.pos))
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, PrimitiveError> {
        let (profile, used) = Self::parse_prefix(bytes)?;
        if used != bytes.len() {
            return Err(PrimitiveError::TrailingBytes);
        }
        Ok(profile)
    }
}

/// Domain prefix for Depth-2 badge issuer signatures.
pub const BADGE_ISSUER_DOMAIN: &[u8] = b"toloo-badge-issuer-v1";
/// Domain prefix for stable badge target IDs.
pub const BADGE_TARGET_DOMAIN: &[u8] = b"toloo-badge-target-v1";
/// Domain prefix for Depth-3 badge affiliation signatures.
pub const BADGE_AFFILIATE_DOMAIN: &[u8] = b"toloo-badge-affiliate-v1";

/// Shared issuer/org verification badge block (Section 6.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationBadge {
    pub has_issuer_sig: bool,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub max_affiliates: u16,
    pub issuer_pk: [u8; 32],
    pub issuer_sig: [u8; 64],
    pub has_org_sig: bool,
    pub org_pk: [u8; 32],
    pub affiliate_slot: u16,
    pub affiliate_issued_at_ms: u64,
    pub affiliate_expires_at_ms: u64,
    pub org_sig: [u8; 64],
}

impl Default for VerificationBadge {
    fn default() -> Self {
        Self {
            has_issuer_sig: false,
            issued_at_ms: 0,
            expires_at_ms: 0,
            max_affiliates: 0,
            issuer_pk: [0u8; 32],
            issuer_sig: [0u8; 64],
            has_org_sig: false,
            org_pk: [0u8; 32],
            affiliate_slot: 0,
            affiliate_issued_at_ms: 0,
            affiliate_expires_at_ms: 0,
            org_sig: [0u8; 64],
        }
    }
}

/// Universal domain-separated Depth-2 badge issuer digest.
pub fn badge_issuer_digest(
    type_id: u16,
    signer_pk: &[u8; 32],
    revision: u64,
    body_without_badge: &[u8],
    badge: &VerificationBadge,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(BADGE_ISSUER_DOMAIN);
    hasher.update(&type_id.to_le_bytes());
    hasher.update(signer_pk);
    hasher.update(&revision.to_le_bytes());
    hasher.update(body_without_badge);
    hasher.update(&badge.issued_at_ms.to_le_bytes());
    hasher.update(&badge.expires_at_ms.to_le_bytes());
    hasher.update(&badge.max_affiliates.to_le_bytes());
    hasher.update(&badge.issuer_pk);
    *hasher.finalize().as_bytes()
}

/// Stable badge target ID independent of profile revision/content.
pub fn badge_target_id(type_id: u16, signer_pk: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(BADGE_TARGET_DOMAIN);
    hasher.update(&type_id.to_le_bytes());
    hasher.update(signer_pk);
    *hasher.finalize().as_bytes()
}

/// Domain-separated Depth-3 badge affiliation digest.
pub fn badge_affiliate_digest(
    type_id: u16,
    signer_pk: &[u8; 32],
    org_pk: &[u8; 32],
    affiliate_slot: u16,
    affiliate_issued_at_ms: u64,
    affiliate_expires_at_ms: u64,
) -> [u8; 32] {
    let target_id = badge_target_id(type_id, signer_pk);
    let mut hasher = blake3::Hasher::new();
    hasher.update(BADGE_AFFILIATE_DOMAIN);
    hasher.update(&target_id);
    hasher.update(org_pk);
    hasher.update(&affiliate_slot.to_le_bytes());
    hasher.update(&affiliate_issued_at_ms.to_le_bytes());
    hasher.update(&affiliate_expires_at_ms.to_le_bytes());
    *hasher.finalize().as_bytes()
}

impl VerificationBadge {
    pub fn validate(&self) -> Result<(), PrimitiveError> {
        if !self.has_issuer_sig
            && (self.issued_at_ms != 0
                || self.expires_at_ms != 0
                || self.max_affiliates != 0
                || self.issuer_pk != [0; 32]
                || self.issuer_sig != [0; 64])
        {
            return Err(PrimitiveError::Invalid("badge issuer fields"));
        }
        if !self.has_org_sig
            && (self.org_pk != [0; 32]
                || self.affiliate_slot != 0
                || self.affiliate_issued_at_ms != 0
                || self.affiliate_expires_at_ms != 0
                || self.org_sig != [0; 64])
        {
            return Err(PrimitiveError::Invalid("badge org fields"));
        }
        if self.has_issuer_sig && self.expires_at_ms <= self.issued_at_ms {
            return Err(PrimitiveError::Invalid("badge issuer term"));
        }
        if self.has_org_sig
            && (self.affiliate_issued_at_ms == 0
                || self.affiliate_expires_at_ms <= self.affiliate_issued_at_ms)
        {
            return Err(PrimitiveError::Invalid("badge affiliate term"));
        }
        if self.has_issuer_sig
            && self.has_org_sig
            && self.affiliate_expires_at_ms > self.expires_at_ms
        {
            return Err(PrimitiveError::Invalid("badge affiliate exceeds issuer"));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        self.validate()?;
        let mut out = Vec::with_capacity(2 + 146 + 115);
        out.push(u8::from(self.has_issuer_sig));
        if self.has_issuer_sig {
            out.extend_from_slice(&self.issued_at_ms.to_le_bytes());
            out.extend_from_slice(&self.expires_at_ms.to_le_bytes());
            out.extend_from_slice(&self.max_affiliates.to_le_bytes());
            out.extend_from_slice(&self.issuer_pk);
            out.extend_from_slice(&self.issuer_sig);
        }
        out.push(u8::from(self.has_org_sig));
        if self.has_org_sig {
            out.extend_from_slice(&self.org_pk);
            out.extend_from_slice(&self.affiliate_slot.to_le_bytes());
            out.extend_from_slice(&self.affiliate_issued_at_ms.to_le_bytes());
            out.extend_from_slice(&self.affiliate_expires_at_ms.to_le_bytes());
            out.extend_from_slice(&self.org_sig);
        }
        Ok(out)
    }

    pub fn parse_prefix(bytes: &[u8]) -> Result<(Self, usize), PrimitiveError> {
        let mut cursor = Cursor::new(bytes);
        let has_issuer_sig = cursor.bool()?;
        let issued_at_ms = if has_issuer_sig { cursor.u64()? } else { 0 };
        let expires_at_ms = if has_issuer_sig { cursor.u64()? } else { 0 };
        let max_affiliates = if has_issuer_sig { cursor.u16()? } else { 0 };
        let issuer_pk: [u8; 32] = if has_issuer_sig {
            cursor.take(32)?.try_into().unwrap()
        } else {
            [0; 32]
        };
        let issuer_sig: [u8; 64] = if has_issuer_sig {
            cursor.take(64)?.try_into().unwrap()
        } else {
            [0; 64]
        };
        let has_org_sig = cursor.bool()?;
        let org_pk: [u8; 32] = if has_org_sig {
            cursor.take(32)?.try_into().unwrap()
        } else {
            [0; 32]
        };
        let affiliate_slot = if has_org_sig { cursor.u16()? } else { 0 };
        let affiliate_issued_at_ms = if has_org_sig { cursor.u64()? } else { 0 };
        let affiliate_expires_at_ms = if has_org_sig { cursor.u64()? } else { 0 };
        let org_sig: [u8; 64] = if has_org_sig {
            cursor.take(64)?.try_into().unwrap()
        } else {
            [0; 64]
        };
        let badge = Self {
            has_issuer_sig,
            issued_at_ms,
            expires_at_ms,
            max_affiliates,
            issuer_pk,
            issuer_sig,
            has_org_sig,
            org_pk,
            affiliate_slot,
            affiliate_issued_at_ms,
            affiliate_expires_at_ms,
            org_sig,
        };
        badge.validate()?;
        Ok((badge, cursor.pos))
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, PrimitiveError> {
        let (badge, used) = Self::parse_prefix(bytes)?;
        if used != bytes.len() {
            return Err(PrimitiveError::TrailingBytes);
        }
        Ok(badge)
    }

    pub fn depth(&self) -> u8 {
        if self.has_org_sig {
            3
        } else if self.has_issuer_sig {
            2
        } else {
            1
        }
    }

    /// Graceful expiry: expired badges remain structurally valid but render as
    /// Standard/unverified.
    pub fn issuer_active_at(&self, now_ms: u64) -> bool {
        self.has_issuer_sig && now_ms <= self.expires_at_ms
    }

    pub fn org_active_at(&self, now_ms: u64) -> bool {
        self.has_org_sig && self.issuer_active_at(now_ms) && now_ms <= self.affiliate_expires_at_ms
    }

    /// Sign the Depth-2 issuer attestation over the universal digest.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_issuer(
        &mut self,
        type_id: u16,
        signer_pk: &[u8; 32],
        revision: u64,
        body_without_badge: &[u8],
        issuer_key: &SigningKey,
        issued_at_ms: u64,
        expires_at_ms: u64,
        max_affiliates: u16,
    ) -> Result<(), PrimitiveError> {
        self.has_issuer_sig = true;
        self.issued_at_ms = issued_at_ms;
        self.expires_at_ms = expires_at_ms;
        self.max_affiliates = max_affiliates;
        self.issuer_pk = issuer_key.verifying_key().to_bytes();
        self.issuer_sig = [0u8; 64];
        let digest = badge_issuer_digest(type_id, signer_pk, revision, body_without_badge, self);
        self.issuer_sig = issuer_key.sign(&digest).to_bytes();
        self.validate()
    }

    /// Verify the Depth-2 issuer signature and optional expected issuer role key.
    pub fn verify_issuer(
        &self,
        type_id: u16,
        signer_pk: &[u8; 32],
        revision: u64,
        body_without_badge: &[u8],
        expected_issuer: Option<&[u8; 32]>,
    ) -> Result<(), PrimitiveError> {
        if !self.has_issuer_sig {
            return Err(PrimitiveError::Invalid("missing badge issuer signature"));
        }
        if let Some(expected) = expected_issuer
            && self.issuer_pk != *expected
        {
            return Err(PrimitiveError::Invalid("badge issuer mismatch"));
        }
        let key = VerifyingKey::from_bytes(&self.issuer_pk)
            .map_err(|_| PrimitiveError::Invalid("badge issuer key"))?;
        let signature = Signature::from_bytes(&self.issuer_sig);
        let digest = badge_issuer_digest(type_id, signer_pk, revision, body_without_badge, self);
        key.verify_strict(&digest, &signature)
            .map_err(|_| PrimitiveError::Invalid("badge issuer signature"))
    }

    /// Sign the stable-target Depth-3 affiliation attestation.
    pub fn sign_affiliation(
        &mut self,
        type_id: u16,
        signer_pk: &[u8; 32],
        org_key: &SigningKey,
        affiliate_slot: u16,
        affiliate_issued_at_ms: u64,
        affiliate_expires_at_ms: u64,
    ) -> Result<(), PrimitiveError> {
        self.has_org_sig = true;
        self.org_pk = org_key.verifying_key().to_bytes();
        self.affiliate_slot = affiliate_slot;
        self.affiliate_issued_at_ms = affiliate_issued_at_ms;
        self.affiliate_expires_at_ms = affiliate_expires_at_ms;
        self.org_sig = [0u8; 64];
        let digest = badge_affiliate_digest(
            type_id,
            signer_pk,
            &self.org_pk,
            self.affiliate_slot,
            self.affiliate_issued_at_ms,
            self.affiliate_expires_at_ms,
        );
        self.org_sig = org_key.sign(&digest).to_bytes();
        self.validate()
    }

    pub fn verify_affiliation(
        &self,
        type_id: u16,
        signer_pk: &[u8; 32],
        expected_org: Option<&[u8; 32]>,
    ) -> Result<(), PrimitiveError> {
        if !self.has_org_sig {
            return Err(PrimitiveError::Invalid("missing badge org signature"));
        }
        if let Some(expected) = expected_org
            && self.org_pk != *expected
        {
            return Err(PrimitiveError::Invalid("badge org mismatch"));
        }
        let key = VerifyingKey::from_bytes(&self.org_pk)
            .map_err(|_| PrimitiveError::Invalid("badge org key"))?;
        let signature = Signature::from_bytes(&self.org_sig);
        let digest = badge_affiliate_digest(
            type_id,
            signer_pk,
            &self.org_pk,
            self.affiliate_slot,
            self.affiliate_issued_at_ms,
            self.affiliate_expires_at_ms,
        );
        key.verify_strict(&digest, &signature)
            .map_err(|_| PrimitiveError::Invalid("badge org signature"))
    }
}

/// Shared rich media attachment (Section 6.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaAttachment {
    pub media_kind: u8,
    pub group_index: u8,
    pub group_total: u8,
    pub group_id: u32,
    pub width: u16,
    pub height: u16,
    pub duration_sec: u16,
    pub byte_size: u64,
    pub media_key: [u8; 32],
    pub source: AssetSource,
}

impl MediaAttachment {
    pub fn validate(&self) -> Result<(), PrimitiveError> {
        if !(1..=5).contains(&self.media_kind) {
            return Err(PrimitiveError::Invalid("media_kind"));
        }
        if self.group_total == 0 || self.group_total > 10 || self.group_index >= self.group_total {
            return Err(PrimitiveError::Invalid("media group"));
        }
        if self.group_total == 1 && (self.group_index != 0 || self.group_id != 0) {
            return Err(PrimitiveError::Invalid("single-item media group"));
        }
        if self.group_total > 1 && self.group_id == 0 {
            return Err(PrimitiveError::Invalid("album group_id"));
        }
        if self.group_total > 1 && !matches!(self.media_kind, 1 | 2) {
            return Err(PrimitiveError::Invalid("album media_kind"));
        }
        if self.byte_size == 0 {
            return Err(PrimitiveError::Invalid("media byte_size"));
        }
        self.source
            .validate()
            .map_err(|_| PrimitiveError::InvalidAsset)?;
        if self.source.asset_format == ASSET_FORMAT_JSON {
            return Err(PrimitiveError::Invalid("media JSON source"));
        }
        if matches!(self.media_kind, 1 | 2 | 5)
            && (self.width == 0 || self.height == 0 || self.width > 512 || self.height > 512)
        {
            return Err(PrimitiveError::Invalid("media dimensions"));
        }
        match self.source.asset_format {
            ASSET_FORMAT_WEBP
                if self.byte_size > 512 * 1024 || self.width > 512 || self.height > 512 =>
            {
                return Err(PrimitiveError::Invalid("webp media limits"));
            }
            ASSET_FORMAT_TGS
                if self.byte_size > 64 * 1024 || self.width != 512 || self.height != 512 =>
            {
                return Err(PrimitiveError::Invalid("tgs media limits"));
            }
            _ => {}
        }
        Ok(())
    }

    pub fn is_encrypted(&self) -> bool {
        self.media_key != [0u8; 32]
    }

    /// Encrypt attachment plaintext with `media_key` and zero nonce.
    pub fn encrypt_bytes(&self, plaintext: &[u8]) -> Result<Vec<u8>, PrimitiveError> {
        if !self.is_encrypted() {
            return Err(PrimitiveError::Invalid("media key is zero"));
        }
        encrypt_media_bytes(&self.media_key, plaintext)
    }

    /// Decrypt attachment ciphertext with `media_key` and zero nonce.
    pub fn decrypt_bytes(&self, ciphertext: &[u8]) -> Result<Vec<u8>, PrimitiveError> {
        if !self.is_encrypted() {
            return Err(PrimitiveError::Invalid("media key is zero"));
        }
        decrypt_media_bytes(&self.media_key, ciphertext)
    }

    pub fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        self.validate()?;
        let mut out = Vec::with_capacity(59 + 80);
        out.push(self.media_kind);
        out.push(self.group_index);
        out.push(self.group_total);
        put_u32(&mut out, self.group_id);
        put_u16(&mut out, self.width);
        put_u16(&mut out, self.height);
        put_u16(&mut out, self.duration_sec);
        put_u64(&mut out, self.byte_size);
        out.extend_from_slice(&self.media_key);
        out.extend_from_slice(
            &self
                .source
                .encode()
                .map_err(|_| PrimitiveError::InvalidAsset)?,
        );
        Ok(out)
    }

    pub fn parse_prefix(bytes: &[u8]) -> Result<(Self, usize), PrimitiveError> {
        let mut cursor = Cursor::new(bytes);
        let media_kind = cursor.u8()?;
        let group_index = cursor.u8()?;
        let group_total = cursor.u8()?;
        let group_id = cursor.u32()?;
        let width = cursor.u16()?;
        let height = cursor.u16()?;
        let duration_sec = cursor.u16()?;
        let byte_size = cursor.u64()?;
        let media_key: [u8; 32] = cursor.take(32)?.try_into().unwrap();
        let (source, used) = AssetSource::parse_prefix(&bytes[cursor.pos..])
            .map_err(|_| PrimitiveError::InvalidAsset)?;
        cursor.take(used)?;
        let media = Self {
            media_kind,
            group_index,
            group_total,
            group_id,
            width,
            height,
            duration_sec,
            byte_size,
            media_key,
            source,
        };
        media.validate()?;
        Ok((media, cursor.pos))
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, PrimitiveError> {
        let (media, used) = Self::parse_prefix(bytes)?;
        if used != bytes.len() {
            return Err(PrimitiveError::TrailingBytes);
        }
        Ok(media)
    }
}

/// Encrypt media attachment bytes with ChaCha20-Poly1305 key `media_key` and
/// all-zero 12-byte nonce, returning ciphertext followed by the 16-byte tag.
pub fn encrypt_media_bytes(
    media_key: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, PrimitiveError> {
    if *media_key == [0u8; 32] {
        return Err(PrimitiveError::Invalid("media key is zero"));
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(media_key));
    cipher
        .encrypt(Nonce::from_slice(&[0u8; 12]), plaintext)
        .map_err(|_| PrimitiveError::Invalid("media encryption"))
}

/// Decrypt media attachment bytes produced by [`encrypt_media_bytes`].
pub fn decrypt_media_bytes(
    media_key: &[u8; 32],
    ciphertext: &[u8],
) -> Result<Vec<u8>, PrimitiveError> {
    if *media_key == [0u8; 32] {
        return Err(PrimitiveError::Invalid("media key is zero"));
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(media_key));
    cipher
        .decrypt(Nonce::from_slice(&[0u8; 12]), ciphertext)
        .map_err(|_| PrimitiveError::Invalid("media decryption"))
}

/// Location branch of unified Message attachment union.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocationAttachment {
    pub lat_e7: i32,
    pub lon_e7: i32,
    pub accuracy_m: u16,
    pub label: String,
}

/// Contact card branch of unified Message attachment union.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactCardAttachment {
    pub target_pk: [u8; 32],
    pub display_name: String,
    pub relay_uri: String,
}

/// Poll branch of unified Message attachment union.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollAttachment {
    pub poll_flags: u8,
    pub options: Vec<String>,
}

/// Unified Message attach_kind union.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageAttachment {
    None,
    Media(MediaAttachment),
    Location(LocationAttachment),
    ContactCard(ContactCardAttachment),
    Poll(PollAttachment),
}

impl MessageAttachment {
    pub fn kind(&self) -> u8 {
        match self {
            Self::None => ATTACH_KIND_NONE,
            Self::Media(_) => ATTACH_KIND_MEDIA,
            Self::Location(_) => ATTACH_KIND_LOCATION,
            Self::ContactCard(_) => ATTACH_KIND_CONTACT_CARD,
            Self::Poll(_) => ATTACH_KIND_POLL,
        }
    }
}

/// Parsed unified Message payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedMessage<'a> {
    pub reply_header: Option<[u8; 36]>,
    pub body: ParsedText<'a>,
    pub attachment: MessageAttachment,
}

impl<'a> ParsedMessage<'a> {
    pub fn validate_body_required(&self) -> Result<(), PrimitiveError> {
        if matches!(self.attachment, MessageAttachment::None) && self.body.text.is_empty() {
            return Err(PrimitiveError::Invalid("empty text-only Message"));
        }
        Ok(())
    }
}

pub fn parse_message_payload<'a>(
    flags: u16,
    payload: &'a [u8],
) -> Result<ParsedMessage<'a>, PrimitiveError> {
    let mut pos = 0usize;
    let reply_header = if flags & crate::protocol::envelope::FLAG_HAS_REPLY != 0 {
        if payload.len() < 36 {
            return Err(PrimitiveError::Truncated);
        }
        let header: [u8; 36] = payload[..36].try_into().unwrap();
        pos = 36;
        Some(header)
    } else {
        None
    };
    let (body, used) =
        ParsedText::parse_prefix(&payload[pos..]).map_err(|_| PrimitiveError::InvalidText)?;
    if body.text.len() > u16::MAX as usize {
        return Err(PrimitiveError::Invalid("message text"));
    }
    pos += used;
    if pos >= payload.len() {
        return Err(PrimitiveError::Truncated);
    }
    let attach_kind = payload[pos];
    pos += 1;
    let attachment = match attach_kind {
        ATTACH_KIND_NONE => MessageAttachment::None,
        ATTACH_KIND_MEDIA => {
            let (media, used) = MediaAttachment::parse_prefix(&payload[pos..])?;
            pos += used;
            MessageAttachment::Media(media)
        }
        ATTACH_KIND_LOCATION => {
            let mut cursor = Cursor::new(&payload[pos..]);
            let lat_e7 = cursor.i32()?;
            let lon_e7 = cursor.i32()?;
            if !(-900_000_000..=900_000_000).contains(&lat_e7)
                || !(-1_800_000_000..=1_800_000_000).contains(&lon_e7)
            {
                return Err(PrimitiveError::Invalid("location range"));
            }
            let accuracy_m = cursor.u16()?;
            let label = cursor.utf8_u8()?;
            pos += cursor.pos;
            MessageAttachment::Location(LocationAttachment {
                lat_e7,
                lon_e7,
                accuracy_m,
                label,
            })
        }
        ATTACH_KIND_CONTACT_CARD => {
            let mut cursor = Cursor::new(&payload[pos..]);
            let target_pk: [u8; 32] = cursor.take(32)?.try_into().unwrap();
            let display_name = cursor.utf8_u8()?;
            let relay_uri = cursor.utf8_u16()?;
            if relay_uri.len() > 2048
                || (!relay_uri.is_empty()
                    && !relay_uri.starts_with("fanak://relay/")
                    && !relay_uri.starts_with("toloo://relay/"))
            {
                return Err(PrimitiveError::Invalid("contact relay URI"));
            }
            pos += cursor.pos;
            MessageAttachment::ContactCard(ContactCardAttachment {
                target_pk,
                display_name,
                relay_uri,
            })
        }
        ATTACH_KIND_POLL => {
            let mut cursor = Cursor::new(&payload[pos..]);
            let poll_flags = cursor.u8()?;
            if poll_flags & !POLL_FLAG_MASK != 0 {
                return Err(PrimitiveError::Invalid("poll flags"));
            }
            let option_count = cursor.u8()? as usize;
            if !(2..=10).contains(&option_count) {
                return Err(PrimitiveError::Invalid("poll option count"));
            }
            let mut options = Vec::with_capacity(option_count);
            for _ in 0..option_count {
                let len = cursor.u8()? as usize;
                if len == 0 {
                    return Err(PrimitiveError::Invalid("empty poll option"));
                }
                let option = core::str::from_utf8(cursor.take(len)?)
                    .map_err(|_| PrimitiveError::InvalidUtf8)?
                    .to_owned();
                options.push(option);
            }
            pos += cursor.pos;
            MessageAttachment::Poll(PollAttachment {
                poll_flags,
                options,
            })
        }
        _ => return Err(PrimitiveError::Invalid("attach_kind")),
    };
    if pos != payload.len() {
        return Err(PrimitiveError::TrailingBytes);
    }
    let message = ParsedMessage {
        reply_header,
        body,
        attachment,
    };
    if matches!(message.attachment, MessageAttachment::None) && message.body.text.is_empty() {
        return Err(PrimitiveError::Invalid("empty text-only Message"));
    }
    if message.reply_header.is_some()
        && let MessageAttachment::Media(media) = &message.attachment
        && media.group_index != 0
    {
        return Err(PrimitiveError::Invalid("reply on non-first album item"));
    }
    Ok(message)
}

/// Unified `0x0402` DirectoryCatalog payload (Section 5.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryCatalog {
    pub catalog_kind: u8,
    pub badge: VerificationBadge,
    pub profile: EntityProfile,
    pub source: AssetSource,
}

impl DirectoryCatalog {
    pub fn validate(&self) -> Result<(), PrimitiveError> {
        if !(1..=4).contains(&self.catalog_kind) {
            return Err(PrimitiveError::Invalid("catalog_kind"));
        }
        self.badge.validate()?;
        self.profile.validate()?;
        self.source
            .validate()
            .map_err(|_| PrimitiveError::InvalidAsset)?;
        if self.source.asset_format != ASSET_FORMAT_JSON || !self.source.thumbhash.is_empty() {
            return Err(PrimitiveError::Invalid("catalog source"));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        self.validate()?;
        let mut out = vec![self.catalog_kind];
        out.extend_from_slice(&self.badge.encode()?);
        out.extend_from_slice(&self.profile.encode()?);
        out.extend_from_slice(
            &self
                .source
                .encode()
                .map_err(|_| PrimitiveError::InvalidAsset)?,
        );
        Ok(out)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, PrimitiveError> {
        let mut cursor = Cursor::new(bytes);
        let catalog_kind = cursor.u8()?;
        let (badge, used) = VerificationBadge::parse_prefix(&bytes[cursor.pos..])?;
        cursor.take(used)?;
        let (profile, used) = EntityProfile::parse_prefix(&bytes[cursor.pos..])?;
        cursor.take(used)?;
        let (source, used) = AssetSource::parse_prefix(&bytes[cursor.pos..])
            .map_err(|_| PrimitiveError::InvalidAsset)?;
        cursor.take(used)?;
        cursor.finish()?;
        let catalog = Self {
            catalog_kind,
            badge,
            profile,
            source,
        };
        catalog.validate()?;
        Ok(catalog)
    }
}

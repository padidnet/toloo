//! Moderator moderation actions and regional enforcement policy.
//!
//! The Moderator signs compact semantic labels; universal Tier-1 threats are
//! hard purges, Tier-2 legal notices are targeted takedowns, and Tier-3 labels
//! map to client rendering rules by region and storefront policy.

use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::protocol::types::TYPE_MODERATION_ACTION;

/// Domain for DirectoryCurator-signed moderation policy updates.
pub const POLICY_UPDATE_DOMAIN: &[u8] = b"toloo-moderation-policy-v1";

/// Moderation target kind in a `ModerationAction` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ModerationTargetKind {
    Eid = 0x01,
    RoomId = 0x02,
    Pubkey = 0x03,
    AssetHash = 0x04,
    Custom = 0x05,
}

impl ModerationTargetKind {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::Eid),
            0x02 => Some(Self::RoomId),
            0x03 => Some(Self::Pubkey),
            0x04 => Some(Self::AssetHash),
            0x05 => Some(Self::Custom),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Semantic moderation category carried by Moderator-signed envelopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum ModerationCategory {
    /// ClearLabel: allowed only with action Label (0x00) to lift a label.
    ClearLabel = 0x0000,
    Csam = 0x0001,
    Terrorism = 0x0002,
    Ncii = 0x0003,
    Malware = 0x0004,
    SelfHarm = 0x0005,
    Doxxing = 0x0006,
    Copyright = 0x0007,
    CourtOrder = 0x0008,
    Impersonation = 0x0009,
    HateSpeech = 0x000A,
    UnconstitutionalSymbol = 0x000B,
    Nsfw = 0x000C,
    GraphicViolence = 0x000D,
    Gambling = 0x000E,
    Spam = 0x000F,
    /// Tier-2 revocation of a verified Identity badge before expiry.
    RevokeVerification = 0x0010,
}

/// Enforcement tier for a moderation category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ModerationTier {
    /// Tier 1: universal purge/block.
    EmergencyPurge = 1,
    /// Tier 2: legal/rights-holder takedown.
    LegalTakedown = 2,
    /// Tier 3: semantic policy label mapped by region/client.
    PolicyLabel = 3,
}

/// Client/local rendering recommendation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClientEnforcement {
    EmergencyPurge,
    LegalTakedown,
    HardHide,
    Warn,
    AgeGate,
    BlurWarning,
    HideInSearch,
    Collapse,
}

/// Region used to resolve Tier-3 policy labels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PolicyRegion {
    Germany,
    Europe,
    UnitedStates,
    Global,
}

impl PolicyRegion {
    /// Map an ISO 3166-1 alpha-2 country code into the default policy region.
    pub const fn from_country_code(code: [u8; 2]) -> Self {
        match code {
            [b'D', b'E'] => Self::Germany,
            [b'U', b'S'] => Self::UnitedStates,
            _ => Self::Global,
        }
    }
}

/// Action hint encoded in the compact moderation payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ModerationActionHint {
    Label = 0x00,
    HardBan = 0x01,
}

impl ModerationActionHint {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Label),
            0x01 => Some(Self::HardBan),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Errors parsing/verifying moderation data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModerationError {
    InvalidLength,
    InvalidTargetKind(u8),
    InvalidCategory(u16),
    InvalidActionHint(u8),
    InvalidField(&'static str),
    InvalidSignature,
}

impl fmt::Display for ModerationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("invalid ModerationAction payload length"),
            Self::InvalidTargetKind(value) => {
                write!(f, "invalid moderation target kind 0x{value:02x}")
            }
            Self::InvalidCategory(value) => write!(f, "invalid moderation category 0x{value:04x}"),
            Self::InvalidActionHint(value) => {
                write!(f, "invalid moderation action hint 0x{value:02x}")
            }
            Self::InvalidField(field) => write!(f, "invalid moderation field: {field}"),
            Self::InvalidSignature => f.write_str("moderation policy signature is invalid"),
        }
    }
}

impl std::error::Error for ModerationError {}

impl ModerationCategory {
    pub const fn from_u16(value: u16) -> Option<Self> {
        match value {
            0x0000 => Some(Self::ClearLabel),
            0x0001 => Some(Self::Csam),
            0x0002 => Some(Self::Terrorism),
            0x0003 => Some(Self::Ncii),
            0x0004 => Some(Self::Malware),
            0x0005 => Some(Self::SelfHarm),
            0x0006 => Some(Self::Doxxing),
            0x0007 => Some(Self::Copyright),
            0x0008 => Some(Self::CourtOrder),
            0x0009 => Some(Self::Impersonation),
            0x000A => Some(Self::HateSpeech),
            0x000B => Some(Self::UnconstitutionalSymbol),
            0x000C => Some(Self::Nsfw),
            0x000D => Some(Self::GraphicViolence),
            0x000E => Some(Self::Gambling),
            0x000F => Some(Self::Spam),
            0x0010 => Some(Self::RevokeVerification),
            _ => None,
        }
    }

    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::ClearLabel => "ClearLabel",
            Self::Csam => "Csam",
            Self::Terrorism => "Terrorism",
            Self::Ncii => "Ncii",
            Self::Malware => "Malware",
            Self::SelfHarm => "SelfHarm",
            Self::Doxxing => "Doxxing",
            Self::Copyright => "Copyright",
            Self::CourtOrder => "CourtOrder",
            Self::Impersonation => "Impersonation",
            Self::HateSpeech => "HateSpeech",
            Self::UnconstitutionalSymbol => "UnconstitutionalSymbol",
            Self::Nsfw => "Nsfw",
            Self::GraphicViolence => "GraphicViolence",
            Self::Gambling => "Gambling",
            Self::Spam => "Spam",
            Self::RevokeVerification => "RevokeVerification",
        }
    }

    /// Policy tier for this category.
    pub const fn tier(self) -> ModerationTier {
        match self {
            Self::Csam
            | Self::Terrorism
            | Self::Ncii
            | Self::Malware
            | Self::SelfHarm
            | Self::Doxxing => ModerationTier::EmergencyPurge,
            Self::Copyright | Self::CourtOrder | Self::Impersonation | Self::RevokeVerification => {
                ModerationTier::LegalTakedown
            }
            Self::ClearLabel
            | Self::HateSpeech
            | Self::UnconstitutionalSymbol
            | Self::Nsfw
            | Self::GraphicViolence
            | Self::Gambling
            | Self::Spam => ModerationTier::PolicyLabel,
        }
    }

    /// Universal crimes that are never overrideable by region or user settings.
    pub const fn is_universal_hard_ban(self) -> bool {
        matches!(
            self,
            Self::Csam
                | Self::Terrorism
                | Self::Ncii
                | Self::Malware
                | Self::SelfHarm
                | Self::Doxxing
        )
    }
}

impl ModerationTier {
    /// Default action hint required for a category tier.
    pub const fn default_action_hint(self) -> ModerationActionHint {
        match self {
            Self::EmergencyPurge => ModerationActionHint::HardBan,
            Self::LegalTakedown | Self::PolicyLabel => ModerationActionHint::Label,
        }
    }

    /// Level used for sorting/tier checks.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Compact 38-byte Moderator-signed action payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModerationAction {
    pub target_kind: ModerationTargetKind,
    pub target: [u8; 32],
    pub action: ModerationActionHint,
    pub category: ModerationCategory,
    /// Optional ISO-3166-1 alpha-2 country code for `CourtOrder`; zero means global.
    pub country_code: [u8; 2],
}

impl ModerationAction {
    /// Parse and validate a compact moderation payload.
    pub fn parse(bytes: &[u8]) -> Result<Self, ModerationError> {
        if bytes.len() != 38 {
            return Err(ModerationError::InvalidLength);
        }
        let target_kind = ModerationTargetKind::from_u8(bytes[0])
            .ok_or(ModerationError::InvalidTargetKind(bytes[0]))?;
        let target: [u8; 32] = bytes[1..33].try_into().unwrap();
        let action = ModerationActionHint::from_u8(bytes[33])
            .ok_or(ModerationError::InvalidActionHint(bytes[33]))?;
        let category_raw = u16::from_le_bytes([bytes[34], bytes[35]]);
        let category = ModerationCategory::from_u16(category_raw)
            .ok_or(ModerationError::InvalidCategory(category_raw))?;
        let country_code = [bytes[36], bytes[37]];
        let action_ok = action == category.tier().default_action_hint();
        if !action_ok {
            return Err(ModerationError::InvalidField(
                "action hint does not match category tier",
            ));
        }
        validate_moderation_scope(target_kind, action, category, country_code)?;
        Ok(Self {
            target_kind,
            target,
            action,
            category,
            country_code,
        })
    }

    /// Encode to the compact 38-byte payload.
    pub fn encode(&self) -> Result<Vec<u8>, ModerationError> {
        if self.action != self.category.tier().default_action_hint() {
            return Err(ModerationError::InvalidField(
                "action hint does not match category tier",
            ));
        }
        validate_moderation_scope(
            self.target_kind,
            self.action,
            self.category,
            self.country_code,
        )?;
        let mut out = Vec::with_capacity(38);
        out.push(self.target_kind.as_u8());
        out.extend_from_slice(&self.target);
        out.push(self.action.as_u8());
        out.extend_from_slice(&self.category.as_u16().to_le_bytes());
        out.extend_from_slice(&self.country_code);
        Ok(out)
    }
}

fn validate_moderation_scope(
    target_kind: ModerationTargetKind,
    action: ModerationActionHint,
    category: ModerationCategory,
    country_code: [u8; 2],
) -> Result<(), ModerationError> {
    if category == ModerationCategory::RevokeVerification
        && (target_kind != ModerationTargetKind::Pubkey || action != ModerationActionHint::Label)
    {
        return Err(ModerationError::InvalidField(
            "RevokeVerification requires pubkey target and Label action",
        ));
    }
    if country_code == [0, 0] {
        return Ok(());
    }
    if category != ModerationCategory::CourtOrder {
        return Err(ModerationError::InvalidField(
            "country code only permitted on CourtOrder",
        ));
    }
    if !country_code[0].is_ascii_uppercase() || !country_code[1].is_ascii_uppercase() {
        return Err(ModerationError::InvalidField("country code"));
    }
    Ok(())
}

/// Default client/relay enforcement for a category in a region.
pub fn default_enforcement(
    category: ModerationCategory,
    region: PolicyRegion,
) -> ClientEnforcement {
    match category.tier() {
        ModerationTier::EmergencyPurge => ClientEnforcement::EmergencyPurge,
        ModerationTier::LegalTakedown => ClientEnforcement::LegalTakedown,
        ModerationTier::PolicyLabel => match (category, region) {
            (
                ModerationCategory::HateSpeech | ModerationCategory::UnconstitutionalSymbol,
                PolicyRegion::Germany | PolicyRegion::Europe,
            ) => ClientEnforcement::HardHide,
            (ModerationCategory::HateSpeech | ModerationCategory::UnconstitutionalSymbol, _) => {
                ClientEnforcement::Warn
            }
            (ModerationCategory::Nsfw, PolicyRegion::Germany | PolicyRegion::Europe) => {
                ClientEnforcement::AgeGate
            }
            (ModerationCategory::Nsfw, _) => ClientEnforcement::BlurWarning,
            (ModerationCategory::GraphicViolence, _) => ClientEnforcement::BlurWarning,
            (ModerationCategory::Gambling, PolicyRegion::Germany | PolicyRegion::Europe) => {
                ClientEnforcement::HideInSearch
            }
            (ModerationCategory::Gambling, _) => ClientEnforcement::Collapse,
            (ModerationCategory::Spam, _) => ClientEnforcement::Collapse,
            _ => ClientEnforcement::Warn,
        },
    }
}

/// Domain-separated digest for a DirectoryCurator-signed policy update.
pub fn policy_update_digest(canonical_policy: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(POLICY_UPDATE_DOMAIN);
    hasher.update(canonical_policy);
    *hasher.finalize().as_bytes()
}

/// Sign a canonical moderation policy update as DirectoryCurator (or test fixture).
pub fn sign_policy_update(curator_key: &SigningKey, canonical_policy: &[u8]) -> [u8; 64] {
    curator_key
        .sign(&policy_update_digest(canonical_policy))
        .to_bytes()
}

/// Verify a DirectoryCurator-signed policy update.
pub fn verify_policy_update(
    canonical_policy: &[u8],
    signature: &[u8; 64],
    curator_pk: &[u8; 32],
) -> Result<(), ModerationError> {
    let key =
        VerifyingKey::from_bytes(curator_pk).map_err(|_| ModerationError::InvalidSignature)?;
    let sig = Signature::from_bytes(signature);
    key.verify_strict(&policy_update_digest(canonical_policy), &sig)
        .map_err(|_| ModerationError::InvalidSignature)
}

const _: () = assert!(TYPE_MODERATION_ACTION == 0x0204);

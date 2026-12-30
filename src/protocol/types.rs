//! Toloo Protocol 1.0 global type registry blocks and class vocabulary.

use core::fmt;

use crate::protocol::envelope::{
    FLAG_AD_SPONSORED, FLAG_BURN_AFTER_READ, FLAG_EPHEMERAL_NO_STORE, FLAG_HAS_REPLY,
    FLAG_RESERVED_MASK, FLAG_SPONSORED,
};

/// Relays retain uncommitted Depth 1 drafts for five minutes.
pub const UNCOMMITTED_TTL_MS: u64 = 300_000;
/// `RoomRules.retention_mins == 0` uses relay disk-quota LRU eviction.
pub const RETENTION_LRU_MINS: u32 = 0;
/// Plain `Message` framing bytes: `text_len` u16 + `entity_count` u8 + `has_media` u8.
pub const MESSAGE_FRAMING_BYTES: usize = 4;
/// Maximum homogeneous items in one grouped media album.
pub const MAX_MEDIA_GROUP_ITEMS: u8 = 10;

/// Media kind inside a `Message` attachment.
pub const MEDIA_KIND_PHOTO: u8 = 0x01;
/// Video, GIF, or animated WebP attachment.
pub const MEDIA_KIND_VIDEO: u8 = 0x02;
/// Audio or music attachment.
pub const MEDIA_KIND_AUDIO: u8 = 0x03;
/// Document attachment.
pub const MEDIA_KIND_DOCUMENT: u8 = 0x04;

/// Core messaging: Private end-to-end encrypted wrapper.
pub const TYPE_PRIVATE: u16 = 0x0001;
/// Core messaging: text + optional media attachment / album.
pub const TYPE_MESSAGE: u16 = 0x0002;
/// Core messaging: emoji reaction to a target eid.
pub const TYPE_REACTION: u16 = 0x0003;
/// Core messaging: signed author/room-authority tombstone.
pub const TYPE_TOMBSTONE: u16 = 0x0004;
/// Core messaging: sticker.
pub const TYPE_STICKER: u16 = 0x0005;
/// Core messaging: static coordinates pin.
pub const TYPE_LOCATION: u16 = 0x0006;
/// Core messaging: identity contact card.
pub const TYPE_CONTACT_CARD: u16 = 0x0007;
/// Core messaging: poll.
pub const TYPE_POLL: u16 = 0x0008;
/// Core messaging: poll vote.
pub const TYPE_POLL_VOTE: u16 = 0x0009;
/// Core messaging: ephemeral call signaling.
pub const TYPE_CALL_SIGNAL: u16 = 0x000A;

/// Identity: self-authored user metadata.
pub const TYPE_USER_META: u16 = 0x0101;
/// Identity: personal status/story pin.
pub const TYPE_USER_STATUS: u16 = 0x0102;
/// Identity: self-signed, optionally IdentityIssuer-cosigned and affiliated profile snapshot.
pub const TYPE_IDENTITY: u16 = 0x0103;

/// Trust: vouch for a target public key.
pub const TYPE_TRUST_VOUCH: u16 = 0x0201;
/// Trust: flag a target public key.
pub const TYPE_TRUST_FLAG: u16 = 0x0202;
/// Trust: signed whitelist/blacklist feed pointer.
pub const TYPE_CURATOR_LIST: u16 = 0x0203;
/// Trust: Moderator-signed semantic moderation action (compact 38-byte payload).
pub const TYPE_MODERATION_ACTION: u16 = 0x0204;

/// Room: signed room metadata.
pub const TYPE_ROOM_META: u16 = 0x0301;
/// Room: signed room rules.
pub const TYPE_ROOM_RULES: u16 = 0x0302;
/// Room: membership/moderation role action.
pub const TYPE_ROOM_MEMBER: u16 = 0x0303;
/// Room: signed room authority rotation.
pub const TYPE_ROOM_ROTATE: u16 = 0x0304;
/// Room: signed pin/unpin action.
pub const TYPE_ROOM_PIN: u16 = 0x0305;
/// Room: official room announcement.
pub const TYPE_ROOM_ANNOUNCE: u16 = 0x0306;
/// Room: fork lineage claim.
pub const TYPE_ROOM_FORK: u16 = 0x0307;
/// Room: signed control state checkpoint.
pub const TYPE_ROOM_STATE_CHECKPOINT: u16 = 0x0308;
/// Room: signed RoomGenesis with Home Server hints and creator kind.
pub const TYPE_ROOM_GENESIS: u16 = 0x0309;
/// Room: dual-signed RoomSequencerCert lease with monotonic epoch.
pub const TYPE_ROOM_SEQUENCER_CERT: u16 = 0x030A;
/// Room: partition-healing MergeEnvelope referencing both branch tips.
pub const TYPE_ROOM_MERGE: u16 = 0x030B;

/// Directory: relay endpoint announcement.
pub const TYPE_RELAY_ANNOUNCE: u16 = 0x0401;
/// Directory: asset market pointer.
pub const TYPE_ASSET_MARKET: u16 = 0x0402;
/// Directory: app market pointer.
pub const TYPE_APP_MARKET: u16 = 0x0403;
/// Directory: DirectoryCurator-signed listing/Sponsored placement.
pub const TYPE_DIRECTORY_LISTING: u16 = 0x0404;

/// Report: software bug report.
pub const TYPE_REPORT_BUG: u16 = 0x0501;
/// Report: opt-in telemetry.
pub const TYPE_REPORT_TELEMETRY: u16 = 0x0502;
/// Report: abuse report.
pub const TYPE_REPORT_ABUSE: u16 = 0x0503;
/// Report: objective fault/equivocation evidence.
pub const TYPE_REPORT_FAULT: u16 = 0x0504;
/// Report: manual human-written report.
pub const TYPE_REPORT_MANUAL: u16 = 0x0505;

/// Global Protocol 1.0 envelope class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EnvelopeClass {
    /// `0x0001..=0x00FF`
    Event,
    /// `0x0100..=0x01FF`
    User,
    /// `0x0200..=0x02FF`
    Trust,
    /// `0x0300..=0x03FF`
    Room,
    /// `0x0400..=0x04FF`
    Directory,
    /// `0x0500..=0x05FF`
    Report,
}

impl EnvelopeClass {
    /// Derive a class block from a global type ID.
    pub const fn from_type_id(type_id: u16) -> Option<Self> {
        match type_id {
            0x0001..=0x00FF => Some(Self::Event),
            0x0100..=0x01FF => Some(Self::User),
            0x0200..=0x02FF => Some(Self::Trust),
            0x0300..=0x03FF => Some(Self::Room),
            0x0400..=0x04FF => Some(Self::Directory),
            0x0500..=0x05FF => Some(Self::Report),
            _ => None,
        }
    }

    /// Human-readable class name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Event => "EVENT",
            Self::User => "USER",
            Self::Trust => "TRUST",
            Self::Room => "ROOM",
            Self::Directory => "DIRECTORY",
            Self::Report => "REPORT",
        }
    }
}

/// Parsed standard Toloo Protocol 1.0 type ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TypeId {
    Private,
    Message,
    Reaction,
    Tombstone,
    Sticker,
    Location,
    ContactCard,
    Poll,
    PollVote,
    CallSignal,
    UserMeta,
    UserStatus,
    Identity,
    TrustVouch,
    TrustFlag,
    CuratorList,
    ModerationAction,
    RoomMeta,
    RoomRules,
    RoomMember,
    RoomRotate,
    RoomPin,
    RoomAnnounce,
    RoomFork,
    RoomStateCheckpoint,
    RoomGenesis,
    RoomSequencerCert,
    RoomMerge,
    RelayAnnounce,
    AssetMarket,
    AppMarket,
    DirectoryListing,
    ReportBug,
    ReportTelemetry,
    ReportAbuse,
    ReportFault,
    ReportManual,
}

impl TypeId {
    /// Decode an assigned global type ID. Unassigned IDs return `None`.
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            TYPE_PRIVATE => Some(Self::Private),
            TYPE_MESSAGE => Some(Self::Message),
            TYPE_REACTION => Some(Self::Reaction),
            TYPE_TOMBSTONE => Some(Self::Tombstone),
            TYPE_STICKER => Some(Self::Sticker),
            TYPE_LOCATION => Some(Self::Location),
            TYPE_CONTACT_CARD => Some(Self::ContactCard),
            TYPE_POLL => Some(Self::Poll),
            TYPE_POLL_VOTE => Some(Self::PollVote),
            TYPE_CALL_SIGNAL => Some(Self::CallSignal),
            TYPE_USER_META => Some(Self::UserMeta),
            TYPE_USER_STATUS => Some(Self::UserStatus),
            TYPE_IDENTITY => Some(Self::Identity),
            TYPE_TRUST_VOUCH => Some(Self::TrustVouch),
            TYPE_TRUST_FLAG => Some(Self::TrustFlag),
            TYPE_CURATOR_LIST => Some(Self::CuratorList),
            TYPE_MODERATION_ACTION => Some(Self::ModerationAction),
            TYPE_ROOM_META => Some(Self::RoomMeta),
            TYPE_ROOM_RULES => Some(Self::RoomRules),
            TYPE_ROOM_MEMBER => Some(Self::RoomMember),
            TYPE_ROOM_ROTATE => Some(Self::RoomRotate),
            TYPE_ROOM_PIN => Some(Self::RoomPin),
            TYPE_ROOM_ANNOUNCE => Some(Self::RoomAnnounce),
            TYPE_ROOM_FORK => Some(Self::RoomFork),
            TYPE_ROOM_STATE_CHECKPOINT => Some(Self::RoomStateCheckpoint),
            TYPE_ROOM_GENESIS => Some(Self::RoomGenesis),
            TYPE_ROOM_SEQUENCER_CERT => Some(Self::RoomSequencerCert),
            TYPE_ROOM_MERGE => Some(Self::RoomMerge),
            TYPE_RELAY_ANNOUNCE => Some(Self::RelayAnnounce),
            TYPE_ASSET_MARKET => Some(Self::AssetMarket),
            TYPE_APP_MARKET => Some(Self::AppMarket),
            TYPE_DIRECTORY_LISTING => Some(Self::DirectoryListing),
            TYPE_REPORT_BUG => Some(Self::ReportBug),
            TYPE_REPORT_TELEMETRY => Some(Self::ReportTelemetry),
            TYPE_REPORT_ABUSE => Some(Self::ReportAbuse),
            TYPE_REPORT_FAULT => Some(Self::ReportFault),
            TYPE_REPORT_MANUAL => Some(Self::ReportManual),
            _ => None,
        }
    }

    /// Encode as its global wire `u16`.
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::Private => TYPE_PRIVATE,
            Self::Message => TYPE_MESSAGE,
            Self::Reaction => TYPE_REACTION,
            Self::Tombstone => TYPE_TOMBSTONE,
            Self::Sticker => TYPE_STICKER,
            Self::Location => TYPE_LOCATION,
            Self::ContactCard => TYPE_CONTACT_CARD,
            Self::Poll => TYPE_POLL,
            Self::PollVote => TYPE_POLL_VOTE,
            Self::CallSignal => TYPE_CALL_SIGNAL,
            Self::UserMeta => TYPE_USER_META,
            Self::UserStatus => TYPE_USER_STATUS,
            Self::Identity => TYPE_IDENTITY,
            Self::TrustVouch => TYPE_TRUST_VOUCH,
            Self::TrustFlag => TYPE_TRUST_FLAG,
            Self::CuratorList => TYPE_CURATOR_LIST,
            Self::ModerationAction => TYPE_MODERATION_ACTION,
            Self::RoomMeta => TYPE_ROOM_META,
            Self::RoomRules => TYPE_ROOM_RULES,
            Self::RoomMember => TYPE_ROOM_MEMBER,
            Self::RoomRotate => TYPE_ROOM_ROTATE,
            Self::RoomPin => TYPE_ROOM_PIN,
            Self::RoomAnnounce => TYPE_ROOM_ANNOUNCE,
            Self::RoomFork => TYPE_ROOM_FORK,
            Self::RoomStateCheckpoint => TYPE_ROOM_STATE_CHECKPOINT,
            Self::RoomGenesis => TYPE_ROOM_GENESIS,
            Self::RoomSequencerCert => TYPE_ROOM_SEQUENCER_CERT,
            Self::RoomMerge => TYPE_ROOM_MERGE,
            Self::RelayAnnounce => TYPE_RELAY_ANNOUNCE,
            Self::AssetMarket => TYPE_ASSET_MARKET,
            Self::AppMarket => TYPE_APP_MARKET,
            Self::DirectoryListing => TYPE_DIRECTORY_LISTING,
            Self::ReportBug => TYPE_REPORT_BUG,
            Self::ReportTelemetry => TYPE_REPORT_TELEMETRY,
            Self::ReportAbuse => TYPE_REPORT_ABUSE,
            Self::ReportFault => TYPE_REPORT_FAULT,
            Self::ReportManual => TYPE_REPORT_MANUAL,
        }
    }

    /// Class block containing this type.
    pub const fn class(self) -> EnvelopeClass {
        match self {
            Self::Private
            | Self::Message
            | Self::Reaction
            | Self::Tombstone
            | Self::Sticker
            | Self::Location
            | Self::ContactCard
            | Self::Poll
            | Self::PollVote
            | Self::CallSignal => EnvelopeClass::Event,
            Self::UserMeta | Self::UserStatus | Self::Identity => EnvelopeClass::User,
            Self::TrustVouch | Self::TrustFlag | Self::CuratorList | Self::ModerationAction => {
                EnvelopeClass::Trust
            }
            Self::RoomMeta
            | Self::RoomRules
            | Self::RoomMember
            | Self::RoomRotate
            | Self::RoomPin
            | Self::RoomAnnounce
            | Self::RoomFork
            | Self::RoomStateCheckpoint
            | Self::RoomGenesis
            | Self::RoomSequencerCert
            | Self::RoomMerge => EnvelopeClass::Room,
            Self::RelayAnnounce | Self::AssetMarket | Self::AppMarket | Self::DirectoryListing => {
                EnvelopeClass::Directory
            }
            Self::ReportBug
            | Self::ReportTelemetry
            | Self::ReportAbuse
            | Self::ReportFault
            | Self::ReportManual => EnvelopeClass::Report,
        }
    }

    /// Whether this is the Private (`0x0001`) encrypted wrapper.
    pub const fn is_private(self) -> bool {
        matches!(self, Self::Private)
    }

    /// Whether this EVENT type carries an optional 36-byte ReplyHeader.
    pub const fn supports_reply(self) -> bool {
        matches!(
            self,
            Self::Message | Self::Sticker | Self::Location | Self::ContactCard | Self::Poll
        )
    }

    /// Public room content events require Depth 2 to commit.
    pub const fn is_public_room_content(self) -> bool {
        matches!(
            self,
            Self::Message
                | Self::Reaction
                | Self::Tombstone
                | Self::Sticker
                | Self::Location
                | Self::ContactCard
                | Self::Poll
                | Self::PollVote
        )
    }
}

/// Room access policy, stored in `RoomRules.access_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AccessMode {
    /// `0`: anyone with the room key may participate.
    Open = 0,
    /// `1`: only allowlisted identities may participate.
    AllowlistOnly = 1,
}

impl AccessMode {
    /// Decode a wire access mode byte.
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Open),
            1 => Some(Self::AllowlistOnly),
            _ => None,
        }
    }

    /// Wire byte for this access mode.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Membership/moderation role, stored in `RoomMember.role`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MemberRole {
    /// `0`: banned from the room.
    Banned = 0,
    /// `1`: regular member.
    Member = 1,
    /// `2`: moderator allowed to issue tombstones.
    Moderator = 2,
}

impl MemberRole {
    /// Decode a wire role byte.
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Banned),
            1 => Some(Self::Member),
            2 => Some(Self::Moderator),
            _ => None,
        }
    }

    /// Wire byte for this role.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Invalid header flag combination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlagError {
    /// Unassigned flag bits `0xFFE0` are set.
    ReservedBits,
    /// `BURN_AFTER_READ` is only legal on a private inner header.
    BurnAfterReadOnOuterHeader,
    /// `HAS_REPLY` on the outer Private wrapper is illegal; use inner flags.
    ReplyOnPrivateOuter,
    /// `HAS_REPLY` is set on an event type without a ReplyHeader payload.
    ReplyUnsupported,
    /// `SPONSORED` requires Message depth-2 room authority.
    SponsoredRequiresRoomAuthority,
    /// Ad / Sponsored badge flag is only valid on Message envelopes.
    AdRequiresMessage,
    /// `CallSignal` requires `EPHEMERAL_NO_STORE`.
    CallSignalRequiresEphemeral,
    /// The event ID is not in the Protocol 1.0 registry.
    UnknownEvent,
}

impl fmt::Display for FlagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ReservedBits => "unassigned EVENT flag bits must be zero",
            Self::BurnAfterReadOnOuterHeader => {
                "BURN_AFTER_READ is only valid on private inner headers"
            }
            Self::ReplyOnPrivateOuter => "HAS_REPLY must be placed on the private inner header",
            Self::ReplyUnsupported => "HAS_REPLY is unsupported for this event type",
            Self::SponsoredRequiresRoomAuthority => {
                "SPONSORED requires a Message with depth-2 room authority"
            }
            Self::AdRequiresMessage => "Ad/Sponsored flag is only valid on Message events",
            Self::CallSignalRequiresEphemeral => "CallSignal requires EPHEMERAL_NO_STORE",
            Self::UnknownEvent => "unknown event type",
        })
    }
}

impl std::error::Error for FlagError {}

/// Validate flags for an EVENT type that is not yet known to this node.
///
/// Unknown dynamic types may declare `HAS_REPLY` in their future schema, so it
/// is preserved; universally invalid outer combinations are rejected.
pub fn validate_unknown_event_flags(flags: u16) -> Result<(), FlagError> {
    if flags & FLAG_RESERVED_MASK != 0 {
        return Err(FlagError::ReservedBits);
    }
    if flags & FLAG_BURN_AFTER_READ != 0 {
        return Err(FlagError::BurnAfterReadOnOuterHeader);
    }
    if flags & FLAG_SPONSORED != 0 {
        return Err(FlagError::SponsoredRequiresRoomAuthority);
    }
    Ok(())
}

/// Validate frozen flag semantics for an EVENT header or private inner header.
pub fn validate_flags(
    type_id: u16,
    flags: u16,
    has_depth2: bool,
    inner: bool,
) -> Result<(), FlagError> {
    let ty = TypeId::from_u16(type_id).ok_or(FlagError::UnknownEvent)?;
    if flags & FLAG_RESERVED_MASK != 0 {
        return Err(FlagError::ReservedBits);
    }
    if !inner && flags & FLAG_BURN_AFTER_READ != 0 {
        return Err(FlagError::BurnAfterReadOnOuterHeader);
    }
    if flags & FLAG_HAS_REPLY != 0 {
        if !inner && ty.is_private() {
            return Err(FlagError::ReplyOnPrivateOuter);
        }
        if !ty.supports_reply() {
            return Err(FlagError::ReplyUnsupported);
        }
    }
    if flags & FLAG_SPONSORED != 0 && (ty != TypeId::Message || !has_depth2) {
        return Err(FlagError::SponsoredRequiresRoomAuthority);
    }
    if flags & FLAG_AD_SPONSORED != 0 && ty != TypeId::Message {
        return Err(FlagError::AdRequiresMessage);
    }
    if ty == TypeId::CallSignal && flags & FLAG_EPHEMERAL_NO_STORE == 0 {
        return Err(FlagError::CallSignalRequiresEphemeral);
    }
    Ok(())
}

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
/// Minimal `Message` framing bytes: empty Text entity count + attach_kind.
pub const MESSAGE_FRAMING_BYTES: usize = 4;
/// Maximum homogeneous items in one grouped media album.
pub const MAX_MEDIA_GROUP_ITEMS: u8 = 10;
/// Maximum RoomRules.min_pow_bits leading-zero target.
pub const MAX_POW_BITS: u8 = 32;
/// First dynamic EVENT type ID after the six frozen core EVENT types.
pub const FIRST_DYNAMIC_EVENT_TYPE: u16 = 0x0007;

/// Media kind inside a `Message` media attachment.
pub const MEDIA_KIND_PHOTO: u8 = 0x01;
/// Video, GIF, or animated WebP attachment.
pub const MEDIA_KIND_VIDEO: u8 = 0x02;
/// Audio or music attachment.
pub const MEDIA_KIND_AUDIO: u8 = 0x03;
/// Document attachment.
pub const MEDIA_KIND_DOCUMENT: u8 = 0x04;
/// Sticker attachment.
pub const MEDIA_KIND_STICKER: u8 = 0x05;

/// Core messaging: Private end-to-end encrypted wrapper.
pub const TYPE_PRIVATE: u16 = 0x0001;
/// Core messaging: unified timeline Message (text + attachment union).
pub const TYPE_MESSAGE: u16 = 0x0002;
/// Core messaging: emoji reaction to a target eid.
pub const TYPE_REACTION: u16 = 0x0003;
/// Core messaging: signed author/room-authority tombstone.
pub const TYPE_TOMBSTONE: u16 = 0x0004;
/// Core messaging: poll vote state-mutation event.
pub const TYPE_POLL_VOTE: u16 = 0x0005;
/// Core messaging: ephemeral call signaling.
pub const TYPE_CALL_SIGNAL: u16 = 0x0006;

/// Identity: self-authored unified Identity profile.
pub const TYPE_IDENTITY: u16 = 0x0101;
/// Identity: personal status/story pin.
pub const TYPE_USER_STATUS: u16 = 0x0102;

/// Trust: unified revocable TrustStatement (Revoke/Vouch/Flag).
pub const TYPE_TRUST_STATEMENT: u16 = 0x0201;
/// Trust: signed whitelist/blacklist feed pointer.
pub const TYPE_CURATOR_LIST: u16 = 0x0203;
/// Trust: Moderator-signed semantic moderation action.
pub const TYPE_MODERATION_ACTION: u16 = 0x0204;

/// Room: signed room metadata.
pub const TYPE_ROOM_META: u16 = 0x0301;
/// Room: signed room rules.
pub const TYPE_ROOM_RULES: u16 = 0x0302;
/// Room: membership/moderation state transition.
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
/// Directory: unified sticker/emoji/theme/mini-app catalog pointer.
pub const TYPE_DIRECTORY_CATALOG: u16 = 0x0402;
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
    Event,
    User,
    Trust,
    Room,
    Directory,
    Report,
}

impl EnvelopeClass {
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
    PollVote,
    CallSignal,
    Identity,
    UserStatus,
    TrustStatement,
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
    DirectoryCatalog,
    DirectoryListing,
    ReportBug,
    ReportTelemetry,
    ReportAbuse,
    ReportFault,
    ReportManual,
}

impl TypeId {
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            TYPE_PRIVATE => Some(Self::Private),
            TYPE_MESSAGE => Some(Self::Message),
            TYPE_REACTION => Some(Self::Reaction),
            TYPE_TOMBSTONE => Some(Self::Tombstone),
            TYPE_POLL_VOTE => Some(Self::PollVote),
            TYPE_CALL_SIGNAL => Some(Self::CallSignal),
            TYPE_IDENTITY => Some(Self::Identity),
            TYPE_USER_STATUS => Some(Self::UserStatus),
            TYPE_TRUST_STATEMENT => Some(Self::TrustStatement),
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
            TYPE_DIRECTORY_CATALOG => Some(Self::DirectoryCatalog),
            TYPE_DIRECTORY_LISTING => Some(Self::DirectoryListing),
            TYPE_REPORT_BUG => Some(Self::ReportBug),
            TYPE_REPORT_TELEMETRY => Some(Self::ReportTelemetry),
            TYPE_REPORT_ABUSE => Some(Self::ReportAbuse),
            TYPE_REPORT_FAULT => Some(Self::ReportFault),
            TYPE_REPORT_MANUAL => Some(Self::ReportManual),
            _ => None,
        }
    }

    pub const fn as_u16(self) -> u16 {
        match self {
            Self::Private => TYPE_PRIVATE,
            Self::Message => TYPE_MESSAGE,
            Self::Reaction => TYPE_REACTION,
            Self::Tombstone => TYPE_TOMBSTONE,
            Self::PollVote => TYPE_POLL_VOTE,
            Self::CallSignal => TYPE_CALL_SIGNAL,
            Self::Identity => TYPE_IDENTITY,
            Self::UserStatus => TYPE_USER_STATUS,
            Self::TrustStatement => TYPE_TRUST_STATEMENT,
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
            Self::DirectoryCatalog => TYPE_DIRECTORY_CATALOG,
            Self::DirectoryListing => TYPE_DIRECTORY_LISTING,
            Self::ReportBug => TYPE_REPORT_BUG,
            Self::ReportTelemetry => TYPE_REPORT_TELEMETRY,
            Self::ReportAbuse => TYPE_REPORT_ABUSE,
            Self::ReportFault => TYPE_REPORT_FAULT,
            Self::ReportManual => TYPE_REPORT_MANUAL,
        }
    }

    pub const fn class(self) -> EnvelopeClass {
        match self {
            Self::Private
            | Self::Message
            | Self::Reaction
            | Self::Tombstone
            | Self::PollVote
            | Self::CallSignal => EnvelopeClass::Event,
            Self::Identity | Self::UserStatus => EnvelopeClass::User,
            Self::TrustStatement | Self::CuratorList | Self::ModerationAction => {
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
            Self::RelayAnnounce | Self::DirectoryCatalog | Self::DirectoryListing => {
                EnvelopeClass::Directory
            }
            Self::ReportBug
            | Self::ReportTelemetry
            | Self::ReportAbuse
            | Self::ReportFault
            | Self::ReportManual => EnvelopeClass::Report,
        }
    }

    pub const fn is_private(self) -> bool {
        matches!(self, Self::Private)
    }

    pub const fn supports_reply(self) -> bool {
        matches!(self, Self::Message)
    }

    pub const fn is_public_room_content(self) -> bool {
        matches!(
            self,
            Self::Message | Self::Reaction | Self::Tombstone | Self::PollVote
        )
    }
}

/// Room access policy, stored in `RoomRules.access_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AccessMode {
    Open = 0,
    AllowlistOnly = 1,
}

impl AccessMode {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Open),
            1 => Some(Self::AllowlistOnly),
            _ => None,
        }
    }
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Membership/moderation state, stored in `RoomMember.member_state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MemberState {
    None = 0,
    Banned = 1,
    Member = 2,
    Moderator = 3,
}

impl MemberState {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::None),
            1 => Some(Self::Banned),
            2 => Some(Self::Member),
            3 => Some(Self::Moderator),
            _ => None,
        }
    }
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Invalid header flag combination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlagError {
    ReservedBits,
    BurnAfterReadOnOuterHeader,
    BurnAfterReadRequiresDuration,
    BurnAfterReadOnNonPrivate,
    ReplyOnPrivateOuter,
    InvalidPrivateOuterFlags,
    ReplyUnsupported,
    SponsoredRequiresRoomAuthority,
    SponsoredInvalidInPrivate,
    AdRequiresMessage,
    CallSignalRequiresEphemeral,
    UnknownEvent,
}

impl fmt::Display for FlagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ReservedBits => "unassigned EVENT flag bits must be zero",
            Self::BurnAfterReadOnOuterHeader => {
                "BURN_AFTER_READ is only valid on private inner headers"
            }
            Self::BurnAfterReadRequiresDuration => "BURN_AFTER_READ requires burn_after_sec > 0",
            Self::BurnAfterReadOnNonPrivate => {
                "BURN_AFTER_READ is only valid on Private inner events"
            }
            Self::ReplyOnPrivateOuter => "HAS_REPLY must be placed on the private inner header",
            Self::InvalidPrivateOuterFlags => "outer Private flags may only set EPHEMERAL_NO_STORE",
            Self::ReplyUnsupported => "HAS_REPLY is unsupported for this event type",
            Self::SponsoredRequiresRoomAuthority => {
                "SPONSORED requires a Message with depth-2 room authority"
            }
            Self::SponsoredInvalidInPrivate => "SPONSORED is invalid inside Private",
            Self::AdRequiresMessage => "Ad/Sponsored flag is only valid on Message events",
            Self::CallSignalRequiresEphemeral => "CallSignal requires EPHEMERAL_NO_STORE",
            Self::UnknownEvent => "unknown event type",
        })
    }
}
impl std::error::Error for FlagError {}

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
    if ty.is_private() && !inner && flags & !FLAG_EPHEMERAL_NO_STORE != 0 {
        if flags & FLAG_HAS_REPLY != 0 {
            return Err(FlagError::ReplyOnPrivateOuter);
        }
        return Err(FlagError::InvalidPrivateOuterFlags);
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
    if flags & FLAG_SPONSORED != 0 {
        if inner {
            return Err(FlagError::SponsoredInvalidInPrivate);
        }
        if ty != TypeId::Message || !has_depth2 {
            return Err(FlagError::SponsoredRequiresRoomAuthority);
        }
    }
    if flags & FLAG_AD_SPONSORED != 0 && ty != TypeId::Message {
        return Err(FlagError::AdRequiresMessage);
    }
    if ty == TypeId::CallSignal && flags & FLAG_EPHEMERAL_NO_STORE == 0 {
        return Err(FlagError::CallSignalRequiresEphemeral);
    }
    Ok(())
}

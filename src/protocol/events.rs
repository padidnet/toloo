//! Frozen v0.3 event registry, room vocabulary, and header flag rules.

use core::fmt;

use crate::protocol::envelope::{
    FLAG_BURN_AFTER_READ, FLAG_EPHEMERAL_NO_STORE, FLAG_HAS_REPLY, FLAG_RESERVED_MASK,
    FLAG_SPONSORED,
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
pub const EVENT_TYPE_PRIVATE: u16 = 0x0001;
/// Core messaging: text + optional media attachment / album.
pub const EVENT_TYPE_MESSAGE: u16 = 0x0002;
/// Core messaging: emoji reaction to a target eid.
pub const EVENT_TYPE_REACTION: u16 = 0x0003;
/// Core messaging: signed author/room-authority tombstone.
pub const EVENT_TYPE_TOMBSTONE: u16 = 0x0004;
/// Core messaging: sticker.
pub const EVENT_TYPE_STICKER: u16 = 0x0005;
/// Core messaging: static coordinates pin.
pub const EVENT_TYPE_LOCATION: u16 = 0x0006;
/// Core messaging: identity contact card.
pub const EVENT_TYPE_CONTACT_CARD: u16 = 0x0007;
/// Core messaging: poll.
pub const EVENT_TYPE_POLL: u16 = 0x0010;
/// Core messaging: poll vote.
pub const EVENT_TYPE_POLL_VOTE: u16 = 0x0011;
/// Identity: user metadata.
pub const EVENT_TYPE_USER_META: u16 = 0x0101;
/// Trust: vouch for a target public key.
pub const EVENT_TYPE_TRUST_VOUCH: u16 = 0x0102;
/// Trust: flag a target public key.
pub const EVENT_TYPE_TRUST_FLAG: u16 = 0x0103;
/// Trust: signed whitelist/blacklist feed.
pub const EVENT_TYPE_CURATOR_LIST: u16 = 0x0104;
/// Market: one-click sticker/emoji/theme pack.
pub const EVENT_TYPE_ASSET_MARKET: u16 = 0x0105;
/// Gossip: relay backup URI announcement.
pub const EVENT_TYPE_RELAY_ANNOUNCE: u16 = 0x0106;
/// Room: signed room metadata.
pub const EVENT_TYPE_ROOM_META: u16 = 0x0110;
/// Room: signed pin/unpin action.
pub const EVENT_TYPE_ROOM_PIN: u16 = 0x0111;
/// Room: signed room rules.
pub const EVENT_TYPE_ROOM_RULES: u16 = 0x0112;
/// Room: signed room authority rotation.
pub const EVENT_TYPE_ROOM_ROTATE: u16 = 0x0113;
/// Room: signed membership/moderation role assignment.
pub const EVENT_TYPE_ROOM_MEMBER: u16 = 0x0114;
/// Apps: one-click mini-app directory.
pub const EVENT_TYPE_APP_MARKET: u16 = 0x0201;
/// Ephemeral: encrypted call signaling.
pub const EVENT_TYPE_CALL_SIGNAL: u16 = 0x0301;
/// Start of third-party custom extension IDs.
pub const EVENT_TYPE_CUSTOM_START: u16 = 0x8000;
/// End of third-party custom extension IDs.
pub const EVENT_TYPE_CUSTOM_END: u16 = 0xFFFF;

/// Parsed event type from the frozen v0.3 registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventType {
    /// `0x0001` private wrapper.
    Private,
    /// `0x0002` message.
    Message,
    /// `0x0003` reaction.
    Reaction,
    /// `0x0004` tombstone.
    Tombstone,
    /// `0x0005` sticker.
    Sticker,
    /// `0x0006` location.
    Location,
    /// `0x0007` contact card.
    ContactCard,
    /// `0x0010` poll.
    Poll,
    /// `0x0011` poll vote.
    PollVote,
    /// `0x0101` user metadata.
    UserMeta,
    /// `0x0102` trust vouch.
    TrustVouch,
    /// `0x0103` trust flag.
    TrustFlag,
    /// `0x0104` curator list.
    CuratorList,
    /// `0x0105` asset market.
    AssetMarket,
    /// `0x0106` relay announce.
    RelayAnnounce,
    /// `0x0110` room metadata.
    RoomMeta,
    /// `0x0111` room pin.
    RoomPin,
    /// `0x0112` room rules.
    RoomRules,
    /// `0x0113` room rotate.
    RoomRotate,
    /// `0x0114` room member.
    RoomMember,
    /// `0x0201` app market.
    AppMarket,
    /// `0x0301` call signal.
    CallSignal,
    /// `0x8000..=0xFFFF` custom extension event.
    Custom(u16),
}

impl EventType {
    /// Decode a wire event ID. Undefined/reserved IDs return `None`.
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            EVENT_TYPE_PRIVATE => Some(Self::Private),
            EVENT_TYPE_MESSAGE => Some(Self::Message),
            EVENT_TYPE_REACTION => Some(Self::Reaction),
            EVENT_TYPE_TOMBSTONE => Some(Self::Tombstone),
            EVENT_TYPE_STICKER => Some(Self::Sticker),
            EVENT_TYPE_LOCATION => Some(Self::Location),
            EVENT_TYPE_CONTACT_CARD => Some(Self::ContactCard),
            EVENT_TYPE_POLL => Some(Self::Poll),
            EVENT_TYPE_POLL_VOTE => Some(Self::PollVote),
            EVENT_TYPE_USER_META => Some(Self::UserMeta),
            EVENT_TYPE_TRUST_VOUCH => Some(Self::TrustVouch),
            EVENT_TYPE_TRUST_FLAG => Some(Self::TrustFlag),
            EVENT_TYPE_CURATOR_LIST => Some(Self::CuratorList),
            EVENT_TYPE_ASSET_MARKET => Some(Self::AssetMarket),
            EVENT_TYPE_RELAY_ANNOUNCE => Some(Self::RelayAnnounce),
            EVENT_TYPE_ROOM_META => Some(Self::RoomMeta),
            EVENT_TYPE_ROOM_PIN => Some(Self::RoomPin),
            EVENT_TYPE_ROOM_RULES => Some(Self::RoomRules),
            EVENT_TYPE_ROOM_ROTATE => Some(Self::RoomRotate),
            EVENT_TYPE_ROOM_MEMBER => Some(Self::RoomMember),
            EVENT_TYPE_APP_MARKET => Some(Self::AppMarket),
            EVENT_TYPE_CALL_SIGNAL => Some(Self::CallSignal),
            EVENT_TYPE_CUSTOM_START..=EVENT_TYPE_CUSTOM_END => Some(Self::Custom(raw)),
            _ => None,
        }
    }

    /// Encode this event type as its wire `u16`.
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::Private => EVENT_TYPE_PRIVATE,
            Self::Message => EVENT_TYPE_MESSAGE,
            Self::Reaction => EVENT_TYPE_REACTION,
            Self::Tombstone => EVENT_TYPE_TOMBSTONE,
            Self::Sticker => EVENT_TYPE_STICKER,
            Self::Location => EVENT_TYPE_LOCATION,
            Self::ContactCard => EVENT_TYPE_CONTACT_CARD,
            Self::Poll => EVENT_TYPE_POLL,
            Self::PollVote => EVENT_TYPE_POLL_VOTE,
            Self::UserMeta => EVENT_TYPE_USER_META,
            Self::TrustVouch => EVENT_TYPE_TRUST_VOUCH,
            Self::TrustFlag => EVENT_TYPE_TRUST_FLAG,
            Self::CuratorList => EVENT_TYPE_CURATOR_LIST,
            Self::AssetMarket => EVENT_TYPE_ASSET_MARKET,
            Self::RelayAnnounce => EVENT_TYPE_RELAY_ANNOUNCE,
            Self::RoomMeta => EVENT_TYPE_ROOM_META,
            Self::RoomPin => EVENT_TYPE_ROOM_PIN,
            Self::RoomRules => EVENT_TYPE_ROOM_RULES,
            Self::RoomRotate => EVENT_TYPE_ROOM_ROTATE,
            Self::RoomMember => EVENT_TYPE_ROOM_MEMBER,
            Self::AppMarket => EVENT_TYPE_APP_MARKET,
            Self::CallSignal => EVENT_TYPE_CALL_SIGNAL,
            Self::Custom(raw) => raw,
        }
    }

    /// Whether this is the Private (`0x0001`) encrypted wrapper.
    pub const fn is_private(self) -> bool {
        matches!(self, Self::Private)
    }

    /// Whether this event carries an optional 36-byte `ReplyHeader` first.
    pub const fn supports_reply(self) -> bool {
        matches!(
            self,
            Self::Message | Self::Sticker | Self::Location | Self::ContactCard | Self::Poll
        )
    }

    /// Public room content events (`0x0002..=0x0011`) require Depth 2 to commit.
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
    /// Bits `0xE0` are reserved and must be zero.
    ReservedBits,
    /// `BURN_AFTER_READ` is only legal on a private inner header.
    BurnAfterReadOnOuterHeader,
    /// `HAS_REPLY` on the outer Private wrapper is illegal; use inner flags.
    ReplyOnPrivateOuter,
    /// `HAS_REPLY` is set on an event type without a ReplyHeader payload.
    ReplyUnsupported,
    /// `SPONSORED` requires Message depth-2 room authority.
    SponsoredRequiresRoomAuthority,
    /// `CallSignal` requires `EPHEMERAL_NO_STORE`.
    CallSignalRequiresEphemeral,
    /// The event ID is not in the frozen registry.
    UnknownEvent,
}

impl fmt::Display for FlagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ReservedBits => "reserved header flag bits 0xE0 must be zero",
            Self::BurnAfterReadOnOuterHeader => {
                "BURN_AFTER_READ is only valid on private inner headers"
            }
            Self::ReplyOnPrivateOuter => "HAS_REPLY must be placed on the private inner header",
            Self::ReplyUnsupported => "HAS_REPLY is unsupported for this event type",
            Self::SponsoredRequiresRoomAuthority => {
                "SPONSORED requires a Message with depth-2 room authority"
            }
            Self::CallSignalRequiresEphemeral => "CallSignal requires EPHEMERAL_NO_STORE",
            Self::UnknownEvent => "unknown event type",
        })
    }
}

impl std::error::Error for FlagError {}

/// Validate frozen flag semantics for an outer header or private inner header.
///
/// `has_depth2` is true only for committed public room envelopes. `inner` is
/// true for the decrypted 5-byte private inner header, where `BURN_AFTER_READ`
/// is permitted.
pub fn validate_flags(
    event_type: u16,
    flags: u8,
    has_depth2: bool,
    inner: bool,
) -> Result<(), FlagError> {
    let event = EventType::from_u16(event_type).ok_or(FlagError::UnknownEvent)?;
    if flags & FLAG_RESERVED_MASK != 0 {
        return Err(FlagError::ReservedBits);
    }
    if !inner && flags & FLAG_BURN_AFTER_READ != 0 {
        return Err(FlagError::BurnAfterReadOnOuterHeader);
    }
    if flags & FLAG_HAS_REPLY != 0 {
        if !inner && event.is_private() {
            return Err(FlagError::ReplyOnPrivateOuter);
        }
        if !event.supports_reply() {
            return Err(FlagError::ReplyUnsupported);
        }
    }
    if flags & FLAG_SPONSORED != 0 && (event != EventType::Message || !has_depth2) {
        return Err(FlagError::SponsoredRequiresRoomAuthority);
    }
    if event == EventType::CallSignal && flags & FLAG_EPHEMERAL_NO_STORE == 0 {
        return Err(FlagError::CallSignalRequiresEphemeral);
    }
    Ok(())
}

//! Native Protocol 1.0 payload validators for core types.

use core::fmt;

use crate::protocol::asset::{ASSET_FORMAT_JSON, AssetSource, ParsedText};
use crate::protocol::envelope::MAX_PAYLOAD_BYTES;
use crate::protocol::interactions::{PollVotePayload, ReactionPayload};
use crate::protocol::primitives::{
    DirectoryCatalog, EntityProfile, MediaAttachment, PrimitiveError, VerificationBadge,
    parse_message_payload,
};
use crate::protocol::private::MIN_PRIVATE_PAYLOAD_BYTES;
use crate::protocol::types::*;

/// TrustStatement stance: revoke/neutral.
pub const TRUST_STANCE_REVOKE: u8 = 0;
/// TrustStatement stance: vouch.
pub const TRUST_STANCE_VOUCH: u8 = 1;
/// TrustStatement stance: flag.
pub const TRUST_STANCE_FLAG: u8 = 2;
/// Domain for dual-signed RoomRotate new authority signatures.
pub const ROOM_ROTATE_DOMAIN: &[u8] = b"toloo-room-rotate-v1";

/// Core payload validation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadError {
    Truncated,
    TrailingBytes,
    Invalid(&'static str),
}

impl fmt::Display for PayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("payload is truncated"),
            Self::TrailingBytes => f.write_str("payload has trailing bytes"),
            Self::Invalid(reason) => write!(f, "invalid payload: {reason}"),
        }
    }
}
impl std::error::Error for PayloadError {}

impl From<PrimitiveError> for PayloadError {
    fn from(error: PrimitiveError) -> Self {
        match error {
            PrimitiveError::Truncated => Self::Truncated,
            PrimitiveError::TrailingBytes => Self::TrailingBytes,
            _ => Self::Invalid("primitive"),
        }
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
    fn take(&mut self, len: usize) -> Result<&'a [u8], PayloadError> {
        let end = self.pos.checked_add(len).ok_or(PayloadError::Truncated)?;
        let sliced = self
            .data
            .get(self.pos..end)
            .ok_or(PayloadError::Truncated)?;
        self.pos = end;
        Ok(sliced)
    }
    fn u8(&mut self) -> Result<u8, PayloadError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, PayloadError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, PayloadError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, PayloadError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn fixed32(&mut self) -> Result<[u8; 32], PayloadError> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    fn fixed64(&mut self) -> Result<[u8; 64], PayloadError> {
        Ok(self.take(64)?.try_into().unwrap())
    }
    fn bool(&mut self) -> Result<bool, PayloadError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(PayloadError::Invalid("boolean byte")),
        }
    }
    fn utf8_u8(&mut self) -> Result<&'a str, PayloadError> {
        let len = self.u8()? as usize;
        core::str::from_utf8(self.take(len)?).map_err(|_| PayloadError::Invalid("UTF-8"))
    }
    fn utf8_u16(&mut self) -> Result<&'a str, PayloadError> {
        let len = self.u16()? as usize;
        core::str::from_utf8(self.take(len)?).map_err(|_| PayloadError::Invalid("UTF-8"))
    }
    fn text(&mut self) -> Result<(), PayloadError> {
        let (_, used) = ParsedText::parse_prefix(&self.data[self.pos..])
            .map_err(|_| PayloadError::Invalid("Text primitive"))?;
        self.pos += used;
        Ok(())
    }
    fn asset_source(&mut self) -> Result<AssetSource, PayloadError> {
        let (source, used) = AssetSource::parse_prefix(&self.data[self.pos..])
            .map_err(|_| PayloadError::Invalid("AssetSource primitive"))?;
        self.pos += used;
        Ok(source)
    }
    fn badge(&mut self) -> Result<VerificationBadge, PayloadError> {
        let (badge, used) = VerificationBadge::parse_prefix(&self.data[self.pos..])?;
        self.pos += used;
        Ok(badge)
    }
    fn profile(&mut self) -> Result<EntityProfile, PayloadError> {
        let (profile, used) = EntityProfile::parse_prefix(&self.data[self.pos..])?;
        self.pos += used;
        Ok(profile)
    }
    fn media(&mut self) -> Result<MediaAttachment, PayloadError> {
        let (media, used) = MediaAttachment::parse_prefix(&self.data[self.pos..])?;
        self.pos += used;
        Ok(media)
    }
    fn finish(&self) -> Result<(), PayloadError> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(PayloadError::TrailingBytes)
        }
    }
}

/// Parsed `0x0201` TrustStatement fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedTrustStatement {
    pub target_pk: [u8; 32],
    pub stance: u8,
}

/// Parse and validate a `0x0201` TrustStatement payload.
pub fn parse_trust_statement(payload: &[u8]) -> Result<ParsedTrustStatement, PayloadError> {
    let mut reader = Reader::new(payload);
    let target_pk = reader.fixed32()?;
    let stance = reader.u8()?;
    if stance > TRUST_STANCE_FLAG {
        return Err(PayloadError::Invalid("trust stance"));
    }
    reader.text()?;
    reader.finish()?;
    Ok(ParsedTrustStatement { target_pk, stance })
}

/// Parsed `0x0301` RoomMeta fields needed by relays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRoomMeta {
    pub badge: VerificationBadge,
    pub profile: EntityProfile,
    pub channels: Vec<(u16, String)>,
}

/// Parse and validate a `0x0301` RoomMeta payload.
pub fn parse_room_meta(payload: &[u8]) -> Result<ParsedRoomMeta, PayloadError> {
    let mut reader = Reader::new(payload);
    let badge = reader.badge()?;
    let profile = reader.profile()?;
    let channel_count = reader.u8()?;
    let mut seen = std::collections::BTreeSet::new();
    let mut channels = Vec::with_capacity(channel_count as usize);
    for _ in 0..channel_count {
        let channel_id = reader.u16()?;
        if channel_id == 0 || !seen.insert(channel_id) {
            return Err(PayloadError::Invalid("channel id"));
        }
        let name = reader.utf8_u8()?.to_owned();
        if name.is_empty() {
            return Err(PayloadError::Invalid("channel name"));
        }
        channels.push((channel_id, name));
    }
    reader.finish()?;
    Ok(ParsedRoomMeta {
        badge,
        profile,
        channels,
    })
}

/// Compute the `RoomRotate` new-authority signature digest.
pub fn room_rotate_signing_digest(
    signer_pk: &[u8; 32],
    new_room_pk: &[u8; 32],
    revision: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ROOM_ROTATE_DOMAIN);
    hasher.update(signer_pk);
    hasher.update(new_room_pk);
    hasher.update(&revision.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Parsed `0x0304` RoomRotate fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedRoomRotate {
    pub new_room_pk: [u8; 32],
    pub new_room_sig: [u8; 64],
}

/// Parse and validate a `0x0304` RoomRotate payload.
pub fn parse_room_rotate(payload: &[u8]) -> Result<ParsedRoomRotate, PayloadError> {
    let mut reader = Reader::new(payload);
    let new_room_pk = reader.fixed32()?;
    let new_room_sig = reader.fixed64()?;
    if new_room_pk == [0u8; 32] || new_room_sig == [0u8; 64] {
        return Err(PayloadError::Invalid("room rotate fields"));
    }
    reader.text()?;
    reader.finish()?;
    Ok(ParsedRoomRotate {
        new_room_pk,
        new_room_sig,
    })
}

/// Parse a `0x0305` RoomPin payload into `(target_eid, pin_action)`.
pub fn parse_room_pin(payload: &[u8]) -> Result<([u8; 32], u8), PayloadError> {
    let mut reader = Reader::new(payload);
    let target_eid = reader.fixed32()?;
    let pin_action = reader.u8()?;
    if pin_action > 1 {
        return Err(PayloadError::Invalid("pin_action"));
    }
    reader.finish()?;
    Ok((target_eid, pin_action))
}

/// Parse `RoomRules.min_pow_bits` (first payload byte) after full layout validation.
pub fn parse_room_rules_min_pow(payload: &[u8]) -> Result<u8, PayloadError> {
    validate_statement_payload(TYPE_ROOM_RULES, payload)?;
    Ok(payload[0])
}

/// Parse `UserStatus.expires_at_ms` after full layout validation.
pub fn parse_user_status_expires(payload: &[u8]) -> Result<u64, PayloadError> {
    validate_statement_payload(TYPE_USER_STATUS, payload)?;
    Ok(u64::from_le_bytes(payload[..8].try_into().unwrap()))
}

/// Parse `0x0307` RoomFork payload fields, removing the redundant new_room_pk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedRoomFork {
    pub original_room_pk: [u8; 32],
    pub fork_point_seq: u64,
    pub fork_point_eid: [u8; 32],
}

pub fn parse_room_fork(payload: &[u8]) -> Result<ParsedRoomFork, PayloadError> {
    let mut reader = Reader::new(payload);
    let original_room_pk = reader.fixed32()?;
    let fork_point_seq = reader.u64()?;
    let fork_point_eid = reader.fixed32()?;
    reader.text()?;
    reader.finish()?;
    Ok(ParsedRoomFork {
        original_room_pk,
        fork_point_seq,
        fork_point_eid,
    })
}

/// Validate a core EVENT payload layout against its type and flags.
pub fn validate_event_payload(
    type_id: u16,
    flags: u16,
    payload: &[u8],
) -> Result<(), PayloadError> {
    match type_id {
        TYPE_PRIVATE => {
            if payload.len() < MIN_PRIVATE_PAYLOAD_BYTES || payload.len() > MAX_PAYLOAD_BYTES {
                return Err(PayloadError::Invalid("Private payload length"));
            }
        }
        TYPE_MESSAGE => {
            let parsed = parse_message_payload(flags, payload)?;
            let _ = parsed.reply_header;
        }
        TYPE_REACTION => {
            ReactionPayload::parse(payload)?;
        }
        TYPE_TOMBSTONE => {
            let mut reader = Reader::new(payload);
            let _ = reader.fixed32()?;
            reader.finish()?;
        }
        TYPE_POLL_VOTE => {
            PollVotePayload::parse(payload)?;
        }
        TYPE_CALL_SIGNAL => {
            let mut reader = Reader::new(payload);
            reader.take(16)?;
            let _signal_kind = reader.u8()?;
            let _sdp = reader.utf8_u16()?;
            reader.finish()?;
        }
        _ => return Err(PayloadError::Invalid("unknown core EVENT type")),
    }
    Ok(())
}

/// Validate a core USER/TRUST/ROOM/DIRECTORY statement payload layout.
pub fn validate_statement_payload(type_id: u16, payload: &[u8]) -> Result<(), PayloadError> {
    match type_id {
        TYPE_USER_STATUS => {
            let mut reader = Reader::new(payload);
            let _expires = reader.u64()?;
            reader.text()?;
            if reader.bool()? {
                let _ = reader.media()?;
            }
            reader.finish()?;
        }
        TYPE_TRUST_STATEMENT => {
            parse_trust_statement(payload)?;
        }
        TYPE_CURATOR_LIST => {
            let mut reader = Reader::new(payload);
            let kind = reader.u8()?;
            if kind > 1 {
                return Err(PayloadError::Invalid("curator list kind"));
            }
            let source = reader.asset_source()?;
            if source.asset_format != ASSET_FORMAT_JSON {
                return Err(PayloadError::Invalid("curator list source format"));
            }
            reader.finish()?;
        }
        TYPE_ROOM_META => {
            parse_room_meta(payload)?;
        }
        TYPE_ROOM_RULES => {
            let mut reader = Reader::new(payload);
            let min_pow_bits = reader.u8()?;
            if min_pow_bits > MAX_POW_BITS {
                return Err(PayloadError::Invalid("min_pow_bits"));
            }
            let _slow_mode = reader.u16()?;
            let _retention = reader.u32()?;
            let _allow_media = reader.bool()?;
            let access_mode = reader.u8()?;
            if access_mode > 1 {
                return Err(PayloadError::Invalid("access_mode"));
            }
            if reader.bool()? {
                let _ = reader.fixed32()?;
            }
            reader.finish()?;
        }
        TYPE_ROOM_MEMBER => {
            let mut reader = Reader::new(payload);
            let _target = reader.fixed32()?;
            let member_state = reader.u8()?;
            if member_state > 3 {
                return Err(PayloadError::Invalid("member_state"));
            }
            reader.text()?;
            reader.finish()?;
        }
        TYPE_ROOM_ROTATE => {
            parse_room_rotate(payload)?;
        }
        TYPE_ROOM_PIN => {
            parse_room_pin(payload)?;
        }
        TYPE_ROOM_ANNOUNCE => {
            let mut reader = Reader::new(payload);
            let _channel = reader.u16()?;
            reader.text()?;
            if reader.bool()? {
                let _ = reader.media()?;
            }
            reader.finish()?;
        }
        TYPE_ROOM_FORK => {
            parse_room_fork(payload)?;
        }
        TYPE_ROOM_STATE_CHECKPOINT => {
            if payload.len() != 112 {
                return Err(PayloadError::Invalid("RoomStateCheckpoint length"));
            }
        }
        TYPE_ROOM_GENESIS | TYPE_ROOM_SEQUENCER_CERT | TYPE_ROOM_MERGE => {
            return Ok(());
        }
        TYPE_RELAY_ANNOUNCE => {
            let mut reader = Reader::new(payload);
            let uri = reader.utf8_u16()?;
            if uri.len() > 2048
                || (!uri.starts_with("fanak://relay/") && !uri.starts_with("toloo://relay/"))
            {
                return Err(PayloadError::Invalid("relay URI"));
            }
            reader.finish()?;
        }
        TYPE_DIRECTORY_CATALOG => {
            let _catalog = DirectoryCatalog::parse(payload)?;
        }
        _ => return Err(PayloadError::Invalid("unknown core statement type")),
    }
    Ok(())
}

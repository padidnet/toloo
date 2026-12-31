//! Native Protocol 1.0 payload validators for core types.

use core::fmt;

use crate::protocol::asset::{AssetSource, ParsedText};
use crate::protocol::envelope::MAX_PAYLOAD_BYTES;
use crate::protocol::primitives::{
    DirectoryCatalog, EntityProfile, MediaAttachment, PrimitiveError, VerificationBadge,
    parse_message_payload,
};
use crate::protocol::private::MIN_PRIVATE_PAYLOAD_BYTES;
use crate::protocol::types::*;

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
    fn fixed32(&mut self) -> Result<(), PayloadError> {
        self.take(32)?;
        Ok(())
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
    fn reply_header(&mut self) -> Result<(), PayloadError> {
        self.take(36)?;
        Ok(())
    }
    fn finish(&self) -> Result<(), PayloadError> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(PayloadError::TrailingBytes)
        }
    }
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
            return Ok(());
        }
        TYPE_MESSAGE => {
            let parsed = parse_message_payload(flags, payload)?;
            let _ = parsed.reply_header;
        }
        TYPE_REACTION => {
            let mut reader = Reader::new(payload);
            reader.fixed32()?;
            reader.utf8_u8()?;
            if reader.bool()? {
                let _ = reader.asset_source()?;
            }
            reader.finish()?;
        }
        TYPE_TOMBSTONE => {
            let mut reader = Reader::new(payload);
            reader.fixed32()?;
            reader.finish()?;
        }
        TYPE_POLL_VOTE => {
            let mut reader = Reader::new(payload);
            reader.fixed32()?;
            let option_index = reader.u8()?;
            if option_index > 9 {
                return Err(PayloadError::Invalid("poll option index"));
            }
            reader.finish()?;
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
    let mut reader = Reader::new(payload);
    match type_id {
        TYPE_USER_STATUS => {
            let _expires = reader.u64()?;
            reader.text()?;
            if reader.bool()? {
                let _ = reader.media()?;
            }
        }
        TYPE_TRUST_VOUCH | TYPE_TRUST_FLAG => {
            reader.fixed32()?;
            reader.text()?;
        }
        TYPE_CURATOR_LIST => {
            let kind = reader.u8()?;
            if kind > 1 {
                return Err(PayloadError::Invalid("curator list kind"));
            }
            let source = reader.asset_source()?;
            if source.asset_format != crate::protocol::asset::ASSET_FORMAT_JSON {
                return Err(PayloadError::Invalid("curator list source format"));
            }
        }
        TYPE_ROOM_META => {
            let _badge = reader.badge()?;
            let _profile = reader.profile()?;
            let channel_count = reader.u8()?;
            let mut seen = std::collections::BTreeSet::new();
            for _ in 0..channel_count {
                let channel_id = reader.u16()?;
                if channel_id == 0 || !seen.insert(channel_id) {
                    return Err(PayloadError::Invalid("channel id"));
                }
                let _name = reader.utf8_u8()?;
                if _name.is_empty() {
                    return Err(PayloadError::Invalid("channel name"));
                }
            }
        }
        TYPE_ROOM_RULES => {
            let min_pow_bits = reader.u8()?;
            if min_pow_bits > 32 {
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
                reader.fixed32()?;
            }
        }
        TYPE_ROOM_MEMBER => {
            reader.fixed32()?;
            let member_state = reader.u8()?;
            if member_state > 3 {
                return Err(PayloadError::Invalid("member_state"));
            }
            reader.text()?;
        }
        TYPE_ROOM_ROTATE => {
            reader.fixed32()?;
            reader.text()?;
        }
        TYPE_ROOM_PIN => {
            reader.fixed32()?;
            if reader.u8()? > 1 {
                return Err(PayloadError::Invalid("pin_action"));
            }
        }
        TYPE_ROOM_ANNOUNCE => {
            let _channel = reader.u16()?;
            reader.text()?;
            if reader.bool()? {
                let _ = reader.media()?;
            }
        }
        TYPE_ROOM_FORK => {
            reader.fixed32()?;
            reader.fixed32()?;
            let _seq = reader.u64()?;
            reader.fixed32()?;
            reader.text()?;
        }
        TYPE_ROOM_STATE_CHECKPOINT => {
            if reader.remaining() != 112 {
                return Err(PayloadError::Invalid("RoomStateCheckpoint length"));
            }
            reader.take(112)?;
        }
        TYPE_ROOM_GENESIS | TYPE_ROOM_SEQUENCER_CERT | TYPE_ROOM_MERGE => {
            return Ok(());
        }
        TYPE_RELAY_ANNOUNCE => {
            let uri = reader.utf8_u16()?;
            if uri.len() > 2048 || !uri.starts_with("toloo://relay/") {
                return Err(PayloadError::Invalid("relay URI"));
            }
        }
        TYPE_DIRECTORY_CATALOG => {
            let _catalog = DirectoryCatalog::parse(payload)?;
            return Ok(());
        }
        _ => return Err(PayloadError::Invalid("unknown core statement type")),
    }
    reader.finish()
}

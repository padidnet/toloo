//! Native Protocol 1.0 payload validators for core types.
//!
//! Dynamic EVENT types are validated through the signed registry schema engine;
//! core EVENT/USER/TRUST/ROOM/DIRECTORY types have fixed native layouts that
//! must consume the exact payload slice.

use core::fmt;

use crate::protocol::asset::{AssetSource, ParsedText};
use crate::protocol::envelope::{FLAG_HAS_REPLY, MAX_PAYLOAD_BYTES};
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
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, PayloadError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, PayloadError> {
        let bytes = self.take(8)?;
        Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
    }

    fn i32(&mut self) -> Result<i32, PayloadError> {
        let bytes = self.take(4)?;
        Ok(i32::from_le_bytes(bytes.try_into().unwrap()))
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

    fn utf8_u8(&mut self) -> Result<(), PayloadError> {
        let len = self.u8()? as usize;
        let bytes = self.take(len)?;
        core::str::from_utf8(bytes).map_err(|_| PayloadError::Invalid("UTF-8"))?;
        Ok(())
    }

    fn utf8_u16(&mut self) -> Result<&'a str, PayloadError> {
        let len = self.u16()? as usize;
        let bytes = self.take(len)?;
        core::str::from_utf8(bytes).map_err(|_| PayloadError::Invalid("UTF-8"))
    }

    fn text(&mut self) -> Result<(), PayloadError> {
        let (_, used) = ParsedText::parse_prefix(&self.data[self.pos..])
            .map_err(|_| PayloadError::Invalid("Text primitive"))?;
        self.pos += used;
        Ok(())
    }

    fn asset_source(&mut self) -> Result<(), PayloadError> {
        let (_, used) = AssetSource::parse_prefix(&self.data[self.pos..])
            .map_err(|_| PayloadError::Invalid("AssetSource primitive"))?;
        self.pos += used;
        Ok(())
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
    let mut reader = Reader::new(payload);
    match type_id {
        TYPE_PRIVATE => {
            if payload.len() < MIN_PRIVATE_PAYLOAD_BYTES || payload.len() > MAX_PAYLOAD_BYTES {
                return Err(PayloadError::Invalid("Private payload length"));
            }
            return Ok(());
        }
        TYPE_MESSAGE => {
            if flags & FLAG_HAS_REPLY != 0 {
                reader.reply_header()?;
            }
            reader.text()?;
            let has_media = reader.bool()?;
            if has_media {
                let media_kind = reader.u8()?;
                if !(1..=4).contains(&media_kind) {
                    return Err(PayloadError::Invalid("media kind"));
                }
                let group_index = reader.u8()?;
                let group_total = reader.u8()?;
                if group_total == 0 || group_total > 10 || group_index >= group_total {
                    return Err(PayloadError::Invalid("media group"));
                }
                if flags & FLAG_HAS_REPLY != 0 && group_index != 0 {
                    return Err(PayloadError::Invalid("reply on non-first album item"));
                }
                let _width = reader.u16()?;
                let _height = reader.u16()?;
                let _duration = reader.u16()?;
                let byte_size = reader.u64()?;
                if byte_size == 0 {
                    return Err(PayloadError::Invalid("media byte size"));
                }
                reader.fixed32()?;
                reader.fixed32()?;
                reader.take(25)?;
                reader.asset_source()?;
            }
        }
        TYPE_REACTION => {
            reader.fixed32()?;
            reader.utf8_u8()?;
            if reader.bool()? {
                reader.asset_source()?;
            }
        }
        TYPE_TOMBSTONE => {
            reader.fixed32()?;
        }
        TYPE_STICKER => {
            if flags & FLAG_HAS_REPLY != 0 {
                reader.reply_header()?;
            }
            reader.utf8_u8()?;
            reader.asset_source()?;
        }
        TYPE_LOCATION => {
            if flags & FLAG_HAS_REPLY != 0 {
                reader.reply_header()?;
            }
            let latitude = reader.i32()?;
            let longitude = reader.i32()?;
            if !(-900_000_000..=900_000_000).contains(&latitude)
                || !(-1_800_000_000..=1_800_000_000).contains(&longitude)
            {
                return Err(PayloadError::Invalid("coordinate range"));
            }
            let _accuracy = reader.u16()?;
            reader.utf8_u8()?;
        }
        TYPE_CONTACT_CARD => {
            if flags & FLAG_HAS_REPLY != 0 {
                reader.reply_header()?;
            }
            reader.fixed32()?;
            reader.utf8_u8()?;
            reader.utf8_u16()?;
        }
        TYPE_POLL => {
            if flags & FLAG_HAS_REPLY != 0 {
                reader.reply_header()?;
            }
            let option_count = reader.u8()?;
            if !(2..=10).contains(&option_count) {
                return Err(PayloadError::Invalid("poll option count"));
            }
            reader.text()?;
            for _ in 0..option_count {
                let before = reader.pos;
                reader.utf8_u8()?;
                if reader.pos == before + 1 {
                    return Err(PayloadError::Invalid("empty poll option"));
                }
            }
        }
        TYPE_POLL_VOTE => {
            reader.fixed32()?;
            let _option_index = reader.u8()?;
        }
        TYPE_CALL_SIGNAL => {
            reader.take(16)?;
            let _signal_kind = reader.u8()?;
            reader.utf8_u16()?;
        }
        _ => return Err(PayloadError::Invalid("unknown core EVENT type")),
    }
    reader.finish()
}

/// Validate a core USER/TRUST/ROOM/DIRECTORY statement payload layout.
pub fn validate_statement_payload(type_id: u16, payload: &[u8]) -> Result<(), PayloadError> {
    let mut reader = Reader::new(payload);
    match type_id {
        TYPE_USER_META => {
            reader.utf8_u8()?;
            reader.fixed32()?;
            if reader.bool()? {
                reader.fixed32()?;
                reader.asset_source()?;
            }
            let meta_count = reader.u8()?;
            for _ in 0..meta_count {
                reader.utf8_u8()?;
                reader.utf8_u16()?;
            }
        }
        TYPE_USER_STATUS => {
            let _expires = reader.u64()?;
            reader.text()?;
            if reader.bool()? {
                reader.fixed32()?;
                reader.asset_source()?;
            }
        }
        TYPE_TRUST_VOUCH | TYPE_TRUST_FLAG => {
            reader.fixed32()?;
            reader.utf8_u16()?;
        }
        TYPE_CURATOR_LIST => {
            let kind = reader.u8()?;
            if kind > 1 {
                return Err(PayloadError::Invalid("curator list kind"));
            }
            reader.fixed32()?;
            reader.asset_source()?;
        }
        TYPE_ROOM_META => {
            reader.utf8_u8()?;
            if reader.bool()? {
                reader.fixed32()?;
                reader.asset_source()?;
            }
            let channel_count = reader.u8()?;
            let mut seen = std::collections::BTreeSet::new();
            for _ in 0..channel_count {
                let channel_id = reader.u16()?;
                if channel_id == 0 || !seen.insert(channel_id) {
                    return Err(PayloadError::Invalid("channel id"));
                }
                reader.utf8_u8()?;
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
                reader.asset_source()?;
            }
        }
        TYPE_ROOM_MEMBER => {
            let action = reader.u8()?;
            let _target = reader.take(32)?;
            let role = reader.u8()?;
            let valid_role = match action {
                1 => matches!(role, 1 | 2),
                2 => role == 1,
                3 => role == 0,
                4 => role == 1,
                5 => matches!(role, 1 | 2),
                _ => return Err(PayloadError::Invalid("RoomMember action")),
            };
            if !valid_role {
                return Err(PayloadError::Invalid("RoomMember role"));
            }
            reader.utf8_u16()?;
        }
        TYPE_ROOM_ROTATE => {
            reader.fixed32()?;
            reader.utf8_u16()?;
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
        }
        TYPE_ROOM_FORK => {
            reader.fixed32()?;
            reader.fixed32()?;
            let _seq = reader.u64()?;
            reader.fixed32()?;
            reader.utf8_u16()?;
        }
        TYPE_ROOM_STATE_CHECKPOINT => {
            if reader.remaining() != 112 {
                return Err(PayloadError::Invalid("RoomStateCheckpoint length"));
            }
            reader.take(112)?;
        }
        crate::protocol::types::TYPE_ROOM_GENESIS
        | crate::protocol::types::TYPE_ROOM_SEQUENCER_CERT
        | crate::protocol::types::TYPE_ROOM_MERGE => {
            return Ok(());
        }
        TYPE_RELAY_ANNOUNCE => {
            let uri = reader.utf8_u16()?;
            if !uri.starts_with("toloo://relay/") {
                return Err(PayloadError::Invalid("relay URI"));
            }
        }
        TYPE_ASSET_MARKET => {
            let kind = reader.u8()?;
            if !(1..=3).contains(&kind) {
                return Err(PayloadError::Invalid("AssetMarket pack_kind"));
            }
            reader.fixed32()?;
            reader.asset_source()?;
        }
        TYPE_APP_MARKET => {
            reader.fixed32()?;
            reader.asset_source()?;
        }
        _ => return Err(PayloadError::Invalid("unknown core statement type")),
    }
    reader.finish()
}

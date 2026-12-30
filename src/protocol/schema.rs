//! Bounded declarative payload schema validation for dynamically registered
//! EVENT payload types.
//!
//! Schema fields are encoded in declaration order. Optional fields are encoded
//! as `[present: u8 (0|1)]` followed by the field when present. Arrays are
//! encoded as `[count: u8]` followed by `count` items. Strings and byte blobs
//! are encoded as `[len: u16 LE][bytes]` with the schema's maximum length.

use core::fmt;

use serde::{Deserialize, Serialize};

use crate::protocol::asset::{AssetSource as SharedAssetSource, ParsedText};
use crate::protocol::envelope::EVENT_MAX_PAYLOAD_BYTES;

/// Maximum fields in one schema.
pub const MAX_SCHEMA_FIELDS: usize = 64;
/// Maximum schema nesting depth.
pub const MAX_SCHEMA_DEPTH: usize = 4;
/// Maximum payload bytes any schema may describe.
pub const MAX_SCHEMA_PAYLOAD_BYTES: usize = EVENT_MAX_PAYLOAD_BYTES;
/// Maximum items in a dynamic array field.
pub const MAX_SCHEMA_ARRAY_ITEMS: usize = 64;

/// Declarative schema for one payload type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schema {
    pub fields: Vec<FieldSchema>,
}

/// One field in a declarative schema.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldSchema {
    pub name: String,
    #[serde(default)]
    pub optional: bool,
    pub kind: FieldKind,
}

/// Supported declarative field kinds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FieldKind {
    U8,
    U16,
    U32,
    U64,
    I32,
    I64,
    /// 32-byte content hash.
    Hash32,
    /// 32-byte public key.
    PubKey,
    /// 64-byte Ed25519 signature.
    Signature64,
    /// Fixed byte array of `len` bytes.
    Bytes {
        len: u32,
    },
    /// `[len: u16 LE][utf8]`, bounded by `max_len`.
    Utf8 {
        max_len: u32,
    },
    /// `[len: u16 LE][bytes]`, bounded by `max_len`.
    BytesVar {
        max_len: u32,
    },
    /// Shared `Text` primitive.
    Text,
    /// Shared `AssetSource` primitive.
    AssetSource,
    /// Shared 36-byte `ReplyHeader`.
    ReplyHeader,
    /// One-byte integer restricted to an explicit value set.
    U8Enum {
        values: Vec<u8>,
    },
    /// Little-endian integer of `bits` width with only `allowed_mask` bits set.
    Bitfield {
        bits: u8,
        allowed_mask: u64,
    },
    /// `[count: u8][item * count]`, bounded by `max_items`.
    Array {
        items: Box<FieldKind>,
        max_items: u8,
    },
}

/// Schema validation error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchemaError {
    InvalidSchema(&'static str),
    TooDeep,
    Truncated,
    TrailingBytes,
    InvalidValue(&'static str),
    InvalidUtf8,
    InvalidText,
    InvalidAssetSource,
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSchema(reason) => write!(f, "invalid schema: {reason}"),
            Self::TooDeep => f.write_str("schema nesting too deep"),
            Self::Truncated => f.write_str("payload is truncated"),
            Self::TrailingBytes => f.write_str("payload has trailing bytes"),
            Self::InvalidValue(field) => write!(f, "invalid field value: {field}"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in schema string field"),
            Self::InvalidText => f.write_str("invalid Text primitive in schema payload"),
            Self::InvalidAssetSource => {
                f.write_str("invalid AssetSource primitive in schema payload")
            }
        }
    }
}

impl std::error::Error for SchemaError {}

impl Schema {
    /// Validate the schema definition itself.
    pub fn validate_definition(&self) -> Result<(), SchemaError> {
        if self.fields.is_empty() || self.fields.len() > MAX_SCHEMA_FIELDS {
            return Err(SchemaError::InvalidSchema("invalid field count"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for field in &self.fields {
            if field.name.is_empty()
                || field.name.len() > 64
                || !field
                    .name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            {
                return Err(SchemaError::InvalidSchema("invalid field name"));
            }
            if !seen.insert(field.name.as_str()) {
                return Err(SchemaError::InvalidSchema("duplicate field name"));
            }
            let max = max_encoded_size(&field.kind, 1)?;
            let max = if field.optional {
                max.checked_add(1)
                    .ok_or(SchemaError::InvalidSchema("field size overflow"))?
            } else {
                max
            };
            if max > MAX_SCHEMA_PAYLOAD_BYTES {
                return Err(SchemaError::InvalidSchema("field exceeds maximum payload"));
            }
        }
        Ok(())
    }

    /// Validate an EVENT payload against this schema. Requires the payload to
    /// consume exactly all bytes and stay within the EVENT payload ceiling.
    pub fn validate_payload(&self, payload: &[u8]) -> Result<(), SchemaError> {
        self.validate_definition()?;
        if payload.len() > MAX_SCHEMA_PAYLOAD_BYTES {
            return Err(SchemaError::InvalidValue("payload length"));
        }
        let mut cursor = 0usize;
        for field in &self.fields {
            validate_field_payload(&field.kind, field.optional, payload, &mut cursor)?;
        }
        if cursor != payload.len() {
            return Err(SchemaError::TrailingBytes);
        }
        Ok(())
    }
}

fn max_encoded_size(kind: &FieldKind, depth: usize) -> Result<usize, SchemaError> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(SchemaError::TooDeep);
    }
    let size = match kind {
        FieldKind::U8 => 1,
        FieldKind::U16 => 2,
        FieldKind::U32 | FieldKind::I32 => 4,
        FieldKind::U64 | FieldKind::I64 => 8,
        FieldKind::Hash32 | FieldKind::PubKey => 32,
        FieldKind::Signature64 => 64,
        FieldKind::Bytes { len } => {
            if *len == 0 || *len as usize > MAX_SCHEMA_PAYLOAD_BYTES {
                return Err(SchemaError::InvalidSchema("fixed bytes length"));
            }
            *len as usize
        }
        FieldKind::Utf8 { max_len } | FieldKind::BytesVar { max_len } => {
            if *max_len as usize > MAX_SCHEMA_PAYLOAD_BYTES - 2 {
                return Err(SchemaError::InvalidSchema("variable field too large"));
            }
            2usize
                .checked_add(*max_len as usize)
                .ok_or(SchemaError::InvalidSchema("field size overflow"))?
        }
        FieldKind::Text => MAX_SCHEMA_PAYLOAD_BYTES - 1,
        FieldKind::AssetSource => MAX_SCHEMA_PAYLOAD_BYTES - 1,
        FieldKind::ReplyHeader => 36,
        FieldKind::U8Enum { values } => {
            if values.is_empty() || values.len() > 256 {
                return Err(SchemaError::InvalidSchema("invalid enum values"));
            }
            let mut sorted = values.clone();
            sorted.sort_unstable();
            sorted.dedup();
            if sorted.len() != values.len() {
                return Err(SchemaError::InvalidSchema("duplicate enum value"));
            }
            1
        }
        FieldKind::Bitfield { bits, allowed_mask } => {
            if !matches!(*bits, 8 | 16 | 32 | 64) {
                return Err(SchemaError::InvalidSchema("invalid bitfield width"));
            }
            let mask_limit = if *bits == 64 {
                u64::MAX
            } else {
                (1u64 << *bits) - 1
            };
            if *allowed_mask & !mask_limit != 0 {
                return Err(SchemaError::InvalidSchema("bitfield mask exceeds width"));
            }
            (*bits / 8) as usize
        }
        FieldKind::Array { items, max_items } => {
            if *max_items == 0 || *max_items as usize > MAX_SCHEMA_ARRAY_ITEMS {
                return Err(SchemaError::InvalidSchema("invalid array bound"));
            }
            let item = max_encoded_size(items, depth + 1)?;
            if item > MAX_SCHEMA_PAYLOAD_BYTES {
                return Err(SchemaError::InvalidSchema("array item too large"));
            }
            let body = ((*max_items as usize) - 1)
                .checked_mul(item)
                .and_then(|extra| extra.checked_add(item))
                .and_then(|bytes| bytes.checked_add(1))
                .ok_or(SchemaError::InvalidSchema("array size overflow"))?;
            if body > MAX_SCHEMA_PAYLOAD_BYTES {
                return Err(SchemaError::InvalidSchema("array exceeds maximum payload"));
            }
            body
        }
    };
    Ok(size)
}

fn validate_field_payload(
    kind: &FieldKind,
    optional: bool,
    payload: &[u8],
    cursor: &mut usize,
) -> Result<(), SchemaError> {
    if optional {
        let present = *payload.get(*cursor).ok_or(SchemaError::Truncated)?;
        *cursor += 1;
        if present > 1 {
            return Err(SchemaError::InvalidValue("optional presence"));
        }
        if present == 0 {
            return Ok(());
        }
    }
    validate_kind_payload(kind, payload, cursor, 1)
}

fn take<'a>(payload: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8], SchemaError> {
    let end = (*cursor).checked_add(len).ok_or(SchemaError::Truncated)?;
    let slice = payload.get(*cursor..end).ok_or(SchemaError::Truncated)?;
    *cursor = end;
    Ok(slice)
}

fn validate_kind_payload(
    kind: &FieldKind,
    payload: &[u8],
    cursor: &mut usize,
    depth: usize,
) -> Result<(), SchemaError> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(SchemaError::TooDeep);
    }
    match kind {
        FieldKind::U8 => {
            take(payload, cursor, 1)?;
        }
        FieldKind::U16 => {
            take(payload, cursor, 2)?;
        }
        FieldKind::U32 | FieldKind::I32 => {
            take(payload, cursor, 4)?;
        }
        FieldKind::U64 | FieldKind::I64 => {
            take(payload, cursor, 8)?;
        }
        FieldKind::Hash32 | FieldKind::PubKey => {
            take(payload, cursor, 32)?;
        }
        FieldKind::Signature64 => {
            take(payload, cursor, 64)?;
        }
        FieldKind::Bytes { len } => {
            take(payload, cursor, *len as usize)?;
        }
        FieldKind::Utf8 { max_len } => {
            let len_bytes = take(payload, cursor, 2)?;
            let len = u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize;
            if len > *max_len as usize {
                return Err(SchemaError::InvalidValue("utf8 length"));
            }
            let bytes = take(payload, cursor, len)?;
            core::str::from_utf8(bytes).map_err(|_| SchemaError::InvalidUtf8)?;
        }
        FieldKind::BytesVar { max_len } => {
            let len_bytes = take(payload, cursor, 2)?;
            let len = u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize;
            if len > *max_len as usize {
                return Err(SchemaError::InvalidValue("bytes length"));
            }
            take(payload, cursor, len)?;
        }
        FieldKind::Text => {
            let (_, used) = ParsedText::parse_prefix(&payload[*cursor..])
                .map_err(|_| SchemaError::InvalidText)?;
            *cursor = (*cursor).checked_add(used).ok_or(SchemaError::Truncated)?;
        }
        FieldKind::AssetSource => {
            let (_, used) = SharedAssetSource::parse_prefix(&payload[*cursor..])
                .map_err(|_| SchemaError::InvalidAssetSource)?;
            *cursor = (*cursor).checked_add(used).ok_or(SchemaError::Truncated)?;
        }
        FieldKind::ReplyHeader => {
            take(payload, cursor, 36)?;
        }
        FieldKind::U8Enum { values } => {
            let value = take(payload, cursor, 1)?[0];
            if !values.contains(&value) {
                return Err(SchemaError::InvalidValue("enum value"));
            }
        }
        FieldKind::Bitfield { bits, allowed_mask } => {
            let width = (*bits / 8) as usize;
            let bytes = take(payload, cursor, width)?;
            let mut raw = [0u8; 8];
            raw[..width].copy_from_slice(bytes);
            let value = u64::from_le_bytes(raw);
            if value & !*allowed_mask != 0 {
                return Err(SchemaError::InvalidValue("bitfield bits"));
            }
        }
        FieldKind::Array { items, max_items } => {
            let count = take(payload, cursor, 1)?[0] as usize;
            if count > *max_items as usize {
                return Err(SchemaError::InvalidValue("array count"));
            }
            for _ in 0..count {
                validate_kind_payload(items, payload, cursor, depth + 1)?;
            }
        }
    }
    Ok(())
}

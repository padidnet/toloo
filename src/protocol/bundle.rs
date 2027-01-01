//! Canonical Fanak Bundle (`FNK1`) offline transport.
//!
//! A bundle is a self-contained snapshot of one room identity, its thread
//! envelopes, and up to 100 signed events. It can be encoded as a binary
//! `.fanak` file or as a single `fanak://b/<base64url>` text link. This module
//! intentionally has no OS, GUI, network, storage, or transport dependencies.

use core::fmt;

use ed25519_dalek::SigningKey;

use crate::protocol::envelope::{
    Envelope, StatementEnvelope, build_statement_envelope, parse_envelope, statement_stream_id,
};
use crate::protocol::payload::validate_statement_payload;
use crate::protocol::primitives::parse_message_payload;
use crate::protocol::sequencing::RoomGenesis;
use crate::protocol::types::{EnvelopeClass, TYPE_MESSAGE, TYPE_ROOM_GENESIS};

/// Bundle file magic.
pub const BUNDLE_MAGIC: &[u8; 4] = b"FNK1";
/// Maximum uncompressed bundle body size (1 MiB).
pub const MAX_BUNDLE_BYTES: usize = 1_048_576;
/// Maximum events/messages per bundle.
pub const MAX_BUNDLE_EVENTS: usize = 100;
/// Compression flag for an uncompressed body.
pub const COMPRESSION_NONE: u8 = 0x00;
/// Compression flag for standalone Zstd.
pub const COMPRESSION_ZSTD: u8 = 0x01;
/// Compression flag for Zstd with the protocol 4 KiB dictionary.
pub const COMPRESSION_ZSTD_DICT: u8 = 0x02;
/// Single-string bundle URI prefix.
pub const BUNDLE_URI_PREFIX: &str = "fanak://b/";

const HEADER_BYTES: usize = 9;

/// Errors returned by Fanak bundle encoding/decoding/verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleError {
    TooShort,
    InvalidMagic,
    UnsupportedCompression(u8),
    UncompressedTooLarge(u32),
    UncompressedLengthMismatch,
    TooManyEvents(usize),
    InvalidBody(&'static str),
    Compression(String),
    Io(String),
    InvalidUri(&'static str),
    InvalidRoom(&'static str),
    InvalidThread(&'static str),
    InvalidEvent(&'static str),
    Envelope(String),
    Payload(String),
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => f.write_str("bundle is shorter than the FNK1 header"),
            Self::InvalidMagic => f.write_str("bundle magic is not FNK1"),
            Self::UnsupportedCompression(flag) => {
                write!(f, "unsupported bundle compression flag 0x{flag:02x}")
            }
            Self::UncompressedTooLarge(len) => {
                write!(f, "bundle uncompressed length {len} exceeds 1 MiB")
            }
            Self::UncompressedLengthMismatch => {
                f.write_str("bundle body length does not match header")
            }
            Self::TooManyEvents(count) => {
                write!(
                    f,
                    "bundle contains {count} events; maximum is {MAX_BUNDLE_EVENTS}"
                )
            }
            Self::InvalidBody(reason) => write!(f, "invalid bundle body: {reason}"),
            Self::Compression(error) => write!(f, "bundle compression error: {error}"),
            Self::Io(error) => write!(f, "bundle compression I/O error: {error}"),
            Self::InvalidUri(reason) => write!(f, "invalid fanak bundle URI: {reason}"),
            Self::InvalidRoom(reason) => write!(f, "invalid room identity envelope: {reason}"),
            Self::InvalidThread(reason) => write!(f, "invalid thread envelope: {reason}"),
            Self::InvalidEvent(reason) => write!(f, "invalid event envelope: {reason}"),
            Self::Envelope(error) => write!(f, "envelope error: {error}"),
            Self::Payload(error) => write!(f, "payload error: {error}"),
        }
    }
}

impl std::error::Error for BundleError {}

impl From<std::io::Error> for BundleError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

/// A raw Fanak bundle: one room identity, thread envelopes, and events.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bundle {
    pub room: Vec<u8>,
    pub threads: Vec<Vec<u8>>,
    pub events: Vec<Vec<u8>>,
}

/// Verified identifiers extracted from a bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleInfo {
    pub room_id: [u8; 32],
    pub room_pk: [u8; 32],
    pub thread_ids: Vec<[u8; 32]>,
    pub event_ids: Vec<[u8; 32]>,
}

/// Inspection summary for a bundle (including compression stats).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleInspection {
    pub room_id: [u8; 32],
    pub room_pk: [u8; 32],
    pub thread_count: usize,
    pub event_count: usize,
    pub compression: u8,
    pub uncompressed_len: usize,
    pub encoded_len: usize,
}

impl Bundle {
    /// Build a bundle from a room identity envelope, threads, and events.
    pub fn new(room: Vec<u8>, threads: Vec<Vec<u8>>, events: Vec<Vec<u8>>) -> Self {
        Self {
            room,
            threads,
            events,
        }
    }

    /// Build a canonical signed room identity envelope (`RoomGenesis`).
    pub fn room_identity_envelope(
        room_id: [u8; 32],
        owner_key: &SigningKey,
        created_at_ms: u64,
    ) -> Result<Vec<u8>, BundleError> {
        let genesis = RoomGenesis::new_signed(
            room_id,
            owner_key,
            crate::protocol::identity::IdentityKind::Standard,
            created_at_ms.max(1),
            Vec::new(),
        )
        .map_err(|_| BundleError::InvalidRoom("invalid RoomGenesis payload"))?;
        let payload = genesis
            .encode()
            .map_err(|_| BundleError::InvalidRoom("invalid RoomGenesis payload"))?;
        build_statement_envelope(
            TYPE_ROOM_GENESIS,
            1,
            created_at_ms.max(1),
            &payload,
            owner_key,
        )
        .map_err(|error| BundleError::Envelope(error.to_string()))
    }

    /// Build a canonical signed thread envelope bound to `room_id`.
    pub fn thread_envelope(
        room_id: [u8; 32],
        thread_id: [u8; 32],
        room_owner_key: &SigningKey,
        created_at_ms: u64,
    ) -> Result<Vec<u8>, BundleError> {
        let genesis = RoomGenesis::new_signed(
            thread_id,
            room_owner_key,
            crate::protocol::identity::IdentityKind::Standard,
            created_at_ms.max(1),
            vec![room_id],
        )
        .map_err(|_| BundleError::InvalidThread("invalid thread genesis payload"))?;
        let payload = genesis
            .encode()
            .map_err(|_| BundleError::InvalidThread("invalid thread genesis payload"))?;
        build_statement_envelope(
            TYPE_ROOM_GENESIS,
            1,
            created_at_ms.max(1),
            &payload,
            room_owner_key,
        )
        .map_err(|error| BundleError::Envelope(error.to_string()))
    }

    fn encode_body(&self) -> Result<Vec<u8>, BundleError> {
        if self.events.len() > MAX_BUNDLE_EVENTS {
            return Err(BundleError::TooManyEvents(self.events.len()));
        }
        let room_len = u32::try_from(self.room.len())
            .map_err(|_| BundleError::InvalidBody("room length overflow"))?;
        let thread_count = u16::try_from(self.threads.len())
            .map_err(|_| BundleError::InvalidBody("thread count overflow"))?;
        let event_count = u16::try_from(self.events.len())
            .map_err(|_| BundleError::InvalidBody("event count overflow"))?;
        let mut body = Vec::new();
        body.extend_from_slice(&room_len.to_le_bytes());
        body.extend_from_slice(&self.room);
        body.extend_from_slice(&thread_count.to_le_bytes());
        for thread in &self.threads {
            let len = u32::try_from(thread.len())
                .map_err(|_| BundleError::InvalidBody("thread length overflow"))?;
            body.extend_from_slice(&len.to_le_bytes());
            body.extend_from_slice(thread);
        }
        body.extend_from_slice(&event_count.to_le_bytes());
        for event in &self.events {
            let len = u32::try_from(event.len())
                .map_err(|_| BundleError::InvalidBody("event length overflow"))?;
            body.extend_from_slice(&len.to_le_bytes());
            body.extend_from_slice(event);
        }
        if body.len() > MAX_BUNDLE_BYTES {
            return Err(BundleError::InvalidBody("uncompressed body exceeds 1 MiB"));
        }
        Ok(body)
    }

    /// Encode using the smallest of dictionary Zstd, standalone Zstd, or raw.
    pub fn encode(&self) -> Result<Vec<u8>, BundleError> {
        let body = self.encode_body()?;
        let mut best_flag = COMPRESSION_NONE;
        let mut best_body: Vec<u8> = body.clone();
        if let Ok(compressed) = compress_standard(&body)
            && compressed.len() < best_body.len()
        {
            best_flag = COMPRESSION_ZSTD;
            best_body = compressed;
        }
        if let Ok(compressed) = crate::protocol::compress_with_dictionary(&body)
            && compressed.len() < best_body.len()
        {
            best_flag = COMPRESSION_ZSTD_DICT;
            best_body = compressed;
        }
        wrap_bundle(best_flag, body.len(), &best_body)
    }

    /// Encode with a forced compression flag for compatibility/interoperability.
    pub fn encode_with_compression(&self, compression: u8) -> Result<Vec<u8>, BundleError> {
        let body = self.encode_body()?;
        let encoded_body = match compression {
            COMPRESSION_NONE => body.clone(),
            COMPRESSION_ZSTD => compress_standard(&body)?,
            COMPRESSION_ZSTD_DICT => crate::protocol::compress_with_dictionary(&body)
                .map_err(|error| BundleError::Compression(error.to_string()))?,
            other => return Err(BundleError::UnsupportedCompression(other)),
        };
        wrap_bundle(compression, body.len(), &encoded_body)
    }

    /// Decode and verify a `.fanak` binary bundle.
    pub fn decode(bytes: &[u8]) -> Result<Self, BundleError> {
        let (bundle, _inspection) = decode_bundle_with_inspection(bytes)?;
        Ok(bundle)
    }

    /// Decode, decompress, and verify a bundle, returning compression stats.
    pub fn inspect(bytes: &[u8]) -> Result<BundleInspection, BundleError> {
        let (_bundle, inspection) = decode_bundle_with_inspection(bytes)?;
        Ok(inspection)
    }

    /// Verify room/thread/event signatures and membership constraints.
    pub fn verify(&self) -> Result<BundleInfo, BundleError> {
        if self.events.len() > MAX_BUNDLE_EVENTS {
            return Err(BundleError::TooManyEvents(self.events.len()));
        }
        let room_envelope =
            parse_envelope(&self.room).map_err(|error| BundleError::Envelope(error.to_string()))?;
        let Envelope::Statement(room_statement) = room_envelope else {
            return Err(BundleError::InvalidRoom(
                "room identity must be a signed ROOM statement",
            ));
        };
        if room_statement.class != EnvelopeClass::Room {
            return Err(BundleError::InvalidRoom("not a ROOM statement"));
        }
        room_statement
            .verify()
            .map_err(|error| BundleError::Envelope(error.to_string()))?;
        let (room_id, room_pk) = room_statement_identity(&room_statement)?;

        let mut allowed_streams = std::collections::BTreeSet::new();
        allowed_streams.insert(room_id);
        allowed_streams.insert(room_statement.content_id());
        allowed_streams.insert(statement_stream_id(room_pk, room_statement.type_id));

        let mut thread_ids = Vec::with_capacity(self.threads.len());
        for raw in &self.threads {
            let envelope =
                parse_envelope(raw).map_err(|error| BundleError::Envelope(error.to_string()))?;
            let Envelope::Statement(statement) = envelope else {
                return Err(BundleError::InvalidThread(
                    "thread must be a signed ROOM statement",
                ));
            };
            if statement.class != EnvelopeClass::Room {
                return Err(BundleError::InvalidThread("not a ROOM statement"));
            }
            statement
                .verify()
                .map_err(|error| BundleError::Envelope(error.to_string()))?;
            let thread_id = thread_statement_identity(&statement, room_id, room_pk)?;
            thread_ids.push(thread_id);
            allowed_streams.insert(thread_id);
            allowed_streams.insert(statement.content_id());
            allowed_streams.insert(statement_stream_id(
                statement.header.signer_pk,
                statement.type_id,
            ));
        }

        let mut event_ids = Vec::with_capacity(self.events.len());
        for raw in &self.events {
            let envelope =
                parse_envelope(raw).map_err(|error| BundleError::Envelope(error.to_string()))?;
            let Envelope::Event(event) = envelope else {
                return Err(BundleError::InvalidEvent("event is not an EVENT envelope"));
            };
            event
                .validate_static()
                .map_err(|error| BundleError::Envelope(error.to_string()))?;
            event
                .verify_depth1()
                .map_err(|error| BundleError::Envelope(error.to_string()))?;
            if event.header.sig_depth2 != [0u8; 64] {
                event
                    .verify_depth2_with_room_key(&room_pk)
                    .map_err(|error| BundleError::Envelope(error.to_string()))?;
            }
            if event.header.sig_depth3 != [0u8; 64] {
                return Err(BundleError::InvalidEvent(
                    "Depth 3 private events are not valid in room bundles",
                ));
            }
            if event.header.event_type == TYPE_MESSAGE {
                let parsed = parse_message_payload(event.header.flags, event.payload)
                    .map_err(|error| BundleError::Payload(error.to_string()))?;
                parsed
                    .validate_body_required()
                    .map_err(|error| BundleError::Payload(error.to_string()))?;
            }
            if !allowed_streams.contains(&event.header.room_or_tag) {
                return Err(BundleError::InvalidEvent(
                    "event room_or_tag does not belong to this room",
                ));
            }
            event_ids.push(event.eid());
        }

        Ok(BundleInfo {
            room_id,
            room_pk,
            thread_ids,
            event_ids,
        })
    }

    /// Encode as a single-string `fanak://b/<base64url>` link.
    pub fn to_uri(&self) -> Result<String, BundleError> {
        let bytes = self.encode()?;
        Ok(format!("{BUNDLE_URI_PREFIX}{}", base64url_encode(&bytes)))
    }

    /// Decode and verify a `fanak://b/<base64url>` link.
    pub fn from_uri(uri: &str) -> Result<Self, BundleError> {
        let payload = uri
            .strip_prefix(BUNDLE_URI_PREFIX)
            .ok_or(BundleError::InvalidUri("URI must start with fanak://b/"))?;
        if payload.is_empty() {
            return Err(BundleError::InvalidUri("empty bundle payload"));
        }
        let bytes = base64url_decode(payload)?;
        Self::decode(&bytes)
    }
}

fn wrap_bundle(flag: u8, uncompressed_len: usize, body: &[u8]) -> Result<Vec<u8>, BundleError> {
    let uncompressed_len =
        u32::try_from(uncompressed_len).map_err(|_| BundleError::UncompressedTooLarge(u32::MAX))?;
    if uncompressed_len as usize > MAX_BUNDLE_BYTES {
        return Err(BundleError::UncompressedTooLarge(uncompressed_len));
    }
    let mut out = Vec::with_capacity(HEADER_BYTES + body.len());
    out.extend_from_slice(BUNDLE_MAGIC);
    out.push(flag);
    out.extend_from_slice(&uncompressed_len.to_le_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

fn decode_bundle_with_inspection(bytes: &[u8]) -> Result<(Bundle, BundleInspection), BundleError> {
    if bytes.len() < HEADER_BYTES {
        return Err(BundleError::TooShort);
    }
    if &bytes[..4] != BUNDLE_MAGIC {
        return Err(BundleError::InvalidMagic);
    }
    let compression = bytes[4];
    let uncompressed_len = u32::from_le_bytes(bytes[5..9].try_into().unwrap()) as usize;
    if uncompressed_len > MAX_BUNDLE_BYTES {
        return Err(BundleError::UncompressedTooLarge(uncompressed_len as u32));
    }
    let encoded_body = &bytes[HEADER_BYTES..];
    let body = match compression {
        COMPRESSION_NONE => {
            if encoded_body.len() != uncompressed_len {
                return Err(BundleError::UncompressedLengthMismatch);
            }
            encoded_body.to_vec()
        }
        COMPRESSION_ZSTD => decompress_standard(encoded_body, uncompressed_len)?,
        COMPRESSION_ZSTD_DICT => {
            crate::protocol::decompress_with_dictionary(encoded_body, uncompressed_len)
                .map_err(|error| BundleError::Compression(error.to_string()))?
        }
        other => return Err(BundleError::UnsupportedCompression(other)),
    };
    if body.len() != uncompressed_len || body.len() > MAX_BUNDLE_BYTES {
        return Err(BundleError::UncompressedLengthMismatch);
    }
    let bundle = parse_body(&body)?;
    let info = bundle.verify()?;
    let inspection = BundleInspection {
        room_id: info.room_id,
        room_pk: info.room_pk,
        thread_count: info.thread_ids.len(),
        event_count: info.event_ids.len(),
        compression,
        uncompressed_len,
        encoded_len: bytes.len(),
    };
    Ok((bundle, inspection))
}

fn parse_body(body: &[u8]) -> Result<Bundle, BundleError> {
    let mut cursor = 0usize;
    fn take<'a>(
        body: &'a [u8],
        cursor: &mut usize,
        len: usize,
        reason: &'static str,
    ) -> Result<&'a [u8], BundleError> {
        let end = cursor
            .checked_add(len)
            .ok_or(BundleError::InvalidBody("length overflow"))?;
        if end > body.len() {
            return Err(BundleError::InvalidBody(reason));
        }
        let bytes = &body[*cursor..end];
        *cursor = end;
        Ok(bytes)
    }
    fn take_u32(
        body: &[u8],
        cursor: &mut usize,
        reason: &'static str,
    ) -> Result<usize, BundleError> {
        let bytes = take(body, cursor, 4, reason)?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()) as usize)
    }
    fn take_u16(
        body: &[u8],
        cursor: &mut usize,
        reason: &'static str,
    ) -> Result<usize, BundleError> {
        let bytes = take(body, cursor, 2, reason)?;
        Ok(u16::from_le_bytes(bytes.try_into().unwrap()) as usize)
    }
    let room_len = take_u32(body, &mut cursor, "room length")?;
    if room_len == 0 {
        return Err(BundleError::InvalidBody("empty room identity"));
    }
    let room = take(body, &mut cursor, room_len, "room bytes")?.to_vec();
    let thread_count = take_u16(body, &mut cursor, "thread count")?;
    let mut threads = Vec::with_capacity(thread_count.min(256));
    for _ in 0..thread_count {
        let len = take_u32(body, &mut cursor, "thread length")?;
        if len == 0 {
            return Err(BundleError::InvalidBody("empty thread envelope"));
        }
        threads.push(take(body, &mut cursor, len, "thread bytes")?.to_vec());
    }
    let event_count = take_u16(body, &mut cursor, "event count")?;
    if event_count > MAX_BUNDLE_EVENTS {
        return Err(BundleError::TooManyEvents(event_count));
    }
    let mut events = Vec::with_capacity(event_count);
    for _ in 0..event_count {
        let len = take_u32(body, &mut cursor, "event length")?;
        if len == 0 {
            return Err(BundleError::InvalidBody("empty event envelope"));
        }
        events.push(take(body, &mut cursor, len, "event bytes")?.to_vec());
    }
    if cursor != body.len() {
        return Err(BundleError::InvalidBody("trailing bytes after bundle body"));
    }
    Ok(Bundle {
        room,
        threads,
        events,
    })
}

fn room_statement_identity(
    statement: &StatementEnvelope<'_>,
) -> Result<([u8; 32], [u8; 32]), BundleError> {
    let room_pk = statement.header.signer_pk;
    if room_pk == [0u8; 32] {
        return Err(BundleError::InvalidRoom("zero room public key"));
    }
    if statement.type_id == TYPE_ROOM_GENESIS {
        let genesis = RoomGenesis::parse(statement.payload)
            .map_err(|_| BundleError::InvalidRoom("invalid RoomGenesis payload"))?;
        if genesis.owner_pk != room_pk {
            return Err(BundleError::InvalidRoom(
                "RoomGenesis owner does not match statement signer",
            ));
        }
        return Ok((genesis.room_id, room_pk));
    }
    validate_statement_payload(statement.type_id, statement.payload)
        .map_err(|_| BundleError::InvalidRoom("invalid RoomGenesis payload"))?;
    Ok((statement_stream_id(room_pk, statement.type_id), room_pk))
}

fn thread_statement_identity(
    statement: &StatementEnvelope<'_>,
    room_id: [u8; 32],
    room_pk: [u8; 32],
) -> Result<[u8; 32], BundleError> {
    if statement.type_id == TYPE_ROOM_GENESIS {
        let genesis = RoomGenesis::parse(statement.payload)
            .map_err(|_| BundleError::InvalidThread("invalid thread genesis payload"))?;
        if genesis.owner_pk != room_pk || statement.header.signer_pk != room_pk {
            return Err(BundleError::InvalidThread(
                "thread owner does not match room authority",
            ));
        }
        if !genesis.home_server_hints.is_empty() && !genesis.home_server_hints.contains(&room_id) {
            return Err(BundleError::InvalidThread(
                "thread is bound to a different room",
            ));
        }
        return Ok(genesis.room_id);
    }
    if statement.header.signer_pk != room_pk {
        return Err(BundleError::InvalidThread(
            "thread signer is not the room authority",
        ));
    }
    validate_statement_payload(statement.type_id, statement.payload)
        .map_err(|_| BundleError::InvalidThread("invalid thread genesis payload"))?;
    Ok(statement.content_id())
}

#[cfg(feature = "compression")]
fn compress_standard(input: &[u8]) -> Result<Vec<u8>, BundleError> {
    zstd::bulk::compress(input, 3).map_err(|error| BundleError::Compression(error.to_string()))
}

#[cfg(not(feature = "compression"))]
fn compress_standard(_input: &[u8]) -> Result<Vec<u8>, BundleError> {
    Err(BundleError::Compression(
        "zstd compression is disabled in this build".to_owned(),
    ))
}

#[cfg(feature = "compression")]
fn decompress_standard(input: &[u8], max_len: usize) -> Result<Vec<u8>, BundleError> {
    let mut decompressor = zstd::bulk::Decompressor::new()
        .map_err(|error| BundleError::Compression(error.to_string()))?;
    decompressor
        .decompress(input, max_len)
        .map_err(|error| BundleError::Compression(error.to_string()))
}

#[cfg(not(feature = "compression"))]
fn decompress_standard(_input: &[u8], _max_len: usize) -> Result<Vec<u8>, BundleError> {
    Err(BundleError::Compression(
        "zstd decompression is disabled in this build".to_owned(),
    ))
}

/// Encode bytes as unpadded URL-safe Base64 (no padding).
pub fn base64url_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let value = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((value >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((value >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((value >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(value & 63) as usize] as char);
        }
    }
    out
}

/// Decode URL-safe Base64 without padding.
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, BundleError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let mut values = Vec::with_capacity(input.len());
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(BundleError::InvalidUri("invalid base64url character")),
        };
        values.push(value);
    }
    if values.len() % 4 == 1 {
        return Err(BundleError::InvalidUri("truncated base64url value"));
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    for chunk in values.chunks(4) {
        match chunk.len() {
            2 => out.push((chunk[0] << 2) | (chunk[1] >> 4)),
            3 => {
                out.push((chunk[0] << 2) | (chunk[1] >> 4));
                out.push((chunk[1] << 4) | (chunk[2] >> 2));
            }
            4 => {
                out.push((chunk[0] << 2) | (chunk[1] >> 4));
                out.push((chunk[1] << 4) | (chunk[2] >> 2));
                out.push((chunk[2] << 6) | chunk[3]);
            }
            _ => return Err(BundleError::InvalidUri("truncated base64url value")),
        }
    }
    Ok(out)
}

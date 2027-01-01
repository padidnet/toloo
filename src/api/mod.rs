//! Toloo Relay API layer: request/response and session capability messages.
//!
//! API messages are exchanged inside transport frames and are not envelopes.
//! This layer is versioned independently from the data protocol (`protocol`)
//! and the transport (`transport`).

use core::fmt;

pub mod hello;
pub mod message;
pub mod push;
pub mod sparks;
pub mod sync;
pub mod transfer;

pub use hello::{
    CAP_ARTIFACT_CHUNKS, CAP_COMPRESSION, CAP_KNOWN_MASK, CAP_OPAQUE_SYNC_CACHE, CAP_P2P_DIRECT,
    CAP_PEER_SIGNALING, CAP_PUSH_WAKEUP, CAP_RAW_ENVELOPE_SYNC, CAP_REFILL_BATCH,
    CAP_REGISTRY_FETCH_APPLY, CAP_REPORT_ENDPOINT, CAP_ROOM_HISTORY, CAP_SERVER_MESH,
    CAP_SIGNED_HEAD_EXCHANGE, CAP_SYNC_SLICE, CAP_TURN_RELAY, Capabilities, Hello,
    NegotiatedSession, local_hello, negotiate,
};
pub use message::{
    ApiMessage, ArtifactChunk, ArtifactOffer, ArtifactRequest, HeadOffer, HeadPart, HeadRequest,
    MAX_API_MESSAGE_BYTES, MAX_ARTIFACT_BYTES, MAX_OPAQUE_ENVELOPE_BYTES, MAX_OPAQUE_SYNC_LIMIT,
    MAX_REGISTRY_TRANSFER_BYTES, MAX_RELEASE_HEAD_BYTES, MAX_RELEASE_PROOF_BYTES, OpaqueSyncRecord,
    OpaqueSyncRequest, OpaqueSyncStatus, RegistryApplyResult, RegistryGetRequest, RegistryTransfer,
    ValidationStatus, decode_message, encode_message, is_idempotent_flight1_message,
    parse_idempotent_flight1_payload,
};
pub use push::{
    MAX_DEVICE_TOKEN_BYTES, MAX_UNACKED_PUSHES, PUSH_GATEWAY_URL, PUSH_LEASE_MS, PushAckCursor,
    PushDeviceRegistration, validate_device_token,
};
pub use sync::{
    BRIDGE_LOW_BUDGET_FANOUT, BRIDGE_MAX_FANOUT, FetchByEidRequest, FetchSeqRangeRequest, GapReset,
    MAX_FETCH_SEQ_RANGE, MAX_RAW_CHUNK_FRAGMENT_BYTES, MAX_RAW_ROOM_CHUNKS,
    MAX_REFILL_BATCH_COMPRESSED_BYTES, MAX_REFILL_ENTRIES, MAX_REFILL_PLAINTEXT_BYTES,
    MAX_ROOM_HISTORY_CHUNK_BYTES, MAX_ROOM_HISTORY_LIMIT, MAX_SYNC_SLICE_LIMIT,
    RAW_CHUNK_FRAME_HEADER_BYTES, RAW_CHUNK_FRAME_MAGIC, RawChunkFrameHeader, RawChunkRangeHeader,
    RawChunkRangePlan, RawChunkRangeRequest, RawChunkRangeStream, RefillBatch, RefillBatchAck,
    RoomChunkHeader, RoomChunkRequest, RoomHistoryChunk, RoomHistoryChunkRequest,
    RoomHistoryIdsRequest, RoomHistoryIdsStatus, RoomHistoryRecord, RoomHistoryRequest,
    RoomHistoryStatus, SyncSliceRecord, SyncSliceRequest, SyncSliceStatus, decode_raw_chunk_frame,
    decode_refill_entries, encode_raw_chunk_frame, encode_raw_chunk_frame_into,
    encode_refill_entries,
};
pub use transfer::{
    ChunkAssembly, MAX_API_CHUNK_BYTES, decode_hash32, decode_hex, encode_hex, validate_hash32,
};

/// Human-readable API layer name.
pub const TOLOO_API_NAME: &str = "Toloo Relay API";
/// Independent API version for request/response and capability negotiation.
pub const TOLOO_API_VERSION: u16 = 1;
/// Transport frame `stream_id` reserved for control API messages.
pub const API_STREAM_ID: u16 = 0;

/// Errors from parsing, validating, and negotiating API messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApiError {
    TooLarge,
    Json(String),
    NonCanonical,
    InvalidField(&'static str),
    InvalidHex(&'static str),
    InvalidChunk(&'static str),
    HashMismatch,
    Incomplete,
    UnsupportedApiVersion,
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("API message exceeds maximum size"),
            Self::Json(message) => write!(f, "invalid API JSON: {message}"),
            Self::NonCanonical => f.write_str("API message bytes are not canonical"),
            Self::InvalidField(field) => write!(f, "invalid API field: {field}"),
            Self::InvalidHex(field) => write!(f, "invalid API hex field: {field}"),
            Self::InvalidChunk(reason) => write!(f, "invalid API chunk: {reason}"),
            Self::HashMismatch => f.write_str("API transfer digest mismatch"),
            Self::Incomplete => f.write_str("API chunk transfer is incomplete"),
            Self::UnsupportedApiVersion => f.write_str("unsupported or mismatched API version"),
        }
    }
}

impl std::error::Error for ApiError {}

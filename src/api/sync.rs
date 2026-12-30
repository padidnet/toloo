//! Tail-first sync slice, range/eid fetch, gap reset, refill batch, and
//! partition-healing merge API message types.

use serde::{Deserialize, Serialize};

use crate::api::ApiError;
use crate::api::transfer::{MAX_API_CHUNK_BYTES, decode_hex};
use crate::protocol::MAX_REPORT_ENVELOPE_BYTES;

/// Maximum entries requested in one SYNC_SLICE.
pub const MAX_SYNC_SLICE_LIMIT: u16 = 64;
/// Maximum messages returned in one random-date/tail-first RoomHistory page.
pub const MAX_ROOM_HISTORY_LIMIT: u16 = 200;
/// Maximum sequence range requested in one FetchSeqRange.
pub const MAX_FETCH_SEQ_RANGE: u64 = 4096;
/// Maximum compressed RefillBatch bytes before hex encoding.
pub const MAX_REFILL_BATCH_COMPRESSED_BYTES: usize = 1536;
/// Maximum entries in one compressed RefillBatch.
pub const MAX_REFILL_ENTRIES: u16 = 64;
/// Maximum plaintext bytes decoded from one RefillBatch.
pub const MAX_REFILL_PLAINTEXT_BYTES: usize = 256 * 1024;
/// Refill fan-out in low-budget bridge mode.
pub const BRIDGE_LOW_BUDGET_FANOUT: u8 = 1;
/// Maximum refill fan-out outside low-budget mode.
pub const BRIDGE_MAX_FANOUT: u8 = 3;

/// Tail-first SYNC_SLICE request. `before_seq` is an exclusive upper bound;
/// `None` starts from the latest envelope and paginates backward on scroll.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncSliceRequest {
    pub request_id: u32,
    pub room_or_stream: [u8; 32],
    pub before_seq: Option<u64>,
    pub limit: u16,
    pub tail_first: bool,
}

impl SyncSliceRequest {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.room_or_stream == [0u8; 32] {
            return Err(ApiError::InvalidField("room_or_stream"));
        }
        if self.limit == 0 || self.limit > MAX_SYNC_SLICE_LIMIT {
            return Err(ApiError::InvalidField("limit"));
        }
        Ok(())
    }
}

/// Tail-first room-history request supporting random-date / offline backfill
/// across hot `pool.dat` and immutable archive segments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomHistoryRequest {
    pub request_id: u32,
    pub room_or_tag: [u8; 32],
    pub before_timestamp_ms: Option<u64>,
    pub limit: u16,
}

impl RoomHistoryRequest {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.room_or_tag == [0u8; 32] {
            return Err(ApiError::InvalidField("room_or_tag"));
        }
        if self.limit == 0 || self.limit > MAX_ROOM_HISTORY_LIMIT {
            return Err(ApiError::InvalidField("limit"));
        }
        Ok(())
    }
}

/// One chunk of an exact wire envelope returned by RoomHistory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomHistoryRecord {
    pub request_id: u32,
    pub room_or_tag: [u8; 32],
    pub timestamp_ms: u64,
    pub eid: [u8; 32],
    pub total_size: u32,
    pub offset: u32,
    pub data: String,
    pub last: bool,
}

impl RoomHistoryRecord {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.room_or_tag == [0u8; 32] || self.eid == [0u8; 32] {
            return Err(ApiError::InvalidField("room history ids"));
        }
        let bytes = decode_hex(&self.data, "data")?;
        if bytes.is_empty() || bytes.len() > MAX_API_CHUNK_BYTES {
            return Err(ApiError::InvalidChunk("chunk length"));
        }
        if self.total_size == 0 || self.total_size as usize > MAX_REPORT_ENVELOPE_BYTES {
            return Err(ApiError::InvalidChunk("total size"));
        }
        let end = self
            .offset
            .checked_add(bytes.len() as u32)
            .ok_or(ApiError::InvalidChunk("offset overflow"))?;
        if end > self.total_size {
            return Err(ApiError::InvalidChunk("exceeds total size"));
        }
        if self.last != (end == self.total_size) {
            return Err(ApiError::InvalidChunk("last flag"));
        }
        Ok(())
    }
}

/// Completion status for one RoomHistory page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomHistoryStatus {
    pub request_id: u32,
    pub room_or_tag: [u8; 32],
    pub returned: u16,
    pub has_more: bool,
}

impl RoomHistoryStatus {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.room_or_tag == [0u8; 32] {
            return Err(ApiError::InvalidField("room_or_tag"));
        }
        Ok(())
    }
}

/// One chunk of a sequenced room envelope returned by SYNC_SLICE/Fetch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncSliceRecord {
    pub request_id: u32,
    pub room_or_stream: [u8; 32],
    pub room_seq: u64,
    pub prev_eid: [u8; 32],
    pub eid: [u8; 32],
    pub total_size: u32,
    pub offset: u32,
    pub data: String,
    pub last: bool,
}

impl SyncSliceRecord {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.room_or_stream == [0u8; 32] || self.eid == [0u8; 32] {
            return Err(ApiError::InvalidField("sync record ids"));
        }
        let bytes = decode_hex(&self.data, "data")?;
        if bytes.is_empty() || bytes.len() > MAX_API_CHUNK_BYTES {
            return Err(ApiError::InvalidChunk("chunk length"));
        }
        if self.total_size == 0 || self.total_size as usize > MAX_REPORT_ENVELOPE_BYTES {
            return Err(ApiError::InvalidChunk("total size"));
        }
        let end = self
            .offset
            .checked_add(bytes.len() as u32)
            .ok_or(ApiError::InvalidChunk("offset overflow"))?;
        if end > self.total_size {
            return Err(ApiError::InvalidChunk("exceeds total size"));
        }
        if self.last != (end == self.total_size) {
            return Err(ApiError::InvalidChunk("last flag"));
        }
        Ok(())
    }
}

/// Slice completion metadata emitted after requested records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncSliceStatus {
    pub request_id: u32,
    pub room_or_stream: [u8; 32],
    pub returned: u16,
    pub oldest_available_seq: u64,
    pub latest_seq: u64,
    pub has_more: bool,
}

impl SyncSliceStatus {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.room_or_stream == [0u8; 32] {
            return Err(ApiError::InvalidField("room_or_stream"));
        }
        if self.oldest_available_seq > self.latest_seq {
            return Err(ApiError::InvalidField("slice bounds"));
        }
        Ok(())
    }
}

/// Emitted when a tail-first cursor has fallen behind the ring buffer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GapReset {
    pub request_id: u32,
    pub room_or_stream: [u8; 32],
    pub oldest_available_seq: u64,
    pub latest_seq: u64,
    pub requested_before_seq: Option<u64>,
}

impl GapReset {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.room_or_stream == [0u8; 32] {
            return Err(ApiError::InvalidField("room_or_stream"));
        }
        if self.oldest_available_seq > self.latest_seq {
            return Err(ApiError::InvalidField("gap reset bounds"));
        }
        Ok(())
    }
}

/// Fetch an explicit inclusive sequence range.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchSeqRangeRequest {
    pub request_id: u32,
    pub room_or_stream: [u8; 32],
    pub from_seq: u64,
    pub to_seq: u64,
}

impl FetchSeqRangeRequest {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.room_or_stream == [0u8; 32] {
            return Err(ApiError::InvalidField("room_or_stream"));
        }
        if self.from_seq > self.to_seq {
            return Err(ApiError::InvalidField("seq range"));
        }
        if self.to_seq - self.from_seq + 1 > MAX_FETCH_SEQ_RANGE {
            return Err(ApiError::InvalidField("seq range size"));
        }
        Ok(())
    }
}

/// Fetch one envelope by event ID, optionally scoped to a room/stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchByEidRequest {
    pub request_id: u32,
    pub room_or_stream: Option<[u8; 32]>,
    pub eid: [u8; 32],
}

impl FetchByEidRequest {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.eid == [0u8; 32] {
            return Err(ApiError::InvalidField("eid"));
        }
        if self.room_or_stream == Some([0u8; 32]) {
            return Err(ApiError::InvalidField("room_or_stream"));
        }
        Ok(())
    }
}

/// Zstd-compressed cold envelope refill batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefillBatch {
    pub request_id: u32,
    pub batch_id: [u8; 32],
    pub room_or_stream: [u8; 32],
    pub entry_count: u16,
    pub fanout: u8,
    pub zstd_data: String,
}

impl RefillBatch {
    pub fn from_entries(
        request_id: u32,
        batch_id: [u8; 32],
        room_or_stream: [u8; 32],
        entries: &[Vec<u8>],
        fanout: u8,
    ) -> Result<Self, ApiError> {
        if batch_id == [0u8; 32] || room_or_stream == [0u8; 32] {
            return Err(ApiError::InvalidField("refill batch ids"));
        }
        if fanout == 0 || fanout > BRIDGE_MAX_FANOUT {
            return Err(ApiError::InvalidField("fanout"));
        }
        let compressed = encode_refill_entries(entries)?;
        let batch = Self {
            request_id,
            batch_id,
            room_or_stream,
            entry_count: u16::try_from(entries.len())
                .map_err(|_| ApiError::InvalidField("refill entries"))?,
            fanout,
            zstd_data: crate::api::transfer::encode_hex(&compressed),
        };
        batch.validate()?;
        Ok(batch)
    }

    pub fn compressed_bytes(&self) -> Result<Vec<u8>, ApiError> {
        let bytes = decode_hex(&self.zstd_data, "zstd_data")?;
        if bytes.is_empty() || bytes.len() > MAX_REFILL_BATCH_COMPRESSED_BYTES {
            return Err(ApiError::InvalidField("zstd_data"));
        }
        Ok(bytes)
    }

    pub fn decode_entries(&self) -> Result<Vec<Vec<u8>>, ApiError> {
        let entries = decode_refill_entries(&self.compressed_bytes()?, MAX_REFILL_PLAINTEXT_BYTES)?;
        if entries.len() != usize::from(self.entry_count) {
            return Err(ApiError::InvalidField("entry_count"));
        }
        Ok(entries)
    }

    pub fn validate(&self) -> Result<(), ApiError> {
        if self.batch_id == [0u8; 32] || self.room_or_stream == [0u8; 32] {
            return Err(ApiError::InvalidField("refill batch ids"));
        }
        if self.entry_count == 0 || self.entry_count > MAX_REFILL_ENTRIES {
            return Err(ApiError::InvalidField("entry_count"));
        }
        if self.fanout == 0 || self.fanout > BRIDGE_MAX_FANOUT {
            return Err(ApiError::InvalidField("fanout"));
        }
        let _ = self.decode_entries()?;
        Ok(())
    }
}

/// Result of accepting a RefillBatch after original-author verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefillBatchAck {
    pub request_id: u32,
    pub batch_id: [u8; 32],
    pub accepted: u16,
    pub rejected: u16,
    pub rate_limited: u16,
}

impl RefillBatchAck {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.batch_id == [0u8; 32] {
            return Err(ApiError::InvalidField("batch_id"));
        }
        Ok(())
    }
}

/// Zstd-compress length-framed refill entries into one bounded buffer.
pub fn encode_refill_entries(entries: &[Vec<u8>]) -> Result<Vec<u8>, ApiError> {
    if entries.is_empty() || entries.len() > usize::from(MAX_REFILL_ENTRIES) {
        return Err(ApiError::InvalidField("refill entries"));
    }
    let mut plain = Vec::new();
    for entry in entries {
        if entry.is_empty() || entry.len() > MAX_REPORT_ENVELOPE_BYTES {
            return Err(ApiError::InvalidField("refill entry"));
        }
        let len = u32::try_from(entry.len()).map_err(|_| ApiError::InvalidField("refill entry"))?;
        plain.extend_from_slice(&len.to_le_bytes());
        plain.extend_from_slice(entry);
    }
    if plain.len() > MAX_REFILL_PLAINTEXT_BYTES {
        return Err(ApiError::InvalidField("refill plaintext"));
    }
    let compressed = crate::protocol::compress_with_dictionary(&plain)
        .map_err(|_| ApiError::InvalidField("refill zstd"))?;
    if compressed.len() > MAX_REFILL_BATCH_COMPRESSED_BYTES {
        return Err(ApiError::InvalidField("refill compressed size"));
    }
    Ok(compressed)
}

/// Decompress and split length-framed refill entries.
pub fn decode_refill_entries(
    compressed: &[u8],
    max_plaintext: usize,
) -> Result<Vec<Vec<u8>>, ApiError> {
    if compressed.is_empty() || compressed.len() > MAX_REFILL_BATCH_COMPRESSED_BYTES {
        return Err(ApiError::InvalidField("zstd_data"));
    }
    let plain = crate::protocol::decompress_with_dictionary(compressed, max_plaintext)
        .map_err(|_| ApiError::InvalidField("refill zstd"))?;
    let mut entries = Vec::new();
    let mut offset = 0usize;
    while offset < plain.len() {
        if offset + 4 > plain.len() {
            return Err(ApiError::InvalidField("refill framing"));
        }
        let len = u32::from_le_bytes(plain[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if len == 0 || len > MAX_REPORT_ENVELOPE_BYTES || offset + len > plain.len() {
            return Err(ApiError::InvalidField("refill framing"));
        }
        entries.push(plain[offset..offset + len].to_vec());
        offset += len;
        if entries.len() > usize::from(MAX_REFILL_ENTRIES) {
            return Err(ApiError::InvalidField("refill entries"));
        }
    }
    if entries.is_empty() {
        return Err(ApiError::InvalidField("refill entries"));
    }
    Ok(entries)
}

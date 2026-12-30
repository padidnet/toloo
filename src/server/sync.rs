//! Server-side sequenced room log, tail-first sync slices, range/eid fetches,
//! partition merges, and original-author RefillBatch rate limiting.

use core::fmt;
use std::collections::BTreeMap;

use crate::api::ApiError;
use crate::api::sync::{
    FetchByEidRequest, FetchSeqRangeRequest, GapReset, RefillBatch, SyncSliceRequest,
    SyncSliceStatus,
};
use crate::api::transfer::MAX_API_CHUNK_BYTES;
use crate::protocol::envelope::{Envelope, EnvelopeError};
use crate::protocol::identity::IdentityError;
use crate::protocol::registry::VerifiedRegistry;
use crate::protocol::sequencing::{MergeEnvelope, RoomSequence, SequenceError, tail_first_slice};
use crate::protocol::validation::parse_validated_envelope;

/// Default per-room ring buffer capacity for sequenced sync records.
pub const DEFAULT_SYNC_RING_CAPACITY: usize = 256;
/// Default refill rate-limit accounting window.
pub const DEFAULT_REFILL_WINDOW_MS: u64 = 60_000;
/// Default per-original-author refill byte budget per window.
pub const DEFAULT_REFILL_MAX_BYTES_PER_AUTHOR: usize = 256 * 1024;

/// Server sync/refill errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncStoreError {
    Api(ApiError),
    Envelope(EnvelopeError),
    Identity(IdentityError),
    Sequence(SequenceError),
    RateLimited,
    InvalidEnvelope(&'static str),
}

impl fmt::Display for SyncStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api(error) => write!(f, "sync API error: {error}"),
            Self::Envelope(error) => write!(f, "sync envelope error: {error}"),
            Self::Identity(error) => write!(f, "sync identity error: {error}"),
            Self::Sequence(error) => write!(f, "sync sequence error: {error}"),
            Self::RateLimited => f.write_str("refill rate limit exceeded"),
            Self::InvalidEnvelope(reason) => write!(f, "invalid refill envelope: {reason}"),
        }
    }
}

impl std::error::Error for SyncStoreError {}

impl From<ApiError> for SyncStoreError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

impl From<EnvelopeError> for SyncStoreError {
    fn from(error: EnvelopeError) -> Self {
        Self::Envelope(error)
    }
}

impl From<IdentityError> for SyncStoreError {
    fn from(error: IdentityError) -> Self {
        Self::Identity(error)
    }
}

impl From<SequenceError> for SyncStoreError {
    fn from(error: SequenceError) -> Self {
        Self::Sequence(error)
    }
}

/// One sequenced envelope stored in the sync ring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SequencedRecord {
    pub room_or_stream: [u8; 32],
    pub room_seq: u64,
    pub prev_eid: [u8; 32],
    pub eid: [u8; 32],
    pub envelope: Vec<u8>,
    pub inserted_at_ms: u64,
}

/// Result of a tail-first SYNC_SLICE request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncSliceResult {
    pub records: Vec<SequencedRecord>,
    pub status: SyncSliceStatus,
    pub gap_reset: Option<GapReset>,
}

#[derive(Clone, Debug, Default)]
struct RoomLog {
    records: BTreeMap<u64, SequencedRecord>,
    oldest_available_seq: u64,
    latest_seq: u64,
}

/// Per-original-author refill byte budget window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorUsage {
    pub window_start_ms: u64,
    pub bytes_used: usize,
}

/// RefillBatch rate limiter keyed by each envelope's original author pubkey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefillRateLimiter {
    pub window_ms: u64,
    pub max_bytes_per_author: usize,
    usage: BTreeMap<[u8; 32], AuthorUsage>,
}

impl Default for RefillRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RefillRateLimiter {
    pub fn new() -> Self {
        Self::with_limits(
            DEFAULT_REFILL_WINDOW_MS,
            DEFAULT_REFILL_MAX_BYTES_PER_AUTHOR,
        )
    }

    pub fn with_limits(window_ms: u64, max_bytes_per_author: usize) -> Self {
        Self {
            window_ms: window_ms.max(1),
            max_bytes_per_author,
            usage: BTreeMap::new(),
        }
    }

    pub fn used_bytes(&self, author_pk: &[u8; 32], now_ms: u64) -> usize {
        let Some(entry) = self.usage.get(author_pk) else {
            return 0;
        };
        if now_ms.saturating_sub(entry.window_start_ms) >= self.window_ms {
            0
        } else {
            entry.bytes_used
        }
    }

    /// Charge `bytes` to the original envelope author, not the bridge pubkey.
    pub fn charge(
        &mut self,
        author_pk: &[u8; 32],
        bytes: usize,
        now_ms: u64,
    ) -> Result<(), SyncStoreError> {
        let window_ms = self.window_ms;
        let max_bytes = self.max_bytes_per_author;
        let entry = self.usage.entry(*author_pk).or_insert(AuthorUsage {
            window_start_ms: now_ms,
            bytes_used: 0,
        });
        if now_ms.saturating_sub(entry.window_start_ms) >= window_ms {
            entry.window_start_ms = now_ms;
            entry.bytes_used = 0;
        }
        if bytes > max_bytes || entry.bytes_used.saturating_add(bytes) > max_bytes {
            return Err(SyncStoreError::RateLimited);
        }
        entry.bytes_used = entry.bytes_used.saturating_add(bytes);
        Ok(())
    }

    /// Verify an envelope's original author signature/PoW and charge its bytes
    /// to that original author pubkey. The volunteer bridge pubkey is unused.
    pub fn charge_envelope(
        &mut self,
        envelope_bytes: &[u8],
        now_ms: u64,
        registry: Option<&VerifiedRegistry>,
    ) -> Result<[u8; 32], SyncStoreError> {
        let author = original_author_pubkey(envelope_bytes, now_ms, registry)?;
        self.charge(&author, envelope_bytes.len(), now_ms)?;
        Ok(author)
    }
}

/// Verify an envelope and return the original author/signer public key.
pub fn original_author_pubkey(
    envelope_bytes: &[u8],
    now_ms: u64,
    registry: Option<&VerifiedRegistry>,
) -> Result<[u8; 32], SyncStoreError> {
    let envelope = parse_validated_envelope(envelope_bytes, registry)
        .map_err(|_| SyncStoreError::InvalidEnvelope("validation"))?;
    match envelope {
        Envelope::Event(event) => {
            event.verify(now_ms, 0)?;
            if event.header.sig_depth2 != [0u8; 64] {
                event.verify_depth2()?;
            }
            Ok(event.header.sender_pk)
        }
        Envelope::Statement(statement) => {
            statement.validate(now_ms)?;
            statement.verify()?;
            Ok(statement.header.signer_pk)
        }
        Envelope::Identity(record) => {
            record.validate_at(now_ms)?;
            record.verify_user_signature()?;
            Ok(record.subject_pk)
        }
        Envelope::Report(report) => {
            report.validate(now_ms)?;
            if report.reporter_pk != [0u8; 32] {
                report.verify_reporter_signature()?;
                Ok(report.reporter_pk)
            } else if report.issuer_pk != [0u8; 32] {
                Ok(report.issuer_pk)
            } else {
                Err(SyncStoreError::InvalidEnvelope("report author"))
            }
        }
    }
}

/// Server-side sequenced room store and refill rate limiter.
#[derive(Clone, Debug)]
pub struct RoomSyncStore {
    pub capacity_per_room: usize,
    rooms: BTreeMap<[u8; 32], RoomLog>,
    merges: Vec<MergeEnvelope>,
    rate_limiter: RefillRateLimiter,
}

impl Default for RoomSyncStore {
    fn default() -> Self {
        Self::new(DEFAULT_SYNC_RING_CAPACITY)
    }
}

impl RoomSyncStore {
    pub fn new(capacity_per_room: usize) -> Self {
        Self {
            capacity_per_room: capacity_per_room.max(1),
            rooms: BTreeMap::new(),
            merges: Vec::new(),
            rate_limiter: RefillRateLimiter::new(),
        }
    }

    pub fn with_rate_limits(
        capacity_per_room: usize,
        window_ms: u64,
        max_bytes_per_author: usize,
    ) -> Self {
        let mut store = Self::new(capacity_per_room);
        store.rate_limiter = RefillRateLimiter::with_limits(window_ms, max_bytes_per_author);
        store
    }

    pub fn rate_limiter(&self) -> &RefillRateLimiter {
        &self.rate_limiter
    }

    pub fn rate_limiter_mut(&mut self) -> &mut RefillRateLimiter {
        &mut self.rate_limiter
    }

    pub fn merges(&self) -> &[MergeEnvelope] {
        &self.merges
    }

    pub fn room_len(&self, room_or_stream: &[u8; 32]) -> usize {
        self.rooms
            .get(room_or_stream)
            .map_or(0, |log| log.records.len())
    }

    /// Insert one sequenced room envelope; ring buffer evicts the oldest seq.
    pub fn insert_room_record(
        &mut self,
        room_or_stream: [u8; 32],
        sequence: RoomSequence,
        eid: [u8; 32],
        envelope: Vec<u8>,
        inserted_at_ms: u64,
    ) -> Result<(), SyncStoreError> {
        let Some(room_seq) = sequence.room_seq else {
            return Err(SyncStoreError::InvalidEnvelope(
                "room sequence must be sequenced",
            ));
        };
        if room_or_stream == [0u8; 32] || eid == [0u8; 32] || envelope.is_empty() {
            return Err(SyncStoreError::InvalidEnvelope("record fields"));
        }
        let log = self.rooms.entry(room_or_stream).or_default();
        if let Some(existing) = log.records.get(&room_seq)
            && existing.eid != eid
        {
            return Err(SyncStoreError::InvalidEnvelope("conflicting room_seq"));
        }
        log.records.insert(
            room_seq,
            SequencedRecord {
                room_or_stream,
                room_seq,
                prev_eid: sequence.prev_eid,
                eid,
                envelope,
                inserted_at_ms,
            },
        );
        while log.records.len() > self.capacity_per_room {
            let Some(first) = log.records.keys().next().copied() else {
                break;
            };
            log.records.remove(&first);
        }
        if let Some(first) = log.records.keys().next().copied() {
            log.oldest_available_seq = first;
        }
        if let Some(last) = log.records.keys().next_back().copied() {
            log.latest_seq = log.latest_seq.max(last);
        }
        Ok(())
    }

    pub fn record_merge(&mut self, merge: MergeEnvelope) -> Result<(), SyncStoreError> {
        merge.verify()?;
        let duplicate = self.merges.iter().any(|existing| {
            existing.room_id == merge.room_id
                && existing.global_tip == merge.global_tip
                && existing.domestic_tip == merge.domestic_tip
                && existing.author_pk == merge.author_pk
        });
        if !duplicate {
            self.merges.push(merge);
        }
        Ok(())
    }

    /// Tail-first SYNC_SLICE with backward pagination and GapReset detection.
    pub fn sync_slice(&self, request: &SyncSliceRequest) -> Result<SyncSliceResult, ApiError> {
        request.validate()?;
        let Some(log) = self.rooms.get(&request.room_or_stream) else {
            return Ok(SyncSliceResult {
                records: Vec::new(),
                status: SyncSliceStatus {
                    request_id: request.request_id,
                    room_or_stream: request.room_or_stream,
                    returned: 0,
                    oldest_available_seq: 0,
                    latest_seq: 0,
                    has_more: false,
                },
                gap_reset: None,
            });
        };
        let oldest = log.oldest_available_seq;
        let latest = log.latest_seq;
        match tail_first_slice(oldest, latest, request.before_seq, request.limit) {
            Err((oldest_available_seq, latest_seq, requested_before_seq)) => Ok(SyncSliceResult {
                records: Vec::new(),
                status: SyncSliceStatus {
                    request_id: request.request_id,
                    room_or_stream: request.room_or_stream,
                    returned: 0,
                    oldest_available_seq,
                    latest_seq,
                    has_more: false,
                },
                gap_reset: Some(GapReset {
                    request_id: request.request_id,
                    room_or_stream: request.room_or_stream,
                    oldest_available_seq,
                    latest_seq,
                    requested_before_seq,
                }),
            }),
            Ok(range) => {
                let mut records: Vec<SequencedRecord> = log
                    .records
                    .range(range.from_seq..=range.to_seq)
                    .map(|(_, record)| record.clone())
                    .collect();
                if request.tail_first {
                    records.sort_by_key(|record| std::cmp::Reverse(record.room_seq));
                }
                let returned = records.len() as u16;
                let has_more = if request.tail_first {
                    range.from_seq > oldest
                } else {
                    range.to_seq < latest
                };
                Ok(SyncSliceResult {
                    records,
                    status: SyncSliceStatus {
                        request_id: request.request_id,
                        room_or_stream: request.room_or_stream,
                        returned,
                        oldest_available_seq: oldest,
                        latest_seq: latest,
                        has_more,
                    },
                    gap_reset: None,
                })
            }
        }
    }

    pub fn fetch_seq_range(
        &self,
        request: &FetchSeqRangeRequest,
    ) -> Result<Vec<SequencedRecord>, ApiError> {
        request.validate()?;
        let Some(log) = self.rooms.get(&request.room_or_stream) else {
            return Ok(Vec::new());
        };
        Ok(log
            .records
            .range(request.from_seq..=request.to_seq)
            .map(|(_, record)| record.clone())
            .collect())
    }

    pub fn fetch_by_eid(
        &self,
        request: &FetchByEidRequest,
    ) -> Result<Option<SequencedRecord>, ApiError> {
        request.validate()?;
        if let Some(room) = request.room_or_stream {
            if let Some(log) = self.rooms.get(&room)
                && let Some(record) = log
                    .records
                    .values()
                    .find(|record| record.eid == request.eid)
            {
                return Ok(Some(record.clone()));
            }
            return Ok(None);
        }
        for log in self.rooms.values() {
            if let Some(record) = log
                .records
                .values()
                .find(|record| record.eid == request.eid)
            {
                return Ok(Some(record.clone()));
            }
        }
        Ok(None)
    }

    /// Split one sequenced envelope into bounded API chunk records.
    pub fn encode_record_chunks(
        request_id: u32,
        record: &SequencedRecord,
    ) -> Vec<ApiMessageLikeRecord> {
        let total_size = record.envelope.len() as u32;
        let mut chunks = Vec::new();
        for (index, chunk) in record.envelope.chunks(MAX_API_CHUNK_BYTES).enumerate() {
            let offset = (index * MAX_API_CHUNK_BYTES) as u32;
            let end = offset as usize + chunk.len();
            chunks.push(ApiMessageLikeRecord {
                request_id,
                room_or_stream: record.room_or_stream,
                room_seq: record.room_seq,
                prev_eid: record.prev_eid,
                eid: record.eid,
                total_size,
                offset,
                data: crate::api::encode_hex(chunk),
                last: end == record.envelope.len(),
            });
        }
        chunks
    }
}

/// Chunk DTO mirroring `api::sync::SyncSliceRecord` for server response code.
pub type ApiMessageLikeRecord = crate::api::sync::SyncSliceRecord;

/// Validate a RefillBatch and return its decompressed entries.
pub fn decode_refill_batch(batch: &RefillBatch) -> Result<Vec<Vec<u8>>, ApiError> {
    batch.validate()?;
    batch.decode_entries()
}

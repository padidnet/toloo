//! Canonical API message definitions for registry exchange, opaque sync,
//! signed release head exchange, and artifact chunk propagation.

use serde::{Deserialize, Serialize};

use crate::api::ApiError;
use crate::api::hello::Hello;
use crate::api::push::{PushAckCursor, PushDeviceRegistration};
use crate::api::sync::{
    FetchByEidRequest, FetchSeqRangeRequest, GapReset, RawChunkRangeHeader, RawChunkRangeRequest,
    RefillBatch, RefillBatchAck, RoomChunkHeader, RoomChunkRequest, RoomHistoryChunk,
    RoomHistoryChunkRequest, RoomHistoryIdsRequest, RoomHistoryIdsStatus, RoomHistoryRecord,
    RoomHistoryRequest, RoomHistoryStatus, SyncSliceRecord, SyncSliceRequest, SyncSliceStatus,
};
use crate::api::transfer::{MAX_API_CHUNK_BYTES, decode_hex, validate_hash32};

/// Maximum canonical API message size in bytes.
pub const MAX_API_MESSAGE_BYTES: usize = 4096;
/// Maximum signed registry document transfer size.
pub const MAX_REGISTRY_TRANSFER_BYTES: usize =
    crate::protocol::registry::MAX_REGISTRY_DOCUMENT_BYTES;
/// Maximum raw envelope size for opaque sync records.
pub const MAX_OPAQUE_ENVELOPE_BYTES: usize = crate::protocol::MAX_REPORT_ENVELOPE_BYTES;
/// Maximum raw release head size for peer transfer.
pub const MAX_RELEASE_HEAD_BYTES: usize = 64 * 1024;
/// Maximum raw release proof size for peer transfer.
pub const MAX_RELEASE_PROOF_BYTES: usize = 8 * 1024;
/// Maximum release artifact size accepted for chunk offers.
pub const MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum records requested by one opaque sync request.
pub const MAX_OPAQUE_SYNC_LIMIT: u16 = 64;

/// Validation state advertised alongside opaque sync records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationStatus {
    /// Fully validated authoritative envelope.
    Validated,
    /// Envelope-level valid but payload type/schema unknown.
    Quarantined,
    /// Payload type requires a newer schema engine.
    EngineUnsupported,
}

/// Which signed release head artifact part is being transferred.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeadPart {
    Head,
    Proof,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryGetRequest {
    pub request_id: u32,
    pub want_epoch: Option<u64>,
    pub want_hash: Option<String>,
}

impl RegistryGetRequest {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.want_epoch == Some(0) {
            return Err(ApiError::InvalidField("want_epoch"));
        }
        if let Some(hash) = &self.want_hash {
            validate_hash32(hash, "want_hash")?;
        }
        Ok(())
    }
}

/// One chunk of a signed registry document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryTransfer {
    pub request_id: u32,
    pub epoch: u64,
    pub hash: String,
    pub total_size: u32,
    pub offset: u32,
    pub data: String,
    pub last: bool,
}

impl RegistryTransfer {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.epoch == 0 {
            return Err(ApiError::InvalidField("epoch"));
        }
        validate_hash32(&self.hash, "hash")?;
        validate_chunk_bounds(
            self.total_size as u64,
            self.offset as u64,
            &self.data,
            self.last,
            MAX_REGISTRY_TRANSFER_BYTES as u64,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryApplyResult {
    pub request_id: u32,
    pub accepted: bool,
    pub epoch: u64,
    pub hash: String,
    pub reason: Option<String>,
}

impl RegistryApplyResult {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.epoch == 0 {
            return Err(ApiError::InvalidField("epoch"));
        }
        validate_hash32(&self.hash, "hash")?;
        validate_reason(self.reason.as_deref())?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpaqueSyncRequest {
    pub request_id: u32,
    pub after_id: Option<String>,
    pub limit: u16,
    pub type_filter: Option<u16>,
}

impl OpaqueSyncRequest {
    pub fn validate(&self) -> Result<(), ApiError> {
        if let Some(after_id) = &self.after_id {
            validate_hash32(after_id, "after_id")?;
        }
        if self.limit == 0 || self.limit > MAX_OPAQUE_SYNC_LIMIT {
            return Err(ApiError::InvalidField("limit"));
        }
        if self.type_filter == Some(0) {
            return Err(ApiError::InvalidField("type_filter"));
        }
        Ok(())
    }
}

/// One chunk of a raw envelope carried with explicit validation state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpaqueSyncRecord {
    pub request_id: u32,
    pub id: String,
    pub type_id: u16,
    pub status: ValidationStatus,
    pub received_at_ms: u64,
    pub total_size: u32,
    pub offset: u32,
    pub data: String,
    pub last: bool,
}

impl OpaqueSyncRecord {
    pub fn validate(&self) -> Result<(), ApiError> {
        validate_hash32(&self.id, "id")?;
        if self.type_id == 0 {
            return Err(ApiError::InvalidField("type_id"));
        }
        if self.received_at_ms == 0 {
            return Err(ApiError::InvalidField("received_at_ms"));
        }
        validate_chunk_bounds(
            self.total_size as u64,
            self.offset as u64,
            &self.data,
            self.last,
            MAX_OPAQUE_ENVELOPE_BYTES as u64,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpaqueSyncStatus {
    pub request_id: u32,
    pub cached_records: u32,
    pub capacity_bytes: u64,
    pub used_bytes: u64,
    pub engine_unsupported: u32,
}

impl OpaqueSyncStatus {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.used_bytes > self.capacity_bytes {
            return Err(ApiError::InvalidField("used_bytes"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadRequest {
    pub request_id: u32,
    pub epoch: u64,
    pub part: HeadPart,
}

impl HeadRequest {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.epoch == 0 {
            return Err(ApiError::InvalidField("epoch"));
        }
        Ok(())
    }
}

/// One chunk of a signed release head or detached proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadOffer {
    pub request_id: u32,
    pub epoch: u64,
    pub part: HeadPart,
    pub total_size: u32,
    pub offset: u32,
    pub data: String,
    pub last: bool,
}

impl HeadOffer {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.epoch == 0 {
            return Err(ApiError::InvalidField("epoch"));
        }
        let max_size = match self.part {
            HeadPart::Head => MAX_RELEASE_HEAD_BYTES as u64,
            HeadPart::Proof => MAX_RELEASE_PROOF_BYTES as u64,
        };
        validate_chunk_bounds(
            self.total_size as u64,
            self.offset as u64,
            &self.data,
            self.last,
            max_size,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactOffer {
    pub request_id: u32,
    pub epoch: u64,
    pub name: String,
    pub platform: String,
    pub size: u64,
    pub blake3: String,
}

impl ArtifactOffer {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.epoch == 0 {
            return Err(ApiError::InvalidField("epoch"));
        }
        validate_file_token(&self.name, "name", 128)?;
        validate_file_token(&self.platform, "platform", 64)?;
        if self.size == 0 || self.size > MAX_ARTIFACT_BYTES {
            return Err(ApiError::InvalidField("size"));
        }
        validate_hash32(&self.blake3, "blake3")?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRequest {
    pub request_id: u32,
    pub name: String,
    pub offset: u64,
    pub max_bytes: u16,
}

impl ArtifactRequest {
    pub fn validate(&self) -> Result<(), ApiError> {
        validate_file_token(&self.name, "name", 128)?;
        if self.offset >= MAX_ARTIFACT_BYTES {
            return Err(ApiError::InvalidField("offset"));
        }
        if self.max_bytes == 0 || self.max_bytes as usize > MAX_API_CHUNK_BYTES {
            return Err(ApiError::InvalidField("max_bytes"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactChunk {
    pub request_id: u32,
    pub name: String,
    pub epoch: u64,
    pub total_size: u64,
    pub offset: u64,
    pub data: String,
    pub last: bool,
}

impl ArtifactChunk {
    pub fn validate(&self) -> Result<(), ApiError> {
        validate_file_token(&self.name, "name", 128)?;
        if self.epoch == 0 {
            return Err(ApiError::InvalidField("epoch"));
        }
        validate_chunk_bounds(
            self.total_size,
            self.offset,
            &self.data,
            self.last,
            MAX_ARTIFACT_BYTES,
        )
    }
}

/// All API messages exchanged inside an established transport session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ApiMessage {
    Hello {
        hello: Hello,
    },
    RegistryGet {
        request: RegistryGetRequest,
    },
    RegistryUnavailable {
        request_id: u32,
    },
    RegistryChunk {
        transfer: RegistryTransfer,
    },
    RegistryApply {
        transfer: RegistryTransfer,
    },
    RegistryApplied {
        result: RegistryApplyResult,
    },
    OpaqueSyncRequest {
        request: OpaqueSyncRequest,
    },
    OpaqueSyncRecord {
        record: OpaqueSyncRecord,
    },
    OpaqueSyncStatus {
        status: OpaqueSyncStatus,
    },
    HeadRequest {
        request: HeadRequest,
    },
    HeadOffer {
        offer: HeadOffer,
    },
    ArtifactOffer {
        offer: ArtifactOffer,
    },
    ArtifactRequest {
        request: ArtifactRequest,
    },
    ArtifactChunk {
        chunk: ArtifactChunk,
    },
    SyncSliceRequest {
        request: SyncSliceRequest,
    },
    SyncSliceRecord {
        record: SyncSliceRecord,
    },
    SyncSliceStatus {
        status: SyncSliceStatus,
    },
    GapReset {
        reset: GapReset,
    },
    FetchSeqRange {
        request: FetchSeqRangeRequest,
    },
    FetchByEid {
        request: FetchByEidRequest,
    },
    RefillBatch {
        batch: RefillBatch,
    },
    RefillBatchAck {
        ack: RefillBatchAck,
    },
    MergeEnvelope {
        merge: crate::protocol::sequencing::MergeEnvelope,
    },
    PushRegister {
        registration: PushDeviceRegistration,
    },
    PushAckCursor {
        ack: PushAckCursor,
    },
    RoomHistoryRequest {
        request: RoomHistoryRequest,
    },
    RoomHistoryRecord {
        record: RoomHistoryRecord,
    },
    RoomHistoryStatus {
        status: RoomHistoryStatus,
    },
    RoomHistoryIdsRequest {
        request: RoomHistoryIdsRequest,
    },
    RoomHistoryIdsStatus {
        status: RoomHistoryIdsStatus,
    },
    RoomHistoryChunkRequest {
        request: RoomHistoryChunkRequest,
    },
    RoomHistoryChunk {
        chunk: RoomHistoryChunk,
    },
    RoomChunkRequest {
        request: RoomChunkRequest,
    },
    RoomChunkHeader {
        header: RoomChunkHeader,
    },
    RawChunkRangeRequest {
        request: RawChunkRangeRequest,
    },
    RawChunkRangeHeader {
        header: RawChunkRangeHeader,
    },
}

impl ApiMessage {
    /// Validate every bound and field shape before serialization/side effects.
    pub fn validate(&self) -> Result<(), ApiError> {
        match self {
            Self::Hello { hello } => hello.validate(),
            Self::RegistryGet { request } => request.validate(),
            Self::RegistryUnavailable { request_id: _ } => Ok(()),
            Self::RegistryChunk { transfer } | Self::RegistryApply { transfer } => {
                transfer.validate()
            }
            Self::RegistryApplied { result } => result.validate(),
            Self::OpaqueSyncRequest { request } => request.validate(),
            Self::OpaqueSyncRecord { record } => record.validate(),
            Self::OpaqueSyncStatus { status } => status.validate(),
            Self::HeadRequest { request } => request.validate(),
            Self::HeadOffer { offer } => offer.validate(),
            Self::ArtifactOffer { offer } => offer.validate(),
            Self::ArtifactRequest { request } => request.validate(),
            Self::ArtifactChunk { chunk } => chunk.validate(),
            Self::SyncSliceRequest { request } => request.validate(),
            Self::SyncSliceRecord { record } => record.validate(),
            Self::SyncSliceStatus { status } => status.validate(),
            Self::GapReset { reset } => reset.validate(),
            Self::FetchSeqRange { request } => request.validate(),
            Self::FetchByEid { request } => request.validate(),
            Self::RefillBatch { batch } => batch.validate(),
            Self::RefillBatchAck { ack } => ack.validate(),
            Self::MergeEnvelope { merge } => merge
                .verify()
                .map_err(|_| ApiError::InvalidField("merge envelope signature")),
            Self::PushRegister { registration } => registration.validate(),
            Self::PushAckCursor { ack } => ack.validate(),
            Self::RoomHistoryRequest { request } => request.validate(),
            Self::RoomHistoryRecord { record } => record.validate(),
            Self::RoomHistoryStatus { status } => status.validate(),
            Self::RoomHistoryIdsRequest { request } => request.validate(),
            Self::RoomHistoryIdsStatus { status } => status.validate(),
            Self::RoomHistoryChunkRequest { request } => request.validate(),
            Self::RoomHistoryChunk { chunk } => chunk.validate(),
            Self::RoomChunkRequest { request } => request.validate(),
            Self::RoomChunkHeader { header } => header.validate(),
            Self::RawChunkRangeRequest { request } => request.validate(),
            Self::RawChunkRangeHeader { header } => header.validate(),
        }
    }
}

/// Encode a validated message as canonical compact JSON within the API frame bound.
pub fn encode_message(message: &ApiMessage) -> Result<Vec<u8>, ApiError> {
    message.validate()?;
    let bytes = serde_json::to_vec(message).map_err(|error| ApiError::Json(error.to_string()))?;
    if bytes.len() > MAX_API_MESSAGE_BYTES {
        return Err(ApiError::TooLarge);
    }
    Ok(bytes)
}

/// Decode canonical JSON API bytes with strict validation.
pub fn decode_message(bytes: &[u8]) -> Result<ApiMessage, ApiError> {
    if bytes.len() > MAX_API_MESSAGE_BYTES {
        return Err(ApiError::TooLarge);
    }
    let message: ApiMessage =
        serde_json::from_slice(bytes).map_err(|error| ApiError::Json(error.to_string()))?;
    message.validate()?;
    let canonical =
        serde_json::to_vec(&message).map_err(|error| ApiError::Json(error.to_string()))?;
    if canonical != bytes {
        return Err(ApiError::NonCanonical);
    }
    Ok(message)
}

fn validate_chunk_bounds(
    total_size: u64,
    offset: u64,
    data: &str,
    last: bool,
    max_total: u64,
) -> Result<(), ApiError> {
    if total_size == 0 || total_size > max_total {
        return Err(ApiError::InvalidChunk("total size"));
    }
    let bytes = decode_hex(data, "data")?;
    if bytes.is_empty() || bytes.len() > MAX_API_CHUNK_BYTES {
        return Err(ApiError::InvalidChunk("chunk length"));
    }
    let end = offset
        .checked_add(bytes.len() as u64)
        .ok_or(ApiError::InvalidChunk("offset overflow"))?;
    if end > total_size {
        return Err(ApiError::InvalidChunk("exceeds total size"));
    }
    if last != (end == total_size) {
        return Err(ApiError::InvalidChunk("last flag"));
    }
    Ok(())
}

fn validate_file_token(value: &str, field: &'static str, max_len: usize) -> Result<(), ApiError> {
    if value.is_empty()
        || value.len() > max_len
        || value == "."
        || value == ".."
        || value.starts_with('.')
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(ApiError::InvalidField(field));
    }
    Ok(())
}

fn validate_reason(reason: Option<&str>) -> Result<(), ApiError> {
    if let Some(reason) = reason {
        if reason.len() > 128
            || reason
                .bytes()
                .any(|byte| !byte.is_ascii_graphic() && byte != b' ')
        {
            return Err(ApiError::InvalidField("reason"));
        }
    }
    Ok(())
}
/// Whether an API message is safe to process as a 0-RTT Noise Flight-1
/// payload before Flight 2 completes. Only idempotent read/sync operations
/// are allowed; writes, pushes, registry apply, refill, and merge mutations
/// must wait for the established session.
pub fn is_idempotent_flight1_message(message: &ApiMessage) -> bool {
    matches!(
        message,
        ApiMessage::Hello { .. }
            | ApiMessage::RegistryGet { .. }
            | ApiMessage::HeadRequest { .. }
            | ApiMessage::SyncSliceRequest { .. }
            | ApiMessage::FetchSeqRange { .. }
            | ApiMessage::FetchByEid { .. }
            | ApiMessage::RoomHistoryRequest { .. }
            | ApiMessage::RoomHistoryIdsRequest { .. }
            | ApiMessage::RoomHistoryChunkRequest { .. }
    )
}

/// Decode a Flight-1 payload and accept it only if it is an idempotent
/// read/sync API operation.
pub fn parse_idempotent_flight1_payload(payload: &[u8]) -> Option<ApiMessage> {
    let message = decode_message(payload).ok()?;
    is_idempotent_flight1_message(&message).then_some(message)
}

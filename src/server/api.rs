//! Server-side API engine: registry exchange, opaque sync, and strict envelope
//! ingress connected to authoritative storage and bounded quarantine.

use core::fmt;
use std::collections::HashMap;
use std::path::Path;

use crate::api::{
    ApiError, ApiMessage, ChunkAssembly, Hello, MAX_API_CHUNK_BYTES, MAX_REGISTRY_TRANSFER_BYTES,
    OpaqueSyncRecord, OpaqueSyncRequest, OpaqueSyncStatus, RegistryApplyResult, RegistryGetRequest,
    RegistryTransfer, ValidationStatus, decode_hash32, decode_hex, encode_hex, local_hello,
};
use crate::config::DEVELOPER_IDENTITY;
use crate::protocol::envelope::{Envelope, EnvelopeError, FLAG_EPHEMERAL_NO_STORE};
use crate::protocol::registry::verify_registry;
use crate::protocol::types::{EnvelopeClass, TypeId};
use crate::protocol::validation::{ValidationError, parse_validated_envelope};
use crate::server::pool::{PoolError, StoragePool};
use crate::server::quarantine::{QuarantineError, QuarantineOutcome, QuarantineStore};
use crate::update::registry_store::{RegistryStore, RegistryStoreError};

/// Result of accepting one incoming envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeDisposition {
    /// Validated and appended to the authoritative storage pool.
    Authoritative { id: [u8; 32] },
    /// Envelope-level valid unknown dynamic type stored in quarantine.
    Quarantined { id: [u8; 32] },
    /// Valid ephemeral event that must never be persisted.
    Ephemeral { id: [u8; 32] },
}

/// Errors returned by the relay API engine.
#[derive(Debug)]
pub enum RelayEngineError {
    Api(ApiError),
    Envelope(EnvelopeError),
    Validation(ValidationError),
    Pool(PoolError),
    Quarantine(QuarantineError),
    RegistryStore(RegistryStoreError),
}

impl fmt::Display for RelayEngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api(error) => write!(f, "API error: {error}"),
            Self::Envelope(error) => write!(f, "envelope error: {error}"),
            Self::Validation(error) => write!(f, "envelope validation error: {error}"),
            Self::Pool(error) => write!(f, "storage pool error: {error}"),
            Self::Quarantine(error) => write!(f, "quarantine error: {error}"),
            Self::RegistryStore(error) => write!(f, "registry store error: {error}"),
        }
    }
}

impl std::error::Error for RelayEngineError {}

impl From<ApiError> for RelayEngineError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

impl From<EnvelopeError> for RelayEngineError {
    fn from(error: EnvelopeError) -> Self {
        Self::Envelope(error)
    }
}

impl From<ValidationError> for RelayEngineError {
    fn from(error: ValidationError) -> Self {
        Self::Validation(error)
    }
}

impl From<PoolError> for RelayEngineError {
    fn from(error: PoolError) -> Self {
        Self::Pool(error)
    }
}

impl From<QuarantineError> for RelayEngineError {
    fn from(error: QuarantineError) -> Self {
        Self::Quarantine(error)
    }
}

impl From<RegistryStoreError> for RelayEngineError {
    fn from(error: RegistryStoreError) -> Self {
        Self::RegistryStore(error)
    }
}

struct RegistryAssembly {
    epoch: u64,
    hash: String,
    total_size: u32,
    assembly: ChunkAssembly,
}

/// Relay server state owning the registry, authoritative pool, and quarantine.
pub struct RelayEngine {
    registry: RegistryStore,
    pool: StoragePool,
    quarantine: QuarantineStore,
    assemblies: HashMap<u32, RegistryAssembly>,
    software_version: String,
}

impl RelayEngine {
    /// Open a relay engine over persistent directories and storage files.
    pub fn open(
        pool_path: impl AsRef<Path>,
        capacity: u64,
        registry_dir: impl AsRef<Path>,
        quarantine_path: impl AsRef<Path>,
    ) -> Result<Self, RelayEngineError> {
        let registry = RegistryStore::open(registry_dir)?;
        let pool_path = pool_path.as_ref();
        let snapshot_path = pool_path.with_extension("snap");
        let pool = StoragePool::open_with_registry(
            pool_path,
            snapshot_path,
            capacity,
            Some(registry.current().clone()),
        )?;
        let quarantine = QuarantineStore::open(quarantine_path)?;
        Ok(Self {
            registry,
            pool,
            quarantine,
            assemblies: HashMap::new(),
            software_version: env!("CARGO_PKG_VERSION").to_owned(),
        })
    }

    /// Accepted registry store.
    pub fn registry(&self) -> &RegistryStore {
        &self.registry
    }

    /// Authoritative storage pool.
    pub fn pool(&self) -> &StoragePool {
        &self.pool
    }

    /// Mutable authoritative storage pool for maintenance and tests.
    pub fn pool_mut(&mut self) -> &mut StoragePool {
        &mut self.pool
    }

    /// Quarantine store.
    pub fn quarantine(&self) -> &QuarantineStore {
        &self.quarantine
    }

    /// Build this relay's `Hello` message for the current registry state.
    pub fn local_hello(&self) -> Result<Hello, ApiError> {
        local_hello(
            self.registry.current().payload.epoch,
            &self.registry.current().digest,
            self.software_version.clone(),
        )
    }

    /// Accept one raw envelope through strict validation, quarantine routing,
    /// or ephemeral handling.
    pub fn accept_envelope(
        &mut self,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<EnvelopeDisposition, RelayEngineError> {
        if bytes.len() >= 2 {
            let type_id = u16::from_le_bytes([bytes[0], bytes[1]]);
            if EnvelopeClass::from_type_id(type_id) == Some(EnvelopeClass::Event)
                && TypeId::from_u16(type_id).is_none()
                && !self.registry.current().contains_type(type_id)
            {
                let outcome = self.quarantine.offer(bytes, now_ms)?;
                let id = match outcome {
                    QuarantineOutcome::Stored(id) | QuarantineOutcome::Duplicate(id) => id,
                };
                return Ok(EnvelopeDisposition::Quarantined { id });
            }
        }

        let id = {
            let envelope = parse_validated_envelope(bytes, Some(self.registry.current()))?;
            match &envelope {
                Envelope::Event(event) => {
                    event.validate(now_ms)?;
                    event.verify_depth1()?;
                    if event.header.sig_depth2 != [0; 64] {
                        event.verify_depth2()?;
                    }
                    if event.header.flags & FLAG_EPHEMERAL_NO_STORE != 0 {
                        return Ok(EnvelopeDisposition::Ephemeral { id: event.eid() });
                    }
                }
                Envelope::Statement(statement) => {
                    statement.validate(now_ms)?;
                    statement.verify()?;
                }
                Envelope::Report(report) => {
                    report.validate(now_ms)?;
                    report.verify_reporter_signature()?;
                }
            }
            envelope.id()
        };
        self.pool
            .append_envelope_with_registry(bytes, self.registry.current())?;
        Ok(EnvelopeDisposition::Authoritative { id })
    }

    /// Handle one decoded API message and return response messages in order.
    pub fn handle_api(
        &mut self,
        message: ApiMessage,
        now_ms: u64,
    ) -> Result<Vec<ApiMessage>, RelayEngineError> {
        message.validate()?;
        match message {
            ApiMessage::Hello { hello } => {
                hello.validate()?;
                Ok(vec![ApiMessage::Hello {
                    hello: self.local_hello()?,
                }])
            }
            ApiMessage::RegistryGet { request } => self.handle_registry_get(request),
            ApiMessage::RegistryUnavailable { .. } => Ok(Vec::new()),
            ApiMessage::RegistryChunk { .. } => Ok(Vec::new()),
            ApiMessage::RegistryApply { transfer } => {
                let response = self.handle_registry_apply(transfer, now_ms)?;
                Ok(response
                    .into_iter()
                    .map(|result| ApiMessage::RegistryApplied { result })
                    .collect())
            }
            ApiMessage::RegistryApplied { .. } => Ok(Vec::new()),
            ApiMessage::OpaqueSyncRequest { request } => self.handle_opaque_sync(request),
            ApiMessage::OpaqueSyncRecord { .. } | ApiMessage::OpaqueSyncStatus { .. } => {
                Ok(Vec::new())
            }
            ApiMessage::HeadRequest { .. }
            | ApiMessage::HeadOffer { .. }
            | ApiMessage::ArtifactOffer { .. }
            | ApiMessage::ArtifactRequest { .. }
            | ApiMessage::ArtifactChunk { .. } => Ok(Vec::new()),
        }
    }

    fn handle_registry_get(
        &self,
        request: RegistryGetRequest,
    ) -> Result<Vec<ApiMessage>, RelayEngineError> {
        request.validate()?;
        let current = self.registry.current();
        let hash = encode_hex(&current.digest);
        if let Some(want_epoch) = request.want_epoch
            && want_epoch != current.payload.epoch
        {
            return Ok(vec![ApiMessage::RegistryUnavailable {
                request_id: request.request_id,
            }]);
        }
        if let Some(want_hash) = &request.want_hash
            && want_hash != &hash
        {
            return Ok(vec![ApiMessage::RegistryUnavailable {
                request_id: request.request_id,
            }]);
        }
        let bytes = &current.canonical_bytes;
        let total_size = bytes.len() as u32;
        let mut responses = Vec::new();
        for (index, chunk) in bytes.chunks(MAX_API_CHUNK_BYTES).enumerate() {
            let offset = (index * MAX_API_CHUNK_BYTES) as u32;
            let end = offset as usize + chunk.len();
            responses.push(ApiMessage::RegistryChunk {
                transfer: RegistryTransfer {
                    request_id: request.request_id,
                    epoch: current.payload.epoch,
                    hash: hash.clone(),
                    total_size,
                    offset,
                    data: encode_hex(chunk),
                    last: end == bytes.len(),
                },
            });
        }
        Ok(responses)
    }

    fn handle_registry_apply(
        &mut self,
        transfer: RegistryTransfer,
        now_ms: u64,
    ) -> Result<Option<RegistryApplyResult>, RelayEngineError> {
        transfer.validate()?;
        if transfer.offset == 0 {
            let assembly = ChunkAssembly::new(transfer.total_size, MAX_REGISTRY_TRANSFER_BYTES)?;
            self.assemblies.insert(
                transfer.request_id,
                RegistryAssembly {
                    epoch: transfer.epoch,
                    hash: transfer.hash.clone(),
                    total_size: transfer.total_size,
                    assembly,
                },
            );
        }
        let Some(entry) = self.assemblies.get_mut(&transfer.request_id) else {
            return Ok(Some(rejected_result(&transfer, "missing chunk sequence")));
        };
        if entry.epoch != transfer.epoch
            || entry.hash != transfer.hash
            || entry.total_size != transfer.total_size
        {
            return Ok(Some(rejected_result(&transfer, "chunk metadata mismatch")));
        }
        let Ok(data) = decode_hex(&transfer.data, "data") else {
            return Ok(Some(rejected_result(&transfer, "invalid chunk hex")));
        };
        let push_result = entry.assembly.push(transfer.offset, &data, transfer.last);
        let complete = push_result.is_ok() && entry.assembly.is_complete();
        let push_error = push_result.err().map(|error| error.to_string());
        if let Some(error) = push_error {
            self.assemblies.remove(&transfer.request_id);
            return Ok(Some(rejected_result(&transfer, error)));
        }
        if !complete {
            return Ok(None);
        }
        let Some(assembly) = self.assemblies.remove(&transfer.request_id) else {
            return Ok(Some(rejected_result(&transfer, "assembly disappeared")));
        };
        let document = match assembly.assembly.finish() {
            Ok(document) => document,
            Err(error) => return Ok(Some(rejected_result(&transfer, error.to_string()))),
        };
        match verify_registry(&document, &DEVELOPER_IDENTITY) {
            Ok(verified) => {
                if verified.payload.epoch != transfer.epoch
                    || encode_hex(&verified.digest) != transfer.hash
                {
                    return Ok(Some(rejected_result(
                        &transfer,
                        "registry epoch or hash mismatch",
                    )));
                }
            }
            Err(error) => return Ok(Some(rejected_result(&transfer, error.to_string()))),
        }
        match self.registry.accept(&document) {
            Ok(_) => {
                let snapshot = self.registry.current().clone();
                self.pool.set_registry(Some(snapshot.clone()));
                let _promotion = self
                    .quarantine
                    .promote_into(now_ms, &snapshot, &mut self.pool);
                let result = RegistryApplyResult {
                    request_id: transfer.request_id,
                    accepted: true,
                    epoch: snapshot.payload.epoch,
                    hash: encode_hex(&snapshot.digest),
                    reason: None,
                };
                Ok(Some(result))
            }
            Err(error) => Ok(Some(rejected_result(&transfer, error.to_string()))),
        }
    }

    fn handle_opaque_sync(
        &mut self,
        request: OpaqueSyncRequest,
    ) -> Result<Vec<ApiMessage>, RelayEngineError> {
        request.validate()?;
        let after_id = match &request.after_id {
            Some(value) => Some(decode_hash32(value, "after_id")?),
            None => None,
        };
        let mut responses = Vec::new();
        let mut skipping = after_id.is_some();
        let mut selected = 0usize;
        for record in self.quarantine.records_in_order() {
            if skipping {
                if Some(record.id) == after_id {
                    skipping = false;
                }
                continue;
            }
            if let Some(type_filter) = request.type_filter
                && record.type_id != type_filter
            {
                continue;
            }
            if selected >= request.limit as usize {
                break;
            }
            selected += 1;
            let id = encode_hex(&record.id);
            let bytes = record.bytes();
            let total_size = bytes.len() as u32;
            for (index, chunk) in bytes.chunks(MAX_API_CHUNK_BYTES).enumerate() {
                let offset = (index * MAX_API_CHUNK_BYTES) as u32;
                let end = offset as usize + chunk.len();
                responses.push(ApiMessage::OpaqueSyncRecord {
                    record: OpaqueSyncRecord {
                        request_id: request.request_id,
                        id: id.clone(),
                        type_id: record.type_id,
                        status: ValidationStatus::Quarantined,
                        received_at_ms: record.received_at_ms,
                        total_size,
                        offset,
                        data: encode_hex(chunk),
                        last: end == bytes.len(),
                    },
                });
            }
        }
        let stats = self.quarantine.stats();
        let config = self.quarantine.config();
        responses.push(ApiMessage::OpaqueSyncStatus {
            status: OpaqueSyncStatus {
                request_id: request.request_id,
                cached_records: stats.records as u32,
                capacity_bytes: config.max_bytes as u64,
                used_bytes: stats.bytes as u64,
                engine_unsupported: 0,
            },
        });
        Ok(responses)
    }
}

fn rejected_result(transfer: &RegistryTransfer, reason: impl AsRef<str>) -> RegistryApplyResult {
    RegistryApplyResult {
        request_id: transfer.request_id,
        accepted: false,
        epoch: transfer.epoch,
        hash: transfer.hash.clone(),
        reason: Some(sanitize_reason(reason.as_ref())),
    }
}

fn sanitize_reason(message: &str) -> String {
    let mut out = String::new();
    for character in message.chars() {
        if out.len() >= 128 {
            break;
        }
        if character.is_ascii_graphic() || character == ' ' {
            out.push(character);
        } else {
            out.push(' ');
        }
    }
    if out.is_empty() {
        out.push_str("rejected");
    }
    out
}

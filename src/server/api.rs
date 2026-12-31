//! Server-side API engine: registry exchange, opaque sync, and strict envelope
//! ingress connected to authoritative storage and bounded quarantine.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use crate::api::sync::{
    FetchByEidRequest, FetchSeqRangeRequest, MAX_RAW_CHUNK_FRAGMENT_BYTES, RawChunkFrameHeader,
    RawChunkPlan, RawChunkRangeHeader, RawChunkRangePlan, RawChunkRangeRequest,
    RawChunkRangeStream, RawChunkStream, RefillBatch, RefillBatchAck, RoomChunkHeader,
    RoomChunkRequest, RoomHistoryRecord, RoomHistoryRequest, RoomHistoryStatus, SyncSliceRequest,
    SyncSliceStatus, encode_raw_chunk_frame,
};
use crate::api::{
    ApiError, ApiMessage, ArtifactChunk, ArtifactOffer, ArtifactRequest, ChunkAssembly, HeadOffer,
    HeadPart, HeadRequest, Hello, MAX_API_CHUNK_BYTES, MAX_ARTIFACT_BYTES,
    MAX_REGISTRY_TRANSFER_BYTES, OpaqueSyncRecord, OpaqueSyncRequest, OpaqueSyncStatus,
    RegistryApplyResult, RegistryGetRequest, RegistryTransfer, ValidationStatus, decode_hash32,
    decode_hex, encode_hex, local_hello,
};
use crate::protocol::authority::{AuthorityError, AuthorityRole, AuthoritySet, TrustedKey};
use crate::protocol::directory::{DirectoryError, DirectoryListing, verify_directory_listing};
use crate::protocol::envelope::{
    Envelope, EnvelopeError, FLAG_EPHEMERAL_NO_STORE, parse_event_envelope_any, verify_depth1_batch,
};
use crate::protocol::identity::{IdentityDirectory, IdentityError};
use crate::protocol::moderation::{
    ModerationAction, ModerationActionHint, ModerationError, ModerationTargetKind, ModerationTier,
};
use crate::protocol::registry::verify_registry;
use crate::protocol::sequencing::{
    MergeEnvelope, RoomGenesis, RoomSequence, RoomSequencerCert, SequenceError,
};
use crate::protocol::types::{
    EnvelopeClass, TYPE_DIRECTORY_LISTING, TYPE_MODERATION_ACTION, TYPE_ROOM_GENESIS,
    TYPE_ROOM_MERGE, TYPE_ROOM_SEQUENCER_CERT, TypeId,
};
use crate::protocol::validation::{ValidationError, parse_validated_envelope};
use crate::server::archive::{RoomHistoryCursor, TieredConfig};
use crate::server::metrics::CostCounter;
use crate::server::policy::{RoomSeedingError, RoomSeedingPolicy};
use crate::server::pool::{CompactionReport, PoolError, StoragePool};
use crate::server::push::{PushError, PushManager};
use crate::server::quarantine::{QuarantineError, QuarantineOutcome, QuarantineStore};
use crate::server::sync::{RoomSyncStore, SequencedRecord, SyncStoreError};
use crate::update::head::verify_release_head;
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
    Identity(IdentityError),
    Moderation(ModerationError),
    Authority(AuthorityError),
    Directory(DirectoryError),
    Seeding(RoomSeedingError),
    Sequence(SequenceError),
    Sync(SyncStoreError),
    Push(PushError),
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
            Self::Identity(error) => write!(f, "identity validation error: {error}"),
            Self::Moderation(error) => write!(f, "moderation error: {error}"),
            Self::Authority(error) => write!(f, "authority verification error: {error}"),
            Self::Directory(error) => write!(f, "directory validation error: {error}"),
            Self::Seeding(error) => write!(f, "room seeding policy error: {error}"),
            Self::Sequence(error) => write!(f, "room sequencing error: {error}"),
            Self::Sync(error) => write!(f, "sync store error: {error}"),
            Self::Push(error) => write!(f, "push error: {error}"),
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

impl From<IdentityError> for RelayEngineError {
    fn from(error: IdentityError) -> Self {
        Self::Identity(error)
    }
}

impl From<ModerationError> for RelayEngineError {
    fn from(error: ModerationError) -> Self {
        Self::Moderation(error)
    }
}

impl From<AuthorityError> for RelayEngineError {
    fn from(error: AuthorityError) -> Self {
        Self::Authority(error)
    }
}

impl From<DirectoryError> for RelayEngineError {
    fn from(error: DirectoryError) -> Self {
        Self::Directory(error)
    }
}

impl From<RoomSeedingError> for RelayEngineError {
    fn from(error: RoomSeedingError) -> Self {
        Self::Seeding(error)
    }
}

impl From<SequenceError> for RelayEngineError {
    fn from(error: SequenceError) -> Self {
        Self::Sequence(error)
    }
}

impl From<SyncStoreError> for RelayEngineError {
    fn from(error: SyncStoreError) -> Self {
        Self::Sync(error)
    }
}

impl From<PushError> for RelayEngineError {
    fn from(error: PushError) -> Self {
        Self::Push(error)
    }
}

const MAX_CACHED_HEADS: usize = 16;
const MAX_CACHED_ARTIFACTS: usize = 16;
const MAX_PENDING_ASSEMBLIES: usize = 64;

struct RegistryAssembly {
    epoch: u64,
    hash: String,
    total_size: u32,
    assembly: ChunkAssembly,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CachedHead {
    head: Vec<u8>,
    proof: Vec<u8>,
    digest: [u8; 32],
}

#[derive(Default)]
struct CachedHeadParts {
    head: Option<Vec<u8>>,
    proof: Option<Vec<u8>>,
}

/// Relay server state owning the registry, authoritative pool, and quarantine.
pub struct RelayEngine {
    registry: RegistryStore,
    pool: StoragePool,
    quarantine: QuarantineStore,
    assemblies: HashMap<u32, RegistryAssembly>,
    head_parts: HashMap<(u32, u64, HeadPart), ChunkAssembly>,
    partial_heads: HashMap<u64, CachedHeadParts>,
    cached_heads: BTreeMap<u64, CachedHead>,
    artifact_offers: HashMap<String, ArtifactOffer>,
    artifact_assemblies: HashMap<String, ChunkAssembly>,
    cached_artifacts: BTreeMap<String, Vec<u8>>,
    software_version: String,
    developer_identity: [u8; 32],
    identity_issuer: [u8; 32],
    authorities: AuthoritySet,
    identities: IdentityDirectory,
    directory_listings: Vec<DirectoryListing>,
    sync_store: RoomSyncStore,
    room_seeding_policy: RoomSeedingPolicy,
    sequencer_certs: BTreeMap<[u8; 32], RoomSequencerCert>,
    push: PushManager,
    moderation_actions: Vec<ModerationAction>,
    banned_pubkeys: BTreeSet<[u8; 32]>,
    blocked_hashes: BTreeSet<[u8; 32]>,
    purged_eids: BTreeSet<[u8; 32]>,
}

impl RelayEngine {
    /// Open a relay engine using the compiled ReleaseSigner and IdentityIssuer.
    pub fn open(
        pool_path: impl AsRef<Path>,
        capacity: u64,
        registry_dir: impl AsRef<Path>,
        quarantine_path: impl AsRef<Path>,
    ) -> Result<Self, RelayEngineError> {
        Self::open_with_identities(
            pool_path,
            capacity,
            registry_dir,
            quarantine_path,
            crate::config::RELEASE_SIGNER,
            crate::config::IDENTITY_ISSUER,
        )
    }

    /// Open a relay engine with an explicit ReleaseSigner identity.
    pub fn open_with_identity(
        pool_path: impl AsRef<Path>,
        capacity: u64,
        registry_dir: impl AsRef<Path>,
        quarantine_path: impl AsRef<Path>,
        developer_identity: [u8; 32],
    ) -> Result<Self, RelayEngineError> {
        Self::open_with_identities(
            pool_path,
            capacity,
            registry_dir,
            quarantine_path,
            developer_identity,
            crate::config::IDENTITY_ISSUER,
        )
    }

    /// Open a relay engine with explicit ReleaseSigner and IdentityIssuer keys.
    pub fn open_with_identities(
        pool_path: impl AsRef<Path>,
        capacity: u64,
        registry_dir: impl AsRef<Path>,
        quarantine_path: impl AsRef<Path>,
        developer_identity: [u8; 32],
        identity_issuer: [u8; 32],
    ) -> Result<Self, RelayEngineError> {
        let mut authorities = AuthoritySet::with_builtin_hq();
        if identity_issuer != crate::config::IDENTITY_ISSUER {
            authorities.keys.push(TrustedKey {
                role: AuthorityRole::IdentityIssuer,
                public_key: identity_issuer,
                built_in: false,
            });
        }
        if developer_identity != crate::config::RELEASE_PUBLISHER {
            authorities.keys.push(TrustedKey {
                role: AuthorityRole::ReleasePublisher,
                public_key: developer_identity,
                built_in: false,
            });
        }
        Self::open_with_authorities(
            pool_path,
            capacity,
            registry_dir,
            quarantine_path,
            developer_identity,
            identity_issuer,
            authorities,
        )
    }

    /// Open a relay engine with an explicit ReleaseSigner, IdentityIssuer
    /// fallback key, and role-scoped [`AuthoritySet`].
    pub fn open_with_authorities(
        pool_path: impl AsRef<Path>,
        capacity: u64,
        registry_dir: impl AsRef<Path>,
        quarantine_path: impl AsRef<Path>,
        developer_identity: [u8; 32],
        identity_issuer: [u8; 32],
        authorities: AuthoritySet,
    ) -> Result<Self, RelayEngineError> {
        Self::open_with_authorities_and_tiered(
            pool_path,
            capacity,
            registry_dir,
            quarantine_path,
            developer_identity,
            identity_issuer,
            authorities,
            TieredConfig::default(),
        )
    }

    /// Open a relay engine with explicit authorities and hot/archive tiering.
    #[allow(clippy::too_many_arguments)]
    pub fn open_with_authorities_and_tiered(
        pool_path: impl AsRef<Path>,
        capacity: u64,
        registry_dir: impl AsRef<Path>,
        quarantine_path: impl AsRef<Path>,
        developer_identity: [u8; 32],
        identity_issuer: [u8; 32],
        authorities: AuthoritySet,
        tiered: TieredConfig,
    ) -> Result<Self, RelayEngineError> {
        let registry = RegistryStore::open_with_identity(registry_dir, &developer_identity)?;
        let pool_path = pool_path.as_ref();
        let snapshot_path = pool_path.with_extension("snap");
        let pool = StoragePool::open_tiered_with_snapshot(
            pool_path,
            snapshot_path,
            capacity,
            Some(registry.current().clone()),
            tiered,
        )?;
        let quarantine = QuarantineStore::open(quarantine_path)?;
        Ok(Self {
            registry,
            pool,
            quarantine,
            assemblies: HashMap::new(),
            head_parts: HashMap::new(),
            partial_heads: HashMap::new(),
            cached_heads: BTreeMap::new(),
            artifact_offers: HashMap::new(),
            artifact_assemblies: HashMap::new(),
            cached_artifacts: BTreeMap::new(),
            software_version: env!("CARGO_PKG_VERSION").to_owned(),
            developer_identity,
            identity_issuer,
            authorities,
            identities: IdentityDirectory::default(),
            directory_listings: Vec::new(),
            sync_store: RoomSyncStore::default(),
            room_seeding_policy: RoomSeedingPolicy::default(),
            sequencer_certs: BTreeMap::new(),
            push: PushManager::new(),
            moderation_actions: Vec::new(),
            banned_pubkeys: BTreeSet::new(),
            blocked_hashes: BTreeSet::new(),
            purged_eids: BTreeSet::new(),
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

    /// Mutable quarantine store for broker flush/maintenance.
    pub fn quarantine_mut(&mut self) -> &mut QuarantineStore {
        &mut self.quarantine
    }

    /// Offline verified Identity/affiliation directory.
    pub fn identities(&self) -> &IdentityDirectory {
        &self.identities
    }

    /// Configured role-scoped authority trust sets.
    pub fn authorities(&self) -> &AuthoritySet {
        &self.authorities
    }

    /// Verified DirectoryCurator listings accepted by this relay.
    pub fn directory_listings(&self) -> &[DirectoryListing] {
        &self.directory_listings
    }

    /// Server-side sequenced room ring store and refill limiter.
    pub fn sync_store(&self) -> &RoomSyncStore {
        &self.sync_store
    }

    /// Mutable sync store for tests and ingestion paths.
    pub fn sync_store_mut(&mut self) -> &mut RoomSyncStore {
        &mut self.sync_store
    }

    /// Default room-seeding quota policy.
    pub fn room_seeding_policy(&self) -> &RoomSeedingPolicy {
        &self.room_seeding_policy
    }

    /// Latest accepted dual-signed RoomSequencerCert per room.
    pub fn sequencer_certs(&self) -> &BTreeMap<[u8; 32], RoomSequencerCert> {
        &self.sequencer_certs
    }

    /// Stateless wake-up push manager.
    pub fn push_manager(&self) -> &PushManager {
        &self.push
    }

    /// Mutable push manager (lease renewal hooks/tests).
    pub fn push_manager_mut(&mut self) -> &mut PushManager {
        &mut self.push
    }

    /// Disable push delivery (`--no-push`).
    pub fn set_push_enabled(&mut self, enabled: bool) {
        self.push.set_enabled(enabled);
    }

    /// Run tiered hot->archive compaction on the broker-owned pool.
    pub fn compact_storage(&mut self, now_ms: u64) -> Result<CompactionReport, RelayEngineError> {
        Ok(self.pool.compact(now_ms)?)
    }

    /// Build a raw compressed archive-chunk stream: no zstd decode, no hex, no
    /// JSON bulk payload, and no envelope reconstruction on the server.
    pub fn raw_chunk_frames(
        &mut self,
        request: &RoomChunkRequest,
    ) -> Result<Option<RawChunkStream>, RelayEngineError> {
        let timer = crate::server::metrics::CostTimer::start(self.pool.metrics());
        let result = self.raw_chunk_frames_inner(request);
        timer.finish(result.is_err());
        result
    }

    fn raw_chunk_frames_inner(
        &mut self,
        request: &RoomChunkRequest,
    ) -> Result<Option<RawChunkStream>, RelayEngineError> {
        request.validate()?;
        let Some(chunk) = self
            .pool
            .latest_raw_chunk(&request.room_or_tag, request.before_timestamp_ms)?
        else {
            return Ok(None);
        };
        let footer = &chunk.footer;
        let header = chunk_header(request.request_id, &chunk);
        header.validate()?;
        let mut buffer = [0u8; MAX_RAW_CHUNK_FRAGMENT_BYTES];
        let mut frames = Vec::new();
        let mut offset = 0u64;
        while offset < footer.stored_len as u64 {
            let read = self.pool.read_raw_chunk_into(&chunk, offset, &mut buffer)?;
            if read == 0 {
                break;
            }
            let frame_header = RawChunkFrameHeader {
                request_id: request.request_id,
                segment_id: header.segment_id,
                chunk_offset: header.chunk_offset,
                total_len: header.stored_len,
                fragment_offset: offset as u32,
                fragment_len: read as u32,
                compressed: header.compressed,
                stored_checksum: header.stored_checksum,
            };
            let frame = encode_raw_chunk_frame(&frame_header, &buffer[..read])?;
            if let Some(metrics) = self.pool.metrics() {
                metrics.add_network(0, frame.len() as u64, 1);
                metrics.add_alloc(frame.len() as u64);
            }
            frames.push(frame);
            offset += read as u64;
        }
        Ok(Some((header, frames)))
    }

    pub fn record_network(&self, rx_bytes: u64, tx_bytes: u64, frames: u64) {
        self.pool.record_network(rx_bytes, tx_bytes, frames);
    }

    pub fn metrics_handle(&self) -> Option<std::sync::Arc<crate::server::metrics::Metrics>> {
        self.pool.metrics().cloned()
    }

    /// Resolve raw chunk metadata + immutable archive path for worker streaming.
    pub fn prepare_raw_chunk(
        &self,
        request: &RoomChunkRequest,
    ) -> Result<Option<RawChunkPlan>, RelayEngineError> {
        request.validate()?;
        let Some(chunk) = self
            .pool
            .latest_raw_chunk(&request.room_or_tag, request.before_timestamp_ms)?
        else {
            return Ok(None);
        };
        let header = chunk_header(request.request_id, &chunk);
        header.validate()?;
        Ok(Some(RawChunkPlan {
            header,
            path: self
                .pool
                .raw_chunk_file_path(&chunk)
                .to_string_lossy()
                .into_owned(),
        }))
    }

    /// Library helper: build the authenticated range header and frames for a
    /// resume request starting at `byte_offset` (stateless range streaming).
    pub fn raw_chunk_range_frames(
        &mut self,
        request: &RawChunkRangeRequest,
    ) -> Result<Option<RawChunkRangeStream>, RelayEngineError> {
        let timer = crate::server::metrics::CostTimer::start(self.pool.metrics());
        let result = self.raw_chunk_range_frames_inner(request);
        timer.finish(result.is_err());
        result
    }

    fn raw_chunk_range_frames_inner(
        &mut self,
        request: &RawChunkRangeRequest,
    ) -> Result<Option<RawChunkRangeStream>, RelayEngineError> {
        request.validate()?;
        let Some(chunk) = self.pool.raw_chunk_range(
            request.segment_id,
            request.chunk_offset,
            request.stored_len,
            request.expected_checksum,
        )?
        else {
            return Ok(None);
        };
        let descriptor = self.pool.authenticate_raw_chunk(&chunk)?;
        if descriptor.descriptor.stored_len != request.stored_len
            || descriptor.descriptor.stored_checksum != request.expected_checksum
            || descriptor.descriptor.segment_id != request.segment_id
            || descriptor.descriptor.chunk_offset != request.chunk_offset
        {
            return Ok(None);
        }
        let header = RawChunkRangeHeader {
            request_id: request.request_id,
            byte_offset: request.byte_offset,
            max_fragment_len: request.max_fragment_len,
            descriptor,
        };
        header.validate()?;
        let mut buffer = [0u8; MAX_RAW_CHUNK_FRAGMENT_BYTES];
        let mut frames = Vec::new();
        let mut offset = request.byte_offset;
        let fragment_limit = request
            .max_fragment_len
            .min(MAX_RAW_CHUNK_FRAGMENT_BYTES as u32) as usize;
        while offset < request.stored_len {
            let want = (request.stored_len - offset).min(fragment_limit as u32) as usize;
            let read = self
                .pool
                .read_raw_chunk_into(&chunk, offset as u64, &mut buffer[..want])?;
            if read == 0 {
                break;
            }
            let frame_header = RawChunkFrameHeader {
                request_id: request.request_id,
                segment_id: request.segment_id,
                chunk_offset: request.chunk_offset,
                total_len: request.stored_len,
                fragment_offset: offset,
                fragment_len: read as u32,
                compressed: header.descriptor.descriptor.compressed,
                stored_checksum: request.expected_checksum,
            };
            let frame = encode_raw_chunk_frame(&frame_header, &buffer[..read])?;
            if let Some(metrics) = self.pool.metrics() {
                metrics.add_network(0, frame.len() as u64, 1);
                metrics.add_alloc(frame.len() as u64);
            }
            frames.push(frame);
            offset = offset.saturating_add(read as u32);
        }
        Ok(Some((header, frames)))
    }

    /// Worker-side range plan: authenticate descriptor, validate exact chunk,
    /// and hand back immutable archive path + seek offset.
    pub fn prepare_raw_chunk_range(
        &self,
        request: &RawChunkRangeRequest,
    ) -> Result<Option<RawChunkRangePlan>, RelayEngineError> {
        request.validate()?;
        let Some(chunk) = self.pool.raw_chunk_range(
            request.segment_id,
            request.chunk_offset,
            request.stored_len,
            request.expected_checksum,
        )?
        else {
            return Ok(None);
        };
        let descriptor = self.pool.authenticate_raw_chunk(&chunk)?;
        let header = RawChunkRangeHeader {
            request_id: request.request_id,
            byte_offset: request.byte_offset,
            max_fragment_len: request.max_fragment_len,
            descriptor,
        };
        header.validate()?;
        Ok(Some(RawChunkRangePlan {
            header,
            path: self
                .pool
                .raw_chunk_file_path(&chunk)
                .to_string_lossy()
                .into_owned(),
        }))
    }

    /// Cost-accounting snapshot when metrics are enabled.
    pub fn metrics_snapshot(&self) -> Option<CostCounter> {
        self.pool.metrics_snapshot()
    }

    pub fn reset_metrics(&self) {
        self.pool.reset_metrics();
    }

    /// Ingest a sequenced room envelope into the sync ring and log.
    pub fn ingest_room_entry(
        &mut self,
        room_id: [u8; 32],
        sequence: RoomSequence,
        eid: [u8; 32],
        envelope: Vec<u8>,
        inserted_at_ms: u64,
    ) -> Result<(), RelayEngineError> {
        self.sync_store
            .insert_room_record(room_id, sequence, eid, envelope, inserted_at_ms)?;
        Ok(())
    }

    /// Applied Moderator-signed moderation actions.
    pub fn moderation_actions(&self) -> &[ModerationAction] {
        &self.moderation_actions
    }

    pub fn banned_pubkeys(&self) -> &BTreeSet<[u8; 32]> {
        &self.banned_pubkeys
    }

    pub fn blocked_hashes(&self) -> &BTreeSet<[u8; 32]> {
        &self.blocked_hashes
    }

    pub fn purged_eids(&self) -> &BTreeSet<[u8; 32]> {
        &self.purged_eids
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
        self.accept_envelope_inner(bytes, now_ms, false)
    }

    /// Accept a batch of envelopes, batch-verifying Ed25519 Depth-1 signatures.
    pub fn accept_batch(
        &mut self,
        envelopes: &[Vec<u8>],
        now_ms: u64,
    ) -> Vec<Result<EnvelopeDisposition, RelayEngineError>> {
        let mut depth1_preverified = false;
        if !envelopes.is_empty() {
            let mut parsed = Vec::with_capacity(envelopes.len());
            let mut all_events = true;
            for bytes in envelopes {
                let is_event = bytes.len() >= 2
                    && EnvelopeClass::from_type_id(u16::from_le_bytes([bytes[0], bytes[1]]))
                        == Some(EnvelopeClass::Event);
                if !is_event {
                    all_events = false;
                    break;
                }
                match parse_event_envelope_any(bytes) {
                    Ok(event) => parsed.push(event),
                    Err(_) => {
                        all_events = false;
                        break;
                    }
                }
            }
            if all_events && !parsed.is_empty() && verify_depth1_batch(&parsed).is_ok() {
                depth1_preverified = true;
            }
        }
        envelopes
            .iter()
            .map(|bytes| self.accept_envelope_inner(bytes, now_ms, depth1_preverified))
            .collect()
    }

    fn accept_envelope_inner(
        &mut self,
        bytes: &[u8],
        now_ms: u64,
        depth1_preverified: bool,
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
                    if !depth1_preverified {
                        event.verify_depth1()?;
                    }
                    if self.banned_pubkeys.contains(&event.header.sender_pk) {
                        return Err(ModerationError::InvalidField("sender pubkey is banned").into());
                    }
                    if event.header.sig_depth2 != [0; 64] {
                        event.verify_depth2()?;
                    }
                    if event.header.flags & FLAG_EPHEMERAL_NO_STORE != 0 {
                        return Ok(EnvelopeDisposition::Ephemeral { id: event.eid() });
                    }
                }
                Envelope::Identity(identity) => {
                    let (issuer, requires_trust) = if identity.has_issuer() {
                        (identity.issuer_pk(), true)
                    } else if identity.has_affiliation() {
                        match self.identities.identity(&identity.org_pk()) {
                            Some(parent) if parent.has_issuer() => (parent.issuer_pk(), true),
                            _ => (self.identity_issuer, false),
                        }
                    } else {
                        (self.identity_issuer, false)
                    };
                    if requires_trust {
                        self.authorities
                            .verify_role(AuthorityRole::IdentityIssuer, &issuer)?;
                    }
                    self.identities.ingest(identity.clone(), &issuer, now_ms)?;
                }
                Envelope::Statement(statement) => {
                    statement.validate(now_ms)?;
                    statement.verify()?;
                    if statement.type_id == TYPE_MODERATION_ACTION {
                        self.authorities
                            .verify_role(AuthorityRole::Moderator, &statement.header.signer_pk)?;
                        let action = ModerationAction::parse(statement.payload)?;
                        self.apply_moderation(action);
                    } else if statement.type_id == TYPE_DIRECTORY_LISTING {
                        let listing = verify_directory_listing(statement, &self.authorities)?;
                        self.directory_listings.push(listing);
                    } else if statement.type_id == TYPE_ROOM_GENESIS {
                        let genesis = RoomGenesis::parse(statement.payload)?;
                        if statement.header.signer_pk != genesis.owner_pk {
                            return Err(SequenceError::NotAuthorized.into());
                        }
                        let kind = self
                            .identities
                            .identity(&genesis.owner_pk)
                            .map(|record| record.kind)
                            .unwrap_or(genesis.creator_kind);
                        self.room_seeding_policy.try_seed_room(
                            genesis.room_id,
                            genesis.owner_pk,
                            kind,
                        )?;
                    } else if statement.type_id == TYPE_ROOM_SEQUENCER_CERT {
                        let cert = RoomSequencerCert::parse(statement.payload)?;
                        cert.verify_at(now_ms, None, None)?;
                        if statement.header.signer_pk != cert.owner_pk
                            && statement.header.signer_pk != cert.sequencer_pk
                        {
                            return Err(SequenceError::NotAuthorized.into());
                        }
                        if let Some(existing) = self.sequencer_certs.get(&cert.room_id)
                            && cert.sequencer_epoch <= existing.sequencer_epoch
                        {
                            return Err(SequenceError::EpochNotMonotonic.into());
                        }
                        self.sequencer_certs.insert(cert.room_id, cert);
                    } else if statement.type_id == TYPE_ROOM_MERGE {
                        let merge = MergeEnvelope::parse(statement.payload)?;
                        if statement.header.signer_pk != merge.author_pk {
                            return Err(SequenceError::NotAuthorized.into());
                        }
                        self.sync_store.record_merge(merge)?;
                    }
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

    fn apply_moderation(&mut self, action: ModerationAction) {
        if action.category.tier() == ModerationTier::EmergencyPurge
            && action.action == ModerationActionHint::HardBan
        {
            match action.target_kind {
                ModerationTargetKind::Pubkey => {
                    self.banned_pubkeys.insert(action.target);
                }
                ModerationTargetKind::AssetHash => {
                    self.blocked_hashes.insert(action.target);
                }
                ModerationTargetKind::Eid => {
                    self.purged_eids.insert(action.target);
                }
                ModerationTargetKind::RoomId | ModerationTargetKind::Custom => {}
            }
        }
        self.moderation_actions.push(action);
    }

    /// Handle one decoded API message and return response messages in order.
    pub fn handle_api(
        &mut self,
        message: ApiMessage,
        now_ms: u64,
    ) -> Result<Vec<ApiMessage>, RelayEngineError> {
        let timer = crate::server::metrics::CostTimer::start(self.pool.metrics());
        let result = self.handle_api_inner(message, now_ms);
        timer.finish(result.is_err());
        result
    }

    fn handle_api_inner(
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
            ApiMessage::HeadRequest { request } => self.handle_head_request(request),
            ApiMessage::HeadOffer { offer } => {
                self.handle_head_offer(offer)?;
                Ok(Vec::new())
            }
            ApiMessage::ArtifactOffer { offer } => {
                self.handle_artifact_offer(offer);
                Ok(Vec::new())
            }
            ApiMessage::ArtifactChunk { chunk } => {
                self.handle_artifact_chunk(chunk)?;
                Ok(Vec::new())
            }
            ApiMessage::ArtifactRequest { request } => self.handle_artifact_request(request),
            ApiMessage::SyncSliceRequest { request } => self.handle_sync_slice(request),
            ApiMessage::SyncSliceRecord { .. }
            | ApiMessage::SyncSliceStatus { .. }
            | ApiMessage::GapReset { .. } => Ok(Vec::new()),
            ApiMessage::FetchSeqRange { request } => self.handle_fetch_seq_range(request),
            ApiMessage::FetchByEid { request } => self.handle_fetch_by_eid(request),
            ApiMessage::RefillBatch { batch } => self.handle_refill_batch(batch, now_ms),
            ApiMessage::RefillBatchAck { .. } => Ok(Vec::new()),
            ApiMessage::MergeEnvelope { merge } => {
                self.sync_store.record_merge(merge)?;
                Ok(Vec::new())
            }
            ApiMessage::PushRegister { registration } => {
                self.push.register(&registration, now_ms)?;
                Ok(Vec::new())
            }
            ApiMessage::PushAckCursor { ack } => {
                self.push.ack_cursor(&ack, now_ms)?;
                Ok(Vec::new())
            }
            ApiMessage::RoomHistoryRequest { request } => self.handle_room_history(request),
            ApiMessage::RoomHistoryRecord { .. } | ApiMessage::RoomHistoryStatus { .. } => {
                Ok(Vec::new())
            }
            ApiMessage::RoomChunkRequest { .. }
            | ApiMessage::RoomChunkHeader { .. }
            | ApiMessage::RawChunkRangeRequest { .. }
            | ApiMessage::RawChunkRangeHeader { .. } => Ok(Vec::new()),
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
        match verify_registry(&document, &self.developer_identity) {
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
        match self
            .registry
            .accept_with_identity(&document, &self.developer_identity)
        {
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

    fn handle_head_request(
        &self,
        request: HeadRequest,
    ) -> Result<Vec<ApiMessage>, RelayEngineError> {
        request.validate()?;
        let Some(cached) = self.cached_heads.get(&request.epoch) else {
            return Ok(Vec::new());
        };
        let bytes = match request.part {
            HeadPart::Head => &cached.head,
            HeadPart::Proof => &cached.proof,
        };
        let total_size = bytes.len() as u32;
        let mut responses = Vec::new();
        for (index, chunk) in bytes.chunks(MAX_API_CHUNK_BYTES).enumerate() {
            let offset = (index * MAX_API_CHUNK_BYTES) as u32;
            let end = offset as usize + chunk.len();
            responses.push(ApiMessage::HeadOffer {
                offer: HeadOffer {
                    request_id: request.request_id,
                    epoch: request.epoch,
                    part: request.part,
                    total_size,
                    offset,
                    data: encode_hex(chunk),
                    last: end == bytes.len(),
                },
            });
        }
        Ok(responses)
    }

    fn handle_head_offer(&mut self, offer: HeadOffer) -> Result<(), RelayEngineError> {
        let key = (offer.request_id, offer.epoch, offer.part);
        if offer.offset == 0 {
            if self.head_parts.len() >= MAX_PENDING_ASSEMBLIES {
                self.head_parts.clear();
            }
            let max_size = match offer.part {
                HeadPart::Head => crate::api::MAX_RELEASE_HEAD_BYTES,
                HeadPart::Proof => crate::api::MAX_RELEASE_PROOF_BYTES,
            };
            let assembly = ChunkAssembly::new(offer.total_size, max_size)?;
            self.head_parts.insert(key, assembly);
        }
        let Some(entry) = self.head_parts.get_mut(&key) else {
            return Ok(());
        };
        let Ok(data) = decode_hex(&offer.data, "data") else {
            return Ok(());
        };
        let push_result = entry.push(offer.offset, &data, offer.last);
        let complete = push_result.is_ok() && entry.is_complete();
        if push_result.is_err() {
            self.head_parts.remove(&key);
            return Ok(());
        }
        if !complete {
            return Ok(());
        }
        let Some(assembly) = self.head_parts.remove(&key) else {
            return Ok(());
        };
        let Ok(bytes) = assembly.finish() else {
            return Ok(());
        };
        let parts = self.partial_heads.entry(offer.epoch).or_default();
        match offer.part {
            HeadPart::Head => parts.head = Some(bytes),
            HeadPart::Proof => parts.proof = Some(bytes),
        }
        if let Some((head, proof)) = parts.head.clone().zip(parts.proof.clone()) {
            match verify_release_head(&head, &proof, &self.developer_identity) {
                Ok(verified) if verified.head.epoch == offer.epoch => {
                    self.cached_heads.insert(
                        offer.epoch,
                        CachedHead {
                            head,
                            proof,
                            digest: verified.digest,
                        },
                    );
                    self.partial_heads.remove(&offer.epoch);
                    while self.cached_heads.len() > MAX_CACHED_HEADS {
                        let Some(first) = self.cached_heads.keys().next().copied() else {
                            break;
                        };
                        self.cached_heads.remove(&first);
                    }
                }
                _ => {
                    self.partial_heads.remove(&offer.epoch);
                }
            }
        }
        Ok(())
    }

    fn handle_artifact_offer(&mut self, offer: ArtifactOffer) {
        if self.artifact_offers.len() >= MAX_CACHED_ARTIFACTS
            && !self.artifact_offers.contains_key(&offer.name)
            && let Some(first) = self.artifact_offers.keys().next().cloned()
        {
            self.artifact_offers.remove(&first);
            self.cached_artifacts.remove(&first);
            self.artifact_assemblies.remove(&first);
        }
        self.artifact_offers.insert(offer.name.clone(), offer);
    }

    fn handle_artifact_chunk(&mut self, chunk: ArtifactChunk) -> Result<(), RelayEngineError> {
        let Some(offer) = self.artifact_offers.get(&chunk.name).cloned() else {
            return Ok(());
        };
        if chunk.epoch != offer.epoch || chunk.total_size != offer.size {
            return Ok(());
        }
        if chunk.offset == 0 {
            if self.artifact_assemblies.len() >= MAX_PENDING_ASSEMBLIES {
                self.artifact_assemblies.clear();
            }
            let Ok(total_u32) = u32::try_from(offer.size) else {
                return Ok(());
            };
            let Ok(max_usize) = usize::try_from(MAX_ARTIFACT_BYTES) else {
                return Ok(());
            };
            let assembly = ChunkAssembly::new(total_u32, max_usize)?;
            self.artifact_assemblies
                .insert(chunk.name.clone(), assembly);
        }
        let Ok(offset_u32) = u32::try_from(chunk.offset) else {
            return Ok(());
        };
        let Some(entry) = self.artifact_assemblies.get_mut(&chunk.name) else {
            return Ok(());
        };
        let Ok(data) = decode_hex(&chunk.data, "data") else {
            return Ok(());
        };
        let push_result = entry.push(offset_u32, &data, chunk.last);
        let complete = push_result.is_ok() && entry.is_complete();
        if push_result.is_err() {
            self.artifact_assemblies.remove(&chunk.name);
            return Ok(());
        }
        if !complete {
            return Ok(());
        }
        let Some(assembly) = self.artifact_assemblies.remove(&chunk.name) else {
            return Ok(());
        };
        let Ok(bytes) = assembly.finish() else {
            return Ok(());
        };
        if bytes.len() as u64 == offer.size
            && encode_hex(blake3::hash(&bytes).as_bytes()) == offer.blake3
        {
            self.cached_artifacts.insert(chunk.name, bytes);
            while self.cached_artifacts.len() > MAX_CACHED_ARTIFACTS {
                let Some(first) = self.cached_artifacts.keys().next().cloned() else {
                    break;
                };
                self.cached_artifacts.remove(&first);
            }
        }
        Ok(())
    }

    fn handle_artifact_request(
        &self,
        request: ArtifactRequest,
    ) -> Result<Vec<ApiMessage>, RelayEngineError> {
        request.validate()?;
        let Some(bytes) = self.cached_artifacts.get(&request.name) else {
            return Ok(Vec::new());
        };
        let Some(offer) = self.artifact_offers.get(&request.name) else {
            return Ok(Vec::new());
        };
        let total_size = bytes.len() as u64;
        if request.offset >= total_size {
            return Ok(Vec::new());
        }
        let start = request.offset as usize;
        let max_len = (request.max_bytes as usize).min(MAX_API_CHUNK_BYTES);
        let end = (start + max_len).min(bytes.len());
        let chunk = ArtifactChunk {
            request_id: request.request_id,
            name: request.name.clone(),
            epoch: offer.epoch,
            total_size,
            offset: request.offset,
            data: encode_hex(&bytes[start..end]),
            last: end == bytes.len(),
        };
        Ok(vec![ApiMessage::ArtifactChunk { chunk }])
    }

    fn handle_room_history(
        &self,
        request: RoomHistoryRequest,
    ) -> Result<Vec<ApiMessage>, RelayEngineError> {
        request.validate()?;
        let cursor = request
            .before_timestamp_ms
            .map(RoomHistoryCursor::through_timestamp);
        let page = self
            .pool
            .room_slice(&request.room_or_tag, cursor, request.limit as usize)?;
        let mut responses = Vec::new();
        let mut hex_bytes = 0u64;
        for record in &page.records {
            let total_size = record.envelope.len() as u32;
            for (index, chunk) in record.envelope.chunks(MAX_API_CHUNK_BYTES).enumerate() {
                let offset = (index * MAX_API_CHUNK_BYTES) as u32;
                let end = offset as usize + chunk.len();
                let data = encode_hex(chunk);
                hex_bytes = hex_bytes.saturating_add(data.len() as u64);
                responses.push(ApiMessage::RoomHistoryRecord {
                    record: RoomHistoryRecord {
                        request_id: request.request_id,
                        room_or_tag: request.room_or_tag,
                        timestamp_ms: record.timestamp_ms,
                        eid: record.eid,
                        total_size,
                        offset,
                        data,
                        last: end == record.envelope.len(),
                    },
                });
            }
        }
        if let Some(metrics) = self.pool.metrics() {
            metrics.add_json(hex_bytes);
            metrics.add_hex(hex_bytes);
            metrics.add_alloc(hex_bytes + page.records.len() as u64);
        }
        responses.push(ApiMessage::RoomHistoryStatus {
            status: RoomHistoryStatus {
                request_id: request.request_id,
                room_or_tag: request.room_or_tag,
                returned: page.records.len() as u16,
                has_more: page.has_more,
            },
        });
        Ok(responses)
    }

    fn handle_sync_slice(
        &self,
        request: SyncSliceRequest,
    ) -> Result<Vec<ApiMessage>, RelayEngineError> {
        let request_id = request.request_id;
        let result = self.sync_store.sync_slice(&request)?;
        if let Some(reset) = result.gap_reset {
            return Ok(vec![ApiMessage::GapReset { reset }]);
        }
        let mut responses = Vec::new();
        for record in &result.records {
            for chunk in RoomSyncStore::encode_record_chunks(request_id, record) {
                responses.push(ApiMessage::SyncSliceRecord { record: chunk });
            }
        }
        responses.push(ApiMessage::SyncSliceStatus {
            status: result.status,
        });
        Ok(responses)
    }

    fn handle_fetch_seq_range(
        &self,
        request: FetchSeqRangeRequest,
    ) -> Result<Vec<ApiMessage>, RelayEngineError> {
        let request_id = request.request_id;
        let room = request.room_or_stream;
        let records = self.sync_store.fetch_seq_range(&request)?;
        Ok(sync_records_response(request_id, room, &records))
    }

    fn handle_fetch_by_eid(
        &self,
        request: FetchByEidRequest,
    ) -> Result<Vec<ApiMessage>, RelayEngineError> {
        let request_id = request.request_id;
        let Some(record) = self.sync_store.fetch_by_eid(&request)? else {
            return Ok(Vec::new());
        };
        let room = record.room_or_stream;
        Ok(sync_records_response(request_id, room, &[record]))
    }

    fn handle_refill_batch(
        &mut self,
        batch: RefillBatch,
        now_ms: u64,
    ) -> Result<Vec<ApiMessage>, RelayEngineError> {
        let request_id = batch.request_id;
        let batch_id = batch.batch_id;
        let entries = batch.decode_entries()?;
        let registry = self.registry.current().clone();
        let mut accepted = 0u16;
        let mut rejected = 0u16;
        let mut rate_limited = 0u16;
        for entry in entries {
            let charged =
                self.sync_store
                    .rate_limiter_mut()
                    .charge_envelope(&entry, now_ms, Some(&registry));
            match charged {
                Ok(_author) => {
                    if self
                        .pool
                        .append_envelope_with_registry(&entry, &registry)
                        .is_ok()
                    {
                        accepted = accepted.saturating_add(1);
                    } else {
                        rejected = rejected.saturating_add(1);
                    }
                }
                Err(SyncStoreError::RateLimited) => {
                    rate_limited = rate_limited.saturating_add(1);
                }
                Err(_) => rejected = rejected.saturating_add(1),
            }
        }
        Ok(vec![ApiMessage::RefillBatchAck {
            ack: RefillBatchAck {
                request_id,
                batch_id,
                accepted,
                rejected,
                rate_limited,
            },
        }])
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

fn chunk_header(
    request_id: u32,
    chunk: &crate::server::archive::ArchiveRawChunk,
) -> RoomChunkHeader {
    let footer = &chunk.footer;
    RoomChunkHeader {
        request_id,
        segment_id: chunk.segment_id,
        bucket_day: chunk.bucket_day,
        stream_id: footer.stream_id,
        min_timestamp_ms: footer.min_timestamp_ms,
        max_timestamp_ms: footer.max_timestamp_ms,
        chunk_offset: footer.chunk_offset,
        stored_len: footer.stored_len,
        raw_len: footer.raw_len,
        record_count: footer.record_count,
        compressed: chunk.compressed,
        stored_checksum: footer.stored_checksum,
        merkle_root: footer.merkle_root,
    }
}

fn sync_records_response(
    request_id: u32,
    room_or_stream: [u8; 32],
    records: &[SequencedRecord],
) -> Vec<ApiMessage> {
    let mut responses = Vec::new();
    for record in records {
        for chunk in RoomSyncStore::encode_record_chunks(request_id, record) {
            responses.push(ApiMessage::SyncSliceRecord { record: chunk });
        }
    }
    let oldest_available_seq = records.first().map_or(0, |record| record.room_seq);
    let latest_seq = records.last().map_or(0, |record| record.room_seq);
    responses.push(ApiMessage::SyncSliceStatus {
        status: SyncSliceStatus {
            request_id,
            room_or_stream,
            returned: records.len().min(u16::MAX as usize) as u16,
            oldest_available_seq,
            latest_seq,
            has_more: false,
        },
    });
    responses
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

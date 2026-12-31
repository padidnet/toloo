//! Bare-metal Linux / OpenWrt relay daemon support modules.

pub mod api;
pub mod archive;
pub mod broker;
pub mod config;
pub mod mesh;
pub mod metrics;
pub mod path;
pub mod policy;
pub mod pool;
pub mod proxy;
pub mod push;
pub mod quarantine;
pub mod router;
pub mod supervisor;
pub mod sync;
pub mod tui;
pub mod update;

pub use api::{EnvelopeDisposition, RelayEngine, RelayEngineError};
pub use archive::{
    ARCHIVE_DAY_MS, ARCHIVE_ENTRY_BYTES, ARCHIVE_HEADER_BYTES, ARCHIVE_PAGE_SIZE,
    ARCHIVE_TRAILER_BYTES, ArchiveError, ArchiveFooterEntry, ArchiveManifest, ArchiveManifestEntry,
    ArchiveRawChunk, ArchiveRecord, ArchiveStore, ArchiveWriteRecord, DEFAULT_ARCHIVE_CACHE_BYTES,
    DEFAULT_ARCHIVE_CHUNK_BYTES, DEFAULT_ARCHIVE_SEGMENT_BYTES, DEFAULT_HOT_MAX_BYTES,
    DEFAULT_HOT_RETENTION_MS, RoomHistoryCursor, TieredConfig,
};
pub use broker::{BrokerError, BrokerStats, StorageBrokerHandle};
pub use config::{ConfigError, NodeSection, ProxySection, RelayTomlConfig, ServerRole};
pub use mesh::{
    BloomEidSet, EidDedupSet, MESH_BLOOM_BITS, MESH_FANOUT_DEFAULT, MESH_FANOUT_MAX,
    MESH_FANOUT_MIN, MeshMode, ServerMesh,
};
pub use metrics::{CostCounter, CostTimer, Metrics};
pub use path::{ServerPathError, ServerPathScoreStore};
pub use policy::{
    DEFAULT_MAX_TOTAL_SEEDED_ROOMS, PrivateRelayPolicy, RoomSeedingError, RoomSeedingPolicy,
    room_seeding_quota,
};
pub use pool::{
    CompactionFault, CompactionReport, PoolError, PoolStats, RoomHistoryPage, StoragePool,
    TieredStats,
};
pub use proxy::{
    ProxyPolicy, ProxyUdpRouter, serve_proxy_native_tcp, serve_proxy_native_tcp_shared,
    serve_proxy_websocket, serve_proxy_websocket_shared, splice_tcp,
};
pub use push::{PushDecision, PushDeviceKey, PushDeviceState, PushError, PushManager};
pub use quarantine::{
    PromotionReport, QuarantineConfig, QuarantineError, QuarantineOutcome, QuarantineRecord,
    QuarantineStats, QuarantineStore,
};
pub use router::{
    AliasTable, ROUTER_MAX_DEVICES_PER_IDENTITY, RegisterOutcome, Router, RouterProfile,
    SERVER_MAX_DEVICES_PER_IDENTITY, SessionState,
};
pub use supervisor::{
    SessionAssignment, Supervisor, SupervisorError, SupervisorStats, WorkerId, WorkerInfo,
    WorkerState,
};
pub use sync::{
    AuthorUsage, DEFAULT_REFILL_MAX_BYTES_PER_AUTHOR, DEFAULT_REFILL_WINDOW_MS,
    DEFAULT_SYNC_RING_CAPACITY, RefillRateLimiter, RoomSyncStore, SequencedRecord, SyncSliceResult,
    SyncStoreError, decode_refill_batch, original_author_pubkey,
};
pub use tui::{DashboardStats, run_dashboard};
pub use update::{ActivatedUpdate, ServerUpdateCoordinator, ServerUpdateError};

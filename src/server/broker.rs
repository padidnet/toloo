//! Single-writer storage broker.
//!
//! The broker owns the only [`RelayEngine`] / [`StoragePool`] instance on a
//! dedicated thread. Workers and session handlers never map or mutate the pool
//! directly; they send bounded batched append and API requests over channels.

use core::fmt;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use crate::api::ApiMessage;
use crate::api::sync::{
    RawChunkPlan, RawChunkRangePlan, RawChunkRangeRequest, RawChunkRangeStream, RawChunkStream,
    RoomChunkRequest,
};
use crate::protocol::authority::AuthoritySet;
use crate::server::api::{EnvelopeDisposition, RelayEngine, RelayEngineError};
use crate::server::archive::TieredConfig;
use crate::server::metrics::CostCounter;
use crate::server::metrics::Metrics;
use crate::server::pool::CompactionReport;
use crate::server::pool::PoolStats;
use crate::server::quarantine::QuarantineStats;

const BROKER_QUEUE_DEPTH: usize = 1024;

/// Errors returned by the storage broker handle.
#[derive(Debug)]
pub enum BrokerError {
    Engine(Box<RelayEngineError>),
    Spawn(String),
    Join(String),
    Stopped,
}

impl fmt::Display for BrokerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Engine(error) => write!(f, "storage broker engine error: {error}"),
            Self::Spawn(message) => write!(f, "cannot spawn storage broker: {message}"),
            Self::Join(message) => write!(f, "storage broker thread failed: {message}"),
            Self::Stopped => f.write_str("storage broker is stopped"),
        }
    }
}

impl std::error::Error for BrokerError {}

impl From<RelayEngineError> for BrokerError {
    fn from(error: RelayEngineError) -> Self {
        Self::Engine(Box::new(error))
    }
}

/// Snapshot of broker-owned storage state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrokerStats {
    pub pool: PoolStats,
    pub quarantine: QuarantineStats,
    pub registry_epoch: u64,
    pub registry_hash: [u8; 32],
}

#[allow(clippy::large_enum_variant)]
enum StorageCommand {
    AcceptBatch {
        envelopes: Vec<Vec<u8>>,
        now_ms: u64,
        reply: SyncSender<Vec<Result<EnvelopeDisposition, String>>>,
    },
    HandleApi {
        message: ApiMessage,
        now_ms: u64,
        reply: SyncSender<Result<Vec<ApiMessage>, BrokerError>>,
    },
    Lookup {
        id: [u8; 32],
        reply: SyncSender<Result<Option<u64>, BrokerError>>,
    },
    ReadEnvelope {
        offset: u64,
        reply: SyncSender<Result<Vec<u8>, BrokerError>>,
    },
    Stats {
        reply: SyncSender<BrokerStats>,
    },
    Flush {
        reply: SyncSender<Result<(), BrokerError>>,
    },
    SetPushEnabled {
        enabled: bool,
        reply: SyncSender<()>,
    },
    Compact {
        now_ms: u64,
        reply: SyncSender<Result<CompactionReport, BrokerError>>,
    },
    Metrics {
        reply: SyncSender<Option<CostCounter>>,
    },
    RawChunk {
        request: RoomChunkRequest,
        reply: SyncSender<Result<Option<RawChunkStream>, BrokerError>>,
    },
    PrepareRawChunk {
        request: RoomChunkRequest,
        reply: SyncSender<Result<Option<RawChunkPlan>, BrokerError>>,
    },
    RawChunkRange {
        request: RawChunkRangeRequest,
        reply: SyncSender<Result<Option<RawChunkRangeStream>, BrokerError>>,
    },
    PrepareRawChunkRange {
        request: RawChunkRangeRequest,
        reply: SyncSender<Result<Option<RawChunkRangePlan>, BrokerError>>,
    },
    Network {
        rx_bytes: u64,
        tx_bytes: u64,
        frames: u64,
    },
    Shutdown {
        reply: SyncSender<()>,
    },
}

/// Cloneable handle to the single-writer storage broker thread.
pub struct StorageBrokerHandle {
    tx: SyncSender<StorageCommand>,
    join: Arc<Mutex<Option<JoinHandle<()>>>>,
    metrics: Option<Arc<Metrics>>,
}

impl Clone for StorageBrokerHandle {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            join: self.join.clone(),
            metrics: self.metrics.clone(),
        }
    }
}

impl StorageBrokerHandle {
    /// Start a broker thread owning `engine`.
    pub fn start(engine: RelayEngine) -> Result<Self, BrokerError> {
        let metrics = engine.metrics_handle();
        let (tx, rx) = mpsc::sync_channel(BROKER_QUEUE_DEPTH);
        let join = thread::Builder::new()
            .name("toloo-storage-broker".to_owned())
            .spawn(move || broker_loop(engine, rx))
            .map_err(|error| BrokerError::Spawn(error.to_string()))?;
        Ok(Self {
            tx,
            join: Arc::new(Mutex::new(Some(join))),
            metrics,
        })
    }

    pub fn metrics_handle(&self) -> Option<Arc<Metrics>> {
        self.metrics.clone()
    }

    /// Open persistent storage paths and start the broker thread using the
    /// compiled developer identity.
    pub fn open(
        pool_path: impl AsRef<std::path::Path>,
        capacity: u64,
        registry_dir: impl AsRef<std::path::Path>,
        quarantine_path: impl AsRef<std::path::Path>,
    ) -> Result<Self, BrokerError> {
        let engine = RelayEngine::open(pool_path, capacity, registry_dir, quarantine_path)?;
        Self::start(engine)
    }

    /// Open persistent storage paths verifying documents against an explicit
    /// developer identity.
    pub fn open_with_identity(
        pool_path: impl AsRef<std::path::Path>,
        capacity: u64,
        registry_dir: impl AsRef<std::path::Path>,
        quarantine_path: impl AsRef<std::path::Path>,
        developer_identity: [u8; 32],
    ) -> Result<Self, BrokerError> {
        let engine = RelayEngine::open_with_identity(
            pool_path,
            capacity,
            registry_dir,
            quarantine_path,
            developer_identity,
        )?;
        Self::start(engine)
    }

    /// Open persistent storage with an explicit role-scoped authority set.
    pub fn open_with_authorities(
        pool_path: impl AsRef<std::path::Path>,
        capacity: u64,
        registry_dir: impl AsRef<std::path::Path>,
        quarantine_path: impl AsRef<std::path::Path>,
        authorities: AuthoritySet,
    ) -> Result<Self, BrokerError> {
        let engine = RelayEngine::open_with_authorities(
            pool_path,
            capacity,
            registry_dir,
            quarantine_path,
            crate::config::RELEASE_SIGNER,
            crate::config::IDENTITY_ISSUER,
            authorities,
        )?;
        Self::start(engine)
    }

    /// Process a batch of raw envelopes through one broker IPC round-trip.
    pub fn accept_batch(
        &self,
        envelopes: Vec<Vec<u8>>,
        now_ms: u64,
    ) -> Result<Vec<Result<EnvelopeDisposition, String>>, BrokerError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(StorageCommand::AcceptBatch {
                envelopes,
                now_ms,
                reply: reply_tx,
            })
            .map_err(|_| BrokerError::Stopped)?;
        reply_rx.recv().map_err(|_| BrokerError::Stopped)
    }

    /// Process one API message through the broker-owned relay engine.
    pub fn handle_api(
        &self,
        message: ApiMessage,
        now_ms: u64,
    ) -> Result<Vec<ApiMessage>, BrokerError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(StorageCommand::HandleApi {
                message,
                now_ms,
                reply: reply_tx,
            })
            .map_err(|_| BrokerError::Stopped)?;
        reply_rx.recv().map_err(|_| BrokerError::Stopped)?
    }

    /// Look up a stored envelope offset by full EVENT/content ID.
    pub fn lookup(&self, id: [u8; 32]) -> Result<Option<u64>, BrokerError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(StorageCommand::Lookup {
                id,
                reply: reply_tx,
            })
            .map_err(|_| BrokerError::Stopped)?;
        reply_rx.recv().map_err(|_| BrokerError::Stopped)?
    }

    /// Read a stored envelope copy through the broker.
    pub fn read_envelope(&self, offset: u64) -> Result<Vec<u8>, BrokerError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(StorageCommand::ReadEnvelope {
                offset,
                reply: reply_tx,
            })
            .map_err(|_| BrokerError::Stopped)?;
        reply_rx.recv().map_err(|_| BrokerError::Stopped)?
    }

    /// Current pool/quarantine/registry counters.
    pub fn stats(&self) -> Result<BrokerStats, BrokerError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(StorageCommand::Stats { reply: reply_tx })
            .map_err(|_| BrokerError::Stopped)?;
        reply_rx.recv().map_err(|_| BrokerError::Stopped)
    }

    /// Flush pool and quarantine state to disk.
    pub fn flush(&self) -> Result<(), BrokerError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(StorageCommand::Flush { reply: reply_tx })
            .map_err(|_| BrokerError::Stopped)?;
        reply_rx.recv().map_err(|_| BrokerError::Stopped)?
    }

    /// Open persistent storage with an optional authority set and tiered
    /// hot/archive configuration.
    pub fn open_with_config(
        pool_path: impl AsRef<std::path::Path>,
        capacity: u64,
        registry_dir: impl AsRef<std::path::Path>,
        quarantine_path: impl AsRef<std::path::Path>,
        authorities: Option<AuthoritySet>,
        tiered: TieredConfig,
    ) -> Result<Self, BrokerError> {
        let authorities = authorities.unwrap_or_else(AuthoritySet::with_builtin_hq);
        let engine = RelayEngine::open_with_authorities_and_tiered(
            pool_path,
            capacity,
            registry_dir,
            quarantine_path,
            crate::config::RELEASE_SIGNER,
            crate::config::IDENTITY_ISSUER,
            authorities,
            tiered,
        )?;
        Self::start(engine)
    }

    /// Trigger a synchronous tiered compaction pass on the broker thread.
    pub fn compact(&self, now_ms: u64) -> Result<CompactionReport, BrokerError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(StorageCommand::Compact {
                now_ms,
                reply: reply_tx,
            })
            .map_err(|_| BrokerError::Stopped)?;
        reply_rx.recv().map_err(|_| BrokerError::Stopped)?
    }

    /// Snapshot enabled cost counters from the broker thread.
    pub fn metrics_snapshot(&self) -> Result<Option<CostCounter>, BrokerError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(StorageCommand::Metrics { reply: reply_tx })
            .map_err(|_| BrokerError::Stopped)?;
        reply_rx.recv().map_err(|_| BrokerError::Stopped)
    }

    /// Prepare metadata/path for worker-side raw archive streaming.
    pub fn prepare_raw_chunk(
        &self,
        request: RoomChunkRequest,
    ) -> Result<Option<RawChunkPlan>, BrokerError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(StorageCommand::PrepareRawChunk {
                request,
                reply: reply_tx,
            })
            .map_err(|_| BrokerError::Stopped)?;
        reply_rx.recv().map_err(|_| BrokerError::Stopped)?
    }

    /// Prepare metadata/path for worker-side raw range streaming.
    pub fn prepare_raw_chunk_range(
        &self,
        request: RawChunkRangeRequest,
    ) -> Result<Option<RawChunkRangePlan>, BrokerError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(StorageCommand::PrepareRawChunkRange {
                request,
                reply: reply_tx,
            })
            .map_err(|_| BrokerError::Stopped)?;
        reply_rx.recv().map_err(|_| BrokerError::Stopped)?
    }

    /// Library helper to stream range frames through the broker.
    pub fn raw_chunk_range(
        &self,
        request: RawChunkRangeRequest,
    ) -> Result<Option<RawChunkRangeStream>, BrokerError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(StorageCommand::RawChunkRange {
                request,
                reply: reply_tx,
            })
            .map_err(|_| BrokerError::Stopped)?;
        reply_rx.recv().map_err(|_| BrokerError::Stopped)?
    }

    /// Record network-level byte/frame counters without blocking workers.
    pub fn record_network(&self, rx_bytes: u64, tx_bytes: u64, frames: u64) {
        let _ = self.tx.try_send(StorageCommand::Network {
            rx_bytes,
            tx_bytes,
            frames,
        });
    }

    /// Stream raw compressed archive chunk frames without decompression.
    pub fn raw_chunk(
        &self,
        request: RoomChunkRequest,
    ) -> Result<Option<RawChunkStream>, BrokerError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(StorageCommand::RawChunk {
                request,
                reply: reply_tx,
            })
            .map_err(|_| BrokerError::Stopped)?;
        reply_rx.recv().map_err(|_| BrokerError::Stopped)?
    }

    /// Toggle stateless push delivery (`--no-push`) on the broker engine.
    pub fn set_push_enabled(&self, enabled: bool) -> Result<(), BrokerError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(StorageCommand::SetPushEnabled {
                enabled,
                reply: reply_tx,
            })
            .map_err(|_| BrokerError::Stopped)?;
        reply_rx.recv().map_err(|_| BrokerError::Stopped)
    }

    /// Flush, stop the broker thread, and join it.
    pub fn shutdown(&self) -> Result<(), BrokerError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        if self
            .tx
            .send(StorageCommand::Shutdown { reply: reply_tx })
            .is_ok()
        {
            let _ = reply_rx.recv();
        }
        let handle = self
            .join
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(handle) = handle {
            handle
                .join()
                .map_err(|_| BrokerError::Join("broker thread panicked".to_owned()))?;
            return Ok(());
        }
        Err(BrokerError::Stopped)
    }
}

fn broker_loop(mut engine: RelayEngine, rx: Receiver<StorageCommand>) {
    while let Ok(command) = rx.recv() {
        match command {
            StorageCommand::AcceptBatch {
                envelopes,
                now_ms,
                reply,
            } => {
                let outcomes = engine
                    .accept_batch(&envelopes, now_ms)
                    .into_iter()
                    .map(|result| result.map_err(|error| error.to_string()))
                    .collect();
                let _ = reply.send(outcomes);
            }
            StorageCommand::HandleApi {
                message,
                now_ms,
                reply,
            } => {
                let result = engine
                    .handle_api(message, now_ms)
                    .map_err(BrokerError::from);
                let _ = reply.send(result);
            }
            StorageCommand::Lookup { id, reply } => {
                let result = Ok(engine.pool().lookup_eid(&id));
                let _ = reply.send(result);
            }
            StorageCommand::ReadEnvelope { offset, reply } => {
                let result = engine
                    .pool()
                    .envelope_at(offset)
                    .map(|bytes| bytes.to_vec())
                    .map_err(RelayEngineError::from)
                    .map_err(BrokerError::from);
                let _ = reply.send(result);
            }
            StorageCommand::Stats { reply } => {
                let registry = engine.registry().current();
                let _ = reply.send(BrokerStats {
                    pool: engine.pool().stats(),
                    quarantine: engine.quarantine().stats(),
                    registry_epoch: registry.payload.epoch,
                    registry_hash: registry.digest,
                });
            }
            StorageCommand::Flush { reply } => {
                let result = match engine.pool_mut().flush() {
                    Ok(()) => engine
                        .quarantine_mut()
                        .flush()
                        .map_err(RelayEngineError::from)
                        .map_err(BrokerError::from),
                    Err(error) => Err(BrokerError::from(RelayEngineError::from(error))),
                };
                let _ = reply.send(result);
            }
            StorageCommand::SetPushEnabled { enabled, reply } => {
                engine.set_push_enabled(enabled);
                let _ = reply.send(());
            }
            StorageCommand::Metrics { reply } => {
                let _ = reply.send(engine.metrics_snapshot());
            }
            StorageCommand::RawChunk { request, reply } => {
                let result = engine.raw_chunk_frames(&request).map_err(BrokerError::from);
                let _ = reply.send(result);
            }
            StorageCommand::PrepareRawChunk { request, reply } => {
                let result = engine
                    .prepare_raw_chunk(&request)
                    .map_err(BrokerError::from);
                let _ = reply.send(result);
            }
            StorageCommand::RawChunkRange { request, reply } => {
                let result = engine
                    .raw_chunk_range_frames(&request)
                    .map_err(BrokerError::from);
                let _ = reply.send(result);
            }
            StorageCommand::PrepareRawChunkRange { request, reply } => {
                let result = engine
                    .prepare_raw_chunk_range(&request)
                    .map_err(BrokerError::from);
                let _ = reply.send(result);
            }
            StorageCommand::Compact { now_ms, reply } => {
                let result = engine.compact_storage(now_ms).map_err(BrokerError::from);
                let _ = reply.send(result);
            }
            StorageCommand::Network {
                rx_bytes,
                tx_bytes,
                frames,
            } => {
                engine.record_network(rx_bytes, tx_bytes, frames);
            }
            StorageCommand::Shutdown { reply } => {
                let _ = engine.pool_mut().flush();
                let _ = engine.quarantine_mut().flush();
                let _ = reply.send(());
                break;
            }
        }
    }
}

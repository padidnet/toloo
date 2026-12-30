//! Bare-metal Linux / OpenWrt relay daemon support modules.

pub mod api;
pub mod broker;
pub mod policy;
pub mod pool;
pub mod quarantine;
pub mod router;
pub mod supervisor;
pub mod tui;
pub mod update;

pub use api::{EnvelopeDisposition, RelayEngine, RelayEngineError};
pub use broker::{BrokerError, BrokerStats, StorageBrokerHandle};
pub use policy::PrivateRelayPolicy;
pub use pool::{PoolError, PoolStats, StoragePool};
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
pub use tui::{DashboardStats, run_dashboard};
pub use update::{ActivatedUpdate, ServerUpdateCoordinator, ServerUpdateError};

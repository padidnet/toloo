//! Bare-metal Linux / OpenWrt relay daemon support modules.

pub mod api;
pub mod pool;
pub mod quarantine;
pub mod router;
pub mod tui;

pub use api::{EnvelopeDisposition, RelayEngine, RelayEngineError};
pub use pool::{PoolError, PoolStats, StoragePool};
pub use quarantine::{
    PromotionReport, QuarantineConfig, QuarantineError, QuarantineOutcome, QuarantineRecord,
    QuarantineStats, QuarantineStore,
};
pub use router::{
    AliasTable, ROUTER_MAX_DEVICES_PER_IDENTITY, RegisterOutcome, Router, RouterProfile,
    SERVER_MAX_DEVICES_PER_IDENTITY, SessionState,
};
pub use tui::{DashboardStats, run_dashboard};

//! Bare-metal Linux / OpenWrt relay daemon support modules.

pub mod pool;
pub mod router;
pub mod tui;

pub use pool::{PoolError, PoolStats, StoragePool};
pub use router::{
    AliasTable, ROUTER_MAX_DEVICES_PER_IDENTITY, RegisterOutcome, Router, RouterProfile,
    SERVER_MAX_DEVICES_PER_IDENTITY, SessionState,
};
pub use tui::{DashboardStats, run_dashboard};

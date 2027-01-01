//! GPUI desktop/mobile client (enabled by the default `client` feature).
//!
//! The current milestone keeps the standalone mock corpus and message UI
//! behind this module so a server-only build never pulls in GPUI or native
//! windowing dependencies.

pub mod avatar;
pub mod badges;
pub mod bidi;
pub mod bootstrap_cache;
pub mod bootstrap_state;
pub mod bootstrap_wire;
pub mod bootstrap_worker;
pub mod bridge;
pub mod chunk;
pub mod cli;
pub mod data;
pub mod identity;
pub mod media;
pub mod node;
pub mod paths;
pub mod quarantine;
pub mod server_pool;
pub mod sparks;
pub mod ssh_native;
pub mod ssh_tunnel;
pub mod store;
pub mod theme;
pub mod tunnel;
pub mod ui;
pub mod update;

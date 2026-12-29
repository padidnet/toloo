//! Toloo — shared protocol, transport, client, and relay crates.
//!
//! The protocol and transport modules are always compiled and stay free of
//! GUI and OS-specific dependencies. The GPUI client lives behind the default
//! `client` feature, while the bare-metal relay lives behind `server`.

pub mod net;
pub mod proto;

#[cfg(feature = "client")]
pub mod client;

#[cfg(feature = "server")]
pub mod server;

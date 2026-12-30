//! Toloo — shared protocol, transport, client, and relay crates.
//!
//! Layers are compiled and versioned independently:
//! - [`protocol`]: Toloo data protocol (envelopes, types, IDs, signing,
//!   encryption, budgets). It does not depend on transport or GUI code.
//! - [`api`]: relay request/response and capability messages; not envelopes.
//! - [`transport`]: Toloo Stealth Transport (Noise_IKpsk2, stealth framing,
//!   resumable multiplexed sessions, replay filtering). It does not parse
//!   envelopes or depend on the data protocol.
//!
//! The GPUI client lives behind the default `client` feature, while the
//! bare-metal relay lives behind `server`.

pub mod api;
pub mod config;
pub mod protocol;
pub mod transport;
pub mod update;

#[cfg(feature = "client")]
pub mod client;

#[cfg(feature = "server")]
pub mod server;

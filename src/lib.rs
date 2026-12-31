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
pub mod bootstrap;
pub mod config;
pub mod protocol;
pub mod transport;
#[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
pub mod update;

#[cfg(all(feature = "client", not(target_arch = "wasm32")))]
pub mod client;

#[cfg(all(feature = "client", any(target_os = "android", target_os = "ios")))]
pub mod mobile;

#[cfg(all(
    feature = "server",
    not(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))
))]
pub mod server;

#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
pub mod wasm;

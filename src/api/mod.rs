//! Toloo Relay API layer: request/response and session capability messages.
//!
//! API messages are exchanged inside transport frames and are not envelopes.
//! This layer is versioned independently from the data protocol (`protocol`)
//! and the transport (`transport`).

/// Human-readable API layer name.
pub const TOLOO_API_NAME: &str = "Toloo Relay API";
/// Independent API version for request/response and capability negotiation.
pub const TOLOO_API_VERSION: u16 = 1;

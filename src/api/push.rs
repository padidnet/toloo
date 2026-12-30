//! Stateless wake-up push registration and cursor acknowledgement API types.
//!
//! Mobile clients register opaque device tokens; client-supplied webhook URLs
//! are rejected. The push gateway URL is hardcoded in source and cannot be
//! overridden by server CLI/config.

use serde::{Deserialize, Serialize};

use crate::api::ApiError;

/// Hardcoded stateless push gateway endpoint.
pub const PUSH_GATEWAY_URL: &str = "https://toloo.org";
/// Maximum unacknowledged pushes before coalescing pauses.
pub const MAX_UNACKED_PUSHES: u8 = 3;
/// Implicit push lease renewed on authenticated RESUME / AckCursor (7 days).
pub const PUSH_LEASE_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Maximum opaque device token bytes.
pub const MAX_DEVICE_TOKEN_BYTES: usize = 512;

/// Validate an opaque device token (not a URL).
pub fn validate_device_token(token: &str) -> Result<(), ApiError> {
    if token.is_empty()
        || token.len() > MAX_DEVICE_TOKEN_BYTES
        || token.contains("://")
        || token.bytes().any(|byte| {
            !byte.is_ascii_graphic()
                || matches!(byte, b'<' | b'>' | b'"' | b'\'' | b'\\' | b'/' | b'?')
        })
    {
        return Err(ApiError::InvalidField("device_token"));
    }
    Ok(())
}

/// Opaque mobile push device registration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushDeviceRegistration {
    pub subject_pubkey: [u8; 32],
    pub server_pubkey: [u8; 32],
    pub device_token: String,
    pub initial_acked_offset: u64,
}

impl PushDeviceRegistration {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.subject_pubkey == [0u8; 32] || self.server_pubkey == [0u8; 32] {
            return Err(ApiError::InvalidField("push pubkey"));
        }
        validate_device_token(&self.device_token)
    }
}

/// Authenticated cursor acknowledgement (also renews the 7-day push lease).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushAckCursor {
    pub subject_pubkey: [u8; 32],
    pub server_pubkey: [u8; 32],
    pub device_token: String,
    pub acked_offset: u64,
}

impl PushAckCursor {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.subject_pubkey == [0u8; 32] || self.server_pubkey == [0u8; 32] {
            return Err(ApiError::InvalidField("push pubkey"));
        }
        validate_device_token(&self.device_token)
    }
}

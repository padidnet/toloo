//! Stateless wake-up push lease and cursor coalescing manager.
//!
//! The gateway URL is hardcoded in `api::push::PUSH_GATEWAY_URL`; relay/server
//! CLI/config cannot override it, and `--no-push` disables delivery. Clients
//! only register opaque device tokens (webhook URLs are rejected).

use core::fmt;
use std::collections::BTreeMap;

use crate::api::ApiError;
use crate::api::push::{
    MAX_UNACKED_PUSHES, PUSH_GATEWAY_URL, PUSH_LEASE_MS, PushAckCursor, PushDeviceRegistration,
    validate_device_token,
};

/// Composite push device key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PushDeviceKey {
    pub subject_pubkey: [u8; 32],
    pub server_pubkey: [u8; 32],
    pub device_token: String,
}

/// Per-device push coalescing and lease state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushDeviceState {
    pub key: PushDeviceKey,
    pub acked_offset: u64,
    pub notified_offset: u64,
    pub unacked_pushes: u8,
    pub paused: bool,
    pub lease_expires_ms: u64,
}

/// Decision returned by a wake-up notification attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PushDecision {
    Disabled,
    NoUpdate,
    Coalesced,
    Paused,
    Send {
        gateway_url: &'static str,
        device_token: String,
        subject_pubkey: [u8; 32],
        server_pubkey: [u8; 32],
        offset: u64,
    },
}

/// Push manager errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PushError {
    Api(ApiError),
    DeviceNotFound,
}

impl fmt::Display for PushError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api(error) => write!(f, "push API error: {error}"),
            Self::DeviceNotFound => {
                f.write_str("push device token is not registered or lease expired")
            }
        }
    }
}

impl std::error::Error for PushError {}

impl From<ApiError> for PushError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

/// Stateless push lease manager (no message payload is retained).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushManager {
    enabled: bool,
    devices: BTreeMap<PushDeviceKey, PushDeviceState>,
}

impl Default for PushManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PushManager {
    /// Enabled by default; disable with server `--no-push`.
    pub fn new() -> Self {
        Self {
            enabled: true,
            devices: BTreeMap::new(),
        }
    }

    pub fn disabled() -> Self {
        Self {
            enabled: false,
            devices: BTreeMap::new(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn device_count(&self) -> usize {
        self.devices.len()
    }

    /// Register an opaque device token and grant a 7-day lease.
    pub fn register(
        &mut self,
        registration: &PushDeviceRegistration,
        now_ms: u64,
    ) -> Result<(), PushError> {
        registration.validate()?;
        validate_device_token(&registration.device_token)?;
        let key = PushDeviceKey {
            subject_pubkey: registration.subject_pubkey,
            server_pubkey: registration.server_pubkey,
            device_token: registration.device_token.clone(),
        };
        self.devices.insert(
            key.clone(),
            PushDeviceState {
                key,
                acked_offset: registration.initial_acked_offset,
                notified_offset: registration.initial_acked_offset,
                unacked_pushes: 0,
                paused: false,
                lease_expires_ms: now_ms.saturating_add(PUSH_LEASE_MS),
            },
        );
        Ok(())
    }

    /// Implicit 7-day lease renewal on every authenticated RESUME.
    pub fn renew_lease_on_resume(
        &mut self,
        subject_pubkey: [u8; 32],
        server_pubkey: [u8; 32],
        now_ms: u64,
    ) -> usize {
        let mut renewed = 0usize;
        for device in self.devices.values_mut() {
            if device.key.subject_pubkey == subject_pubkey
                && device.key.server_pubkey == server_pubkey
            {
                device.lease_expires_ms = now_ms.saturating_add(PUSH_LEASE_MS);
                renewed += 1;
            }
        }
        renewed
    }

    /// Apply an authenticated AckCursor: advance acknowledged cursor, unpause
    /// coalescing when caught up, and renew the 7-day lease implicitly.
    pub fn ack_cursor(&mut self, ack: &PushAckCursor, now_ms: u64) -> Result<bool, PushError> {
        ack.validate()?;
        validate_device_token(&ack.device_token)?;
        let key = PushDeviceKey {
            subject_pubkey: ack.subject_pubkey,
            server_pubkey: ack.server_pubkey,
            device_token: ack.device_token.clone(),
        };
        let Some(device) = self.devices.get_mut(&key) else {
            return Err(PushError::DeviceNotFound);
        };
        device.acked_offset = device.acked_offset.max(ack.acked_offset);
        if device.acked_offset >= device.notified_offset {
            device.unacked_pushes = 0;
            device.paused = false;
        }
        device.lease_expires_ms = now_ms.saturating_add(PUSH_LEASE_MS);
        Ok(true)
    }

    /// Coalesce and cap wake-up pushes at `MAX_UNACKED_PUSHES` before pausing.
    pub fn notify(
        &mut self,
        subject_pubkey: [u8; 32],
        server_pubkey: [u8; 32],
        latest_offset: u64,
        now_ms: u64,
    ) -> PushDecision {
        if !self.enabled {
            return PushDecision::Disabled;
        }
        let Some(device) = self.devices.values_mut().find(|device| {
            device.key.subject_pubkey == subject_pubkey
                && device.key.server_pubkey == server_pubkey
                && device.lease_expires_ms > now_ms
        }) else {
            return PushDecision::Paused;
        };
        if latest_offset <= device.acked_offset {
            return PushDecision::NoUpdate;
        }
        if latest_offset <= device.notified_offset {
            return PushDecision::Coalesced;
        }
        if device.paused || device.unacked_pushes >= MAX_UNACKED_PUSHES {
            device.paused = true;
            return PushDecision::Paused;
        }
        device.notified_offset = latest_offset;
        device.unacked_pushes = device.unacked_pushes.saturating_add(1);
        if device.unacked_pushes >= MAX_UNACKED_PUSHES {
            device.paused = true;
        }
        PushDecision::Send {
            gateway_url: PUSH_GATEWAY_URL,
            device_token: device.key.device_token.clone(),
            subject_pubkey,
            server_pubkey,
            offset: latest_offset,
        }
    }

    /// Remove devices whose 7-day lease expired (self-cleaning offline).
    pub fn remove_expired_leases(&mut self, now_ms: u64) -> usize {
        let before = self.devices.len();
        self.devices
            .retain(|_, device| device.lease_expires_ms > now_ms);
        before - self.devices.len()
    }

    pub fn device(
        &self,
        subject_pubkey: [u8; 32],
        server_pubkey: [u8; 32],
        device_token: &str,
    ) -> Option<&PushDeviceState> {
        let key = PushDeviceKey {
            subject_pubkey,
            server_pubkey,
            device_token: device_token.to_owned(),
        };
        self.devices.get(&key)
    }
}

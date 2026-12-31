//! Persisted identity/device state for the hard-coded test bootstrap client.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::api::{decode_hex, encode_hex};
use crate::client::identity::ClientIdentity;

const STATE_FILE: &str = "bootstrap_identity.txt";

/// Persistent client bootstrap state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapState {
    pub seed: [u8; 32],
    pub device_id: u64,
    pub issued_at_ms: u64,
    pub handle: String,
}

impl BootstrapState {
    pub fn identity(&self) -> ClientIdentity {
        ClientIdentity::from_seed(self.seed)
    }

    pub fn public_key_hex(&self) -> String {
        encode_hex(&self.identity().public_key)
    }

    /// Load the persisted bootstrap identity or create a fresh one.
    pub fn load_or_create() -> Result<Self, String> {
        let path = state_path()?;
        if let Ok(text) = fs::read_to_string(&path)
            && let Some(state) = parse_state(&text)
        {
            return Ok(state);
        }
        let state = fresh_state()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("cannot create bootstrap state dir: {error}"))?;
        }
        fs::write(&path, encode_state(&state))
            .map_err(|error| format!("cannot write bootstrap state {}: {error}", path.display()))?;
        Ok(state)
    }
}

fn state_path() -> Result<PathBuf, String> {
    if let Ok(dir) = std::env::var("TOLOO_BOOTSTRAP_STATE_DIR")
        && !dir.trim().is_empty()
    {
        return Ok(PathBuf::from(dir).join(STATE_FILE));
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let base = gpui_mobile::packages::path_provider::support_directory()
            .map_err(|error| format!("cannot resolve app support directory: {error}"))?;
        return Ok(base.join("toloo").join(STATE_FILE));
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let paths =
            crate::client::paths::ClientPaths::discover().map_err(|error| error.to_string())?;
        Ok(paths.data_dir.join(STATE_FILE))
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn fresh_state() -> Result<BootstrapState, String> {
    let mut seed = [0u8; 32];
    let mut device_bytes = [0u8; 8];
    getrandom::getrandom(&mut seed).map_err(|error| format!("random seed failed: {error}"))?;
    getrandom::getrandom(&mut device_bytes)
        .map_err(|error| format!("random device id failed: {error}"))?;
    let mut device_id = u64::from_le_bytes(device_bytes);
    if device_id == 0 {
        device_id = 1;
    }
    let identity = ClientIdentity::from_seed(seed);
    let pubkey = encode_hex(&identity.public_key);
    let handle = format!("toloo-{}", &pubkey[..8]);
    let issued_at_ms = now_ms().max(1);
    Ok(BootstrapState {
        seed,
        device_id,
        issued_at_ms,
        handle,
    })
}

fn encode_state(state: &BootstrapState) -> String {
    format!(
        "seed={}\ndevice_id={}\nissued_at_ms={}\nhandle={}\n",
        encode_hex(&state.seed),
        state.device_id,
        state.issued_at_ms,
        state.handle
    )
}

fn parse_state(text: &str) -> Option<BootstrapState> {
    let mut seed = None;
    let mut device_id = None;
    let mut issued_at_ms = None;
    let mut handle = None;
    for line in text.lines() {
        let (key, value) = line.split_once('=')?;
        match key.trim() {
            "seed" => {
                let bytes = decode_hex(value.trim(), "seed").ok()?;
                if bytes.len() != 32 {
                    return None;
                }
                let mut array = [0u8; 32];
                array.copy_from_slice(&bytes);
                seed = Some(array);
            }
            "device_id" => {
                let value: u64 = value.trim().parse().ok()?;
                if value == 0 {
                    return None;
                }
                device_id = Some(value);
            }
            "issued_at_ms" => {
                let value: u64 = value.trim().parse().ok()?;
                if value == 0 {
                    return None;
                }
                issued_at_ms = Some(value);
            }
            "handle" => {
                let value = value.trim();
                if value.is_empty()
                    || value.len() > crate::protocol::identity::MAX_IDENTITY_HANDLE_BYTES
                    || value
                        .bytes()
                        .any(|byte| byte.is_ascii_control() || byte == b' ')
                {
                    return None;
                }
                handle = Some(value.to_owned());
            }
            _ => return None,
        }
    }
    Some(BootstrapState {
        seed: seed?,
        device_id: device_id?,
        issued_at_ms: issued_at_ms?,
        handle: handle?,
    })
}

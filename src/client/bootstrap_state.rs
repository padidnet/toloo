//! Persisted identity/device state for the hard-coded test bootstrap client.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::api::{decode_hex, encode_hex};
use crate::client::identity::ClientIdentity;

const STATE_FILE: &str = "bootstrap_identity.txt";
const IDENTITIES_DIR: &str = "identities";
const PREFS_FILE: &str = "bootstrap_prefs.txt";

/// Summary of one locally stored bootstrap identity for the user switcher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentitySummary {
    pub public_key: [u8; 32],
    pub public_key_hex: String,
    pub handle: String,
    pub device_id: u64,
    pub active: bool,
}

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

    /// Load the persisted bootstrap identity, if present and valid.
    pub fn load() -> Option<Self> {
        let path = state_path().ok()?;
        let text = fs::read_to_string(path).ok()?;
        parse_state(&text)
    }

    /// Persist a bootstrap state using a caller-supplied Ed25519 seed so the
    /// desktop CLI identity and bootstrap chat identity stay unified.
    pub fn create_with_seed(seed: [u8; 32]) -> Result<Self, String> {
        let state = fresh_state_with_seed(seed)?;
        write_state(&state)?;
        register_profile(&state)?;
        Ok(state)
    }

    /// Load the persisted bootstrap identity or create a fresh one.
    pub fn load_or_create() -> Result<Self, String> {
        if let Some(state) = Self::load() {
            let _ = register_profile(&state);
            return Ok(state);
        }
        let state = fresh_state_with_seed(random_seed()?)?;
        write_state(&state)?;
        register_profile(&state)?;
        Ok(state)
    }

    /// Create a fresh local identity, preserve previously stored identities,
    /// and make the new one active.
    pub fn create_new() -> Result<Self, String> {
        let state = fresh_state_with_seed(random_seed()?)?;
        write_state(&state)?;
        register_profile(&state)?;
        Ok(state)
    }

    /// List all locally stored identities with the active one flagged.
    pub fn list_identities() -> Result<Vec<IdentitySummary>, String> {
        let active = Self::load();
        let active_key = active.as_ref().map(|state| state.identity().public_key);
        let mut states: BTreeMap<[u8; 32], BootstrapState> = BTreeMap::new();
        let dir = identities_dir()?;
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|ext| ext.to_str()) != Some("txt") {
                    continue;
                }
                let Ok(text) = fs::read_to_string(&path) else {
                    continue;
                };
                let Some(state) = parse_state(&text) else {
                    continue;
                };
                states.insert(state.identity().public_key, state);
            }
        }
        if let Some(state) = active {
            states.insert(state.identity().public_key, state);
        }
        let mut list = states
            .into_values()
            .map(|state| {
                let public_key = state.identity().public_key;
                IdentitySummary {
                    public_key,
                    public_key_hex: encode_hex(&public_key),
                    handle: state.handle,
                    device_id: state.device_id,
                    active: active_key == Some(public_key),
                }
            })
            .collect::<Vec<_>>();
        list.sort_by(|left, right| {
            right
                .active
                .cmp(&left.active)
                .then_with(|| left.handle.cmp(&right.handle))
        });
        Ok(list)
    }

    /// Activate a previously stored identity.
    pub fn switch_identity(public_key: [u8; 32]) -> Result<Self, String> {
        let path = identities_dir()?.join(format!("{}.txt", encode_hex(&public_key)));
        let text = fs::read_to_string(&path)
            .map_err(|error| format!("identity file {} is missing: {error}", path.display()))?;
        let state = parse_state(&text)
            .ok_or_else(|| format!("stored identity {} is invalid", path.display()))?;
        if state.identity().public_key != public_key {
            return Err("stored identity file does not match its public key".to_owned());
        }
        write_state(&state)?;
        Ok(state)
    }
}

pub fn state_dir() -> Result<PathBuf, String> {
    if let Ok(dir) = std::env::var("TOLOO_BOOTSTRAP_STATE_DIR")
        && !dir.trim().is_empty()
    {
        return Ok(PathBuf::from(dir));
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let base = gpui_mobile::packages::path_provider::support_directory()
            .map_err(|error| format!("cannot resolve app support directory: {error}"))?;
        return Ok(base.join("toloo"));
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let paths =
            crate::client::paths::ClientPaths::discover().map_err(|error| error.to_string())?;
        Ok(paths.data_dir)
    }
}

fn state_path() -> Result<PathBuf, String> {
    Ok(state_dir()?.join(STATE_FILE))
}

fn identities_dir() -> Result<PathBuf, String> {
    Ok(state_dir()?.join(IDENTITIES_DIR))
}

fn register_profile(state: &BootstrapState) -> Result<(), String> {
    let dir = identities_dir()?;
    fs::create_dir_all(&dir).map_err(|error| format!("cannot create identities dir: {error}"))?;
    let path = dir.join(format!("{}.txt", state.public_key_hex()));
    fs::write(&path, encode_state(state))
        .map_err(|error| format!("cannot write identity {}: {error}", path.display()))
}

/// Persisted bootstrap UI preferences (last selected thread per room).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootstrapPrefs {
    last_threads: BTreeMap<String, usize>,
}

impl BootstrapPrefs {
    /// Load preferences from disk, ignoring missing/malformed files.
    pub fn load() -> Self {
        let Ok(dir) = state_dir() else {
            return Self::default();
        };
        let Ok(text) = fs::read_to_string(dir.join(PREFS_FILE)) else {
            return Self::default();
        };
        let mut prefs = Self::default();
        for line in text.lines() {
            let Some((room_id, value)) = line.split_once('=') else {
                continue;
            };
            let Ok(thread_index) = value.trim().parse::<usize>() else {
                continue;
            };
            if valid_thread_for_room(room_id.trim(), thread_index) {
                prefs
                    .last_threads
                    .insert(room_id.trim().to_owned(), thread_index);
            }
        }
        prefs
    }

    /// Last selected thread index for a room, if valid.
    pub fn last_thread(&self, room_index: usize) -> Option<usize> {
        let room = crate::bootstrap::BOOTSTRAP_ROOMS.get(room_index)?;
        self.last_threads
            .get(room.id)
            .copied()
            .filter(|thread_index| valid_thread_for_room(room.id, *thread_index))
    }

    /// Persist the last selected thread for a room.
    pub fn set_last_thread(&mut self, room_index: usize, thread_index: usize) {
        let Some(room) = crate::bootstrap::BOOTSTRAP_ROOMS.get(room_index) else {
            return;
        };
        if !valid_thread_for_room(room.id, thread_index) {
            return;
        }
        if self
            .last_threads
            .insert(room.id.to_owned(), thread_index)
            .is_some_and(|previous| previous == thread_index)
        {
            return;
        }
        let _ = self.save();
    }

    fn save(&self) -> Result<(), String> {
        let dir = state_dir()?;
        fs::create_dir_all(&dir)
            .map_err(|error| format!("cannot create bootstrap state dir: {error}"))?;
        let mut out = String::new();
        for (room_id, thread_index) in &self.last_threads {
            out.push_str(room_id);
            out.push('=');
            out.push_str(&thread_index.to_string());
            out.push('\n');
        }
        fs::write(dir.join(PREFS_FILE), out)
            .map_err(|error| format!("cannot write bootstrap prefs: {error}"))
    }
}

fn valid_thread_for_room(room_id: &str, thread_index: usize) -> bool {
    crate::bootstrap::BOOTSTRAP_ROOMS
        .iter()
        .position(|room| room.id == room_id)
        .and_then(crate::bootstrap::thread_range_for_room)
        .is_some_and(|range| {
            range.contains(&thread_index)
                && crate::bootstrap::BOOTSTRAP_CHANNELS[thread_index].category_id == room_id
        })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn random_seed() -> Result<[u8; 32], String> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|error| format!("random seed failed: {error}"))?;
    Ok(seed)
}

fn fresh_state_with_seed(seed: [u8; 32]) -> Result<BootstrapState, String> {
    let mut device_bytes = [0u8; 8];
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

fn write_state(state: &BootstrapState) -> Result<(), String> {
    let path = state_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create bootstrap state dir: {error}"))?;
    }
    fs::write(&path, encode_state(state))
        .map_err(|error| format!("cannot write bootstrap state {}: {error}", path.display()))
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

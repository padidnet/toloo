//! Atomic local persistence for the accepted signed type registry.
//!
//! The active registry and its rollback copy are written with temp-file +
//! fsync + rename. Transitions are append-only and epoch-monotonic.

use core::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::protocol::registry::{
    MAX_REGISTRY_DOCUMENT_BYTES, RegistryError, VerifiedRegistry, verify_baseline_registry,
    verify_registry,
};

/// File name of the active accepted registry.
pub const REGISTRY_ACTIVE_FILE: &str = "types-active.json";
/// File name of the previous accepted registry (rollback copy).
pub const REGISTRY_PREVIOUS_FILE: &str = "types-previous.json";

/// Registry store errors.
#[derive(Debug)]
pub enum RegistryStoreError {
    Io(std::io::Error),
    Registry(RegistryError),
}

impl fmt::Display for RegistryStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "registry store I/O error: {error}"),
            Self::Registry(error) => write!(f, "registry error: {error}"),
        }
    }
}

impl std::error::Error for RegistryStoreError {}

impl From<std::io::Error> for RegistryStoreError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<RegistryError> for RegistryStoreError {
    fn from(error: RegistryError) -> Self {
        Self::Registry(error)
    }
}

/// Owns the locally accepted registry and its two atomic files.
pub struct RegistryStore {
    dir: PathBuf,
    current: VerifiedRegistry,
}

impl RegistryStore {
    /// Open a store using the compiled-in developer identity.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, RegistryStoreError> {
        Self::open_with_identity(dir, &crate::config::DEVELOPER_IDENTITY)
    }

    /// Open a store verifying documents against an explicit identity.
    pub fn open_with_identity(
        dir: impl AsRef<Path>,
        developer_identity: &[u8; 32],
    ) -> Result<Self, RegistryStoreError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        let baseline = verify_baseline_registry(developer_identity)?;
        let active_path = dir.join(REGISTRY_ACTIVE_FILE);
        let previous_path = dir.join(REGISTRY_PREVIOUS_FILE);
        let active = load_verified(&active_path, developer_identity);
        let previous = load_verified(&previous_path, developer_identity);

        let mut store = Self {
            dir,
            current: baseline,
        };
        let Some((registry, needs_restore)) =
            select_startup_registry(&store.current, active, previous)
        else {
            return Ok(store);
        };
        if needs_restore {
            atomic_write(
                &store.dir.join(REGISTRY_ACTIVE_FILE),
                &registry.canonical_bytes,
            )?;
        }
        store.current = registry;
        Ok(store)
    }

    /// Currently accepted verified registry.
    pub fn current(&self) -> &VerifiedRegistry {
        &self.current
    }

    /// Verify, check epoch/append-only transition, and atomically persist a
    /// newly signed registry document.
    pub fn accept(
        &mut self,
        document_bytes: &[u8],
    ) -> Result<&VerifiedRegistry, RegistryStoreError> {
        self.accept_with_identity(document_bytes, &crate::config::DEVELOPER_IDENTITY)
    }

    /// Same as [`Self::accept`] with an explicit verification identity.
    pub fn accept_with_identity(
        &mut self,
        document_bytes: &[u8],
        developer_identity: &[u8; 32],
    ) -> Result<&VerifiedRegistry, RegistryStoreError> {
        let next = verify_registry(document_bytes, developer_identity)?;
        next.verify_transition(Some(&self.current))?;
        atomic_write(
            &self.dir.join(REGISTRY_PREVIOUS_FILE),
            &self.current.canonical_bytes,
        )?;
        atomic_write(&self.dir.join(REGISTRY_ACTIVE_FILE), &next.canonical_bytes)?;
        self.current = next;
        Ok(&self.current)
    }
}

fn load_verified(path: &Path, identity: &[u8; 32]) -> Option<VerifiedRegistry> {
    let bytes = read_bounded(path).ok()?;
    verify_registry(&bytes, identity).ok()
}

fn select_startup_registry(
    baseline: &VerifiedRegistry,
    active: Option<VerifiedRegistry>,
    previous: Option<VerifiedRegistry>,
) -> Option<(VerifiedRegistry, bool)> {
    if let Some(active) = active {
        if active.payload.epoch < baseline.payload.epoch {
            // Signed but older than the compiled baseline: reject rollback.
            return previous
                .filter(|registry| registry.payload.epoch >= baseline.payload.epoch)
                .map(|registry| (registry, true));
        }
        if let Some(previous) = &previous {
            if active.verify_transition(Some(previous)).is_ok() {
                return Some((active, false));
            }
            // Active may be the stale side of an interrupted two-file update.
            if previous.payload.epoch >= baseline.payload.epoch
                && previous.payload.epoch != active.payload.epoch
            {
                return Some((previous.clone(), true));
            }
        }
        if active.payload.epoch == baseline.payload.epoch {
            if active.digest == baseline.digest {
                return Some((active, false));
            }
            return None;
        }
        // No usable rollback copy: a valid signed registry newer than baseline
        // is trusted as the locally accepted state.
        return Some((active, false));
    }
    previous
        .filter(|registry| registry.payload.epoch >= baseline.payload.epoch)
        .map(|registry| (registry, true))
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, std::io::Error> {
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take((MAX_REGISTRY_DOCUMENT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_REGISTRY_DOCUMENT_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "registry file exceeds maximum size",
        ));
    }
    Ok(bytes)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("registry");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp"));
    let _ = fs::remove_file(&tmp_path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    match fs::rename(&tmp_path, path) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = fs::remove_file(&tmp_path);
            Err(error)
        }
    }
}

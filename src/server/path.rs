//! Server-side persisted `(Proxy, Server)` path score snapshot.

use core::fmt;
use std::path::{Path, PathBuf};

use crate::transport::path::{PathKey, PathScoreEntry, PathScoreError, PathScoreTable};

/// Server path score store errors.
#[derive(Debug)]
pub enum ServerPathError {
    Io(std::io::Error),
    Score(PathScoreError),
}

impl fmt::Display for ServerPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "server path score I/O error: {error}"),
            Self::Score(error) => write!(f, "server path score error: {error}"),
        }
    }
}

impl std::error::Error for ServerPathError {}

impl From<std::io::Error> for ServerPathError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<PathScoreError> for ServerPathError {
    fn from(error: PathScoreError) -> Self {
        Self::Score(error)
    }
}

/// File-backed server path score table snapshot.
#[derive(Clone, Debug)]
pub struct ServerPathScoreStore {
    path: PathBuf,
    table: PathScoreTable,
}

impl ServerPathScoreStore {
    /// Open or create an empty snapshot at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ServerPathError> {
        let path = path.as_ref().to_path_buf();
        let table = if path.exists() {
            let bytes = std::fs::read(&path)?;
            PathScoreTable::decode_snapshot(&bytes)?
        } else {
            PathScoreTable::new()
        };
        Ok(Self { path, table })
    }

    pub fn table(&self) -> &PathScoreTable {
        &self.table
    }

    pub fn table_mut(&mut self) -> &mut PathScoreTable {
        &mut self.table
    }

    pub fn record_success(&mut self, key: PathKey, now_unix: i64, rtt_ms: u32) -> PathScoreEntry {
        self.table.record_success(key, now_unix, rtt_ms)
    }

    pub fn record_failure(&mut self, key: PathKey, now_unix: i64) -> i64 {
        self.table.record_failure(key, now_unix)
    }

    /// Persist the table snapshot atomically next to its path.
    pub fn save(&self) -> Result<(), ServerPathError> {
        let bytes = self.table.encode_snapshot()?;
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, &bytes)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

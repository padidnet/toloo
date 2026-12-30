//! Standard per-user directories for the Toloo client.
//!
//! Linux/BSD follow the XDG Base Directory Specification:
//! - data: `$XDG_DATA_HOME/toloo` or `~/.local/share/toloo`
//! - config: `$XDG_CONFIG_HOME/toloo` or `~/.config/toloo`
//! - cache: `$XDG_CACHE_HOME/toloo` or `~/.cache/toloo`
//! - state: `$XDG_STATE_HOME/toloo` or `~/.local/state/toloo`
//! - runtime: `$XDG_RUNTIME_DIR/toloo` when set
//!
//! macOS defaults to `~/Library/Application Support/toloo`, with
//! `~/Library/Caches/toloo` for caches. Explicit `XDG_*` overrides are still
//! honored. Windows uses `%LOCALAPPDATA%\toloo` and `%APPDATA%\toloo`.
//!
//! No legacy dot-directory (such as `~/.toloo`) is used.

use core::fmt;
use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Application directory name inside the platform root.
pub const CLIENT_DIR_NAME: &str = "toloo";
/// Default local database file name.
pub const DATABASE_FILE_NAME: &str = "toloo.redb";

/// Error resolving or preparing client directories.
#[derive(Debug)]
pub enum PathError {
    MissingHome,
    MissingWindowsLocalAppData,
    Io {
        path: PathBuf,
        error: std::io::Error,
    },
    NotDirectory(PathBuf),
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHome => {
                f.write_str("cannot determine home directory; set HOME or the XDG_* variables")
            }
            Self::MissingWindowsLocalAppData => {
                f.write_str("cannot determine LOCALAPPDATA/USERPROFILE for client data")
            }
            Self::Io { path, error } => {
                write!(f, "cannot prepare directory {}: {error}", path.display())
            }
            Self::NotDirectory(path) => {
                write!(f, "expected a directory at {}", path.display())
            }
        }
    }
}

impl std::error::Error for PathError {}

/// Resolved per-user directories and default storage paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientPaths {
    pub data_dir: PathBuf,
    pub config_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub state_dir: PathBuf,
    pub runtime_dir: Option<PathBuf>,
}

impl ClientPaths {
    /// Resolve standard paths from the process environment.
    pub fn discover() -> Result<Self, PathError> {
        Self::discover_with(|key| env::var_os(key))
    }

    /// Resolve standard paths from an injectable environment getter.
    pub fn discover_with<F>(get: F) -> Result<Self, PathError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let home = nonempty_path(&get, "HOME").ok_or(PathError::MissingHome)?;
            let data_root = xdg_root(&get, "XDG_DATA_HOME")
                .unwrap_or_else(|| home.join(".local").join("share"));
            let config_root =
                xdg_root(&get, "XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
            let cache_root =
                xdg_root(&get, "XDG_CACHE_HOME").unwrap_or_else(|| home.join(".cache"));
            let state_root = xdg_root(&get, "XDG_STATE_HOME")
                .unwrap_or_else(|| home.join(".local").join("state"));
            let runtime_root = xdg_root(&get, "XDG_RUNTIME_DIR");
            Ok(Self {
                data_dir: data_root.join(CLIENT_DIR_NAME),
                config_dir: config_root.join(CLIENT_DIR_NAME),
                cache_dir: cache_root.join(CLIENT_DIR_NAME),
                state_dir: state_root.join(CLIENT_DIR_NAME),
                runtime_dir: runtime_root.map(|path| path.join(CLIENT_DIR_NAME)),
            })
        }

        #[cfg(target_os = "macos")]
        {
            let home = nonempty_path(&get, "HOME").ok_or(PathError::MissingHome)?;
            let default_data = home.join("Library").join("Application Support");
            let data_root = xdg_root(&get, "XDG_DATA_HOME").unwrap_or_else(|| default_data.clone());
            let data_dir = data_root.join(CLIENT_DIR_NAME);
            let config_dir = xdg_root(&get, "XDG_CONFIG_HOME")
                .map(|path| path.join(CLIENT_DIR_NAME))
                .unwrap_or_else(|| data_dir.join("config"));
            let cache_dir = xdg_root(&get, "XDG_CACHE_HOME")
                .map(|path| path.join(CLIENT_DIR_NAME))
                .unwrap_or_else(|| home.join("Library").join("Caches").join(CLIENT_DIR_NAME));
            let state_dir = xdg_root(&get, "XDG_STATE_HOME")
                .map(|path| path.join(CLIENT_DIR_NAME))
                .unwrap_or_else(|| data_dir.clone());
            let runtime_dir =
                xdg_root(&get, "XDG_RUNTIME_DIR").map(|path| path.join(CLIENT_DIR_NAME));
            Ok(Self {
                data_dir,
                config_dir,
                cache_dir,
                state_dir,
                runtime_dir,
            })
        }

        #[cfg(windows)]
        {
            let local = nonempty_path(&get, "LOCALAPPDATA")
                .or_else(|| {
                    nonempty_path(&get, "USERPROFILE")
                        .map(|home| home.join("AppData").join("Local"))
                })
                .ok_or(PathError::MissingWindowsLocalAppData)?;
            let roaming = nonempty_path(&get, "APPDATA").unwrap_or_else(|| local.clone());
            Ok(Self {
                data_dir: local.join(CLIENT_DIR_NAME),
                config_dir: roaming.join(CLIENT_DIR_NAME),
                cache_dir: local.join(CLIENT_DIR_NAME).join("cache"),
                state_dir: local.join(CLIENT_DIR_NAME),
                runtime_dir: None,
            })
        }
    }

    /// Replace the data directory (and therefore the database location) while
    /// retaining resolved config/cache/state directories.
    pub fn with_data_dir(mut self, data_dir: impl Into<PathBuf>) -> Self {
        self.data_dir = data_dir.into();
        self
    }

    /// Default local redb database path.
    pub fn database_path(&self) -> PathBuf {
        self.data_dir.join(DATABASE_FILE_NAME)
    }

    /// Persisted authority trust configuration file.
    pub fn authorities_path(&self) -> PathBuf {
        self.config_dir.join(crate::config::AUTHORITIES_FILE)
    }

    /// Create all configured directories with user-private permissions where
    /// supported.
    pub fn ensure_directories(&self) -> Result<(), PathError> {
        ensure_private_dir(&self.data_dir)?;
        ensure_private_dir(&self.config_dir)?;
        ensure_private_dir(&self.cache_dir)?;
        ensure_private_dir(&self.state_dir)?;
        if let Some(runtime_dir) = &self.runtime_dir {
            ensure_private_dir(runtime_dir)?;
        }
        Ok(())
    }
}

fn nonempty_path(get: &impl Fn(&str) -> Option<OsString>, key: &str) -> Option<PathBuf> {
    let value = get(key)?;
    if value.is_empty() {
        return None;
    }
    Some(PathBuf::from(value))
}

fn xdg_root(get: &impl Fn(&str) -> Option<OsString>, key: &str) -> Option<PathBuf> {
    nonempty_path(get, key).filter(|path| path.is_absolute())
}

fn ensure_private_dir(path: &Path) -> Result<(), PathError> {
    if path.exists() {
        if path.is_dir() {
            return Ok(());
        }
        return Err(PathError::NotDirectory(path.to_path_buf()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path).map_err(|error| PathError::Io {
            path: path.to_path_buf(),
            error,
        })
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path).map_err(|error| PathError::Io {
            path: path.to_path_buf(),
            error,
        })
    }
}

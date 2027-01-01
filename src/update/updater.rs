//! Signed release-head poller, mirror fallback, asset staging, and atomic
//! versioned installation/rollback.
//!
//! No `lastupdate` timestamp is consulted anywhere. Only signed release heads
//! verified against the compiled developer identity can advance state, and
//! every selected artifact is verified by size and BLAKE3 before staging.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::api::TOLOO_API_VERSION;
use crate::config::{
    DEFAULT_MIRROR_URLS, DEFAULT_UPSTREAM_URL, MIRROR_URLS_ENV, RELEASE_HEAD_FILE,
    RELEASE_PROOF_FILE, RELEASE_SIGNER, UPSTREAM_URL_ENV,
};
use crate::protocol::PROTOCOL_VERSION;
use crate::transport::TOLOO_TRANSPORT_VERSION;
use crate::update::fetch::{
    DownloadControl, DownloadOutcome, DownloadPhase, DownloadProgress, FetchError, Fetcher,
    is_safe_file_name, resolve_source_url,
};
use crate::update::head::{
    AcceptedRelease, ReleaseHead, UpdateError, VerifiedReleaseHead, encode_hex, verify_asset,
    verify_release_head, verify_transition,
};
use crate::update::version::ReleaseVersion;

/// Default signed-head polling interval (15 minutes).
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 15 * 60 * 1000;
/// Default polling jitter window (plus or minus).
pub const DEFAULT_POLL_JITTER_MS: u64 = 30 * 1000;
/// Default per-request timeout.
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 15_000;
/// Maximum signed release head size.
pub const MAX_RELEASE_HEAD_BYTES: usize = 64 * 1024;
/// Maximum release proof size.
pub const MAX_RELEASE_PROOF_BYTES: usize = 8 * 1024;
/// Maximum release artifact size.
pub const MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
const MAX_STATE_FILE_BYTES: usize = 4 * 1024 * 1024;
const ACCEPTED_STATE_FILE: &str = "accepted-release.json";
const SOURCE_CACHE_FILE: &str = "source-cache.json";
const CURRENT_POINTER_FILE: &str = "current.json";
const PREVIOUS_POINTER_FILE: &str = "previous.json";
const INSTALL_MANIFEST_FILE: &str = "manifest.json";
const INSTALLED_ARTIFACT_FILE: &str = "artifact";

/// Update polling, source, and staging configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateConfig {
    pub upstream_url: String,
    pub mirror_urls: Vec<String>,
    pub state_dir: PathBuf,
    pub install_root: PathBuf,
    pub platform: String,
    pub current_version: ReleaseVersion,
    pub poll_interval_ms: u64,
    pub jitter_ms: u64,
    pub request_timeout_ms: u64,
    /// Ed25519 identity used to verify signed heads (compiled developer by default).
    pub developer_identity: [u8; 32],
    /// Package-managed deployments set this false: heads are still verified
    /// and staged for notification, but in-place replacement is disabled.
    pub self_replace_enabled: bool,
}

impl UpdateConfig {
    /// Construct a configuration with compiled defaults and generous timing.
    pub fn new(
        platform: impl Into<String>,
        state_dir: impl Into<PathBuf>,
        install_root: impl Into<PathBuf>,
        current_version: ReleaseVersion,
    ) -> Self {
        Self {
            upstream_url: DEFAULT_UPSTREAM_URL.to_owned(),
            mirror_urls: DEFAULT_MIRROR_URLS
                .iter()
                .map(|url| (*url).to_owned())
                .collect(),
            state_dir: state_dir.into(),
            install_root: install_root.into(),
            platform: platform.into(),
            current_version,
            poll_interval_ms: DEFAULT_POLL_INTERVAL_MS,
            jitter_ms: DEFAULT_POLL_JITTER_MS,
            request_timeout_ms: DEFAULT_REQUEST_TIMEOUT_MS,
            developer_identity: RELEASE_SIGNER,
            self_replace_enabled: true,
        }
    }
}

/// Resolve upstream URL from explicit environment override or compiled default.
pub fn runtime_upstream_url() -> String {
    env::var(UPSTREAM_URL_ENV)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_UPSTREAM_URL.to_owned())
}

/// Resolve mirror URL list from environment override, then compiled defaults.
pub fn runtime_mirror_urls() -> Vec<String> {
    if let Ok(value) = env::var(MIRROR_URLS_ENV) {
        return value
            .split(',')
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .map(str::to_owned)
            .collect();
    }
    DEFAULT_MIRROR_URLS
        .iter()
        .map(|url| (*url).to_owned())
        .collect()
}

/// Build a config using runtime environment overrides.
pub fn runtime_update_config(
    platform: impl Into<String>,
    state_dir: impl Into<PathBuf>,
    install_root: impl Into<PathBuf>,
    current_version: ReleaseVersion,
) -> UpdateConfig {
    let mut config = UpdateConfig::new(platform, state_dir, install_root, current_version);
    config.upstream_url = runtime_upstream_url();
    config.mirror_urls = runtime_mirror_urls();
    config
}

/// Updater errors.
#[derive(Debug)]
pub enum UpdaterError {
    Fetch(FetchError),
    Release(UpdateError),
    Io(std::io::Error),
    Json(String),
    StateCorrupt(&'static str),
    NoValidSource(String),
    ConflictingHeads,
    AlreadyCurrent { current: String, target: String },
    UnsupportedProtocolVersion { required: u16, actual: u16 },
    UnsupportedTransportVersion { required: u16, actual: u16 },
    UnsupportedApiVersion { required: u16, actual: u16 },
    UnsupportedUpgradePath,
    InvalidAssetName(String),
    AssetVerification(String),
    DownloadPaused { downloaded: u64, total: u64 },
    DownloadCancelled,
    MissingArtifact,
    SelfReplaceDisabled,
    VersionConflict(String),
    NoCurrentInstall,
    NoPreviousInstall,
    MissingInstalledDirectory(String),
}

impl fmt::Display for UpdaterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fetch(error) => write!(f, "update fetch failed: {error}"),
            Self::Release(error) => write!(f, "release verification failed: {error}"),
            Self::Io(error) => write!(f, "updater I/O error: {error}"),
            Self::Json(message) => write!(f, "updater JSON error: {message}"),
            Self::StateCorrupt(reason) => write!(f, "update state is corrupt: {reason}"),
            Self::NoValidSource(_) => {
                f.write_str("no reachable source provided a valid signed head")
            }
            Self::ConflictingHeads => f.write_str("conflicting signed release heads at same epoch"),
            Self::AlreadyCurrent { current, target } => {
                write!(
                    f,
                    "target release {target} is not newer than current {current}"
                )
            }
            Self::UnsupportedProtocolVersion { required, actual } => {
                write!(f, "release requires protocol {required}, running {actual}")
            }
            Self::UnsupportedTransportVersion { required, actual } => {
                write!(f, "release requires transport {required}, running {actual}")
            }
            Self::UnsupportedApiVersion { required, actual } => {
                write!(f, "release requires API {required}, running {actual}")
            }
            Self::UnsupportedUpgradePath => {
                f.write_str("current version is below the release minimum update path")
            }
            Self::InvalidAssetName(name) => write!(f, "invalid release asset name `{name}`"),
            Self::AssetVerification(reason) => write!(f, "asset verification failed: {reason}"),
            Self::DownloadPaused { downloaded, total } => {
                write!(f, "download paused at {downloaded}/{total} bytes")
            }
            Self::DownloadCancelled => f.write_str("download cancelled"),
            Self::MissingArtifact => f.write_str("staged artifact file is missing"),
            Self::SelfReplaceDisabled => {
                f.write_str("self-replacement is disabled for this package-managed installation")
            }
            Self::VersionConflict(name) => {
                write!(
                    f,
                    "version directory already exists with different content: {name}"
                )
            }
            Self::NoCurrentInstall => f.write_str("no installed version pointer exists"),
            Self::NoPreviousInstall => f.write_str("no previous version pointer exists"),
            Self::MissingInstalledDirectory(name) => {
                write!(f, "installed version directory is missing: {name}")
            }
        }
    }
}

impl std::error::Error for UpdaterError {}

impl From<FetchError> for UpdaterError {
    fn from(error: FetchError) -> Self {
        Self::Fetch(error)
    }
}

impl From<UpdateError> for UpdaterError {
    fn from(error: UpdateError) -> Self {
        Self::Release(error)
    }
}

impl From<std::io::Error> for UpdaterError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollOutcome {
    pub changed: bool,
    pub verified: VerifiedReleaseHead,
    pub source: String,
}

/// Verified artifact staged on disk and ready for atomic installation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedUpdate {
    pub epoch: u64,
    pub version: String,
    pub asset_name: String,
    pub size: u64,
    pub blake3: String,
    pub head_hash: [u8; 32],
    pub staged_dir: PathBuf,
    pub artifact_path: PathBuf,
}

/// Manifest persisted inside a versioned install directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledManifest {
    pub format: u16,
    pub epoch: u64,
    pub version: String,
    pub head_hash: String,
    pub asset_name: String,
    pub size: u64,
    pub blake3: String,
}

/// Current/previous install pointer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallPointer {
    epoch: u64,
    version: String,
    dir_name: String,
    head_hash: String,
    asset_name: String,
    size: u64,
    blake3: String,
}

/// Installed version directory descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledUpdate {
    pub epoch: u64,
    pub version: String,
    pub directory: PathBuf,
    pub manifest: InstalledManifest,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct PersistedAccepted {
    epoch: u64,
    head_hash: String,
    version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SourceCacheEntry {
    etag: Option<String>,
    head_hex: String,
    proof_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SourceCacheFile {
    entries: BTreeMap<String, SourceCacheEntry>,
}

/// Signed release head poller with mirror fallback and rollback protection.
pub struct UpdatePoller {
    config: UpdateConfig,
    fetcher: Box<dyn Fetcher>,
    accepted: Option<AcceptedRelease>,
    cache: BTreeMap<String, SourceCacheEntry>,
}

impl UpdatePoller {
    /// Load persisted accepted head/cache state and prepare polling.
    pub fn new(config: UpdateConfig, fetcher: Box<dyn Fetcher>) -> Result<Self, UpdaterError> {
        fs::create_dir_all(&config.state_dir)?;
        let accepted = load_accepted_state(&config.state_dir)?;
        let cache = load_source_cache(&config.state_dir);
        Ok(Self {
            config,
            fetcher,
            accepted,
            cache,
        })
    }

    pub fn config(&self) -> &UpdateConfig {
        &self.config
    }

    pub fn accepted(&self) -> Option<&AcceptedRelease> {
        self.accepted.as_ref()
    }

    /// Sources in deterministic priority order: configured mirrors then upstream.
    pub fn sources(&self) -> Vec<String> {
        let mut sources = Vec::new();
        for mirror in &self.config.mirror_urls {
            if !sources.contains(mirror) {
                sources.push(mirror.clone());
            }
        }
        if !sources.contains(&self.config.upstream_url) {
            sources.push(self.config.upstream_url.clone());
        }
        sources
    }

    /// Poll all configured sources, verify signed heads, reject rollback and
    /// conflicting heads, and persist the accepted epoch/hash chain.
    pub fn poll(&mut self, _now_ms: u64) -> Result<PollOutcome, UpdaterError> {
        let sources = self.sources();
        if sources.is_empty() {
            return Err(UpdaterError::NoValidSource(
                "no sources configured".to_owned(),
            ));
        }
        let mut candidates: Vec<(VerifiedReleaseHead, String)> = Vec::new();
        let mut failures = Vec::new();
        for source in &sources {
            match self.fetch_source_head(source) {
                Ok(verified) => candidates.push((verified, source.clone())),
                Err(error) => failures.push(format!("{source}: {error}")),
            }
        }
        self.save_source_cache();
        if candidates.is_empty() {
            return Err(UpdaterError::NoValidSource(failures.join("; ")));
        }
        let mut by_epoch: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
        for (verified, _) in &candidates {
            if let Some(existing) = by_epoch.get(&verified.head.epoch)
                && *existing != verified.digest
            {
                return Err(UpdaterError::ConflictingHeads);
            }
            by_epoch.insert(verified.head.epoch, verified.digest);
        }
        let (verified, source) = candidates
            .into_iter()
            .max_by_key(|(verified, _)| verified.head.epoch)
            .expect("non-empty candidates");
        let changed = match &self.accepted {
            None => {
                let accepted = verify_transition(None, &verified.head, verified.digest)?;
                self.accepted = Some(accepted);
                true
            }
            Some(accepted) => {
                if verified.head.epoch < accepted.epoch {
                    return Err(UpdaterError::ConflictingHeads);
                }
                if verified.head.epoch == accepted.epoch {
                    if verified.digest != accepted.head_hash {
                        return Err(UpdaterError::ConflictingHeads);
                    }
                    false
                } else {
                    let next = verify_transition(Some(accepted), &verified.head, verified.digest)?;
                    self.accepted = Some(next);
                    true
                }
            }
        };
        if changed {
            save_accepted_state(&self.config.state_dir, self.accepted.as_ref())?;
        }
        Ok(PollOutcome {
            changed,
            verified,
            source,
        })
    }

    /// Download the selected platform artifact from mirrors/upstream, verify
    /// it, and write an atomically staged copy.
    pub fn download_and_stage(
        &self,
        verified: &VerifiedReleaseHead,
    ) -> Result<StagedUpdate, UpdaterError> {
        let control = DownloadControl::new();
        self.download_and_stage_controlled(verified, &control, &mut |_| {})
    }

    /// Download the selected platform artifact with cooperative pause, resume
    /// (HTTP Range from a persistent `.part` file), and cancel support. On
    /// pause the partial file is kept and `DownloadPaused` is returned; call
    /// again after resuming to continue. On cancel the partial file is deleted.
    pub fn download_and_stage_controlled(
        &self,
        verified: &VerifiedReleaseHead,
        control: &DownloadControl,
        on_progress: &mut dyn FnMut(DownloadProgress),
    ) -> Result<StagedUpdate, UpdaterError> {
        let head = &verified.head;
        if head.protocol_version != PROTOCOL_VERSION {
            return Err(UpdaterError::UnsupportedProtocolVersion {
                required: head.protocol_version,
                actual: PROTOCOL_VERSION,
            });
        }
        if head.transport_version != TOLOO_TRANSPORT_VERSION {
            return Err(UpdaterError::UnsupportedTransportVersion {
                required: head.transport_version,
                actual: TOLOO_TRANSPORT_VERSION,
            });
        }
        if head.api_version != TOLOO_API_VERSION {
            return Err(UpdaterError::UnsupportedApiVersion {
                required: head.api_version,
                actual: TOLOO_API_VERSION,
            });
        }
        let target_version =
            ReleaseVersion::parse(&head.version).map_err(|_| UpdateError::InvalidVersion)?;
        if target_version <= self.config.current_version {
            return Err(UpdaterError::AlreadyCurrent {
                current: self.config.current_version.to_string(),
                target: head.version.clone(),
            });
        }
        if let Some(minimum) = &head.minimum_from_version {
            let minimum =
                ReleaseVersion::parse(minimum).map_err(|_| UpdateError::InvalidVersion)?;
            if self.config.current_version < minimum {
                return Err(UpdaterError::UnsupportedUpgradePath);
            }
        }
        if !head.channel.eq_ignore_ascii_case("stable")
            && !head.channel.eq_ignore_ascii_case("beta")
            && !head.channel.eq_ignore_ascii_case("nightly")
        {
            return Err(UpdaterError::InvalidAssetName(head.channel.clone()));
        }
        let asset = head.asset_for_platform(&self.config.platform)?;
        if !is_safe_file_name(&asset.name) {
            return Err(UpdaterError::InvalidAssetName(asset.name.clone()));
        }
        if asset.size == 0 || asset.size > MAX_ARTIFACT_BYTES {
            return Err(UpdaterError::AssetVerification(
                "asset size out of bounds".to_owned(),
            ));
        }
        let downloads_dir = self.config.state_dir.join("downloads");
        fs::create_dir_all(&downloads_dir)?;
        let part_path = downloads_dir.join(format!("{}.part", asset.name));

        if control.is_cancelled() {
            let _ = fs::remove_file(&part_path);
            return Err(UpdaterError::DownloadCancelled);
        }
        let mut offset = fs::metadata(&part_path).map(|meta| meta.len()).unwrap_or(0);
        if offset > asset.size {
            let _ = fs::remove_file(&part_path);
            offset = 0;
        }
        // A previous run may have completed the download before pausing or
        // before the process exited; verify and reuse it without re-fetching.
        if offset == asset.size {
            if let Ok(bytes) = fs::read(&part_path)
                && verify_asset(asset, &bytes).is_ok()
            {
                on_progress(DownloadProgress {
                    downloaded: asset.size,
                    total: Some(asset.size),
                    phase: DownloadPhase::Verifying,
                });
                let staged = self.stage_verified_bytes(verified, asset, &bytes)?;
                let _ = fs::remove_file(&part_path);
                on_progress(DownloadProgress {
                    downloaded: asset.size,
                    total: Some(asset.size),
                    phase: DownloadPhase::Ready,
                });
                return Ok(staged);
            }
            let _ = fs::remove_file(&part_path);
            offset = 0;
        }
        if control.is_paused() {
            on_progress(DownloadProgress {
                downloaded: offset,
                total: Some(asset.size),
                phase: DownloadPhase::Paused,
            });
            return Err(UpdaterError::DownloadPaused {
                downloaded: offset,
                total: asset.size,
            });
        }

        let sources = self.sources();
        let mut failures = Vec::new();
        let mut offset_now = offset;
        for source in &sources {
            if control.is_cancelled() {
                let _ = fs::remove_file(&part_path);
                return Err(UpdaterError::DownloadCancelled);
            }
            if control.is_paused() {
                let downloaded = fs::metadata(&part_path)
                    .map(|meta| meta.len())
                    .unwrap_or(offset_now);
                on_progress(DownloadProgress {
                    downloaded,
                    total: Some(asset.size),
                    phase: DownloadPhase::Paused,
                });
                return Err(UpdaterError::DownloadPaused {
                    downloaded,
                    total: asset.size,
                });
            }
            let url = match resolve_source_url(source, &asset.name) {
                Ok(url) => url,
                Err(error) => {
                    failures.push(format!("{source}: {error}"));
                    continue;
                }
            };
            match self.fetcher.download_to_file(
                &url,
                &part_path,
                offset_now,
                asset.size,
                control,
                on_progress,
            ) {
                Ok(DownloadOutcome::Complete { downloaded, .. }) => {
                    offset_now = downloaded;
                    let bytes = match fs::read(&part_path) {
                        Ok(bytes) => bytes,
                        Err(error) => {
                            failures.push(format!("{url}: {error}"));
                            continue;
                        }
                    };
                    if bytes.len() as u64 != asset.size {
                        failures.push(format!(
                            "{url}: incomplete download ({} of {} bytes)",
                            bytes.len(),
                            asset.size
                        ));
                        offset_now = bytes.len() as u64;
                        continue;
                    }
                    on_progress(DownloadProgress {
                        downloaded: asset.size,
                        total: Some(asset.size),
                        phase: DownloadPhase::Verifying,
                    });
                    match verify_asset(asset, &bytes) {
                        Ok(()) => {
                            let staged = self.stage_verified_bytes(verified, asset, &bytes)?;
                            let _ = fs::remove_file(&part_path);
                            on_progress(DownloadProgress {
                                downloaded: asset.size,
                                total: Some(asset.size),
                                phase: DownloadPhase::Ready,
                            });
                            return Ok(staged);
                        }
                        Err(error) => {
                            let _ = fs::remove_file(&part_path);
                            offset_now = 0;
                            failures.push(format!("{url}: {error}"));
                        }
                    }
                }
                Ok(DownloadOutcome::Paused { downloaded, total }) => {
                    let total = total.unwrap_or(asset.size);
                    on_progress(DownloadProgress {
                        downloaded,
                        total: Some(total),
                        phase: DownloadPhase::Paused,
                    });
                    return Err(UpdaterError::DownloadPaused { downloaded, total });
                }
                Ok(DownloadOutcome::Cancelled { .. }) => {
                    let _ = fs::remove_file(&part_path);
                    return Err(UpdaterError::DownloadCancelled);
                }
                Err(error) => {
                    if control.is_cancelled() {
                        let _ = fs::remove_file(&part_path);
                        return Err(UpdaterError::DownloadCancelled);
                    }
                    let downloaded = fs::metadata(&part_path)
                        .map(|meta| meta.len())
                        .unwrap_or(offset_now);
                    offset_now = downloaded;
                    if control.is_paused() {
                        on_progress(DownloadProgress {
                            downloaded,
                            total: Some(asset.size),
                            phase: DownloadPhase::Paused,
                        });
                        return Err(UpdaterError::DownloadPaused {
                            downloaded,
                            total: asset.size,
                        });
                    }
                    failures.push(format!("{url}: {error}"));
                }
            }
        }
        Err(UpdaterError::AssetVerification(failures.join("; ")))
    }

    fn stage_verified_bytes(
        &self,
        verified: &VerifiedReleaseHead,
        asset: &crate::update::head::ReleaseAsset,
        bytes: &[u8],
    ) -> Result<StagedUpdate, UpdaterError> {
        let head = &verified.head;
        let staging_parent = self.config.state_dir.join("staging");
        fs::create_dir_all(&staging_parent)?;
        let staged_dir = staging_parent.join(format!("{}-epoch{}", head.version, head.epoch));
        if staged_dir.exists() {
            fs::remove_dir_all(&staged_dir)?;
        }
        fs::create_dir_all(&staged_dir)?;
        let artifact_path = staged_dir.join(&asset.name);
        let tmp_path = staged_dir.join(format!(".{}.tmp", asset.name));
        write_file_sync(&tmp_path, bytes)?;
        fs::rename(&tmp_path, &artifact_path)?;
        let on_disk = fs::read(&artifact_path)?;
        verify_asset(asset, &on_disk).map_err(|error| {
            let _ = fs::remove_dir_all(&staged_dir);
            UpdaterError::AssetVerification(error.to_string())
        })?;
        Ok(StagedUpdate {
            epoch: head.epoch,
            version: head.version.clone(),
            asset_name: asset.name.clone(),
            size: asset.size,
            blake3: asset.blake3.clone(),
            head_hash: verified.digest,
            staged_dir,
            artifact_path,
        })
    }

    /// Atomically install a verified staged artifact into a versioned directory
    /// and update current/previous pointers. Package-managed builds return
    /// `SelfReplaceDisabled` without touching install state.
    pub fn install_staged(&self, staged: &StagedUpdate) -> Result<InstalledUpdate, UpdaterError> {
        install_staged_in(
            &self.config.install_root,
            staged,
            self.config.self_replace_enabled,
        )
    }

    /// Return the currently installed pointer, if any.
    pub fn current_install(&self) -> Result<Option<InstalledUpdate>, UpdaterError> {
        load_installed_pointer(&self.config.install_root, CURRENT_POINTER_FILE)
    }

    fn fetch_source_head(&mut self, source: &str) -> Result<VerifiedReleaseHead, UpdaterError> {
        let head_url = resolve_source_url(source, RELEASE_HEAD_FILE)?;
        let proof_url = resolve_source_url(source, RELEASE_PROOF_FILE)?;
        let cached = self.cache.get(source).cloned();
        let mut head_response = self.fetcher.fetch(
            &head_url,
            cached.as_ref().and_then(|entry| entry.etag.as_deref()),
            MAX_RELEASE_HEAD_BYTES,
        )?;
        if head_response.status == 304
            && let Some(entry) = &cached
        {
            let head_bytes = decode_hex_bytes(&entry.head_hex)?;
            let proof_bytes = decode_hex_bytes(&entry.proof_hex)?;
            if let Ok(verified) =
                verify_release_head(&head_bytes, &proof_bytes, &self.config.developer_identity)
            {
                return Ok(verified);
            }
            // Corrupt local cache: retry unconditionally below.
            head_response = self
                .fetcher
                .fetch(&head_url, None, MAX_RELEASE_HEAD_BYTES)?;
        }
        if !(200..=299).contains(&head_response.status) {
            return Err(FetchError::Status(head_response.status).into());
        }
        let proof_response = self
            .fetcher
            .fetch(&proof_url, None, MAX_RELEASE_PROOF_BYTES)?;
        let proof_bytes = if proof_response.status == 304 {
            let Some(entry) = &cached else {
                return Err(FetchError::Status(304).into());
            };
            decode_hex_bytes(&entry.proof_hex)?
        } else if (200..=299).contains(&proof_response.status) {
            proof_response.body
        } else {
            return Err(FetchError::Status(proof_response.status).into());
        };
        let verified = verify_release_head(
            &head_response.body,
            &proof_bytes,
            &self.config.developer_identity,
        )?;
        self.cache.insert(
            source.to_owned(),
            SourceCacheEntry {
                etag: head_response.etag,
                head_hex: encode_hex(&head_response.body),
                proof_hex: encode_hex(&proof_bytes),
            },
        );
        Ok(verified)
    }

    fn save_source_cache(&self) {
        let file = SourceCacheFile {
            entries: self.cache.clone(),
        };
        if let Ok(bytes) = serde_json::to_vec(&file) {
            let _ = atomic_write(&self.config.state_dir.join(SOURCE_CACHE_FILE), &bytes);
        }
    }
}

/// Compute a jittered poll delay in `[interval - jitter, interval + jitter]`.
pub fn jittered_poll_delay(interval_ms: u64, jitter_ms: u64) -> u64 {
    if jitter_ms == 0 {
        return interval_ms.max(1);
    }
    let mut random = [0u8; 8];
    if getrandom::getrandom(&mut random).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        random = nanos.to_le_bytes();
    }
    let span = jitter_ms.saturating_mul(2).saturating_add(1);
    let offset = u64::from_le_bytes(random) % span;
    interval_ms
        .saturating_sub(jitter_ms)
        .saturating_add(offset)
        .max(1)
}

/// Atomically install a staged update without a running supervisor (library
/// and client helper path).
pub fn install_staged_standalone(
    install_root: impl AsRef<Path>,
    staged: &StagedUpdate,
    self_replace_enabled: bool,
) -> Result<InstalledUpdate, UpdaterError> {
    install_staged_in(install_root.as_ref(), staged, self_replace_enabled)
}

fn install_staged_in(
    install_root: &Path,
    staged: &StagedUpdate,
    self_replace_enabled: bool,
) -> Result<InstalledUpdate, UpdaterError> {
    if !self_replace_enabled {
        return Err(UpdaterError::SelfReplaceDisabled);
    }
    fs::create_dir_all(install_root)?;
    let dir_name = format!("v{}-epoch{}", staged.version, staged.epoch);
    let final_dir = install_root.join(&dir_name);
    let manifest = InstalledManifest {
        format: 1,
        epoch: staged.epoch,
        version: staged.version.clone(),
        head_hash: encode_hex(&staged.head_hash),
        asset_name: staged.asset_name.clone(),
        size: staged.size,
        blake3: staged.blake3.clone(),
    };
    if final_dir.exists() {
        let existing: InstalledManifest = read_json_bounded(&final_dir.join(INSTALL_MANIFEST_FILE))
            .map_err(|_| UpdaterError::VersionConflict(dir_name.clone()))?;
        if existing != manifest {
            return Err(UpdaterError::VersionConflict(dir_name));
        }
        update_install_pointers(install_root, &dir_name, &manifest)?;
        return Ok(InstalledUpdate {
            epoch: manifest.epoch,
            version: manifest.version.clone(),
            directory: final_dir,
            manifest,
        });
    }
    if !staged.artifact_path.is_file() {
        return Err(UpdaterError::MissingArtifact);
    }
    let bytes = fs::read(&staged.artifact_path)?;
    if bytes.len() as u64 != staged.size
        || encode_hex(blake3::hash(&bytes).as_bytes()) != staged.blake3
    {
        return Err(UpdaterError::AssetVerification(
            "staged artifact changed after verification".to_owned(),
        ));
    }
    let temp_dir = install_root.join(format!(".tmp-{dir_name}-{}", unique_suffix()));
    if temp_dir.exists() {
        fs::remove_dir_all(&temp_dir)?;
    }
    fs::create_dir_all(&temp_dir)?;
    if let Err(error) = write_staged_install(&temp_dir, &final_dir, &bytes, &manifest) {
        let _ = fs::remove_dir_all(&temp_dir);
        return Err(error);
    }
    update_install_pointers(install_root, &dir_name, &manifest)?;
    Ok(InstalledUpdate {
        epoch: manifest.epoch,
        version: manifest.version.clone(),
        directory: final_dir,
        manifest,
    })
}

fn write_staged_install(
    temp_dir: &Path,
    final_dir: &Path,
    bytes: &[u8],
    manifest: &InstalledManifest,
) -> Result<(), UpdaterError> {
    write_file_sync(&temp_dir.join(INSTALLED_ARTIFACT_FILE), bytes)?;
    let manifest_bytes =
        serde_json::to_vec(manifest).map_err(|error| UpdaterError::Json(error.to_string()))?;
    write_file_sync(&temp_dir.join(INSTALL_MANIFEST_FILE), &manifest_bytes)?;
    fs::rename(temp_dir, final_dir)?;
    Ok(())
}

fn update_install_pointers(
    install_root: &Path,
    dir_name: &str,
    manifest: &InstalledManifest,
) -> Result<(), UpdaterError> {
    let pointer = InstallPointer {
        epoch: manifest.epoch,
        version: manifest.version.clone(),
        dir_name: dir_name.to_owned(),
        head_hash: manifest.head_hash.clone(),
        asset_name: manifest.asset_name.clone(),
        size: manifest.size,
        blake3: manifest.blake3.clone(),
    };
    let current_path = install_root.join(CURRENT_POINTER_FILE);
    let previous_path = install_root.join(PREVIOUS_POINTER_FILE);
    if let Some(old) = read_pointer_file(&current_path)?
        && old.dir_name != pointer.dir_name
    {
        let bytes =
            serde_json::to_vec(&old).map_err(|error| UpdaterError::Json(error.to_string()))?;
        atomic_write(&previous_path, &bytes)?;
    }
    let bytes =
        serde_json::to_vec(&pointer).map_err(|error| UpdaterError::Json(error.to_string()))?;
    atomic_write(&current_path, &bytes)
}

/// Roll back current pointer to the previous installed version.
pub fn rollback_pointer(install_root: impl AsRef<Path>) -> Result<InstalledUpdate, UpdaterError> {
    let install_root = install_root.as_ref();
    let current_path = install_root.join(CURRENT_POINTER_FILE);
    let previous_path = install_root.join(PREVIOUS_POINTER_FILE);
    let current = read_pointer_file(&current_path)?.ok_or(UpdaterError::NoCurrentInstall)?;
    let previous = read_pointer_file(&previous_path)?.ok_or(UpdaterError::NoPreviousInstall)?;
    let installed = installed_from_pointer(install_root, &previous)?;
    let current_bytes =
        serde_json::to_vec(&current).map_err(|error| UpdaterError::Json(error.to_string()))?;
    let previous_bytes =
        serde_json::to_vec(&previous).map_err(|error| UpdaterError::Json(error.to_string()))?;
    atomic_write(&previous_path, &current_bytes)?;
    atomic_write(&current_path, &previous_bytes)?;
    Ok(installed)
}

/// Remove old version directories past the retention window while always
/// keeping current and previous installed versions.
pub fn prune_installed(
    install_root: impl AsRef<Path>,
    now_ms: u64,
    retention_ms: u64,
) -> Result<Vec<String>, UpdaterError> {
    let install_root = install_root.as_ref();
    let mut keep = BTreeSet::new();
    if let Some(pointer) = read_pointer_file(&install_root.join(CURRENT_POINTER_FILE))? {
        keep.insert(pointer.dir_name);
    }
    if let Some(pointer) = read_pointer_file(&install_root.join(PREVIOUS_POINTER_FILE))? {
        keep.insert(pointer.dir_name);
    }
    let mut removed = Vec::new();
    let entries = match fs::read_dir(install_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(removed),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if keep.contains(&name) {
            continue;
        }
        if !(name.starts_with('v') || name.starts_with(".tmp-")) {
            continue;
        }
        let modified_ms = entry
            .metadata()?
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0);
        if modified_ms.saturating_add(retention_ms) <= now_ms {
            fs::remove_dir_all(entry.path())?;
            removed.push(name);
        }
    }
    Ok(removed)
}

fn load_installed_pointer(
    install_root: &Path,
    file_name: &str,
) -> Result<Option<InstalledUpdate>, UpdaterError> {
    let Some(pointer) = read_pointer_file(&install_root.join(file_name))? else {
        return Ok(None);
    };
    installed_from_pointer(install_root, &pointer).map(Some)
}

fn installed_from_pointer(
    install_root: &Path,
    pointer: &InstallPointer,
) -> Result<InstalledUpdate, UpdaterError> {
    let directory = install_root.join(&pointer.dir_name);
    if !directory.is_dir() {
        return Err(UpdaterError::MissingInstalledDirectory(
            pointer.dir_name.clone(),
        ));
    }
    let manifest: InstalledManifest = read_json_bounded(&directory.join(INSTALL_MANIFEST_FILE))
        .map_err(|_| UpdaterError::MissingInstalledDirectory(pointer.dir_name.clone()))?;
    if manifest.epoch != pointer.epoch
        || manifest.version != pointer.version
        || manifest.head_hash != pointer.head_hash
        || manifest.asset_name != pointer.asset_name
        || manifest.size != pointer.size
        || manifest.blake3 != pointer.blake3
    {
        return Err(UpdaterError::StateCorrupt(
            "install manifest does not match pointer",
        ));
    }
    Ok(InstalledUpdate {
        epoch: manifest.epoch,
        version: manifest.version.clone(),
        directory,
        manifest,
    })
}

fn read_pointer_file(path: &Path) -> Result<Option<InstallPointer>, UpdaterError> {
    if !path.exists() {
        return Ok(None);
    }
    let pointer: InstallPointer = read_json_bounded(path)?;
    if pointer.epoch == 0
        || !is_safe_file_name(&pointer.dir_name)
        || !is_safe_file_name(&pointer.asset_name)
        || decode_hex_bytes(&pointer.head_hash)?.len() != 32
        || decode_hex_bytes(&pointer.blake3)?.len() != 32
    {
        return Err(UpdaterError::StateCorrupt("invalid install pointer"));
    }
    Ok(Some(pointer))
}

fn load_accepted_state(state_dir: &Path) -> Result<Option<AcceptedRelease>, UpdaterError> {
    let path = state_dir.join(ACCEPTED_STATE_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let persisted: PersistedAccepted = read_json_bounded(&path)?;
    if persisted.epoch == 0 {
        return Err(UpdaterError::StateCorrupt("accepted epoch is zero"));
    }
    let hash = decode_hex_bytes(&persisted.head_hash)?;
    let head_hash: [u8; 32] = hash
        .try_into()
        .map_err(|_| UpdaterError::StateCorrupt("accepted head hash length"))?;
    let version = ReleaseVersion::parse(&persisted.version)
        .map_err(|_| UpdaterError::StateCorrupt("accepted version"))?;
    Ok(Some(AcceptedRelease {
        epoch: persisted.epoch,
        head_hash,
        version,
    }))
}

fn save_accepted_state(
    state_dir: &Path,
    accepted: Option<&AcceptedRelease>,
) -> Result<(), UpdaterError> {
    let Some(accepted) = accepted else {
        return Ok(());
    };
    let persisted = PersistedAccepted {
        epoch: accepted.epoch,
        head_hash: encode_hex(&accepted.head_hash),
        version: accepted.version.to_string(),
    };
    let bytes =
        serde_json::to_vec(&persisted).map_err(|error| UpdaterError::Json(error.to_string()))?;
    atomic_write(&state_dir.join(ACCEPTED_STATE_FILE), &bytes)
}

fn load_source_cache(state_dir: &Path) -> BTreeMap<String, SourceCacheEntry> {
    let path = state_dir.join(SOURCE_CACHE_FILE);
    let Ok(bytes) = fs::read(&path) else {
        return BTreeMap::new();
    };
    if bytes.len() > MAX_STATE_FILE_BYTES {
        return BTreeMap::new();
    }
    let Ok(file) = serde_json::from_slice::<SourceCacheFile>(&bytes) else {
        return BTreeMap::new();
    };
    let mut entries = BTreeMap::new();
    for (source, entry) in file.entries {
        if entry.head_hex.len() > MAX_RELEASE_HEAD_BYTES * 2
            || entry.proof_hex.len() > MAX_RELEASE_PROOF_BYTES * 2
        {
            continue;
        }
        entries.insert(source, entry);
    }
    entries
}

fn read_json_bounded<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, UpdaterError> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_STATE_FILE_BYTES as u64 {
        return Err(UpdaterError::StateCorrupt("state file exceeds size bound"));
    }
    let bytes = fs::read(path)?;
    serde_json::from_slice(&bytes).map_err(|error| UpdaterError::Json(error.to_string()))
}

fn decode_hex_bytes(value: &str) -> Result<Vec<u8>, UpdaterError> {
    if value.len() % 2 != 0 {
        return Err(UpdaterError::StateCorrupt("odd hex length"));
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().chunks_exact(2) {
        let high = decode_nibble(pair[0]).ok_or(UpdaterError::StateCorrupt("invalid hex"))?;
        let low = decode_nibble(pair[1]).ok_or(UpdaterError::StateCorrupt("invalid hex"))?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

fn decode_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), UpdaterError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("state");
    let temp_path = path.with_file_name(format!(".{file_name}.{}.tmp", unique_suffix()));
    write_file_sync(&temp_path, bytes)?;
    if let Err(error) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(error.into());
    }
    Ok(())
}

fn write_file_sync(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let mut file = fs::File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn unique_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{}-{nanos}", std::process::id())
}

/// Convenience helper validating `head` asset URL metadata stays inside the
/// configured source model (fetches always use base URL + asset name).
pub fn validate_head_for_update(head: &ReleaseHead) -> Result<(), UpdaterError> {
    if head.protocol_version != PROTOCOL_VERSION
        || head.transport_version != TOLOO_TRANSPORT_VERSION
        || head.api_version != TOLOO_API_VERSION
    {
        return Err(UpdaterError::UnsupportedUpgradePath);
    }
    for asset in &head.assets {
        if !is_safe_file_name(&asset.name) {
            return Err(UpdaterError::InvalidAssetName(asset.name.clone()));
        }
    }
    Ok(())
}

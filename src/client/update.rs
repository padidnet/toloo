//! Client-side self-update controller with signed-head verification,
//! resumable pause/resume/cancel downloads, and platform install handoff.

use std::fs;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::fs::File;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::update::fetch::{DownloadControl, DownloadPhase, DownloadProgress};
use crate::update::{
    HttpFetcher, ReleaseVersion, StagedUpdate, UpdatePoller, UpdaterError, VerifiedReleaseHead,
    runtime_update_config,
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
const LINUX_APPLY: &str = include_str!("update_apply/linux-apply.sh");
#[cfg(target_os = "windows")]
const WINDOWS_APPLY: &str = include_str!("update_apply/windows-apply.ps1");

/// Platform identifier used inside signed release heads.
pub fn current_platform() -> Option<&'static str> {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some("linux-x86_64")
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Some("macos-x86_64")
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Some("windows-x86_64")
    } else if cfg!(all(target_os = "android", target_arch = "aarch64")) {
        Some("android-arm64")
    } else if cfg!(all(target_os = "ios", target_arch = "aarch64")) {
        Some("ios-arm64-unsigned")
    } else {
        None
    }
}

/// Snapshot of the update UI state. Fully reactive via [`UpdateEvent`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateStatus {
    Idle,
    Checking,
    Available {
        version: String,
        size: u64,
        blake3: String,
        url: String,
        manual: bool,
    },
    Downloading {
        version: String,
        downloaded: u64,
        total: u64,
    },
    Paused {
        version: String,
        downloaded: u64,
        total: u64,
    },
    Verifying {
        version: String,
    },
    Ready {
        version: String,
        asset_path: PathBuf,
    },
    Installed {
        version: String,
        message: String,
    },
    UpToDate,
    Failed {
        message: String,
    },
}

impl UpdateStatus {
    pub fn is_visible(&self) -> bool {
        !matches!(self, Self::Idle | Self::Checking | Self::UpToDate)
    }

    pub fn percent(&self) -> u8 {
        match self {
            Self::Downloading {
                downloaded, total, ..
            }
            | Self::Paused {
                downloaded, total, ..
            } => (*downloaded)
                .min(*total)
                .saturating_mul(100)
                .checked_div(*total)
                .unwrap_or(0)
                .min(100) as u8,
            Self::Verifying { .. } => 100,
            _ => 0,
        }
    }

    /// Compact badge label (header / sidebar).
    pub fn pill_label(&self) -> Option<String> {
        match self {
            Self::Available {
                version, manual, ..
            } => Some(if *manual {
                format!("Get v{version}")
            } else {
                format!("Update v{version}")
            }),
            Self::Downloading { .. } => Some(format!("Updating {}%", self.percent())),
            Self::Paused { .. } => Some(format!("Paused {}%", self.percent())),
            Self::Verifying { .. } => Some("Verifying…".to_owned()),
            Self::Ready { version, .. } => Some(format!("Install v{version}")),
            Self::Installed { .. } => Some("Restart to update".to_owned()),
            Self::Failed { .. } => Some("Retry update".to_owned()),
            Self::Checking => Some("Checking…".to_owned()),
            Self::Idle | Self::UpToDate => None,
        }
    }

    /// Detailed status for the Settings / Updates panel.
    pub fn detail(&self) -> String {
        match self {
            Self::Idle => {
                "Updates are checked against the developer-signed release head.".to_owned()
            }
            Self::Checking => "Checking signed release head…".to_owned(),
            Self::Available {
                version,
                size,
                blake3,
                ..
            } => format!(
                "Toloo {version} is available · {} · BLAKE3 {}",
                format_bytes(*size),
                short_hash(blake3)
            ),
            Self::Downloading {
                version,
                downloaded,
                total,
            } => format!(
                "Downloading Toloo {version} · {} / {}",
                format_bytes(*downloaded),
                format_bytes(*total)
            ),
            Self::Paused {
                version,
                downloaded,
                total,
            } => format!(
                "Paused Toloo {version} at {}% · {} / {}",
                self.percent(),
                format_bytes(*downloaded),
                format_bytes(*total)
            ),
            Self::Verifying { version } => {
                format!("Verifying Toloo {version} size and BLAKE3 checksum…")
            }
            Self::Ready { version, .. } => {
                format!("Toloo {version} is verified and ready to install.")
            }
            Self::Installed { version, message } => {
                format!("Toloo {version}: {message}")
            }
            Self::UpToDate => "Toloo is up to date.".to_owned(),
            Self::Failed { message } => format!("Update failed: {message}"),
        }
    }
}

/// Commands accepted by the update worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateCommand {
    Check { announce: bool },
    Download,
    Pause,
    Resume,
    Cancel,
    Install,
    Dismiss,
}

/// Events emitted by the update worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateEvent {
    Status(UpdateStatus),
    Log(String),
}

/// Handle owned by the UI; `control` allows immediate pause/cancel while a
/// blocking download call is in flight in the worker thread.
pub struct UpdateHandle {
    pub commands: Sender<UpdateCommand>,
    pub events: Receiver<UpdateEvent>,
    pub control: Arc<DownloadControl>,
}

impl UpdateHandle {
    pub fn check(&self, announce: bool) {
        let _ = self.commands.send(UpdateCommand::Check { announce });
    }

    pub fn download(&self) {
        self.control.reset();
        let _ = self.commands.send(UpdateCommand::Download);
    }

    pub fn pause(&self) {
        self.control.pause();
        let _ = self.commands.send(UpdateCommand::Pause);
    }

    pub fn resume(&self) {
        self.control.resume();
        let _ = self.commands.send(UpdateCommand::Resume);
    }

    pub fn cancel(&self) {
        self.control.cancel();
        let _ = self.commands.send(UpdateCommand::Cancel);
    }

    pub fn install(&self) {
        let _ = self.commands.send(UpdateCommand::Install);
    }

    pub fn dismiss(&self) {
        let _ = self.commands.send(UpdateCommand::Dismiss);
    }
}

/// Spawn the self-update worker thread.
pub fn spawn_update_worker(automatic_check: bool) -> UpdateHandle {
    let (command_tx, command_rx) = mpsc::channel();
    let (event_tx, event_rx) = mpsc::channel();
    let control = Arc::new(DownloadControl::new());
    let worker_control = control.clone();
    let _ = thread::Builder::new()
        .name("toloo-update".to_owned())
        .stack_size(512 * 1024)
        .spawn(move || {
            let platform = match current_platform() {
                Some(platform) => platform.to_owned(),
                None => {
                    let _ = event_tx.send(UpdateEvent::Status(UpdateStatus::Failed {
                        message: "no self-update asset is published for this platform".to_owned(),
                    }));
                    return;
                }
            };
            let current_version =
                ReleaseVersion::parse(env!("CARGO_PKG_VERSION")).unwrap_or(ReleaseVersion {
                    major: 0,
                    minor: 0,
                    patch: 0,
                });
            let root = match update_root() {
                Ok(root) => root,
                Err(error) => {
                    let _ =
                        event_tx.send(UpdateEvent::Status(UpdateStatus::Failed { message: error }));
                    return;
                }
            };
            let config = runtime_update_config(
                platform.clone(),
                root.join("state"),
                root.join("versions"),
                current_version,
            );
            let fetcher = match HttpFetcher::new_download() {
                Ok(fetcher) => fetcher,
                Err(error) => {
                    let _ = event_tx.send(UpdateEvent::Status(UpdateStatus::Failed {
                        message: error.to_string(),
                    }));
                    return;
                }
            };
            let poller = match UpdatePoller::new(config, Box::new(fetcher)) {
                Ok(poller) => poller,
                Err(error) => {
                    let _ = event_tx.send(UpdateEvent::Status(UpdateStatus::Failed {
                        message: error.to_string(),
                    }));
                    return;
                }
            };
            let mut worker = Worker {
                events: event_tx,
                commands: command_rx,
                control: worker_control,
                poller,
                root,
                platform,
                current_version,
                verified: None,
                staged: None,
                status: UpdateStatus::Idle,
            };
            if automatic_check {
                thread::sleep(Duration::from_millis(1500));
                worker.check(false);
            }
            worker.run();
        });
    UpdateHandle {
        commands: command_tx,
        events: event_rx,
        control,
    }
}

struct Worker {
    events: Sender<UpdateEvent>,
    commands: Receiver<UpdateCommand>,
    control: Arc<DownloadControl>,
    poller: UpdatePoller,
    root: PathBuf,
    platform: String,
    current_version: ReleaseVersion,
    verified: Option<VerifiedReleaseHead>,
    staged: Option<StagedUpdate>,
    status: UpdateStatus,
}

impl Worker {
    fn emit(&mut self, status: UpdateStatus) {
        self.status = status.clone();
        let _ = self.events.send(UpdateEvent::Status(status));
    }

    fn log(&self, message: impl Into<String>) {
        let _ = self.events.send(UpdateEvent::Log(message.into()));
    }

    fn run(&mut self) {
        loop {
            match self.commands.recv_timeout(Duration::from_millis(100)) {
                Ok(command) => self.handle_command(command),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
    }

    fn is_busy(&self) -> bool {
        matches!(
            self.status,
            UpdateStatus::Downloading { .. }
                | UpdateStatus::Verifying { .. }
                | UpdateStatus::Installed { .. }
        )
    }

    fn handle_command(&mut self, command: UpdateCommand) {
        match command {
            UpdateCommand::Check { announce } => {
                if !self.is_busy() {
                    self.check(announce);
                }
            }
            UpdateCommand::Download | UpdateCommand::Resume => {
                if self.is_busy() {
                    return;
                }
                if matches!(self.status, UpdateStatus::Paused { .. }) {
                    self.control.resume();
                    if let Some(verified) = self.verified.clone() {
                        self.run_download(verified);
                    }
                    return;
                }
                if self.verified.is_none() {
                    self.check(false);
                }
                if let Some(verified) = self.verified.clone() {
                    let manual =
                        matches!(self.status, UpdateStatus::Available { manual: true, .. });
                    if manual {
                        let url = match &self.status {
                            UpdateStatus::Available { url, .. } => url.clone(),
                            _ => String::new(),
                        };
                        match open_release_url(&url) {
                            Ok(()) => self.log("Opened the release page in your browser."),
                            Err(error) => self.emit(UpdateStatus::Failed { message: error }),
                        }
                        return;
                    }
                    if self.staged.is_none() {
                        self.control.reset();
                        self.run_download(verified);
                    }
                }
            }
            UpdateCommand::Pause => {
                if matches!(
                    self.status,
                    UpdateStatus::Downloading { .. } | UpdateStatus::Verifying { .. }
                ) {
                    self.control.pause();
                }
            }
            UpdateCommand::Cancel => self.cancel_download(),
            UpdateCommand::Install => self.install(),
            UpdateCommand::Dismiss => {
                if !self.is_busy() {
                    self.emit(UpdateStatus::Idle);
                }
            }
        }
    }

    fn check(&mut self, announce: bool) {
        if announce {
            self.emit(UpdateStatus::Checking);
        }
        let outcome = match self.poller.poll(now_ms()) {
            Ok(outcome) => outcome,
            Err(error) => {
                if announce {
                    self.emit(UpdateStatus::Failed {
                        message: error.to_string(),
                    });
                } else {
                    self.emit(UpdateStatus::Idle);
                }
                return;
            }
        };
        let target_version = match ReleaseVersion::parse(&outcome.verified.head.version) {
            Ok(version) => version,
            Err(error) => {
                self.emit(UpdateStatus::Failed {
                    message: error.to_string(),
                });
                return;
            }
        };
        if target_version <= self.current_version {
            self.verified = None;
            self.emit(UpdateStatus::UpToDate);
            return;
        }
        let version = outcome.verified.head.version.clone();
        let manual = cfg!(target_os = "ios");
        let (size, blake3) = if manual {
            (0, String::new())
        } else {
            match outcome.verified.head.asset_for_platform(&self.platform) {
                Ok(asset) => (asset.size, asset.blake3.clone()),
                Err(error) => {
                    if announce {
                        self.emit(UpdateStatus::Failed {
                            message: error.to_string(),
                        });
                    } else {
                        self.emit(UpdateStatus::Idle);
                    }
                    return;
                }
            }
        };
        let url = format!("https://github.com/padidnet/toloo/releases/tag/v{version}");
        self.verified = Some(outcome.verified);
        self.staged = None;
        self.emit(UpdateStatus::Available {
            version,
            size,
            blake3,
            url,
            manual,
        });
    }

    fn run_download(&mut self, verified: VerifiedReleaseHead) {
        let version = verified.head.version.clone();
        self.control.reset();
        let control = self.control.clone();
        loop {
            if control.is_cancelled() {
                self.cancel_download();
                return;
            }
            let events = self.events.clone();
            let progress_version = version.clone();
            let mut last_emit = Instant::now()
                .checked_sub(Duration::from_secs(1))
                .unwrap_or_else(Instant::now);
            let mut last_phase = None;
            let mut on_progress = |progress: DownloadProgress| {
                let now = Instant::now();
                let phase_changed = last_phase != Some(progress.phase);
                if phase_changed
                    || progress.phase != DownloadPhase::Downloading
                    || now.duration_since(last_emit) >= Duration::from_millis(120)
                {
                    last_emit = now;
                    last_phase = Some(progress.phase);
                    let total = progress.total.unwrap_or(0);
                    let status = match progress.phase {
                        DownloadPhase::Downloading => UpdateStatus::Downloading {
                            version: progress_version.clone(),
                            downloaded: progress.downloaded,
                            total,
                        },
                        DownloadPhase::Paused => UpdateStatus::Paused {
                            version: progress_version.clone(),
                            downloaded: progress.downloaded,
                            total,
                        },
                        DownloadPhase::Verifying => UpdateStatus::Verifying {
                            version: progress_version.clone(),
                        },
                        DownloadPhase::Ready => UpdateStatus::Verifying {
                            version: progress_version.clone(),
                        },
                    };
                    let _ = events.send(UpdateEvent::Status(status));
                }
            };
            let result =
                self.poller
                    .download_and_stage_controlled(&verified, &control, &mut on_progress);
            drop(on_progress);
            match result {
                Ok(staged) => {
                    let version = staged.version.clone();
                    let asset_path = staged.artifact_path.clone();
                    self.staged = Some(staged);
                    self.emit(UpdateStatus::Ready {
                        version,
                        asset_path,
                    });
                    return;
                }
                Err(UpdaterError::DownloadPaused { downloaded, total }) => {
                    self.emit(UpdateStatus::Paused {
                        version: version.clone(),
                        downloaded,
                        total,
                    });
                    self.control.pause();
                    let mut cancelled = false;
                    loop {
                        if self.control.is_cancelled() {
                            cancelled = true;
                            break;
                        }
                        if !self.control.is_paused() {
                            break;
                        }
                        match self.commands.recv_timeout(Duration::from_millis(100)) {
                            Ok(UpdateCommand::Resume) | Ok(UpdateCommand::Download) => {
                                self.control.resume();
                                break;
                            }
                            Ok(UpdateCommand::Cancel) => {
                                self.control.cancel();
                                cancelled = true;
                                break;
                            }
                            Ok(_) => {}
                            Err(RecvTimeoutError::Timeout) => {}
                            Err(RecvTimeoutError::Disconnected) => {
                                cancelled = true;
                                break;
                            }
                        }
                    }
                    if cancelled {
                        self.cancel_download();
                        return;
                    }
                }
                Err(UpdaterError::DownloadCancelled) => {
                    self.cancel_download();
                    return;
                }
                Err(error) => {
                    if self.control.is_cancelled() {
                        self.cancel_download();
                        return;
                    }
                    self.control.reset();
                    self.emit(UpdateStatus::Failed {
                        message: error.to_string(),
                    });
                    return;
                }
            }
        }
    }

    fn cancel_download(&mut self) {
        self.control.cancel();
        self.control.reset();
        let downloads = self.root.join("state").join("downloads");
        let staging = self.root.join("state").join("staging");
        let _ = fs::remove_dir_all(downloads);
        let _ = fs::remove_dir_all(staging);
        self.staged = None;
        self.verified = None;
        self.emit(UpdateStatus::Idle);
    }

    fn install(&mut self) {
        let Some(staged) = self.staged.clone() else {
            self.emit(UpdateStatus::Failed {
                message: "there is no verified update ready to install".to_owned(),
            });
            return;
        };
        if !staged.artifact_path.is_file() {
            self.emit(UpdateStatus::Failed {
                message: "the downloaded update file is missing".to_owned(),
            });
            return;
        }
        match apply_platform(&staged.artifact_path, &staged.version, &self.root) {
            Ok(message) => self.emit(UpdateStatus::Installed {
                version: staged.version,
                message,
            }),
            Err(error) => self.emit(UpdateStatus::Failed { message: error }),
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn update_root() -> Result<PathBuf, String> {
    let dir = crate::client::bootstrap_state::state_dir()?;
    Ok(dir.join("updates"))
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn short_hash(hash: &str) -> String {
    if hash.len() > 16 {
        format!("{}…", &hash[..16])
    } else {
        hash.to_owned()
    }
}

fn open_release_url(url: &str) -> Result<(), String> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let opened = gpui_mobile::packages::url_launcher::launch_url(url)?;
        if opened {
            Ok(())
        } else {
            Err("no browser available to open the release page".to_owned())
        }
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let _ = url;
        Err("manual update links are only used on mobile".to_owned())
    }
}

fn apply_platform(artifact: &Path, version: &str, root: &Path) -> Result<String, String> {
    fs::create_dir_all(root).map_err(|error| error.to_string())?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        apply_unix(artifact, version, root)
    }
    #[cfg(target_os = "windows")]
    {
        apply_windows(artifact, version, root)
    }
    #[cfg(target_os = "android")]
    {
        let _ = version;
        open_android_installer(artifact)?;
        Ok("Confirm installation in the Android package installer.".to_owned())
    }
    #[cfg(target_os = "ios")]
    {
        let _ = (artifact, version);
        Err("iOS updates are installed through the app distribution channel".to_owned())
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows",
        target_os = "android",
        target_os = "ios"
    )))]
    {
        let _ = (artifact, version);
        Err("self-update installation is not supported on this platform".to_owned())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn apply_unix(artifact: &Path, version: &str, root: &Path) -> Result<String, String> {
    use std::os::unix::fs::PermissionsExt;

    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let target = exe
        .parent()
        .ok_or_else(|| "could not locate the installation directory".to_owned())?;
    let stage = root.join(format!("extract-{version}"));
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage).map_err(|error| error.to_string())?;
    let status = Command::new("tar")
        .arg("-xzf")
        .arg(artifact)
        .arg("-C")
        .arg(&stage)
        .status()
        .map_err(|error| format!("could not extract update: {error}"))?;
    if !status.success() {
        let _ = fs::remove_dir_all(&stage);
        return Err("could not extract the update archive".to_owned());
    }
    let launched = stage.join("toloo");
    if let Err(error) = verify_staged(&launched, version) {
        let _ = fs::remove_dir_all(&stage);
        return Err(error);
    }
    let script = root.join("apply-update.sh");
    fs::write(&script, LINUX_APPLY).map_err(|error| error.to_string())?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))
        .map_err(|error| error.to_string())?;
    let result_file = root.join("last-result");
    let _ = fs::write(&result_file, b"");
    let log_path = root.join("update-apply.log");
    let out = File::create(&log_path).map_err(|error| error.to_string())?;
    let err = out.try_clone().map_err(|error| error.to_string())?;
    Command::new("/bin/sh")
        .arg(&script)
        .arg(target)
        .arg(&stage)
        .arg("toloo")
        .arg(version)
        .arg(&result_file)
        .arg(std::process::id().to_string())
        .arg(&stage)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .map_err(|error| format!("could not start the updater: {error}"))?;
    Ok(format!(
        "Toloo {version} verified; restart to finish the update."
    ))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn verify_staged(binary: &Path, version: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(metadata) = fs::metadata(binary) {
        let mut permissions = metadata.permissions();
        permissions.set_mode(0o755);
        let _ = fs::set_permissions(binary, permissions);
    }
    let output = Command::new(binary)
        .arg("--version")
        .output()
        .map_err(|error| format!("could not run the staged update: {error}"))?;
    if !output.status.success() {
        return Err("the staged update could not report its version".to_owned());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    if !text.contains(version) {
        return Err(format!(
            "the staged update reported '{}' instead of {version}",
            text.trim()
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn apply_windows(artifact: &Path, version: &str, root: &Path) -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let target = exe
        .parent()
        .ok_or_else(|| "could not locate the installation directory".to_owned())?;
    let stage = root.join(format!("extract-{version}"));
    let script = root.join("apply-update.ps1");
    fs::write(&script, WINDOWS_APPLY).map_err(|error| error.to_string())?;
    let result_file = root.join("last-result");
    let _ = fs::write(&result_file, b"");
    let log_path = root.join("update-apply.log");
    let out = File::create(&log_path).map_err(|error| error.to_string())?;
    let err = out.try_clone().map_err(|error| error.to_string())?;
    let mut command = Command::new("powershell.exe");
    command.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-WindowStyle",
        "Hidden",
        "-File",
    ]);
    command
        .arg(&script)
        .arg("-Archive")
        .arg(artifact)
        .arg("-Target")
        .arg(target)
        .arg("-Launch")
        .arg("toloo.exe")
        .arg("-Version")
        .arg(version)
        .arg("-Status")
        .arg(&result_file)
        .arg("-OldPid")
        .arg(std::process::id().to_string())
        .arg("-Stage")
        .arg(&stage)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err));
    command
        .spawn()
        .map_err(|error| format!("could not start the updater: {error}"))?;
    Ok(format!(
        "Toloo {version} verified; restart to finish the update."
    ))
}

#[cfg(target_os = "android")]
fn open_android_installer(path: &Path) -> Result<(), String> {
    use jni::objects::JValue;

    let path = path.to_string_lossy().into_owned();
    gpui_mobile::android::jni::with_env(|env| {
        let activity = gpui_mobile::android::jni::activity(env)?;
        let class =
            gpui_mobile::android::jni::find_app_class(env, "dev.toloo.app.UpdateInstaller")?;
        let jpath = env.new_string(&path).map_err(|error| error.to_string())?;
        let result = env
            .call_static_method(
                &class,
                jni::jni_str!("install"),
                jni::jni_sig!("(Landroid/content/Context;Ljava/lang/String;)Ljava/lang/String;"),
                &[JValue::Object(&activity), JValue::Object(&jpath)],
            )
            .and_then(|value| value.l())
            .map_err(|error| {
                env.exception_clear();
                error.to_string()
            })?;
        if result.is_null() {
            return Ok(());
        }
        let message = gpui_mobile::android::jni::get_string(env, &result);
        if message.is_empty() {
            Ok(())
        } else {
            Err(message)
        }
    })
}

/// Read the result file written by the detached installer on the prior run.
pub fn take_last_install_result(root: Option<&Path>) -> Option<String> {
    let root = match root {
        Some(root) => root.to_path_buf(),
        None => update_root().ok()?,
    };
    let path = root.join("last-result");
    let text = fs::read_to_string(&path).ok()?;
    let _ = fs::remove_file(path);
    let text = text.trim().to_owned();
    (!text.is_empty()).then_some(text)
}

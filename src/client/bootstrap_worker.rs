//! Background worker connecting the bootstrap UI to the hard-coded relay.
//!
//! The worker keeps one native Stealth TCP session open, polls the active
//! room/thread (and private chats) for live messages, rotates through all
//! catalog threads to update previews/unread counts, and resolves author
//! Identity envelopes into profiles.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::bootstrap::{
    BOOTSTRAP_CHANNELS, BOOTSTRAP_RELAY_HOST, BOOTSTRAP_RELAY_PORT, BOOTSTRAP_RELAY_SSH_PORT,
    BOOTSTRAP_RELAY_URI, BOOTSTRAP_RELAY_WS_URL,
};
use crate::client::bootstrap_state::BootstrapState;
use crate::client::bootstrap_wire::{
    WireMessage, WireProfile, build_identity_envelope, build_message_envelope, parse_wire_message,
    parse_wire_profile,
};
use crate::client::cli::BootstrapTransport;
use crate::client::node::{NodeClient, RoomHistoryEnvelope, RoomHistoryIdEntry};
use crate::protocol::envelope::statement_stream_id;
use crate::protocol::types::TYPE_IDENTITY;
use crate::transport::proxy::{ProxyEndpoint, ProxyScheme};

const RECONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(1500);
const PROFILE_RETRY_INTERVAL: Duration = Duration::from_secs(30);
const COMMAND_WAIT: Duration = Duration::from_millis(80);
const HISTORY_ACTIVE_LIMIT: u16 = 8;
const HISTORY_BACKGROUND_LIMIT: u16 = 1;
const HISTORY_PROBE_LIMIT: u16 = 1;
const SLOW_POLL_INTERVAL_MS: u64 = 1500;
const FAST_POLL_INTERVAL_MS: u64 = 600;
const RECOVERY_POLL_INTERVAL_MS: u64 = 900;
const MIN_REQUEST_TIMEOUT_MS: u64 = 6_000;
const INITIAL_REQUEST_TIMEOUT_MS: u64 = 300_000;
const MIN_FAILURE_TIMEOUT_MS: u64 = 120_000;
const MAX_REQUEST_TIMEOUT_MS: u64 = 600_000;
const MAX_ADAPTIVE_PAGE_LIMIT: u16 = 8;
const MIN_CHUNK_BYTES: u16 = 32;
const MAX_CHUNK_BYTES: u16 = 1024;
const CHUNK_RAMP_SUCCESSES: u32 = 4;
const CAP_RECOVERY_SUCCESSES: u32 = 24;

/// Client-side adaptive path controller for response sizing and cadence.
///
/// The client starts with safe one-record RoomHistory responses, probes
/// progressively larger multi-record pages only after a run of fast successes,
/// and remembers any page size that timed out so it never repeats that mistake
/// on the same path. Failures also slow polling down automatically; no manual
/// `--slow` flag is required, though `--slow` still forces the conservative
/// profile.
#[derive(Clone, Debug)]
pub struct PathTuner {
    forced_slow: bool,
    page_limit: u16,
    max_page_limit: u16,
    poll_interval_ms: u64,
    request_timeout_ms: u64,
    success_streak: u32,
    failure_count: u32,
    smoothed_latency_ms: u64,
    last_bytes: usize,
    chunk_bytes: u16,
    max_chunk_bytes: u16,
    chunk_success_streak: u32,
    recovery_successes: u32,
}

impl PathTuner {
    pub fn new(forced_slow: bool) -> Self {
        Self {
            forced_slow,
            page_limit: 1,
            max_page_limit: MAX_ADAPTIVE_PAGE_LIMIT,
            poll_interval_ms: if forced_slow {
                SLOW_POLL_INTERVAL_MS
            } else {
                FAST_POLL_INTERVAL_MS
            },
            request_timeout_ms: if forced_slow {
                MAX_REQUEST_TIMEOUT_MS
            } else {
                INITIAL_REQUEST_TIMEOUT_MS
            },
            success_streak: 0,
            failure_count: 0,
            smoothed_latency_ms: 0,
            last_bytes: 0,
            chunk_bytes: MIN_CHUNK_BYTES,
            max_chunk_bytes: MAX_CHUNK_BYTES,
            chunk_success_streak: 0,
            recovery_successes: 0,
        }
    }

    /// Adaptive raw-envelope chunk size for compact RoomHistory transfers.
    pub fn chunk_bytes(&self) -> u16 {
        if self.forced_slow {
            MIN_CHUNK_BYTES
        } else {
            self.chunk_bytes.min(self.max_chunk_bytes)
        }
    }

    pub fn page_limit(&self) -> u16 {
        if self.forced_slow { 1 } else { self.page_limit }
    }

    pub fn poll_interval(&self) -> Duration {
        Duration::from_millis(if self.forced_slow {
            SLOW_POLL_INTERVAL_MS
        } else {
            self.poll_interval_ms
        })
    }

    pub fn request_timeout(&self) -> Duration {
        Duration::from_millis(if self.forced_slow {
            MAX_REQUEST_TIMEOUT_MS
        } else {
            self.request_timeout_ms
        })
    }

    pub fn smoothed_latency_ms(&self) -> u64 {
        self.smoothed_latency_ms
    }

    pub fn failure_count(&self) -> u32 {
        self.failure_count
    }

    pub fn last_bytes(&self) -> usize {
        self.last_bytes
    }

    pub fn parameters(&self) -> String {
        format!(
            "mode={} page_limit={} max_page_limit={} chunk_bytes={} max_chunk_bytes={} poll_ms={} timeout_ms={} latency_ms={} successes={} failures={} bytes={}",
            if self.forced_slow { "slow" } else { "adaptive" },
            self.page_limit(),
            if self.forced_slow {
                1
            } else {
                self.max_page_limit
            },
            self.chunk_bytes(),
            if self.forced_slow {
                MIN_CHUNK_BYTES
            } else {
                self.max_chunk_bytes
            },
            self.poll_interval().as_millis(),
            self.request_timeout().as_millis(),
            self.smoothed_latency_ms,
            self.success_streak,
            self.failure_count,
            self.last_bytes
        )
    }

    fn next_page_limit(&self, page_limit: u16) -> Option<u16> {
        if self.forced_slow || page_limit >= self.max_page_limit {
            return None;
        }
        match page_limit {
            1 => (self.max_page_limit >= 2).then_some(2),
            2 => (self.max_page_limit >= 4).then_some(4),
            4 => (self.max_page_limit >= 8).then_some(8),
            _ => None,
        }
    }

    fn ramp_threshold(&self) -> u32 {
        match self.page_limit {
            1 => 8,
            2 => 10,
            4 => 12,
            _ => u32::MAX,
        }
    }

    /// Record one successful RoomHistory exchange.
    pub fn on_success(&mut self, latency_ms: u64, bytes: usize) {
        self.last_bytes = bytes;
        if self.forced_slow {
            return;
        }
        self.success_streak = self.success_streak.saturating_add(1);
        self.failure_count = 0;
        if self.smoothed_latency_ms == 0 {
            self.smoothed_latency_ms = latency_ms;
        } else {
            self.smoothed_latency_ms = self
                .smoothed_latency_ms
                .saturating_mul(3)
                .saturating_add(latency_ms)
                / 4;
        }
        self.request_timeout_ms = self
            .smoothed_latency_ms
            .saturating_mul(6)
            .saturating_add(2_000)
            .clamp(MIN_REQUEST_TIMEOUT_MS, MAX_REQUEST_TIMEOUT_MS);
        self.poll_interval_ms = if self.success_streak >= 4 {
            FAST_POLL_INTERVAL_MS
        } else {
            RECOVERY_POLL_INTERVAL_MS
        };
        self.chunk_success_streak = self.chunk_success_streak.saturating_add(1);
        if self.chunk_success_streak >= CHUNK_RAMP_SUCCESSES {
            self.chunk_success_streak = 0;
            self.chunk_bytes = self
                .chunk_bytes
                .saturating_mul(2)
                .clamp(MIN_CHUNK_BYTES, MAX_CHUNK_BYTES)
                .min(self.max_chunk_bytes);
        }
        self.recovery_successes = self.recovery_successes.saturating_add(1);
        if self.recovery_successes >= CAP_RECOVERY_SUCCESSES
            && (self.max_page_limit < MAX_ADAPTIVE_PAGE_LIMIT
                || self.max_chunk_bytes < MAX_CHUNK_BYTES)
        {
            if self.max_page_limit < MAX_ADAPTIVE_PAGE_LIMIT {
                self.max_page_limit = match self.max_page_limit {
                    0 | 1 => 2,
                    2 => 4,
                    _ => 8,
                };
            }
            if self.max_chunk_bytes < MAX_CHUNK_BYTES {
                self.max_chunk_bytes = self
                    .max_chunk_bytes
                    .saturating_mul(2)
                    .clamp(MIN_CHUNK_BYTES, MAX_CHUNK_BYTES);
            }
            self.recovery_successes = 0;
        }
        if self.poll_interval_ms <= FAST_POLL_INTERVAL_MS
            && self.smoothed_latency_ms <= 800
            && self.success_streak >= self.ramp_threshold()
            && let Some(next) = self.next_page_limit(self.page_limit)
        {
            self.page_limit = next;
            self.success_streak = 0;
        }
    }

    /// Record a failed/timed-out RoomHistory exchange and back off safely.
    pub fn on_failure(&mut self) {
        if self.forced_slow {
            self.failure_count = self.failure_count.saturating_add(1);
            return;
        }
        self.failure_count = self.failure_count.saturating_add(1);
        self.success_streak = 0;
        self.chunk_success_streak = 0;
        self.recovery_successes = 0;
        if self.chunk_bytes > MIN_CHUNK_BYTES {
            self.max_chunk_bytes = self
                .chunk_bytes
                .saturating_div(2)
                .clamp(MIN_CHUNK_BYTES, MAX_CHUNK_BYTES);
        }
        self.chunk_bytes = self
            .chunk_bytes
            .saturating_div(2)
            .clamp(MIN_CHUNK_BYTES, MAX_CHUNK_BYTES)
            .min(self.max_chunk_bytes);
        if self.page_limit > 1 {
            self.max_page_limit = match self.page_limit {
                2 => 1,
                4 => 2,
                8 => 4,
                _ => 1,
            };
        }
        self.page_limit = 1;
        self.poll_interval_ms = SLOW_POLL_INTERVAL_MS;
        self.request_timeout_ms = self
            .request_timeout_ms
            .saturating_mul(2)
            .max(MIN_FAILURE_TIMEOUT_MS)
            .clamp(MIN_REQUEST_TIMEOUT_MS, MAX_REQUEST_TIMEOUT_MS);
    }
}

type HistorySignature = ([u8; 32], u64, usize);

static VERBOSE: AtomicBool = AtomicBool::new(false);
static SLOW_MODE: AtomicBool = AtomicBool::new(false);
static PROXY_ENDPOINTS: RwLock<Vec<ProxyEndpoint>> = RwLock::new(Vec::new());
static TRANSPORT: RwLock<BootstrapTransport> = RwLock::new(BootstrapTransport::Auto);

/// Enable verbose bootstrap transport diagnostics from the CLI.
pub fn set_bootstrap_verbose(enabled: bool) {
    VERBOSE.store(enabled, Ordering::Relaxed);
    crate::client::node::set_node_verbose(enabled);
}

/// Force a specific bootstrap transport (or `Auto` to try all in order).
pub fn set_bootstrap_transport(transport: BootstrapTransport) {
    if let Ok(mut guard) = TRANSPORT.write() {
        *guard = transport;
    }
}

fn selected_transport() -> BootstrapTransport {
    TRANSPORT
        .read()
        .map(|guard| *guard)
        .unwrap_or(BootstrapTransport::Auto)
}

/// Install configured `--proxy-list` endpoints for bootstrap dialing.
pub fn set_bootstrap_proxy_endpoints(endpoints: Vec<ProxyEndpoint>) {
    if let Ok(mut guard) = PROXY_ENDPOINTS.write() {
        *guard = endpoints;
    }
}

fn bootstrap_verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

/// Enable conservative polling cadence for extremely lossy links.
pub fn set_bootstrap_slow(enabled: bool) {
    SLOW_MODE.store(enabled, Ordering::Relaxed);
}

fn configured_proxies() -> Vec<ProxyEndpoint> {
    PROXY_ENDPOINTS
        .read()
        .map(|guard| {
            guard
                .iter()
                .filter(|endpoint| endpoint.scheme != ProxyScheme::Direct)
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

enum ConnectAttempt {
    WebSocket {
        base: String,
    },
    Proxy {
        endpoint: ProxyEndpoint,
    },
    #[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
    SshTunnel,
    SshMimic {
        port: u16,
    },
    Native,
}

impl ConnectAttempt {
    fn label(&self) -> String {
        match self {
            Self::WebSocket { base } => format!("websocket {base}"),
            Self::Proxy { endpoint } => format!(
                "{}://{}:{}",
                endpoint.scheme.name(),
                endpoint.host,
                endpoint.port
            ),
            #[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
            Self::SshTunnel => {
                format!("ssh-tunnel {BOOTSTRAP_RELAY_HOST}:{BOOTSTRAP_RELAY_SSH_PORT}")
            }
            Self::SshMimic { port } => {
                format!("ssh-mimic tcp {BOOTSTRAP_RELAY_HOST}:{port}")
            }
            Self::Native => format!("native-tcp {BOOTSTRAP_RELAY_HOST}:{BOOTSTRAP_RELAY_PORT}"),
        }
    }

    fn kind(&self) -> BootstrapTransport {
        match self {
            Self::WebSocket { base } if base.starts_with("wss://") => BootstrapTransport::Wss,
            Self::WebSocket { .. } => BootstrapTransport::Ws,
            Self::Proxy { .. } => BootstrapTransport::Proxy,
            #[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
            Self::SshTunnel => BootstrapTransport::Ssh,
            Self::SshMimic { .. } => BootstrapTransport::Ssh,
            Self::Native => BootstrapTransport::Native,
        }
    }
}

/// Commands sent from the GPUI view to the bootstrap network worker.
#[derive(Clone, Debug)]
pub enum BootstrapCommand {
    SetActive { stream_id: [u8; 32] },
    Subscribe { stream_id: [u8; 32] },
    SendMessage { stream_id: [u8; 32], text: String },
    FetchProfile { public_key: [u8; 32] },
    ReloadIdentity { initial_stream: [u8; 32] },
}

/// Events sent from the bootstrap network worker back to the GPUI view.
#[derive(Clone, Debug)]
pub enum BootstrapEvent {
    Status {
        label: String,
        detail: String,
    },
    Identity {
        accepted: bool,
        eid: [u8; 32],
        profile: WireProfile,
    },
    Profile {
        profile: WireProfile,
    },
    History {
        stream_id: [u8; 32],
        messages: Vec<WireMessage>,
    },
    Sent {
        stream_id: [u8; 32],
        eid: [u8; 32],
        accepted: bool,
        messages: Vec<WireMessage>,
    },
    SendFailed {
        stream_id: [u8; 32],
        eid: [u8; 32],
        error: String,
    },
    Error(String),
}

struct Worker {
    state: BootstrapState,
    events: Sender<BootstrapEvent>,
    client: Option<NodeClient>,
    active_stream: [u8; 32],
    streams: BTreeSet<[u8; 32]>,
    background_cursor: usize,
    history_signatures: BTreeMap<[u8; 32], HistorySignature>,
    latest_eids: BTreeMap<[u8; 32], [u8; 32]>,
    seen_streams: BTreeSet<[u8; 32]>,
    profiles: BTreeMap<[u8; 32], WireProfile>,
    profile_attempts: BTreeMap<[u8; 32], Instant>,
    pending_profiles: VecDeque<[u8; 32]>,
    last_active_poll: Instant,
    last_background_poll: Instant,
    last_connect_attempt: Instant,
    connect_cursor: usize,
    advance_connect_cursor: bool,
    preferred_transport: Option<String>,
    tuner: PathTuner,
}

impl Worker {
    fn send(&self, event: BootstrapEvent) {
        let _ = self.events.send(event);
    }

    fn status(&self, label: impl Into<String>, detail: impl Into<String>) {
        let label = label.into();
        let detail = detail.into();
        if bootstrap_verbose() {
            eprintln!("toloo bootstrap: status {label}: {detail}");
        }
        self.send(BootstrapEvent::Status { label, detail });
    }

    fn error(&self, message: impl Into<String>) {
        let message = message.into();
        eprintln!("toloo bootstrap: {message}");
        self.send(BootstrapEvent::Error(message));
    }

    fn log(&self, message: impl AsRef<str>) {
        if bootstrap_verbose() {
            eprintln!("toloo bootstrap: {}", message.as_ref());
        }
    }

    fn local_public_key(&self) -> [u8; 32] {
        self.state.identity().public_key
    }

    fn open_client(&self, attempt: &ConnectAttempt) -> Result<NodeClient, String> {
        match attempt {
            ConnectAttempt::WebSocket { base } => NodeClient::connect_websocket(
                BOOTSTRAP_RELAY_URI,
                base,
                &self.state.seed,
                self.state.device_id,
            ),
            ConnectAttempt::Proxy { endpoint } => NodeClient::connect_via_proxy(
                BOOTSTRAP_RELAY_URI,
                &self.state.seed,
                self.state.device_id,
                endpoint,
            ),
            #[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
            ConnectAttempt::SshTunnel => NodeClient::connect_via_ssh_tunnel(
                BOOTSTRAP_RELAY_URI,
                BOOTSTRAP_RELAY_HOST,
                &self.state.seed,
                self.state.device_id,
            ),
            ConnectAttempt::SshMimic { port } => NodeClient::connect_ssh_mimic_at(
                BOOTSTRAP_RELAY_URI,
                Some(*port),
                &self.state.seed,
                self.state.device_id,
            ),
            ConnectAttempt::Native => {
                NodeClient::connect(BOOTSTRAP_RELAY_URI, &self.state.seed, self.state.device_id)
            }
        }
    }

    fn bootstrap_session(
        &mut self,
        client: &mut NodeClient,
    ) -> Result<crate::api::hello::Hello, String> {
        let label = client.transport_label();
        let started = Instant::now();
        self.log(format!(
            "[{label}] Noise transport established; exchanging API Hello"
        ));
        let peer = client.hello()?;
        self.log(format!(
            "[{label}] Hello negotiated: API v{} relay {} ({} ms)",
            peer.api_version,
            peer.software_version,
            started.elapsed().as_millis()
        ));
        self.status(
            "Registering",
            format!(
                "Noise_IKpsk2 · API v{} · {} · registering identity…",
                peer.api_version, label
            ),
        );
        let (identity_bytes, identity_eid, _handle) = build_identity_envelope(&self.state)?;
        self.log(format!(
            "[{label}] sending Identity envelope {}",
            crate::api::encode_hex(&identity_eid)
        ));
        client.send_envelope(&identity_bytes)?;
        let identity = self.state.identity();
        let stream = statement_stream_id(identity.public_key, TYPE_IDENTITY);
        let history_started = Instant::now();
        self.log(format!(
            "[{label}] verifying identity via RoomHistoryIds (stream {})",
            crate::api::encode_hex(&stream)
        ));
        let history_result = client.room_history_ids_before(&stream, 1, None);
        let history_elapsed = history_started.elapsed().as_millis() as u64;
        let entries = match history_result {
            Ok((entries, _)) => {
                let bytes = entries.len().saturating_mul(72).saturating_add(96);
                self.tuner.on_success(history_elapsed, bytes);
                entries
            }
            Err(error) => {
                self.tuner.on_failure();
                return Err(error);
            }
        };
        self.log(format!(
            "[{label}] identity RoomHistoryIds returned {} records ({} ms, {})",
            entries.len(),
            history_elapsed,
            self.tuner.parameters()
        ));
        let accepted = entries.iter().any(|entry| entry.eid == identity_eid);
        let profile = WireProfile::from_state(&self.state);
        self.profiles.insert(profile.public_key, profile.clone());
        self.send(BootstrapEvent::Identity {
            accepted,
            eid: identity_eid,
            profile,
        });
        if !accepted {
            return Err("relay did not return the registered identity envelope".to_owned());
        }
        Ok(peer)
    }

    fn connect_attempts(&self) -> Vec<ConnectAttempt> {
        let mut attempts = Vec::new();
        for endpoint in configured_proxies() {
            attempts.push(ConnectAttempt::Proxy { endpoint });
        }
        #[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
        attempts.push(ConnectAttempt::SshTunnel);
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let wss_base = std::env::var("TOLOO_BOOTSTRAP_WSS_URL")
                .ok()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| crate::bootstrap::BOOTSTRAP_RELAY_WSS_URL.to_owned());
            if !wss_base.trim().is_empty() {
                attempts.push(ConnectAttempt::WebSocket { base: wss_base });
            }
        }
        let ws_base = std::env::var("TOLOO_BOOTSTRAP_WS_URL")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| BOOTSTRAP_RELAY_WS_URL.to_owned());
        if !ws_base.trim().is_empty() {
            attempts.push(ConnectAttempt::WebSocket { base: ws_base });
        }
        let ssh_port = std::env::var("TOLOO_BOOTSTRAP_SSH_PORT")
            .ok()
            .and_then(|value| value.trim().parse::<u16>().ok())
            .filter(|port| *port != 0)
            .unwrap_or(BOOTSTRAP_RELAY_SSH_PORT);
        attempts.push(ConnectAttempt::SshMimic { port: ssh_port });
        attempts.push(ConnectAttempt::Native);
        let selected = selected_transport();
        if selected != BootstrapTransport::Auto {
            attempts.retain(|attempt| attempt.kind() == selected);
        }
        attempts
    }

    fn ensure_connected(&mut self) -> Result<(), String> {
        if self.client.is_some() {
            return Ok(());
        }
        self.status(
            "Connecting",
            format!("relay {BOOTSTRAP_RELAY_HOST}:{BOOTSTRAP_RELAY_PORT}"),
        );
        let attempts = self.connect_attempts();
        if attempts.is_empty() {
            return Err("no bootstrap transport attempts configured".to_owned());
        }
        if self.advance_connect_cursor {
            self.connect_cursor = self.connect_cursor.wrapping_add(1);
            self.advance_connect_cursor = false;
        }
        let start = self.connect_cursor % attempts.len();
        let mut order = (0..attempts.len()).collect::<Vec<_>>();
        order.rotate_left(start);
        if let Some(preferred) = &self.preferred_transport
            && let Some(position) = order
                .iter()
                .position(|index| attempts[*index].label() == *preferred)
        {
            let index = order.remove(position);
            order.insert(0, index);
            self.log(format!(
                "retrying last reachable transport first: {preferred}"
            ));
        }
        let mut errors = Vec::new();
        for index in order {
            let attempt = &attempts[index];
            let label = attempt.label();
            let started = Instant::now();
            self.log(format!("dialing {label}"));
            let mut client = match self.open_client(attempt) {
                Ok(client) => client,
                Err(error) => {
                    self.log(format!(
                        "{label} failed after {} ms: {error}",
                        started.elapsed().as_millis()
                    ));
                    errors.push(format!("{label}: {error}"));
                    continue;
                }
            };
            self.preferred_transport = Some(label.clone());
            if let Err(error) = client.set_io_timeout(self.tuner.request_timeout()) {
                self.log(format!("{label} adaptive timeout setup failed: {error}"));
            }
            self.log(format!(
                "{label} Noise handshake completed in {} ms ({})",
                started.elapsed().as_millis(),
                self.tuner.parameters()
            ));
            let peer = match self.bootstrap_session(&mut client) {
                Ok(peer) => peer,
                Err(error) => {
                    self.log(format!("{label} bootstrap failed: {error}"));
                    errors.push(format!("{label}: {error}"));
                    continue;
                }
            };
            self.client = Some(client);
            self.connect_cursor = index;
            self.seen_streams.clear();
            self.history_signatures.clear();
            let active_stream = self.active_stream;
            let poll_started = Instant::now();
            self.log(format!(
                "[{label}] probing active stream {} via RoomHistory",
                crate::api::encode_hex(&active_stream)
            ));
            match self.poll_stream_full(active_stream, HISTORY_ACTIVE_LIMIT, "initial") {
                Ok(()) => {
                    self.log(format!(
                        "[{label}] active stream verified ({} ms), bootstrap ready",
                        poll_started.elapsed().as_millis()
                    ));
                    let now = Instant::now();
                    let poll_interval = self.tuner.poll_interval();
                    self.last_active_poll = now;
                    self.last_background_poll = now - poll_interval;
                    self.last_connect_attempt = now;
                    self.status(
                        "Online",
                        format!(
                            "Noise_IKpsk2 · API v{} · {label} · relay {}",
                            peer.api_version, peer.software_version
                        ),
                    );
                    return Ok(());
                }
                Err(error) => {
                    self.client = None;
                    self.log(format!(
                        "[{label}] initial active-stream verification failed after {} ms: {error}",
                        poll_started.elapsed().as_millis()
                    ));
                    errors.push(format!("{label} history: {error}"));
                }
            }
        }
        self.connect_cursor = (start + 1) % attempts.len();
        Err(errors.join(" | "))
    }

    fn connection_lost(&mut self, message: impl Into<String>) {
        if self.client.take().is_some() {
            self.advance_connect_cursor = true;
        }
        self.pending_profiles.clear();
        let message = message.into();
        eprintln!("toloo bootstrap: connection lost: {message}");
        self.status("Reconnecting", format!("relay: {message}"));
    }

    fn history_ids_probe(
        &mut self,
        stream_id: &[u8; 32],
        limit: u16,
        purpose: &'static str,
    ) -> Result<Vec<RoomHistoryIdEntry>, String> {
        let started = Instant::now();
        let stream_hex = crate::api::encode_hex(stream_id);
        let transport = self
            .client
            .as_ref()
            .map(|client| client.transport_label())
            .unwrap_or("none");
        self.log(format!(
            "[{purpose}] RoomHistoryIds request stream={stream_hex} limit={limit} transport={transport} {}",
            self.tuner.parameters()
        ));
        let timeout = self.tuner.request_timeout();
        let timeout_error = match self.client.as_mut() {
            Some(client) => client.set_io_timeout(timeout).err(),
            None => return Err("not connected".to_owned()),
        };
        if let Some(error) = timeout_error {
            self.log(format!(
                "[{purpose}] adaptive timeout update failed stream={stream_hex}: {error}"
            ));
        }
        let request_started = Instant::now();
        let result = {
            let Some(client) = self.client.as_mut() else {
                return Err("not connected".to_owned());
            };
            client.room_history_ids_before(stream_id, limit, None)
        };
        match result {
            Ok((entries, has_more)) => {
                let elapsed = request_started.elapsed().as_millis() as u64;
                let bytes = entries.len().saturating_mul(72).saturating_add(96);
                self.tuner.on_success(elapsed, bytes);
                self.log(format!(
                    "[{purpose}] RoomHistoryIds response stream={stream_hex} records={} more={has_more} elapsed={elapsed}ms {}",
                    entries.len(),
                    self.tuner.parameters()
                ));
                Ok(entries)
            }
            Err(error) => {
                self.tuner.on_failure();
                self.log(format!(
                    "[{purpose}] RoomHistoryIds failed stream={stream_hex} after {}ms: {error}; {}",
                    started.elapsed().as_millis(),
                    self.tuner.parameters()
                ));
                Err(error)
            }
        }
    }

    fn history_record_bytes(
        &mut self,
        stream_id: &[u8; 32],
        timestamp_ms: u64,
        eid: &[u8; 32],
        purpose: &'static str,
    ) -> Result<Vec<u8>, String> {
        let eid_hex = crate::api::encode_hex(eid);
        let mut bytes = Vec::new();
        let mut offset = 0u32;
        let mut total_size: Option<u32> = None;
        loop {
            if total_size.is_some_and(|total| offset >= total) {
                break;
            }
            let remaining = total_size.map(|total| total.saturating_sub(offset));
            let desired = u32::from(self.tuner.chunk_bytes());
            let requested = match remaining {
                Some(remaining) => desired.min(remaining.max(1)),
                None => desired,
            }
            .min(u32::from(crate::api::MAX_ROOM_HISTORY_CHUNK_BYTES))
            .max(1) as u16;
            let timeout = self.tuner.request_timeout();
            let timeout_error = match self.client.as_mut() {
                Some(client) => client.set_io_timeout(timeout).err(),
                None => return Err("not connected".to_owned()),
            };
            if let Some(error) = timeout_error {
                self.log(format!(
                    "[{purpose}] adaptive timeout update failed eid={} offset={offset}: {error}",
                    &eid_hex[..12]
                ));
            }
            let request_started = Instant::now();
            let result = {
                let Some(client) = self.client.as_mut() else {
                    return Err("not connected".to_owned());
                };
                client.room_history_chunk(stream_id, timestamp_ms, eid, offset, requested)
            };
            match result {
                Ok(chunk) => {
                    let elapsed = request_started.elapsed().as_millis() as u64;
                    self.tuner.on_success(elapsed, chunk.bytes.len());
                    if chunk.offset != offset {
                        return Err(format!(
                            "room history chunk offset mismatch: expected {offset}, got {}",
                            chunk.offset
                        ));
                    }
                    match total_size {
                        Some(total) if chunk.total_size != total => {
                            return Err(format!(
                                "room history total size changed from {total} to {}",
                                chunk.total_size
                            ));
                        }
                        None => {
                            if chunk.total_size == 0 {
                                return Err("room history record has zero size".to_owned());
                            }
                            total_size = Some(chunk.total_size);
                        }
                        _ => {}
                    }
                    if chunk.bytes.is_empty() {
                        return Err("room history chunk returned no bytes".to_owned());
                    }
                    bytes.extend_from_slice(&chunk.bytes);
                    offset = offset.saturating_add(chunk.bytes.len() as u32);
                    self.log(format!(
                        "[{purpose}] chunk eid={} offset={} bytes={} last={} elapsed={elapsed}ms {}",
                        &eid_hex[..12],
                        chunk.offset,
                        chunk.bytes.len(),
                        chunk.last,
                        self.tuner.parameters()
                    ));
                    if chunk.last || total_size.is_some_and(|total| offset >= total) {
                        break;
                    }
                }
                Err(error) => {
                    self.tuner.on_failure();
                    self.log(format!(
                        "[{purpose}] chunk failed eid={} offset={offset} max={requested} after {}ms: {error}; {}",
                        &eid_hex[..12],
                        request_started.elapsed().as_millis(),
                        self.tuner.parameters()
                    ));
                    return Err(error);
                }
            }
        }
        if let Some(total) = total_size
            && bytes.len() != total as usize
        {
            return Err(format!(
                "room history chunk assembly mismatch for eid {}: got {} expected {total}",
                eid_hex,
                bytes.len()
            ));
        }
        Ok(bytes)
    }

    fn history_envelopes(
        &mut self,
        stream_id: &[u8; 32],
        limit: u16,
        purpose: &'static str,
    ) -> Result<Vec<RoomHistoryEnvelope>, String> {
        let started = Instant::now();
        let stream_hex = crate::api::encode_hex(stream_id);
        let transport = self
            .client
            .as_ref()
            .map(|client| client.transport_label())
            .unwrap_or("none");
        self.log(format!(
            "[{purpose}] RoomHistory compact request stream={stream_hex} total_limit={limit} transport={transport} {}",
            self.tuner.parameters()
        ));
        let mut ids: Vec<RoomHistoryIdEntry> = Vec::new();
        let mut seen = BTreeSet::new();
        let mut cursor: Option<u64> = None;
        let mut pages = 0usize;
        while pages < usize::from(limit) && ids.len() < usize::from(limit) {
            let remaining = limit.saturating_sub(ids.len() as u16).max(1);
            let page_size = self.tuner.page_limit().min(remaining).max(1);
            let timeout = self.tuner.request_timeout();
            let timeout_error = match self.client.as_mut() {
                Some(client) => client.set_io_timeout(timeout).err(),
                None => return Err("not connected".to_owned()),
            };
            if let Some(error) = timeout_error {
                self.log(format!(
                    "[{purpose}] adaptive timeout update failed stream={stream_hex}: {error}"
                ));
            }
            let request_started = Instant::now();
            let page_result = {
                let Some(client) = self.client.as_mut() else {
                    return Err("not connected".to_owned());
                };
                client.room_history_ids_before(stream_id, page_size, cursor)
            };
            let (page, has_more) = match page_result {
                Ok((page, has_more)) => {
                    let elapsed = request_started.elapsed().as_millis() as u64;
                    let bytes = page.len().saturating_mul(72).saturating_add(96);
                    self.tuner.on_success(elapsed, bytes);
                    self.log(format!(
                        "[{purpose}] ids page {} stream={} limit={page_size} records={} more={has_more} elapsed={elapsed}ms {}",
                        pages + 1,
                        stream_hex,
                        page.len(),
                        self.tuner.parameters()
                    ));
                    (page, has_more)
                }
                Err(error) => {
                    self.tuner.on_failure();
                    self.log(format!(
                        "[{purpose}] ids page {} failed stream={} limit={page_size} after {}ms: {error}; {}",
                        pages + 1,
                        stream_hex,
                        started.elapsed().as_millis(),
                        self.tuner.parameters()
                    ));
                    return Err(error);
                }
            };
            pages += 1;
            if page.is_empty() {
                break;
            }
            let mut oldest_timestamp = None;
            let mut added = false;
            for entry in page {
                if oldest_timestamp.is_none_or(|ts: u64| entry.timestamp_ms < ts) {
                    oldest_timestamp = Some(entry.timestamp_ms);
                }
                if seen.insert(entry.eid) {
                    ids.push(entry);
                    added = true;
                }
            }
            if !added || !has_more || ids.len() >= usize::from(limit) {
                break;
            }
            match oldest_timestamp {
                Some(timestamp) if timestamp > 0 => {
                    cursor = Some(timestamp.saturating_sub(1));
                }
                _ => break,
            }
        }
        ids.sort_by_key(|entry| (entry.timestamp_ms, entry.eid));
        let mut envelopes = Vec::with_capacity(ids.len());
        for entry in ids {
            let bytes =
                self.history_record_bytes(stream_id, entry.timestamp_ms, &entry.eid, purpose)?;
            envelopes.push(RoomHistoryEnvelope {
                eid: entry.eid,
                timestamp_ms: entry.timestamp_ms,
                bytes,
            });
        }
        let record_count = envelopes.len();
        let byte_count: usize = envelopes.iter().map(|record| record.bytes.len()).sum();
        self.log(format!(
            "[{purpose}] RoomHistory compact response stream={stream_hex} records={record_count} pages={pages} bytes={byte_count} elapsed={} ms {}",
            started.elapsed().as_millis(),
            self.tuner.parameters()
        ));
        Ok(envelopes)
    }

    fn history_messages(
        &mut self,
        stream_id: &[u8; 32],
        limit: u16,
        purpose: &'static str,
    ) -> Result<(Vec<WireMessage>, Vec<[u8; 32]>), String> {
        let records = self.history_envelopes(stream_id, limit, purpose)?;
        let mut messages = Vec::new();
        let mut eids = Vec::with_capacity(records.len());
        for record in records {
            eids.push(record.eid);
            match parse_wire_message(&record.bytes) {
                Ok(Some(message)) => messages.push(message),
                Ok(None) => {}
                Err(error) => {
                    eprintln!(
                        "toloo bootstrap: skipping malformed envelope {}: {error}",
                        crate::api::encode_hex(&record.eid)
                    );
                }
            }
        }
        messages.sort_by_key(|message| (message.timestamp_ms, message.eid));
        Ok((messages, eids))
    }

    fn known_or_recent_sender(&self, pk: &[u8; 32]) -> bool {
        if *pk == self.local_public_key() || self.profiles.contains_key(pk) {
            return true;
        }
        self.profile_attempts
            .get(pk)
            .is_some_and(|at| at.elapsed() < PROFILE_RETRY_INTERVAL)
    }

    fn collect_unknown_senders(&self, messages: &[WireMessage]) -> Vec<[u8; 32]> {
        let mut unknown = BTreeSet::new();
        for message in messages {
            if !self.known_or_recent_sender(&message.sender_pk) {
                unknown.insert(message.sender_pk);
            }
        }
        unknown.into_iter().collect()
    }

    fn fetch_profile(&mut self, public_key: [u8; 32]) -> Result<(), String> {
        if public_key == self.local_public_key() {
            return Ok(());
        }
        let stream = statement_stream_id(public_key, TYPE_IDENTITY);
        let records = self.history_envelopes(&stream, 1, "profile")?;
        self.profile_attempts.insert(public_key, Instant::now());
        for record in records.into_iter().rev() {
            match parse_wire_profile(&record.bytes) {
                Ok(Some(profile)) if profile.public_key == public_key => {
                    self.profiles.insert(public_key, profile.clone());
                    self.send(BootstrapEvent::Profile { profile });
                    break;
                }
                Ok(_) => {}
                Err(error) => {
                    eprintln!(
                        "toloo bootstrap: ignoring invalid identity {}: {error}",
                        crate::api::encode_hex(&record.eid)
                    );
                }
            }
        }
        Ok(())
    }

    fn signature(messages: &[WireMessage]) -> HistorySignature {
        match messages.last() {
            Some(last) => (last.eid, last.timestamp_ms, messages.len()),
            None => ([0u8; 32], 0, 0),
        }
    }

    fn emit_history(&mut self, stream_id: [u8; 32], messages: Vec<WireMessage>) {
        let signature = Self::signature(&messages);
        let changed = !self.seen_streams.contains(&stream_id)
            || self.history_signatures.get(&stream_id) != Some(&signature);
        self.seen_streams.insert(stream_id);
        self.history_signatures.insert(stream_id, signature);
        if !changed {
            return;
        }
        let unknown = self.collect_unknown_senders(&messages);
        for public_key in unknown {
            self.pending_profiles.push_back(public_key);
        }
        self.send(BootstrapEvent::History {
            stream_id,
            messages,
        });
    }

    fn poll_stream_full(
        &mut self,
        stream_id: [u8; 32],
        limit: u16,
        purpose: &'static str,
    ) -> Result<(), String> {
        let (messages, eids) = self.history_messages(&stream_id, limit, purpose)?;
        let latest = eids.last().copied().unwrap_or([0u8; 32]);
        self.latest_eids.insert(stream_id, latest);
        self.emit_history(stream_id, messages);
        Ok(())
    }

    fn poll_stream_incremental(
        &mut self,
        stream_id: [u8; 32],
        full_limit: u16,
        purpose: &'static str,
    ) -> Result<(), String> {
        let probe_entries = self.history_ids_probe(&stream_id, HISTORY_PROBE_LIMIT, "probe")?;
        let latest = probe_entries
            .last()
            .map(|entry| entry.eid)
            .unwrap_or([0u8; 32]);
        if self.seen_streams.contains(&stream_id)
            && self.latest_eids.get(&stream_id) == Some(&latest)
        {
            return Ok(());
        }
        self.latest_eids.insert(stream_id, latest);
        if full_limit <= HISTORY_PROBE_LIMIT {
            let (messages, eids) =
                self.history_messages(&stream_id, HISTORY_PROBE_LIMIT, purpose)?;
            let latest = eids.last().copied().unwrap_or([0u8; 32]);
            self.latest_eids.insert(stream_id, latest);
            self.log(format!(
                "[{purpose}] latest changed stream={} records={} -> updating preview",
                crate::api::encode_hex(&stream_id),
                messages.len()
            ));
            self.emit_history(stream_id, messages);
            return Ok(());
        }
        self.log(format!(
            "[{purpose}] latest changed stream={} -> fetching full history limit={full_limit}",
            crate::api::encode_hex(&stream_id)
        ));
        let (messages, eids) = self.history_messages(&stream_id, full_limit, purpose)?;
        let latest = eids.last().copied().unwrap_or([0u8; 32]);
        self.latest_eids.insert(stream_id, latest);
        self.emit_history(stream_id, messages);
        Ok(())
    }

    fn send_and_emit(&mut self, stream_id: [u8; 32], text: String) {
        if let Err(error) = self.ensure_connected() {
            self.error(format!("connect failed: {error}"));
            return;
        }
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let (envelope, eid) = match build_message_envelope(&self.state, stream_id, &text, now_ms) {
            Ok(value) => value,
            Err(error) => {
                self.error(format!("build message failed: {error}"));
                return;
            }
        };
        let eid_hex = crate::api::encode_hex(&eid);
        let stream_hex = crate::api::encode_hex(&stream_id);
        let send_started = Instant::now();
        let transport = self
            .client
            .as_ref()
            .map(|client| client.transport_label())
            .unwrap_or("none");
        self.log(format!(
            "[send] sending signed envelope eid={eid_hex} stream={stream_hex} bytes={} transport={transport}",
            envelope.len()
        ));
        let send_result = {
            let Some(client) = self.client.as_mut() else {
                self.error("not connected");
                return;
            };
            let _ = client.set_io_timeout(self.tuner.request_timeout());
            client.send_envelope(&envelope)
        };
        if let Err(error) = send_result {
            self.log(format!(
                "[send] envelope write failed eid={eid_hex} after {} ms: {error}",
                send_started.elapsed().as_millis()
            ));
            self.send(BootstrapEvent::SendFailed {
                stream_id,
                eid,
                error: error.clone(),
            });
            self.connection_lost(format!("send failed: {error}"));
            return;
        }
        self.log(format!(
            "[send] envelope sent eid={eid_hex} in {} ms; waiting for RoomHistory acknowledgement",
            send_started.elapsed().as_millis()
        ));
        self.active_stream = stream_id;
        self.streams.insert(stream_id);
        self.status("Sending", "Waiting for relay history acknowledgement…");
        match self.history_ids_probe(&stream_id, HISTORY_PROBE_LIMIT, "send-verify") {
            Ok(entries) => {
                let accepted = entries.iter().any(|entry| entry.eid == eid);
                self.log(format!(
                    "[send] acknowledgement eid={eid_hex} accepted={accepted} latest={}",
                    entries
                        .last()
                        .map(|latest| crate::api::encode_hex(&latest.eid))
                        .unwrap_or_else(|| "none".to_owned())
                ));
                if !accepted {
                    self.send(BootstrapEvent::SendFailed {
                        stream_id,
                        eid,
                        error: "relay history did not contain the sent message".to_owned(),
                    });
                }
                // Do not update latest_eids here: the next active probe will
                // fetch the full page and replace the optimistic gray bubble.
                self.send(BootstrapEvent::Sent {
                    stream_id,
                    eid,
                    accepted,
                    messages: Vec::new(),
                });
            }
            Err(error) => {
                self.log(format!(
                    "[send] acknowledgement failed eid={eid_hex}: {error}"
                ));
                self.send(BootstrapEvent::SendFailed {
                    stream_id,
                    eid,
                    error: error.clone(),
                });
                self.connection_lost(format!("verify failed: {error}"));
            }
        }
    }

    fn handle_command(&mut self, command: BootstrapCommand) {
        match command {
            BootstrapCommand::SetActive { stream_id } => {
                self.active_stream = stream_id;
                self.streams.insert(stream_id);
                if let Err(error) = self.ensure_connected() {
                    self.error(format!("connect failed: {error}"));
                    return;
                }
                self.last_active_poll = Instant::now();
                if let Err(error) = self.poll_stream_full(stream_id, HISTORY_ACTIVE_LIMIT, "active")
                {
                    self.connection_lost(error);
                }
            }
            BootstrapCommand::Subscribe { stream_id } => {
                let newly_added = self.streams.insert(stream_id);
                if newly_added && self.client.is_some() {
                    self.last_background_poll = Instant::now() - self.tuner.poll_interval();
                }
            }
            BootstrapCommand::SendMessage { stream_id, text } => {
                self.send_and_emit(stream_id, text);
            }
            BootstrapCommand::FetchProfile { public_key } => {
                if let Err(error) = self.ensure_connected() {
                    self.error(format!("connect failed: {error}"));
                    return;
                }
                if let Err(error) = self.fetch_profile(public_key) {
                    self.connection_lost(error);
                }
            }
            BootstrapCommand::ReloadIdentity { initial_stream } => {
                match BootstrapState::load_or_create() {
                    Ok(state) => {
                        self.state = state;
                        if self.client.take().is_some() {
                            self.advance_connect_cursor = true;
                        }
                        self.pending_profiles.clear();
                        self.active_stream = initial_stream;
                        self.streams = BOOTSTRAP_CHANNELS
                            .iter()
                            .map(|channel| channel.room_id)
                            .collect::<BTreeSet<_>>();
                        self.streams.insert(initial_stream);
                        self.background_cursor = 0;
                        self.history_signatures.clear();
                        self.latest_eids.clear();
                        self.seen_streams.clear();
                        self.profiles.clear();
                        self.profile_attempts.clear();
                        self.advance_connect_cursor = false;
                        self.connect_cursor = 0;
                        let now = Instant::now();
                        self.last_active_poll = now;
                        self.last_background_poll = now;
                        self.last_connect_attempt = now - RECONNECT_RETRY_INTERVAL;
                        self.status(
                            "Connecting",
                            format!("Switched to identity {}", self.state.handle),
                        );
                        self.tick();
                    }
                    Err(error) => self.error(format!("switch identity failed: {error}")),
                }
            }
        }
    }

    fn tick(&mut self) {
        let now = Instant::now();
        if self.client.is_none() {
            if now.duration_since(self.last_connect_attempt) >= RECONNECT_RETRY_INTERVAL {
                self.last_connect_attempt = now;
                if let Err(error) = self.ensure_connected() {
                    self.log(format!("bootstrap attempt failed: {error}"));
                    self.status("Offline", format!("Retrying relay: {error}"));
                }
            }
            return;
        }

        let poll_interval = self.tuner.poll_interval();
        if now.duration_since(self.last_active_poll) >= poll_interval {
            self.last_active_poll = now;
            let stream_id = self.active_stream;
            if let Err(error) =
                self.poll_stream_incremental(stream_id, HISTORY_ACTIVE_LIMIT, "active")
            {
                self.connection_lost(error);
                return;
            }
        }

        if now.duration_since(self.last_background_poll) >= poll_interval {
            self.last_background_poll = now;
            let streams = self.streams.iter().copied().collect::<Vec<_>>();
            if streams.len() > 1 {
                let mut chosen = None;
                for _ in 0..streams.len() {
                    let index = self.background_cursor % streams.len();
                    self.background_cursor = self.background_cursor.wrapping_add(1);
                    let candidate = streams[index];
                    if candidate != self.active_stream {
                        chosen = Some(candidate);
                        break;
                    }
                }
                if let Some(stream_id) = chosen
                    && let Err(error) = self.poll_stream_incremental(
                        stream_id,
                        HISTORY_BACKGROUND_LIMIT,
                        "background",
                    )
                {
                    self.log(format!(
                        "background stream {} poll failed: {error}",
                        crate::api::encode_hex(&stream_id)
                    ));
                    self.connection_lost(error);
                    return;
                }
            }
        }

        if self.client.is_some()
            && let Some(public_key) = self.pending_profiles.pop_front()
            && !self.known_or_recent_sender(&public_key)
            && let Err(error) = self.fetch_profile(public_key)
        {
            self.log(format!(
                "profile lookup {} failed: {error}",
                crate::api::encode_hex(&public_key)
            ));
            self.connection_lost(format!("profile lookup failed: {error}"));
        }
    }
}

/// Spawn the bootstrap network worker thread.
pub fn spawn_bootstrap_worker(
    initial_stream: [u8; 32],
) -> (Sender<BootstrapCommand>, Receiver<BootstrapEvent>) {
    let (command_tx, command_rx) = mpsc::channel();
    let (event_tx, event_rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("toloo-bootstrap".to_owned())
        .stack_size(512 * 1024)
        .spawn(move || {
            let state = match BootstrapState::load_or_create() {
                Ok(state) => state,
                Err(error) => {
                    let _ = event_tx.send(BootstrapEvent::Error(error));
                    return;
                }
            };
            let streams = BOOTSTRAP_CHANNELS
                .iter()
                .map(|channel| channel.room_id)
                .collect::<BTreeSet<_>>();
            if bootstrap_verbose() {
                eprintln!(
                    "toloo bootstrap: state loaded public_key={} handle={}",
                    state.public_key_hex(),
                    state.handle
                );
            }
            let forced_slow = SLOW_MODE.load(Ordering::Relaxed);
            let tuner = PathTuner::new(forced_slow);
            let poll_interval = tuner.poll_interval();
            let mut worker = Worker {
                state,
                events: event_tx,
                client: None,
                active_stream: initial_stream,
                streams,
                background_cursor: 0,
                history_signatures: BTreeMap::new(),
                latest_eids: BTreeMap::new(),
                seen_streams: BTreeSet::new(),
                profiles: BTreeMap::new(),
                profile_attempts: BTreeMap::new(),
                pending_profiles: VecDeque::new(),
                last_active_poll: Instant::now() - poll_interval,
                last_background_poll: Instant::now() - poll_interval,
                last_connect_attempt: Instant::now() - RECONNECT_RETRY_INTERVAL,
                connect_cursor: 0,
                advance_connect_cursor: false,
                preferred_transport: None,
                tuner,
            };
            worker.streams.insert(initial_stream);
            worker.tick();
            loop {
                match command_rx.recv_timeout(COMMAND_WAIT) {
                    Ok(command) => worker.handle_command(command),
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }
                worker.tick();
            }
        });
    (command_tx, event_rx)
}

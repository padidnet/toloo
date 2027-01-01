//! Three-tier persisted ServerPoolManager with silent failover.
//!
//! Imported `fanak://relay/...` server URIs are stored in `toloo.redb` and
//! classified into Active (max 3–8 persistent sessions), Warm (10–30 lazy
//! sessions with a 30s idle timeout), and Cold (remaining imported servers
//! probed only in bounded batches when active paths degrade).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use crate::client::store::LocalStore;
use crate::transport::path::{PathKey, PathScoreTable};
use crate::transport::{RelayUri, StealthError};

/// Minimum configured active server slots.
pub const ACTIVE_MIN_SERVERS: usize = 3;
/// Maximum configured active server slots.
pub const ACTIVE_MAX_SERVERS: usize = 8;
/// Minimum warm pool size target.
pub const WARM_MIN_SERVERS: usize = 10;
/// Maximum warm pool size.
pub const WARM_MAX_SERVERS: usize = 30;
/// Warm connection idle timeout in milliseconds.
pub const WARM_IDLE_TIMEOUT_MS: u64 = 30_000;
/// Warm cursor check interval in milliseconds.
pub const WARM_CURSOR_CHECK_INTERVAL_MS: u64 = 60_000;
/// SilentGrace window before showing the Scanning indicator.
pub const SILENT_GRACE_MS: u64 = 8_000;
/// Bounded cold probe batch size when the active tier degrades.
pub const COLD_PROBE_BATCH_SIZE: usize = 5;
/// Scanning probe cadence in milliseconds.
pub const SCAN_PROBE_INTERVAL_MS: u64 = 2_000;
/// Random servers probed each Scanning round.
pub const SCAN_RANDOM_PER_ROUND: usize = 10;
/// Historically alive servers probed each Scanning round.
pub const SCAN_ALIVE_PER_ROUND: usize = 5;
/// Top historical `(Proxy, Server)` pairs raced during SilentGrace.
pub const SILENT_GRACE_RACE_PAIRS: usize = 5;
/// Top hot `(Proxy, Server)` pairs resumed on cold start.
pub const COLD_START_RESUME_PAIRS: usize = 2;

/// Server pool tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ServerTier {
    Active = 0,
    Warm = 1,
    Cold = 2,
}

impl ServerTier {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Active),
            1 => Some(Self::Warm),
            2 => Some(Self::Cold),
            _ => None,
        }
    }
}

/// Anti-flicker connection state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionState {
    Connected,
    SilentGrace,
    Scanning,
}

/// Failover action resulting from an active server disconnect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailoverOutcome {
    StillConnected,
    Promoted([u8; 32]),
    SilentGrace,
    Scanning,
}

/// Imported server record persisted in `toloo.redb`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolServer {
    pub public_key: [u8; 32],
    pub uri: String,
    pub tier: ServerTier,
    pub pinned: bool,
    pub connected: bool,
    pub last_used_ms: u64,
    pub latency_ms: u32,
    pub successes: u32,
    pub failures: u32,
}

/// ServerPool errors.
#[derive(Debug)]
pub enum ServerPoolError {
    InvalidUri(StealthError),
    InvalidRecord,
    ServerNotFound,
    Store(Box<redb::Error>),
}

impl fmt::Display for ServerPoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUri(error) => write!(f, "invalid server URI: {error}"),
            Self::InvalidRecord => f.write_str("invalid persisted ServerPool record"),
            Self::ServerNotFound => f.write_str("server is not imported in ServerPool"),
            Self::Store(error) => write!(f, "ServerPool store error: {}", error.as_ref()),
        }
    }
}

impl std::error::Error for ServerPoolError {}

impl From<StealthError> for ServerPoolError {
    fn from(error: StealthError) -> Self {
        Self::InvalidUri(error)
    }
}

impl From<redb::Error> for ServerPoolError {
    fn from(error: redb::Error) -> Self {
        Self::Store(Box::new(error))
    }
}

/// Persisted three-tier server pool manager.
pub struct ServerPoolManager {
    servers: Vec<PoolServer>,
    max_active: usize,
    state: ConnectionState,
    active_connected: BTreeSet<[u8; 32]>,
    warm_open: BTreeMap<[u8; 32], u64>,
    path_scores: PathScoreTable,
    silent_grace_started_ms: u64,
    silent_grace_deadline_ms: u64,
    last_scan_probe_ms: u64,
    scan_probed: usize,
    scan_total: usize,
    scanned: BTreeSet<[u8; 32]>,
    last_warm_check_ms: u64,
}

impl Default for ServerPoolManager {
    fn default() -> Self {
        Self::new(ACTIVE_MIN_SERVERS)
    }
}

impl ServerPoolManager {
    /// Create an empty manager (active slots clamped to 3..=8).
    pub fn new(max_active: usize) -> Self {
        Self {
            servers: Vec::new(),
            max_active: max_active.clamp(ACTIVE_MIN_SERVERS, ACTIVE_MAX_SERVERS),
            state: ConnectionState::Connected,
            active_connected: BTreeSet::new(),
            warm_open: BTreeMap::new(),
            path_scores: PathScoreTable::new(),
            silent_grace_started_ms: 0,
            silent_grace_deadline_ms: 0,
            last_scan_probe_ms: 0,
            scan_probed: 0,
            scan_total: 0,
            scanned: BTreeSet::new(),
            last_warm_check_ms: 0,
        }
    }

    /// Load persisted imported servers and path scores from `toloo.redb`.
    pub fn load(store: &LocalStore, max_active: usize) -> Result<Self, ServerPoolError> {
        let mut manager = Self::new(max_active);
        for (public_key, bytes) in store.server_pool_rows()? {
            if let Some(server) = decode_pool_server(public_key, &bytes) {
                if server.connected {
                    manager.active_connected.insert(public_key);
                }
                manager.servers.push(server);
            }
        }
        manager.path_scores = store.path_score_table()?;
        manager.state = if manager.active_connected.is_empty() {
            ConnectionState::SilentGrace
        } else {
            ConnectionState::Connected
        };
        manager.rebalance_tiers();
        Ok(manager)
    }

    /// Persist imported servers and path scores into `toloo.redb`.
    pub fn save(&self, store: &LocalStore) -> Result<(), ServerPoolError> {
        let mut rows = Vec::with_capacity(self.servers.len());
        for server in &self.servers {
            rows.push((server.public_key, encode_pool_server(server)));
        }
        store.replace_server_pool_rows(&rows)?;
        store.save_path_score_table(&self.path_scores)?;
        Ok(())
    }

    pub fn max_active(&self) -> usize {
        self.max_active
    }

    pub fn set_max_active(&mut self, max_active: usize) {
        self.max_active = max_active.clamp(ACTIVE_MIN_SERVERS, ACTIVE_MAX_SERVERS);
        self.rebalance_tiers();
    }

    pub fn imported_count(&self) -> usize {
        self.servers.len()
    }

    pub fn servers(&self) -> &[PoolServer] {
        &self.servers
    }

    pub fn server(&self, public_key: &[u8; 32]) -> Option<&PoolServer> {
        self.servers
            .iter()
            .find(|server| server.public_key == *public_key)
    }

    pub fn tier_of(&self, public_key: &[u8; 32]) -> Option<ServerTier> {
        self.server(public_key).map(|server| server.tier)
    }

    pub fn count_tier(&self, tier: ServerTier) -> usize {
        self.servers
            .iter()
            .filter(|server| server.tier == tier)
            .count()
    }

    pub fn tier_counts(&self) -> (usize, usize, usize) {
        (
            self.count_tier(ServerTier::Active),
            self.count_tier(ServerTier::Warm),
            self.count_tier(ServerTier::Cold),
        )
    }

    pub fn servers_in_tier(&self, tier: ServerTier) -> Vec<[u8; 32]> {
        self.servers
            .iter()
            .filter(|server| server.tier == tier)
            .map(|server| server.public_key)
            .collect()
    }

    pub fn active_servers(&self) -> Vec<[u8; 32]> {
        self.servers_in_tier(ServerTier::Active)
    }

    pub fn warm_servers(&self) -> Vec<[u8; 32]> {
        self.servers_in_tier(ServerTier::Warm)
    }

    pub fn cold_servers(&self) -> Vec<[u8; 32]> {
        self.servers_in_tier(ServerTier::Cold)
    }

    /// Number of open persistent Active Noise_IKpsk2 sessions.
    pub fn active_socket_count(&self) -> usize {
        self.active_connected.len()
    }

    /// Number of open lazy Warm sockets.
    pub fn warm_open_count(&self) -> usize {
        self.warm_open.len()
    }

    pub fn warm_open_servers(&self) -> Vec<[u8; 32]> {
        self.warm_open.keys().copied().collect()
    }

    pub fn connection_state(&self) -> ConnectionState {
        self.state
    }

    /// Anti-flicker UI label: `None` in Connected/SilentGrace, scanning label
    /// only after the 8-second grace window expires.
    pub fn ui_status_label(&self) -> Option<String> {
        match self.state {
            ConnectionState::Connected | ConnectionState::SilentGrace => None,
            ConnectionState::Scanning => Some(format!(
                "Scanning servers... (probed {}/{})",
                self.scan_probed, self.scan_total
            )),
        }
    }

    pub fn path_scores(&self) -> &PathScoreTable {
        &self.path_scores
    }

    pub fn path_scores_mut(&mut self) -> &mut PathScoreTable {
        &mut self.path_scores
    }

    /// Import one `fanak://relay/...` server URI (deduplicated by pubkey).
    pub fn import_uri(&mut self, uri: &str) -> Result<[u8; 32], ServerPoolError> {
        let parsed = RelayUri::parse(uri)?;
        if let Some(existing) = self.server(&parsed.public_key) {
            return Ok(existing.public_key);
        }
        self.servers.push(PoolServer {
            public_key: parsed.public_key,
            uri: uri.to_owned(),
            tier: ServerTier::Cold,
            pinned: false,
            connected: false,
            last_used_ms: 0,
            latency_ms: 0,
            successes: 0,
            failures: 0,
        });
        self.rebalance_tiers();
        Ok(parsed.public_key)
    }

    /// Import a batch of server URIs (e.g. 1,000+ imported servers).
    pub fn import_uris<'a, I>(&mut self, uris: I) -> Result<Vec<[u8; 32]>, ServerPoolError>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut keys = Vec::new();
        for uri in uris {
            keys.push(self.import_uri(uri)?);
        }
        Ok(keys)
    }

    /// Pin Home Server hints (DM inbox / currently open or pinned rooms).
    pub fn pin_server(&mut self, public_key: &[u8; 32]) -> Result<(), ServerPoolError> {
        let server = self
            .servers
            .iter_mut()
            .find(|server| server.public_key == *public_key)
            .ok_or(ServerPoolError::ServerNotFound)?;
        server.pinned = true;
        self.rebalance_tiers();
        Ok(())
    }

    pub fn pin_home_servers(&mut self, hints: &[[u8; 32]]) -> Result<(), ServerPoolError> {
        for hint in hints {
            if self.server(hint).is_some() {
                self.pin_server(hint)?;
            }
        }
        Ok(())
    }

    pub fn unpin_server(&mut self, public_key: &[u8; 32]) -> Result<(), ServerPoolError> {
        let server = self
            .servers
            .iter_mut()
            .find(|server| server.public_key == *public_key)
            .ok_or(ServerPoolError::ServerNotFound)?;
        server.pinned = false;
        self.rebalance_tiers();
        Ok(())
    }

    /// Reclassify Active/Warm/Cold tiers while keeping total opens bounded.
    pub fn rebalance_tiers(&mut self) {
        let mut ordered: Vec<PoolServer> = self.servers.clone();
        ordered.sort_by_key(|server| {
            (
                !server.connected,
                !server.pinned,
                u32::from(server.latency_ms == 0),
                server.latency_ms,
                u32::from(server.successes == 0),
                std::cmp::Reverse(server.successes),
                std::cmp::Reverse(server.last_used_ms),
                server.public_key,
            )
        });
        let total = ordered.len();
        let active_slots = self.max_active.min(total);
        let warm_slots = total.saturating_sub(active_slots).min(WARM_MAX_SERVERS);
        for (index, server) in ordered.into_iter().enumerate() {
            let tier = if index < active_slots {
                ServerTier::Active
            } else if index < active_slots + warm_slots {
                ServerTier::Warm
            } else {
                ServerTier::Cold
            };
            if let Some(existing) = self
                .servers
                .iter_mut()
                .find(|existing| existing.public_key == server.public_key)
            {
                existing.tier = tier;
            }
        }
        // Active connected sockets are strictly bounded to max_active.
        while self.active_connected.len() > self.max_active {
            let Some(victim) = self.active_connected.iter().next().copied() else {
                break;
            };
            self.active_connected.remove(&victim);
            if let Some(server) = self
                .servers
                .iter_mut()
                .find(|server| server.public_key == victim)
            {
                server.connected = false;
            }
        }
    }

    /// Top 2 previously winning hot `(Proxy, Server)` pairs for cold-start
    /// resume from `toloo.redb` (last_success within 4 hours).
    pub fn cold_start_resume(&self, now_unix: i64) -> Vec<PathKey> {
        self.path_scores.top_hot(now_unix, COLD_START_RESUME_PAIRS)
    }

    /// Top 5 historically alive `(Proxy, Server)` pairs raced in SilentGrace.
    pub fn silent_grace_candidates(&self, now_unix: i64) -> Vec<PathKey> {
        self.path_scores
            .top_historically_alive(now_unix, SILENT_GRACE_RACE_PAIRS)
            .into_iter()
            .filter(|key| self.server(&key.server_pubkey).is_some())
            .take(SILENT_GRACE_RACE_PAIRS)
            .collect()
    }

    /// Top 2 historically healthy proxies for one specific server plus one
    /// recovered proxy fallback (used when direct fails for that server).
    pub fn proxy_race_candidates(
        &self,
        server_pubkey: &[u8; 32],
        now_unix: i64,
        recovered_proxy_id: [u8; 16],
    ) -> Vec<PathKey> {
        let mut keys = self
            .path_scores
            .top_for_server(server_pubkey, now_unix, 2, &[]);
        let recovered = PathKey::new(recovered_proxy_id, *server_pubkey);
        if !keys.contains(&recovered) {
            keys.push(recovered);
        }
        keys
    }

    /// Record a successful handshake onto an active server.
    pub fn report_handshake_success(
        &mut self,
        server_pubkey: [u8; 32],
        proxy_id: [u8; 16],
        now_ms: u64,
        rtt_ms: u32,
    ) -> Result<(), ServerPoolError> {
        let index = self
            .servers
            .iter()
            .position(|server| server.public_key == server_pubkey)
            .ok_or(ServerPoolError::ServerNotFound)?;
        if !self.active_connected.contains(&server_pubkey)
            && self.active_connected.len() >= self.max_active
        {
            let victim = self
                .active_connected
                .iter()
                .copied()
                .find(|key| {
                    self.server(key)
                        .is_some_and(|server| !server.pinned && *key != server_pubkey)
                })
                .or_else(|| {
                    self.active_connected
                        .iter()
                        .copied()
                        .find(|key| *key != server_pubkey)
                });
            if let Some(victim) = victim {
                self.active_connected.remove(&victim);
                if let Some(victim_server) = self
                    .servers
                    .iter_mut()
                    .find(|server| server.public_key == victim)
                {
                    victim_server.connected = false;
                }
            }
        }
        let server = &mut self.servers[index];
        server.connected = true;
        server.last_used_ms = now_ms;
        server.successes = server.successes.saturating_add(1);
        server.latency_ms = if server.latency_ms == 0 {
            rtt_ms.max(1)
        } else {
            ((server
                .latency_ms
                .saturating_mul(7)
                .saturating_add(rtt_ms.max(1)))
                / 8)
            .max(1)
        };
        self.active_connected.insert(server_pubkey);
        self.warm_open.remove(&server_pubkey);
        self.path_scores.record_success(
            PathKey::new(proxy_id, server_pubkey),
            (now_ms / 1000) as i64,
            rtt_ms,
        );
        self.state = ConnectionState::Connected;
        self.silent_grace_started_ms = 0;
        self.silent_grace_deadline_ms = 0;
        self.last_scan_probe_ms = 0;
        self.scan_probed = 0;
        self.scan_total = 0;
        self.scanned.clear();
        self.rebalance_tiers();
        Ok(())
    }

    /// Record a failed handshake/path attempt and update its cool-down.
    pub fn report_handshake_failure(
        &mut self,
        server_pubkey: [u8; 32],
        proxy_id: [u8; 16],
        now_ms: u64,
    ) -> Result<i64, ServerPoolError> {
        let server = self
            .servers
            .iter_mut()
            .find(|server| server.public_key == server_pubkey)
            .ok_or(ServerPoolError::ServerNotFound)?;
        server.failures = server.failures.saturating_add(1);
        server.last_used_ms = now_ms;
        Ok(self.path_scores.record_failure(
            PathKey::new(proxy_id, server_pubkey),
            (now_ms / 1000) as i64,
        ))
    }

    /// Handle an active server drop. With other active servers still alive a
    /// backup is promoted silently; otherwise SilentGrace begins.
    pub fn report_disconnect(&mut self, server_pubkey: [u8; 32], now_ms: u64) -> FailoverOutcome {
        self.active_connected.remove(&server_pubkey);
        if let Some(server) = self
            .servers
            .iter_mut()
            .find(|server| server.public_key == server_pubkey)
        {
            server.connected = false;
            server.last_used_ms = now_ms;
        }
        if !self.active_connected.is_empty() {
            self.state = ConnectionState::Connected;
            if self.active_connected.len() < self.max_active {
                let backup = self.best_backup_server(Some(server_pubkey));
                if let Some(backup) = backup {
                    self.active_connected.insert(backup);
                    if let Some(server) = self
                        .servers
                        .iter_mut()
                        .find(|server| server.public_key == backup)
                    {
                        server.connected = true;
                        server.last_used_ms = now_ms;
                    }
                    self.rebalance_tiers();
                    return FailoverOutcome::Promoted(backup);
                }
            }
            self.rebalance_tiers();
            return FailoverOutcome::StillConnected;
        }
        if self.state == ConnectionState::Scanning {
            return FailoverOutcome::Scanning;
        }
        self.state = ConnectionState::SilentGrace;
        self.silent_grace_started_ms = now_ms;
        self.silent_grace_deadline_ms = now_ms.saturating_add(SILENT_GRACE_MS);
        self.rebalance_tiers();
        FailoverOutcome::SilentGrace
    }

    fn best_backup_server(&self, exclude: Option<[u8; 32]>) -> Option<[u8; 32]> {
        self.servers
            .iter()
            .filter(|server| {
                !self.active_connected.contains(&server.public_key)
                    && exclude != Some(server.public_key)
            })
            .min_by_key(|server| {
                (
                    !server.pinned,
                    u32::from(server.latency_ms == 0),
                    server.latency_ms,
                    server.failures,
                    std::cmp::Reverse(server.successes),
                    server.public_key,
                )
            })
            .map(|server| server.public_key)
    }

    /// Advance timers: close idle Warm sessions and transition SilentGrace to
    /// Scanning after the 8-second grace deadline.
    pub fn tick(&mut self, now_ms: u64) {
        let _ = self.close_idle_warm(now_ms);
        if self.state == ConnectionState::SilentGrace
            && self.silent_grace_deadline_ms != 0
            && now_ms >= self.silent_grace_deadline_ms
        {
            self.state = ConnectionState::Scanning;
            self.scan_total = self.servers.len();
            self.scan_probed = 0;
            self.scanned.clear();
            self.last_scan_probe_ms = 0;
        }
    }

    /// Lazily open a Warm server connection (viewing joined room / periodic
    /// cursor check), enforcing the 30-server Warm cap.
    pub fn open_warm_connection(
        &mut self,
        server_pubkey: [u8; 32],
        now_ms: u64,
    ) -> Result<bool, ServerPoolError> {
        let index = self
            .servers
            .iter()
            .position(|server| server.public_key == server_pubkey)
            .ok_or(ServerPoolError::ServerNotFound)?;
        if self.active_connected.contains(&server_pubkey) {
            return Ok(false);
        }
        if self.servers[index].tier == ServerTier::Cold {
            let warm_count = self.count_tier(ServerTier::Warm);
            if warm_count >= WARM_MAX_SERVERS
                && let Some(demote) = self
                    .servers
                    .iter()
                    .filter(|server| {
                        server.tier == ServerTier::Warm
                            && !server.connected
                            && !server.pinned
                            && !self.warm_open.contains_key(&server.public_key)
                    })
                    .min_by_key(|server| server.last_used_ms)
                    .map(|server| server.public_key)
                && let Some(demoted) = self
                    .servers
                    .iter_mut()
                    .find(|server| server.public_key == demote)
            {
                demoted.tier = ServerTier::Cold;
            }
            self.servers[index].tier = ServerTier::Warm;
        }
        if self.warm_open.len() >= WARM_MAX_SERVERS {
            let Some(oldest) = self
                .warm_open
                .iter()
                .min_by_key(|(key, used)| (**used, **key))
                .map(|(key, _)| *key)
            else {
                return Ok(false);
            };
            self.warm_open.remove(&oldest);
        }
        self.servers[index].last_used_ms = now_ms;
        let inserted = self.warm_open.insert(server_pubkey, now_ms).is_none();
        Ok(inserted)
    }

    /// Mark an open Warm session as active (touch).
    pub fn touch_warm_connection(&mut self, server_pubkey: &[u8; 32], now_ms: u64) -> bool {
        match self.warm_open.get_mut(server_pubkey) {
            Some(last_used) => {
                *last_used = now_ms;
                true
            }
            None => false,
        }
    }

    /// Close Warm sessions idle for >= 30 seconds.
    pub fn close_idle_warm(&mut self, now_ms: u64) -> Vec<[u8; 32]> {
        let mut closed = Vec::new();
        let idle: Vec<[u8; 32]> = self
            .warm_open
            .iter()
            .filter(|(_, last_used)| now_ms.saturating_sub(**last_used) >= WARM_IDLE_TIMEOUT_MS)
            .map(|(key, _)| *key)
            .collect();
        for key in idle {
            self.warm_open.remove(&key);
            closed.push(key);
        }
        closed
    }

    /// Periodic cursor check (60s cadence) opening lazy Warm connections.
    pub fn periodic_warm_cursor_check(
        &mut self,
        now_ms: u64,
        room_servers: &[[u8; 32]],
    ) -> Vec<[u8; 32]> {
        if self.last_warm_check_ms != 0
            && now_ms.saturating_sub(self.last_warm_check_ms) < WARM_CURSOR_CHECK_INTERVAL_MS
        {
            return Vec::new();
        }
        self.last_warm_check_ms = now_ms;
        let mut opened = Vec::new();
        for server_pubkey in room_servers {
            if self.warm_open.len() >= WARM_MAX_SERVERS {
                break;
            }
            if self.server(server_pubkey).is_none() || self.active_connected.contains(server_pubkey)
            {
                continue;
            }
            if let Ok(true) = self.open_warm_connection(*server_pubkey, now_ms) {
                opened.push(*server_pubkey);
            }
        }
        opened
    }

    /// Bounded Scanning probe round: up to 10 random + 5 historically alive
    /// servers every 2 seconds until a handshake succeeds.
    pub fn scan_batch(&mut self, now_ms: u64) -> Vec<[u8; 32]> {
        if self.state != ConnectionState::Scanning {
            return Vec::new();
        }
        if self.last_scan_probe_ms != 0
            && now_ms.saturating_sub(self.last_scan_probe_ms) < SCAN_PROBE_INTERVAL_MS
        {
            return Vec::new();
        }
        self.last_scan_probe_ms = now_ms;
        let now_unix = (now_ms / 1000) as i64;
        let mut selected = Vec::new();
        let alive: Vec<[u8; 32]> = self
            .path_scores
            .top_historically_alive(now_unix, self.servers.len())
            .into_iter()
            .map(|key| key.server_pubkey)
            .filter(|key| {
                self.server(key).is_some() && !self.scanned.contains(key) && !selected.contains(key)
            })
            .take(SCAN_ALIVE_PER_ROUND)
            .collect();
        selected.extend(alive);
        let mut random_candidates: Vec<[u8; 32]> = self
            .servers
            .iter()
            .map(|server| server.public_key)
            .filter(|key| !selected.contains(key))
            .collect();
        if random_candidates.is_empty() && self.scanned.len() >= self.servers.len() {
            self.scanned.clear();
            random_candidates = self
                .servers
                .iter()
                .map(|server| server.public_key)
                .collect();
        }
        random_candidates.sort_by_key(|key| {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"toloo-scan-probe-v1:");
            hasher.update(&now_ms.to_le_bytes());
            hasher.update(key);
            let digest = *hasher.finalize().as_bytes();
            (digest, *key)
        });
        for key in random_candidates {
            if selected.len() >= SCAN_RANDOM_PER_ROUND + SCAN_ALIVE_PER_ROUND {
                break;
            }
            if !selected.contains(&key) {
                selected.push(key);
            }
        }
        selected.truncate(SCAN_RANDOM_PER_ROUND + SCAN_ALIVE_PER_ROUND);
        for key in &selected {
            self.scanned.insert(*key);
        }
        self.scan_probed = (self.scan_probed + selected.len()).min(self.scan_total);
        selected
    }

    /// Bounded cold batch (5 servers at a time) when Active paths degrade.
    pub fn probe_cold_batch(&mut self, now_ms: u64) -> Vec<[u8; 32]> {
        let cold: Vec<[u8; 32]> = self
            .servers
            .iter()
            .filter(|server| {
                server.tier == ServerTier::Cold && !self.scanned.contains(&server.public_key)
            })
            .map(|server| server.public_key)
            .collect();
        let batch: Vec<[u8; 32]> = cold.into_iter().take(COLD_PROBE_BATCH_SIZE).collect();
        for key in &batch {
            self.scanned.insert(*key);
            if let Some(server) = self
                .servers
                .iter_mut()
                .find(|server| server.public_key == *key)
            {
                server.last_used_ms = now_ms;
            }
        }
        batch
    }
}

fn encode_pool_server(server: &PoolServer) -> Vec<u8> {
    let uri = server.uri.as_bytes();
    let mut out = Vec::with_capacity(2 + uri.len() + 2 + 8 + 12);
    out.extend_from_slice(&(uri.len() as u16).to_le_bytes());
    out.extend_from_slice(uri);
    out.push(server.tier as u8);
    let flags = u8::from(server.pinned) | (u8::from(server.connected) << 1);
    out.push(flags);
    out.extend_from_slice(&server.last_used_ms.to_le_bytes());
    out.extend_from_slice(&server.latency_ms.to_le_bytes());
    out.extend_from_slice(&server.successes.to_le_bytes());
    out.extend_from_slice(&server.failures.to_le_bytes());
    out
}

fn decode_pool_server(public_key: [u8; 32], bytes: &[u8]) -> Option<PoolServer> {
    if bytes.len() < 2 {
        return None;
    }
    let uri_len = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
    if bytes.len() != 2 + uri_len + 1 + 1 + 8 + 4 + 4 + 4 {
        return None;
    }
    let uri = std::str::from_utf8(&bytes[2..2 + uri_len]).ok()?.to_owned();
    let mut offset = 2 + uri_len;
    let tier = ServerTier::from_u8(bytes[offset])?;
    offset += 1;
    let flags = bytes[offset];
    offset += 1;
    let last_used_ms = u64::from_le_bytes(bytes[offset..offset + 8].try_into().ok()?);
    offset += 8;
    let latency_ms = u32::from_le_bytes(bytes[offset..offset + 4].try_into().ok()?);
    offset += 4;
    let successes = u32::from_le_bytes(bytes[offset..offset + 4].try_into().ok()?);
    offset += 4;
    let failures = u32::from_le_bytes(bytes[offset..offset + 4].try_into().ok()?);
    Some(PoolServer {
        public_key,
        uri,
        tier,
        pinned: flags & 0x01 != 0,
        connected: flags & 0x02 != 0,
        last_used_ms,
        latency_ms,
        successes,
        failures,
    })
}

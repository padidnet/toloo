//! Persistent pairwise `(Proxy, Server)` path scoring and cool-down routing.
//!
//! Entries are keyed by `(proxy_id: [u8; 16], server_pubkey: [u8; 32])` and
//! persist EWMA RTT/loss, consecutive failures, last success, and exponential
//! failure cool-downs (5s -> 30s -> 5m -> 30m).

use core::fmt;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Hot resume window for cold-start path selection (4 hours).
pub const PATH_HOT_RESUME_SECS: i64 = 4 * 60 * 60;
/// Entries untouched for more than 30 days are pruned.
pub const PATH_PRUNE_AGE_SECS: i64 = 30 * 24 * 60 * 60;
/// Exponential cool-down schedule after consecutive failures.
pub const PATH_COOLDOWN_BACKOFF_SECS: [i64; 4] = [5, 30, 5 * 60, 30 * 60];
/// Serialized key length.
pub const PATH_KEY_LEN: usize = 48;
/// Serialized entry length.
pub const PATH_ENTRY_LEN: usize = 24;
const PATH_SNAPSHOT_MAGIC: &[u8; 8] = b"TLOOPTH1";

/// Pairwise path key `(proxy_id, server_pubkey)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathKey {
    pub proxy_id: [u8; 16],
    pub server_pubkey: [u8; 32],
}

impl PathKey {
    pub const fn new(proxy_id: [u8; 16], server_pubkey: [u8; 32]) -> Self {
        Self {
            proxy_id,
            server_pubkey,
        }
    }

    pub fn encode(&self) -> [u8; PATH_KEY_LEN] {
        let mut out = [0u8; PATH_KEY_LEN];
        out[..16].copy_from_slice(&self.proxy_id);
        out[16..48].copy_from_slice(&self.server_pubkey);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PATH_KEY_LEN {
            return None;
        }
        Some(Self {
            proxy_id: bytes[..16].try_into().ok()?,
            server_pubkey: bytes[16..48].try_into().ok()?,
        })
    }
}

/// Persisted pairwise path score fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathScoreEntry {
    pub ewma_rtt_ms: u32,
    pub ewma_loss_bps: u16,
    pub consecutive_failures: u8,
    pub last_success_unix: i64,
    pub cooldown_until_unix: i64,
}

/// Path scoring codec errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathScoreError {
    InvalidSnapshot(&'static str),
    InvalidEntry,
}

impl fmt::Display for PathScoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSnapshot(reason) => write!(f, "invalid path score snapshot: {reason}"),
            Self::InvalidEntry => f.write_str("invalid path score entry"),
        }
    }
}

impl std::error::Error for PathScoreError {}

impl PathScoreEntry {
    /// Update after a successful handshake/data path measurement.
    pub fn record_success(&mut self, now_unix: i64, rtt_ms: u32) {
        let sample = rtt_ms.max(1);
        self.ewma_rtt_ms = if self.ewma_rtt_ms == 0 {
            sample
        } else {
            (((u64::from(self.ewma_rtt_ms) * 7 + u64::from(sample)) / 8) as u32).max(1)
        };
        self.ewma_loss_bps = ((u32::from(self.ewma_loss_bps) * 7) / 8) as u16;
        self.consecutive_failures = 0;
        self.last_success_unix = now_unix;
        self.cooldown_until_unix = 0;
    }

    /// Update after a failed attempt and return the next cool-down deadline.
    pub fn record_failure(&mut self, now_unix: i64) -> i64 {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let index = usize::from(self.consecutive_failures.saturating_sub(1))
            .min(PATH_COOLDOWN_BACKOFF_SECS.len() - 1);
        let backoff = PATH_COOLDOWN_BACKOFF_SECS[index];
        self.cooldown_until_unix = now_unix.saturating_add(backoff);
        self.ewma_loss_bps = ((u32::from(self.ewma_loss_bps) * 7 + 10_000) / 8).min(10_000) as u16;
        self.cooldown_until_unix
    }

    pub const fn is_in_cooldown(&self, now_unix: i64) -> bool {
        self.cooldown_until_unix > now_unix
    }

    pub const fn is_available(&self, now_unix: i64) -> bool {
        self.cooldown_until_unix <= now_unix
    }

    /// Within the 4-hour cold-start hot resume window.
    pub const fn is_hot(&self, now_unix: i64) -> bool {
        self.last_success_unix > 0
            && now_unix.saturating_sub(self.last_success_unix) < PATH_HOT_RESUME_SECS
    }

    /// Historically alive: has succeeded at least once and is not in a deep
    /// failure state (used to race backups during SilentGrace/Scanning).
    pub const fn is_historically_alive(&self, now_unix: i64) -> bool {
        self.is_hot(now_unix) || (self.last_success_unix > 0 && self.consecutive_failures <= 2)
    }

    /// Older than 30 days since last success and out of cool-down.
    pub const fn is_stale(&self, now_unix: i64) -> bool {
        self.last_success_unix > 0
            && now_unix.saturating_sub(self.last_success_unix) > PATH_PRUNE_AGE_SECS
            && self.cooldown_until_unix <= now_unix
    }

    /// Lower is better ordering score.
    pub fn rank_score(&self, now_unix: i64) -> (u8, u8, u32, u16, u8, i64) {
        let available = u8::from(!self.is_available(now_unix));
        let hot = u8::from(!self.is_hot(now_unix));
        let rtt = if self.ewma_rtt_ms == 0 {
            u32::MAX
        } else {
            self.ewma_rtt_ms
        };
        (
            available,
            hot,
            rtt,
            self.ewma_loss_bps,
            self.consecutive_failures,
            -self.last_success_unix,
        )
    }

    pub fn encode(&self) -> [u8; PATH_ENTRY_LEN] {
        let mut out = [0u8; PATH_ENTRY_LEN];
        out[..4].copy_from_slice(&self.ewma_rtt_ms.to_le_bytes());
        out[4..6].copy_from_slice(&self.ewma_loss_bps.to_le_bytes());
        out[6] = self.consecutive_failures;
        out[7] = 0;
        out[8..16].copy_from_slice(&self.last_success_unix.to_le_bytes());
        out[16..24].copy_from_slice(&self.cooldown_until_unix.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PathScoreError> {
        if bytes.len() != PATH_ENTRY_LEN {
            return Err(PathScoreError::InvalidEntry);
        }
        Ok(Self {
            ewma_rtt_ms: u32::from_le_bytes(bytes[..4].try_into().unwrap()),
            ewma_loss_bps: u16::from_le_bytes(bytes[4..6].try_into().unwrap()),
            consecutive_failures: bytes[6],
            last_success_unix: i64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            cooldown_until_unix: i64::from_le_bytes(bytes[16..24].try_into().unwrap()),
        })
    }
}

/// In-memory and serializable table of pairwise path scores.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathScoreTable {
    entries: BTreeMap<PathKey, PathScoreEntry>,
}

impl PathScoreTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, key: &PathKey) -> Option<&PathScoreEntry> {
        self.entries.get(key)
    }

    pub fn get_mut(&mut self, key: &PathKey) -> Option<&mut PathScoreEntry> {
        self.entries.get_mut(key)
    }

    pub fn insert(&mut self, key: PathKey, entry: PathScoreEntry) {
        self.entries.insert(key, entry);
    }

    pub fn entries(&self) -> impl Iterator<Item = (&PathKey, &PathScoreEntry)> {
        self.entries.iter()
    }

    pub fn record_success(&mut self, key: PathKey, now_unix: i64, rtt_ms: u32) -> PathScoreEntry {
        let entry = self.entries.entry(key).or_default();
        entry.record_success(now_unix, rtt_ms);
        *entry
    }

    pub fn record_failure(&mut self, key: PathKey, now_unix: i64) -> i64 {
        let entry = self.entries.entry(key).or_default();
        entry.record_failure(now_unix)
    }

    /// Top historically hot `(Proxy, Server)` pairs for cold-start resume.
    pub fn top_hot(&self, now_unix: i64, limit: usize) -> Vec<PathKey> {
        let mut candidates: Vec<(PathKey, PathScoreEntry)> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.is_hot(now_unix) && entry.is_available(now_unix))
            .map(|(key, entry)| (*key, *entry))
            .collect();
        candidates.sort_by_key(|(key, entry)| (entry.rank_score(now_unix), *key));
        candidates
            .into_iter()
            .take(limit)
            .map(|(key, _)| key)
            .collect()
    }

    /// Top historically alive pairs for SilentGrace racing (Top 5).
    pub fn top_historically_alive(&self, now_unix: i64, limit: usize) -> Vec<PathKey> {
        let mut candidates: Vec<(PathKey, PathScoreEntry)> = self
            .entries
            .iter()
            .filter(|(_, entry)| {
                entry.is_historically_alive(now_unix) && entry.is_available(now_unix)
            })
            .map(|(key, entry)| (*key, *entry))
            .collect();
        candidates.sort_by_key(|(key, entry)| (entry.rank_score(now_unix), *key));
        candidates
            .into_iter()
            .take(limit)
            .map(|(key, _)| key)
            .collect()
    }

    /// Top historically healthy proxies for one specific server, excluding an
    /// optional set of already attempted proxy IDs.
    pub fn top_for_server(
        &self,
        server_pubkey: &[u8; 32],
        now_unix: i64,
        limit: usize,
        exclude_proxy_ids: &[[u8; 16]],
    ) -> Vec<PathKey> {
        let mut candidates: Vec<(PathKey, PathScoreEntry)> = self
            .entries
            .iter()
            .filter(|(key, entry)| {
                key.server_pubkey == *server_pubkey
                    && !exclude_proxy_ids.contains(&key.proxy_id)
                    && entry.last_success_unix > 0
                    && entry.is_available(now_unix)
            })
            .map(|(key, entry)| (*key, *entry))
            .collect();
        candidates.sort_by_key(|(key, entry)| (entry.rank_score(now_unix), *key));
        candidates
            .into_iter()
            .take(limit)
            .map(|(key, _)| key)
            .collect()
    }

    /// Prune entries older than 30 days; returns the number removed.
    pub fn prune_stale(&mut self, now_unix: i64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, entry| !entry.is_stale(now_unix));
        before - self.entries.len()
    }

    /// Encode table snapshot bytes.
    pub fn encode_snapshot(&self) -> Result<Vec<u8>, PathScoreError> {
        let count = u32::try_from(self.entries.len()).map_err(|_| PathScoreError::InvalidEntry)?;
        let mut out =
            Vec::with_capacity(8 + 4 + self.entries.len() * (PATH_KEY_LEN + PATH_ENTRY_LEN));
        out.extend_from_slice(PATH_SNAPSHOT_MAGIC);
        out.extend_from_slice(&count.to_le_bytes());
        for (key, entry) in &self.entries {
            out.extend_from_slice(&key.encode());
            out.extend_from_slice(&entry.encode());
        }
        Ok(out)
    }

    /// Decode table snapshot bytes.
    pub fn decode_snapshot(bytes: &[u8]) -> Result<Self, PathScoreError> {
        if bytes.len() < 12 || &bytes[..8] != PATH_SNAPSHOT_MAGIC {
            return Err(PathScoreError::InvalidSnapshot("magic"));
        }
        let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let expected = 12usize
            .checked_add(
                count
                    .checked_mul(PATH_KEY_LEN + PATH_ENTRY_LEN)
                    .ok_or(PathScoreError::InvalidSnapshot("count overflow"))?,
            )
            .ok_or(PathScoreError::InvalidSnapshot("count overflow"))?;
        if bytes.len() != expected {
            return Err(PathScoreError::InvalidSnapshot("length"));
        }
        let mut table = Self::default();
        let mut offset = 12usize;
        for _ in 0..count {
            let key = PathKey::decode(&bytes[offset..offset + PATH_KEY_LEN])
                .ok_or(PathScoreError::InvalidSnapshot("key"))?;
            offset += PATH_KEY_LEN;
            let entry = PathScoreEntry::decode(&bytes[offset..offset + PATH_ENTRY_LEN])
                .map_err(|_| PathScoreError::InvalidSnapshot("entry"))?;
            offset += PATH_ENTRY_LEN;
            table.insert(key, entry);
        }
        Ok(table)
    }
}

//! Bounded persistent quarantine for EVENT envelopes whose payload type is not
//! yet known or whose schema is not yet accepted.
//!
//! Quarantined records are never exposed as validated room state. They are
//! envelope-level verified, deduplicated by EVENT ID, bounded globally and per
//! sender, expire by TTL, and are promoted through the authoritative single
//! writer only after a signed registry supplies their schema.

use core::fmt;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::protocol::envelope::{EnvelopeError, FLAG_EPHEMERAL_NO_STORE, parse_event_envelope_any};
use crate::protocol::registry::{RegistryError, VerifiedRegistry};
use crate::protocol::types::TypeId;
use crate::server::pool::StoragePool;

const QUARANTINE_MAGIC: &[u8; 8] = b"TLOOQ001";

/// Quarantine capacity and retention policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuarantineConfig {
    /// Maximum total envelope bytes stored globally.
    pub max_bytes: usize,
    /// Maximum records stored globally.
    pub max_records: usize,
    /// Maximum records stored per sender public key.
    pub max_per_sender_records: usize,
    /// Maximum envelope bytes stored per sender public key.
    pub max_per_sender_bytes: usize,
    /// Record lifetime in milliseconds.
    pub ttl_ms: u64,
}

impl Default for QuarantineConfig {
    fn default() -> Self {
        Self {
            max_bytes: 4 * 1024 * 1024,
            max_records: 4096,
            max_per_sender_records: 64,
            max_per_sender_bytes: 512 * 1024,
            ttl_ms: 7 * 24 * 60 * 60 * 1000,
        }
    }
}

/// One quarantined raw EVENT envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantineRecord {
    pub id: [u8; 32],
    pub type_id: u16,
    pub sender_pk: [u8; 32],
    pub received_at_ms: u64,
    bytes: Vec<u8>,
}

impl QuarantineRecord {
    /// Exact serialized envelope bytes, preserving the original eid.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Serialized envelope size in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the record has no bytes (never true for stored records).
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// Quarantine store errors.
#[derive(Debug)]
pub enum QuarantineError {
    Io(std::io::Error),
    Corrupt(&'static str),
    Envelope(EnvelopeError),
    NotUnknownType,
    Ephemeral,
    TooLarge,
}

impl fmt::Display for QuarantineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "quarantine I/O error: {error}"),
            Self::Corrupt(reason) => write!(f, "corrupt quarantine file: {reason}"),
            Self::Envelope(error) => write!(f, "quarantine candidate rejected: {error}"),
            Self::NotUnknownType => f.write_str("core EVENT type does not belong in quarantine"),
            Self::Ephemeral => f.write_str("ephemeral EVENT must never be persisted"),
            Self::TooLarge => f.write_str("quarantined envelope exceeds configured bounds"),
        }
    }
}

impl std::error::Error for QuarantineError {}

impl From<std::io::Error> for QuarantineError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<EnvelopeError> for QuarantineError {
    fn from(error: EnvelopeError) -> Self {
        Self::Envelope(error)
    }
}

/// Result of offering an envelope to quarantine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineOutcome {
    Stored([u8; 32]),
    Duplicate([u8; 32]),
}

/// Quarantine counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuarantineStats {
    pub records: usize,
    pub bytes: usize,
    pub evicted_expired: u64,
    pub evicted_capacity: u64,
}

/// Result of a registry-triggered promotion pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PromotionReport {
    pub promoted: usize,
    pub discarded: usize,
    pub retained: usize,
    pub failed: usize,
}

/// Bounded persistent quarantine store.
pub struct QuarantineStore {
    path: Option<PathBuf>,
    config: QuarantineConfig,
    records: BTreeMap<[u8; 32], QuarantineRecord>,
    total_bytes: usize,
    evicted_expired: u64,
    evicted_capacity: u64,
    dirty: bool,
}

impl QuarantineStore {
    /// Create an in-memory bounded store.
    pub fn in_memory(config: QuarantineConfig) -> Self {
        Self {
            path: None,
            config,
            records: BTreeMap::new(),
            total_bytes: 0,
            evicted_expired: 0,
            evicted_capacity: 0,
            dirty: false,
        }
    }

    /// Open or create a persistent quarantine store with default limits.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, QuarantineError> {
        Self::open_with_config(path, QuarantineConfig::default())
    }

    /// Open or create a persistent quarantine store with explicit limits.
    pub fn open_with_config(
        path: impl AsRef<Path>,
        config: QuarantineConfig,
    ) -> Result<Self, QuarantineError> {
        let path = path.as_ref().to_path_buf();
        let mut store = Self {
            path: Some(path.clone()),
            config,
            records: BTreeMap::new(),
            total_bytes: 0,
            evicted_expired: 0,
            evicted_capacity: 0,
            dirty: false,
        };
        if path.exists() {
            store.load()?;
        }
        Ok(store)
    }

    /// Current configuration.
    pub fn config(&self) -> QuarantineConfig {
        self.config
    }

    /// Current record/byte/eviction counters.
    pub fn stats(&self) -> QuarantineStats {
        QuarantineStats {
            records: self.records.len(),
            bytes: self.total_bytes,
            evicted_expired: self.evicted_expired,
            evicted_capacity: self.evicted_capacity,
        }
    }

    /// Look up a record by EVENT id.
    pub fn record(&self, id: &[u8; 32]) -> Option<&QuarantineRecord> {
        self.records.get(id)
    }

    /// All records sorted deterministically by `(received_at_ms, id)`.
    pub fn records_in_order(&self) -> Vec<&QuarantineRecord> {
        let mut records: Vec<&QuarantineRecord> = self.records.values().collect();
        records.sort_by_key(|record| (record.received_at_ms, record.id));
        records
    }

    /// Remove expired records relative to `now_ms`.
    pub fn purge_expired(&mut self, now_ms: u64) -> usize {
        let expired: Vec<[u8; 32]> = self
            .records
            .values()
            .filter(|record| record.received_at_ms.saturating_add(self.config.ttl_ms) <= now_ms)
            .map(|record| record.id)
            .collect();
        let removed = expired.len();
        for id in expired {
            self.remove_record(&id);
        }
        self.evicted_expired = self.evicted_expired.saturating_add(removed as u64);
        removed
    }

    /// Validate envelope-level rules and offer an unknown dynamic EVENT to
    /// quarantine. Malformed, core, and ephemeral envelopes are rejected.
    pub fn offer(
        &mut self,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<QuarantineOutcome, QuarantineError> {
        self.purge_expired(now_ms);
        let (id, type_id, sender_pk) = inspect_candidate(bytes, now_ms)?;
        if self.records.contains_key(&id) {
            return Ok(QuarantineOutcome::Duplicate(id));
        }
        let len = bytes.len();
        let config = self.config;
        if config.max_bytes == 0
            || config.max_records == 0
            || config.max_per_sender_records == 0
            || config.max_per_sender_bytes == 0
            || len > config.max_bytes
            || len > config.max_per_sender_bytes
        {
            return Err(QuarantineError::TooLarge);
        }

        while self.records.len() >= config.max_records {
            if !self.evict_oldest_global() {
                break;
            }
        }
        while self.total_bytes.saturating_add(len) > config.max_bytes {
            if !self.evict_oldest_global() {
                break;
            }
        }
        while self.sender_count(&sender_pk) >= config.max_per_sender_records {
            if !self.evict_oldest_sender(&sender_pk) {
                break;
            }
        }
        while self.sender_bytes(&sender_pk).saturating_add(len) > config.max_per_sender_bytes {
            if !self.evict_oldest_sender(&sender_pk) {
                break;
            }
        }

        let record = QuarantineRecord {
            id,
            type_id,
            sender_pk,
            received_at_ms: now_ms,
            bytes: bytes.to_vec(),
        };
        self.total_bytes += len;
        self.records.insert(id, record);
        self.dirty = true;
        Ok(QuarantineOutcome::Stored(id))
    }

    /// Promote envelopes whose payload schema is active in `registry` into the
    /// authoritative pool through its single writer. Invalid payloads are
    /// discarded; unknown or deprecated types stay opaque.
    pub fn promote_into(
        &mut self,
        now_ms: u64,
        registry: &VerifiedRegistry,
        pool: &mut StoragePool,
    ) -> PromotionReport {
        self.purge_expired(now_ms);
        let mut report = PromotionReport::default();
        let ids: Vec<[u8; 32]> = self.records.keys().copied().collect();
        for id in ids {
            let Some(record) = self.records.get(&id) else {
                continue;
            };
            let type_id = record.type_id;
            let bytes = record.bytes.clone();
            let Some(definition) = registry
                .payload
                .types
                .iter()
                .find(|definition| definition.id == type_id)
            else {
                report.retained += 1;
                continue;
            };
            let Ok(envelope) = parse_event_envelope_any(&bytes) else {
                self.remove_record(&id);
                report.discarded += 1;
                continue;
            };
            if definition
                .schema
                .validate_payload(envelope.payload)
                .is_err()
            {
                self.remove_record(&id);
                report.discarded += 1;
                continue;
            }
            match registry.validate_payload(type_id, envelope.payload) {
                Ok(()) => match pool.append_envelope_with_registry(&bytes, registry) {
                    Ok(_) => {
                        self.remove_record(&id);
                        report.promoted += 1;
                    }
                    Err(_) => {
                        report.failed += 1;
                    }
                },
                Err(RegistryError::TypeDeprecated(_)) => {
                    report.retained += 1;
                }
                Err(_) => {
                    self.remove_record(&id);
                    report.discarded += 1;
                }
            }
        }
        report
    }

    /// Atomically persist the quarantine file if modified.
    pub fn flush(&mut self) -> Result<(), QuarantineError> {
        let Some(path) = self.path.clone() else {
            self.dirty = false;
            return Ok(());
        };
        if !self.dirty {
            return Ok(());
        }
        let tmp_path = path.with_extension("tmp");
        let _ = fs::remove_file(&tmp_path);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(QUARANTINE_MAGIC)?;
        file.write_all(&(self.records.len() as u64).to_le_bytes())?;
        for record in self.records_in_order() {
            file.write_all(&record.received_at_ms.to_le_bytes())?;
            file.write_all(&(record.bytes.len() as u32).to_le_bytes())?;
            file.write_all(&record.bytes)?;
        }
        file.sync_all()?;
        drop(file);
        if let Err(error) = fs::rename(&tmp_path, &path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(error.into());
        }
        self.dirty = false;
        Ok(())
    }

    fn load(&mut self) -> Result<(), QuarantineError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let metadata = fs::metadata(path)?;
        let max_file = self
            .config
            .max_bytes
            .saturating_add(self.config.max_records.saturating_mul(12))
            .saturating_add(64);
        if metadata.len() > max_file as u64 {
            return Err(QuarantineError::Corrupt("file exceeds configured bounds"));
        }
        let bytes = fs::read(path)?;
        if bytes.len() < 16 || &bytes[..8] != QUARANTINE_MAGIC {
            return Err(QuarantineError::Corrupt("bad magic"));
        }
        let count = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        if count > self.config.max_records as u64 {
            return Err(QuarantineError::Corrupt("record count exceeds limit"));
        }
        let mut cursor = 16usize;
        for _ in 0..count {
            let header_end = cursor
                .checked_add(12)
                .ok_or(QuarantineError::Corrupt("truncated record header"))?;
            if bytes.len() < header_end {
                return Err(QuarantineError::Corrupt("truncated record header"));
            }
            let received_at_ms = u64::from_le_bytes(bytes[cursor..cursor + 8].try_into().unwrap());
            let len =
                u32::from_le_bytes(bytes[cursor + 8..cursor + 12].try_into().unwrap()) as usize;
            cursor = header_end;
            let end = cursor
                .checked_add(len)
                .ok_or(QuarantineError::Corrupt("record length overflow"))?;
            if len == 0 || bytes.len() < end {
                return Err(QuarantineError::Corrupt("truncated record body"));
            }
            let record_bytes = &bytes[cursor..end];
            cursor = end;
            let (id, type_id, sender_pk) = inspect_candidate(record_bytes, u64::MAX)
                .map_err(|_| QuarantineError::Corrupt("invalid stored record"))?;
            if self.records.contains_key(&id) {
                return Err(QuarantineError::Corrupt("duplicate stored record"));
            }
            let config = self.config;
            if self.total_bytes.saturating_add(len) > config.max_bytes
                || self.records.len() >= config.max_records
                || self.sender_count(&sender_pk) >= config.max_per_sender_records
                || self.sender_bytes(&sender_pk).saturating_add(len) > config.max_per_sender_bytes
            {
                return Err(QuarantineError::Corrupt("stored records exceed bounds"));
            }
            self.total_bytes += len;
            self.records.insert(
                id,
                QuarantineRecord {
                    id,
                    type_id,
                    sender_pk,
                    received_at_ms,
                    bytes: record_bytes.to_vec(),
                },
            );
        }
        if cursor != bytes.len() {
            return Err(QuarantineError::Corrupt("trailing bytes"));
        }
        Ok(())
    }

    fn sender_count(&self, sender_pk: &[u8; 32]) -> usize {
        self.records
            .values()
            .filter(|record| &record.sender_pk == sender_pk)
            .count()
    }

    fn sender_bytes(&self, sender_pk: &[u8; 32]) -> usize {
        self.records
            .values()
            .filter(|record| &record.sender_pk == sender_pk)
            .map(|record| record.bytes.len())
            .sum()
    }

    fn evict_oldest_global(&mut self) -> bool {
        let Some(id) = self
            .records
            .values()
            .min_by_key(|record| (record.received_at_ms, record.id))
            .map(|record| record.id)
        else {
            return false;
        };
        if self.remove_record(&id).is_some() {
            self.evicted_capacity = self.evicted_capacity.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn evict_oldest_sender(&mut self, sender_pk: &[u8; 32]) -> bool {
        let Some(id) = self
            .records
            .values()
            .filter(|record| &record.sender_pk == sender_pk)
            .min_by_key(|record| (record.received_at_ms, record.id))
            .map(|record| record.id)
        else {
            return false;
        };
        if self.remove_record(&id).is_some() {
            self.evicted_capacity = self.evicted_capacity.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn remove_record(&mut self, id: &[u8; 32]) -> Option<QuarantineRecord> {
        let record = self.records.remove(id)?;
        self.total_bytes = self.total_bytes.saturating_sub(record.bytes.len());
        self.dirty = true;
        Some(record)
    }
}

impl Drop for QuarantineStore {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

fn inspect_candidate(
    bytes: &[u8],
    now_ms: u64,
) -> Result<([u8; 32], u16, [u8; 32]), QuarantineError> {
    let envelope = parse_event_envelope_any(bytes)?;
    if TypeId::from_u16(envelope.header.event_type).is_some() {
        return Err(QuarantineError::NotUnknownType);
    }
    if envelope.header.flags & FLAG_EPHEMERAL_NO_STORE != 0 {
        return Err(QuarantineError::Ephemeral);
    }
    envelope.validate(now_ms)?;
    envelope.verify_depth1()?;
    if envelope.header.sig_depth2 != [0; 64] {
        envelope.verify_depth2()?;
    }
    Ok((
        envelope.eid(),
        envelope.header.event_type,
        envelope.header.sender_pk,
    ))
}

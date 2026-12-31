//! Record-framed flat-log storage pool with a Struct-of-Arrays index.
//!
//! `pool.dat` is pre-allocated with `fallocate` and mapped with `memmap2`.
//! Sequential storage uses the same 4-byte record framing as `.toloo` files:
//! `[record_len: u32 LE][envelope bytes]`. EVENT lifecycle signatures are
//! upgraded in-place through the mutable mapping.

use std::collections::HashSet;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{Ordering, fence};

use memmap2::{MmapMut, MmapOptions};

use crate::protocol::Envelope;
use crate::protocol::chunk::{AuthenticatedChunkDescriptor, RoomChunkManifest};
use crate::protocol::envelope::{
    EVENT_HEADER_BYTES, EventHeader, MAX_ENVELOPE_BYTES, MAX_REPORT_ENVELOPE_BYTES,
    REPORT_PREFIX_BYTES, STATEMENT_PREFIX_BYTES, compute_eid,
};
use crate::protocol::payload::parse_user_status_expires;
use crate::protocol::registry::VerifiedRegistry;
use crate::protocol::types::{EnvelopeClass, TYPE_PRIVATE, TYPE_USER_STATUS};
use crate::protocol::validation::parse_validated_envelope;
use crate::server::archive::{
    ArchiveError, ArchiveManifest, ArchiveManifestEntry, ArchiveRawChunk, ArchiveRecord,
    ArchiveStore, ArchiveWriteRecord, RoomHistoryCursor, TieredConfig, abort_before_transaction,
    begin_compaction_transaction, commit_staged_manifest, finalize_compaction_transaction,
    recover_compaction, swap_compact_pool, write_manifest_staged,
};
use crate::server::metrics::{CostCounter, CostTimer, Metrics};

const DEFAULT_CAPACITY: u64 = 64 * 1024 * 1024;
const DEFAULT_CHECKPOINT_EVERY: u64 = 1024;
const SNAPSHOT_MAGIC: &[u8; 8] = b"TLOOIDX3";
const EMPTY_OFFSET: u64 = u64::MAX;
const RECORD_HEADER_LEN: usize = 4;
const EVENT_OFFSET_COMMIT_TS: usize = 0x96;
const EVENT_OFFSET_SIG_DEPTH2: usize = 0x9E;
const EVENT_OFFSET_SIG_DEPTH3: usize = 0xDE;

#[derive(Debug)]
pub enum PoolError {
    Io(std::io::Error),
    InvalidEnvelope,
    Full,
    OffsetOutOfBounds,
    IndexSnapshot(&'static str),
    Archive(ArchiveError),
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "storage pool I/O error: {error}"),
            Self::InvalidEnvelope => f.write_str("invalid envelope bytes"),
            Self::Full => f.write_str("storage pool is full"),
            Self::OffsetOutOfBounds => f.write_str("storage offset is out of bounds"),
            Self::IndexSnapshot(message) => write!(f, "invalid index snapshot: {message}"),
            Self::Archive(error) => write!(f, "archive storage error: {error}"),
        }
    }
}

impl std::error::Error for PoolError {}

impl From<std::io::Error> for PoolError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ArchiveError> for PoolError {
    fn from(error: ArchiveError) -> Self {
        Self::Archive(error)
    }
}

/// Compaction fault-injection stages for crash-recovery tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompactionFault {
    AfterArchiveStaging,
    AfterTransactionMarker,
    AfterManifestCommit,
    AfterPoolBackup,
}

/// Result counters for one tiered compaction cutover.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompactionReport {
    pub archived_records: u64,
    pub archived_bytes: u64,
    pub segments_created: u64,
    pub retained_hot_records: u64,
    pub retained_hot_bytes: u64,
}

/// One reconstructed room-history page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomHistoryPage {
    pub records: Vec<ArchiveRecord>,
    pub has_more: bool,
}

/// Tiered storage statistics exposed for dashboards and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TieredStats {
    pub hot_records: usize,
    pub hot_bytes: u64,
    pub archive_segments: usize,
    pub archive_records: u64,
    pub archive_bytes: u64,
    pub cache_bytes: usize,
}

/// Flat Struct-of-Arrays open-addressed hash table.
struct FlatIndex {
    eids: Box<[u64]>,
    offsets: Box<[u64]>,
    len: usize,
    mask: usize,
}

impl FlatIndex {
    fn with_capacity_power_of_two(capacity: usize) -> Self {
        let capacity = capacity.max(16).next_power_of_two();
        Self {
            eids: vec![0u64; capacity].into_boxed_slice(),
            offsets: vec![EMPTY_OFFSET; capacity].into_boxed_slice(),
            len: 0,
            mask: capacity - 1,
        }
    }

    fn capacity(&self) -> usize {
        self.offsets.len()
    }

    fn fingerprint(eid: &[u8; 32]) -> u64 {
        u64::from_le_bytes(eid[..8].try_into().unwrap())
    }

    fn slot_for(&self, fingerprint: u64) -> usize {
        (fingerprint as usize) & self.mask
    }

    fn find(&self, fingerprint: u64) -> Option<u64> {
        let mut slot = self.slot_for(fingerprint);
        loop {
            let offset = self.offsets[slot];
            if offset == EMPTY_OFFSET {
                return None;
            }
            if self.eids[slot] == fingerprint {
                return Some(offset);
            }
            slot = (slot + 1) & self.mask;
        }
    }

    fn insert(&mut self, fingerprint: u64, offset: u64) -> Option<u64> {
        if (self.len + 1) * 10 >= self.capacity() * 7 {
            self.grow();
        }
        let mut slot = self.slot_for(fingerprint);
        loop {
            let existing = self.offsets[slot];
            if existing == EMPTY_OFFSET {
                self.eids[slot] = fingerprint;
                self.offsets[slot] = offset;
                self.len += 1;
                return None;
            }
            if self.eids[slot] == fingerprint {
                return Some(existing);
            }
            slot = (slot + 1) & self.mask;
        }
    }

    fn grow(&mut self) {
        let new_capacity = self.capacity() * 2;
        let old_eids =
            std::mem::replace(&mut self.eids, vec![0u64; new_capacity].into_boxed_slice());
        let old_offsets = std::mem::replace(
            &mut self.offsets,
            vec![EMPTY_OFFSET; new_capacity].into_boxed_slice(),
        );
        self.mask = self.offsets.len() - 1;
        self.len = 0;
        for (fingerprint, offset) in old_eids.into_iter().zip(old_offsets) {
            if offset != EMPTY_OFFSET {
                self.insert(fingerprint, offset);
            }
        }
    }

    fn entries(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.eids
            .iter()
            .copied()
            .zip(self.offsets.iter().copied())
            .filter(|(_, offset)| *offset != EMPTY_OFFSET)
    }
}

/// Storage pool statistics for TUI/daemon status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolStats {
    pub capacity_bytes: u64,
    pub data_end: u64,
    pub envelope_count: usize,
    pub index_slots: usize,
}

/// Zero-copy `pool.dat` mapping and flat in-RAM index.
pub struct StoragePool {
    _file: File,
    mmap: MmapMut,
    capacity: u64,
    data_end: u64,
    index: FlatIndex,
    snapshot_path: PathBuf,
    checkpoint_every: u64,
    appended_since_checkpoint: u64,
    registry: Option<VerifiedRegistry>,
    path: PathBuf,
    tiered: TieredConfig,
    archive: ArchiveStore,
    max_disk_bytes: u64,
    metrics: Option<std::sync::Arc<Metrics>>,
}

impl StoragePool {
    /// Open or create a pool with the default 64 MiB capacity and `index.snap`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PoolError> {
        let path = path.as_ref();
        let snapshot_path = path.with_file_name("index.snap");
        Self::open_with_snapshot(path, snapshot_path, DEFAULT_CAPACITY)
    }

    /// Open or create a pre-allocated pool of at least `capacity` bytes.
    pub fn open_with_capacity(path: impl AsRef<Path>, capacity: u64) -> Result<Self, PoolError> {
        let path = path.as_ref();
        let snapshot_path = path.with_extension("snap");
        Self::open_with_snapshot(path, snapshot_path, capacity)
    }

    /// Open or create a pool with an explicit snapshot path.
    pub fn open_with_snapshot(
        path: impl AsRef<Path>,
        snapshot_path: impl AsRef<Path>,
        capacity: u64,
    ) -> Result<Self, PoolError> {
        Self::open_with_registry(path, snapshot_path, capacity, None)
    }

    /// Open or create a pool with an accepted dynamic type registry used to
    /// validate dynamic EVENT records during index rebuild and appends.
    pub fn open_with_registry(
        path: impl AsRef<Path>,
        snapshot_path: impl AsRef<Path>,
        capacity: u64,
        registry: Option<VerifiedRegistry>,
    ) -> Result<Self, PoolError> {
        Self::open_tiered_with_snapshot(
            path,
            snapshot_path,
            capacity,
            registry,
            TieredConfig::disabled(),
        )
    }

    /// Open a tiered pool with the default snapshot path.
    pub fn open_tiered(
        path: impl AsRef<Path>,
        capacity: u64,
        registry: Option<VerifiedRegistry>,
        tiered: TieredConfig,
    ) -> Result<Self, PoolError> {
        let path = path.as_ref();
        let snapshot_path = path.with_extension("snap");
        Self::open_tiered_with_snapshot(path, snapshot_path, capacity, registry, tiered)
    }

    /// Open a tiered pool with an explicit snapshot path and archive config.
    pub fn open_tiered_with_snapshot(
        path: impl AsRef<Path>,
        snapshot_path: impl AsRef<Path>,
        capacity: u64,
        registry: Option<VerifiedRegistry>,
        tiered: TieredConfig,
    ) -> Result<Self, PoolError> {
        let path = path.as_ref().to_path_buf();
        let snapshot_path = snapshot_path.as_ref().to_path_buf();
        if tiered.enabled {
            recover_compaction(&path, &snapshot_path, &tiered)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        let existing_len = file.metadata()?.len();
        let capacity = capacity
            .max(existing_len)
            .max((MAX_ENVELOPE_BYTES + RECORD_HEADER_LEN) as u64);

        let fd = file.as_raw_fd();
        let ret = unsafe { libc::fallocate(fd, 0, 0, capacity as libc::off_t) };
        if ret != 0 {
            file.set_len(capacity)?;
        }
        let mmap = unsafe { MmapOptions::new().len(capacity as usize).map_mut(&file)? };
        let metrics = tiered
            .metrics_enabled
            .then(|| std::sync::Arc::new(Metrics::new()));
        let archive = ArchiveStore::open(&path, &tiered, metrics.clone())?;

        let mut pool = Self {
            _file: file,
            mmap,
            capacity,
            data_end: 0,
            index: FlatIndex::with_capacity_power_of_two(16),
            snapshot_path,
            checkpoint_every: DEFAULT_CHECKPOINT_EVERY,
            appended_since_checkpoint: 0,
            registry,
            path,
            tiered,
            archive,
            max_disk_bytes: capacity,
            metrics,
        };
        if !pool.load_snapshot() {
            pool.rebuild_index_from_pool()?;
        }
        Ok(pool)
    }

    /// Set how many successful appends trigger an automatic index snapshot.
    pub fn set_checkpoint_every(&mut self, every: u64) {
        self.checkpoint_every = every.max(1);
    }

    /// Replace the accepted dynamic registry used for validation.
    pub fn set_registry(&mut self, registry: Option<VerifiedRegistry>) {
        self.registry = registry;
    }

    /// Enforce a maximum logical pool disk size (also bounds ring-mode wraps).
    pub fn set_max_pool_bytes(&mut self, max_bytes: u64) {
        self.max_disk_bytes = max_bytes.max(RECORD_HEADER_LEN as u64 + 1);
    }

    pub fn max_pool_bytes(&self) -> u64 {
        self.capacity.min(self.max_disk_bytes)
    }

    pub fn stats(&self) -> PoolStats {
        PoolStats {
            capacity_bytes: self.capacity,
            data_end: self.data_end,
            envelope_count: self.index.len,
            index_slots: self.index.capacity(),
        }
    }

    /// Append an envelope record unless its content-addressed ID already exists.
    pub fn append_envelope(&mut self, bytes: &[u8]) -> Result<u64, PoolError> {
        self.append_envelope_validated(bytes, None)
    }

    /// Append an envelope record validating dynamic EVENT payloads against an
    /// explicit accepted registry.
    pub fn append_envelope_with_registry(
        &mut self,
        bytes: &[u8],
        registry: &VerifiedRegistry,
    ) -> Result<u64, PoolError> {
        self.append_envelope_validated(bytes, Some(registry))
    }

    fn append_envelope_validated(
        &mut self,
        bytes: &[u8],
        registry: Option<&VerifiedRegistry>,
    ) -> Result<u64, PoolError> {
        if bytes.is_empty() || bytes.len() > MAX_REPORT_ENVELOPE_BYTES {
            return Err(PoolError::InvalidEnvelope);
        }
        let (id, incoming_event) = {
            let envelope = parse_validated_envelope(bytes, registry.or(self.registry.as_ref()))
                .map_err(|_| PoolError::InvalidEnvelope)?;
            let id = envelope.id();
            let incoming_event = match &envelope {
                Envelope::Event(event) => Some((
                    event.depth(),
                    event.header.commit_ts_ms,
                    event.header.sig_depth2,
                    event.header.sig_depth3,
                )),
                _ => None,
            };
            (id, incoming_event)
        };
        let fingerprint = FlatIndex::fingerprint(&id);
        if let Some(offset) = self.index.find(fingerprint) {
            if let Some((depth, commit_ts_ms, sig2, sig3)) = incoming_event {
                let stored = self.envelope_at(offset)?;
                if stored.len() >= EVENT_HEADER_BYTES {
                    let stored_header = EventHeader::decode(&stored[..EVENT_HEADER_BYTES])
                        .map_err(|_| PoolError::InvalidEnvelope)?;
                    let stored_depth = if stored_header.sig_depth3 != [0; 64] {
                        3
                    } else if stored_header.sig_depth2 != [0; 64] {
                        2
                    } else {
                        1
                    };
                    if depth > stored_depth {
                        self.upgrade_lifecycle(offset, commit_ts_ms, &sig2, &sig3)?;
                    }
                }
            }
            // Duplicate equal/lower depth is dropped without touching stored bytes.
            return Ok(offset);
        }
        let record_len = (RECORD_HEADER_LEN as u64)
            .checked_add(bytes.len() as u64)
            .ok_or(PoolError::Full)?;
        let limit = self.max_pool_bytes();
        let mut offset = self.data_end;
        let mut end = offset.checked_add(record_len).ok_or(PoolError::Full)?;
        if end > limit {
            if self.tiered.ring_mode && record_len <= limit {
                let _ = std::fs::remove_file(&self.snapshot_path);
                offset = 0;
                end = record_len;
                self.data_end = 0;
                self.index = FlatIndex::with_capacity_power_of_two(16);
                self.appended_since_checkpoint = self.checkpoint_every;
            } else {
                return Err(PoolError::Full);
            }
        }

        let start = offset as usize;
        self.mmap[start..start + RECORD_HEADER_LEN]
            .copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        self.mmap[start + RECORD_HEADER_LEN..end as usize].copy_from_slice(bytes);
        fence(Ordering::Release);
        self.data_end = end;
        if self.tiered.ring_mode && end + RECORD_HEADER_LEN as u64 <= limit {
            let stop = (end + RECORD_HEADER_LEN as u64) as usize;
            self.mmap[end as usize..stop].fill(0);
        }
        self.index.insert(fingerprint, offset);
        self.appended_since_checkpoint += 1;
        if let Some(metrics) = &self.metrics {
            metrics.add_disk_write(record_len);
        }
        if self.appended_since_checkpoint >= self.checkpoint_every {
            self.checkpoint()?;
        }
        Ok(offset)
    }

    /// Return the stored envelope bytes for a record offset.
    pub fn envelope_at(&self, offset: u64) -> Result<&[u8], PoolError> {
        if offset
            .checked_add(RECORD_HEADER_LEN as u64)
            .is_none_or(|end| end > self.data_end)
        {
            return Err(PoolError::OffsetOutOfBounds);
        }
        let start = offset as usize;
        let len = u32::from_le_bytes(
            self.mmap[start..start + RECORD_HEADER_LEN]
                .try_into()
                .map_err(|_| PoolError::OffsetOutOfBounds)?,
        ) as u64;
        if len == 0 || len > MAX_REPORT_ENVELOPE_BYTES as u64 {
            return Err(PoolError::InvalidEnvelope);
        }
        let data_start = offset + RECORD_HEADER_LEN as u64;
        let end = data_start
            .checked_add(len)
            .ok_or(PoolError::OffsetOutOfBounds)?;
        if end > self.data_end {
            return Err(PoolError::OffsetOutOfBounds);
        }
        Ok(&self.mmap[data_start as usize..end as usize])
    }

    /// Find a stored envelope record offset by its 32-byte ID.
    pub fn lookup_eid(&self, id: &[u8; 32]) -> Option<u64> {
        self.index.find(FlatIndex::fingerprint(id))
    }

    /// Upgrade EVENT lifecycle fields in-place through the mapping.
    /// Strictly monotonic: equal or lower depth is rejected and never overwrites
    /// existing `sig_depth2`, `sig_depth3`, or `commit_ts_ms`.
    pub fn upgrade_lifecycle(
        &mut self,
        offset: u64,
        commit_ts_ms: u64,
        sig_depth2: &[u8; 64],
        sig_depth3: &[u8; 64],
    ) -> Result<(), PoolError> {
        let envelope = self.envelope_at(offset)?;
        if envelope.len() < EVENT_HEADER_BYTES
            || EnvelopeClass::from_type_id(u16::from_le_bytes([envelope[0], envelope[1]]))
                != Some(EnvelopeClass::Event)
        {
            return Err(PoolError::InvalidEnvelope);
        }
        let stored_header = EventHeader::decode(&envelope[..EVENT_HEADER_BYTES])
            .map_err(|_| PoolError::InvalidEnvelope)?;
        let stored_depth = if stored_header.sig_depth3 != [0; 64] {
            3
        } else if stored_header.sig_depth2 != [0; 64] {
            2
        } else {
            1
        };
        let new_depth = if *sig_depth3 != [0; 64] {
            3
        } else if *sig_depth2 != [0; 64] {
            2
        } else {
            1
        };
        if new_depth <= stored_depth {
            return Err(PoolError::InvalidEnvelope);
        }
        if stored_header.event_type == TYPE_PRIVATE {
            if *sig_depth2 != [0; 64] {
                return Err(PoolError::InvalidEnvelope);
            }
        } else if *sig_depth3 != [0; 64] {
            return Err(PoolError::InvalidEnvelope);
        }
        let base = offset as usize + RECORD_HEADER_LEN;
        self.mmap[base + EVENT_OFFSET_COMMIT_TS..base + EVENT_OFFSET_COMMIT_TS + 8]
            .copy_from_slice(&commit_ts_ms.to_le_bytes());
        self.mmap[base + EVENT_OFFSET_SIG_DEPTH2..base + EVENT_OFFSET_SIG_DEPTH2 + 64]
            .copy_from_slice(sig_depth2);
        self.mmap[base + EVENT_OFFSET_SIG_DEPTH3..base + EVENT_OFFSET_SIG_DEPTH3 + 64]
            .copy_from_slice(sig_depth3);
        fence(Ordering::Release);
        Ok(())
    }

    fn envelope_prefix_len(bytes: &[u8]) -> Result<usize, PoolError> {
        if bytes.len() < 2 {
            return Err(PoolError::InvalidEnvelope);
        }
        let type_id = u16::from_le_bytes([bytes[0], bytes[1]]);
        let class = EnvelopeClass::from_type_id(type_id).ok_or(PoolError::InvalidEnvelope)?;
        let prefix = match class {
            EnvelopeClass::Event => EVENT_HEADER_BYTES,
            EnvelopeClass::Report => REPORT_PREFIX_BYTES,
            EnvelopeClass::User
            | EnvelopeClass::Trust
            | EnvelopeClass::Room
            | EnvelopeClass::Directory => STATEMENT_PREFIX_BYTES,
        };
        if bytes.len() < prefix {
            return Err(PoolError::InvalidEnvelope);
        }
        Ok(prefix)
    }

    fn wipe_payload_at(&mut self, offset: u64) -> Result<bool, PoolError> {
        let envelope = self.envelope_at(offset)?;
        let prefix = Self::envelope_prefix_len(envelope)?;
        let payload_len = envelope.len().saturating_sub(prefix);
        if payload_len == 0 {
            return Ok(false);
        }
        let start = offset as usize + RECORD_HEADER_LEN + prefix;
        let end = start + payload_len;
        if self.mmap[start..end].iter().all(|byte| *byte == 0) {
            return Ok(false);
        }
        self.mmap[start..end].fill(0);
        fence(Ordering::Release);
        self.appended_since_checkpoint = self.appended_since_checkpoint.saturating_add(1);
        Ok(true)
    }

    /// Zero-overwrite an envelope's payload bytes in-place while preserving
    /// record framing and SoA index slot alignment.
    pub fn wipe_payload_in_place(&mut self, offset: u64) -> Result<(), PoolError> {
        if self.wipe_payload_at(offset)? {
            self.checkpoint()?;
        }
        Ok(())
    }

    /// Zero-overwrite the payload for a stored envelope id (e.g. Tier-1
    /// HardBan targeting an EVENT or Private eid). Returns whether it existed.
    pub fn wipe_payload_for_eid(&mut self, eid: &[u8; 32]) -> Result<bool, PoolError> {
        let Some(offset) = self.lookup_eid(eid) else {
            return Ok(false);
        };
        let wiped = self.wipe_payload_at(offset)?;
        if wiped {
            self.checkpoint()?;
        }
        Ok(true)
    }

    /// Purge expired `UserStatus` envelopes by zero-overwriting their payloads.
    pub fn purge_expired_user_statuses(&mut self, now_ms: u64) -> Result<usize, PoolError> {
        let mut offsets = Vec::new();
        let mut offset = 0u64;
        while offset
            .checked_add(RECORD_HEADER_LEN as u64)
            .is_some_and(|end| end <= self.data_end)
        {
            let start = offset as usize;
            let len = u32::from_le_bytes(
                self.mmap[start..start + RECORD_HEADER_LEN]
                    .try_into()
                    .unwrap(),
            ) as u64;
            if len == 0 || len > MAX_REPORT_ENVELOPE_BYTES as u64 {
                break;
            }
            let data_start = offset + RECORD_HEADER_LEN as u64;
            let end = data_start + len;
            if end > self.data_end {
                break;
            }
            let bytes = &self.mmap[data_start as usize..end as usize];
            if bytes.len() >= 2
                && u16::from_le_bytes([bytes[0], bytes[1]]) == TYPE_USER_STATUS
                && let Some(parsed) = parse_validated_envelope(bytes, self.registry.as_ref()).ok()
                && let Envelope::Statement(statement) = parsed
                && let Ok(expires) = parse_user_status_expires(statement.payload)
                && expires != 0
                && now_ms > expires
            {
                offsets.push(offset);
            }
            offset = end;
        }
        let mut purged = 0usize;
        for offset in offsets {
            if self.wipe_payload_at(offset)? {
                purged += 1;
            }
        }
        if purged > 0 {
            self.checkpoint()?;
        }
        Ok(purged)
    }

    pub fn tiered_config(&self) -> &TieredConfig {
        &self.tiered
    }

    pub fn metrics(&self) -> Option<&std::sync::Arc<Metrics>> {
        self.metrics.as_ref()
    }

    pub fn metrics_snapshot(&self) -> Option<CostCounter> {
        self.metrics.as_ref().map(|metrics| metrics.snapshot())
    }

    pub fn record_network(&self, rx_bytes: u64, tx_bytes: u64, frames: u64) {
        if let Some(metrics) = &self.metrics {
            metrics.add_network(rx_bytes, tx_bytes, frames);
        }
    }

    pub fn reset_metrics(&self) {
        if let Some(metrics) = &self.metrics {
            metrics.reset();
        }
    }

    pub fn archive_manifest(&self) -> &[ArchiveManifestEntry] {
        self.archive.manifest()
    }

    pub fn latest_raw_chunk(
        &self,
        room_or_tag: &[u8; 32],
        before_timestamp_ms: Option<u64>,
    ) -> Result<Option<ArchiveRawChunk>, PoolError> {
        if !self.tiered.enabled {
            return Ok(None);
        }
        Ok(self
            .archive
            .latest_raw_chunk(room_or_tag, before_timestamp_ms)?)
    }

    pub fn raw_chunk_file_path(&self, chunk: &ArchiveRawChunk) -> std::path::PathBuf {
        self.archive.chunk_file_path(chunk)
    }

    pub fn read_raw_chunk_into(
        &self,
        chunk: &ArchiveRawChunk,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, PoolError> {
        Ok(self.archive.read_raw_chunk_into(chunk, offset, out)?)
    }

    /// Resolve the exact immutable chunk addressed by an authenticated resume
    /// request (segment_id + chunk_offset + stored_len + checksum).
    pub fn raw_chunk_range(
        &self,
        segment_id: u64,
        chunk_offset: u64,
        stored_len: u32,
        expected_checksum: [u8; 32],
    ) -> Result<Option<ArchiveRawChunk>, PoolError> {
        if !self.tiered.enabled {
            return Ok(None);
        }
        Ok(self.archive.find_raw_chunk_by_range(
            segment_id,
            chunk_offset,
            stored_len,
            expected_checksum,
        )?)
    }

    pub fn authenticate_raw_chunk(
        &self,
        chunk: &ArchiveRawChunk,
    ) -> Result<AuthenticatedChunkDescriptor, PoolError> {
        Ok(self.archive.authenticate_chunk(chunk)?)
    }

    pub fn archive_signer_public(&self) -> [u8; 32] {
        self.archive.chunk_signer_public()
    }

    pub fn room_chunk_manifest(
        &self,
        stream_id: &[u8; 32],
        bucket_day: i64,
    ) -> Result<RoomChunkManifest, PoolError> {
        Ok(self.archive.room_chunk_manifest(stream_id, bucket_day)?)
    }

    pub fn tiered_stats(&self) -> TieredStats {
        let entries = self.archive.manifest();
        TieredStats {
            hot_records: self.index.len,
            hot_bytes: self.data_end,
            archive_segments: entries.len(),
            archive_records: entries.iter().map(|entry| entry.record_count).sum(),
            archive_bytes: entries.iter().map(|entry| entry.file_size).sum(),
            cache_bytes: self.archive.cache_bytes(),
        }
    }

    /// Tail-first room history page spanning live hot `pool.dat` and all
    /// immutable archive segments. Random-date access only touches the matching
    /// day footer plus one compressed chunk per room segment.
    pub fn room_slice(
        &self,
        room_or_tag: &[u8; 32],
        before: Option<RoomHistoryCursor>,
        limit: usize,
    ) -> Result<RoomHistoryPage, PoolError> {
        self.room_slice_inner(room_or_tag, before, limit)
    }

    fn room_slice_inner(
        &self,
        room_or_tag: &[u8; 32],
        before: Option<RoomHistoryCursor>,
        limit: usize,
    ) -> Result<RoomHistoryPage, PoolError> {
        if limit == 0 {
            return Ok(RoomHistoryPage {
                records: Vec::new(),
                has_more: false,
            });
        }
        let query_limit = limit.saturating_add(1);
        let mut candidates = if self.tiered.enabled {
            self.archive
                .room_records(room_or_tag, before, query_limit)?
        } else {
            Vec::new()
        };
        candidates.extend(self.hot_room_records(room_or_tag, before, query_limit)?);
        candidates.sort_by_key(|record| std::cmp::Reverse((record.timestamp_ms, record.eid)));
        let mut seen = HashSet::with_capacity(candidates.len());
        let mut records = Vec::with_capacity(limit.min(candidates.len()));
        for record in candidates {
            if seen.insert(record.eid) {
                records.push(record);
            }
        }
        let has_more = records.len() > limit;
        records.truncate(limit);
        if let Some(metrics) = &self.metrics {
            metrics.add_envelope_rebuilds(records.len() as u64);
        }
        Ok(RoomHistoryPage { records, has_more })
    }

    fn hot_room_records(
        &self,
        room_or_tag: &[u8; 32],
        before: Option<RoomHistoryCursor>,
        limit: usize,
    ) -> Result<Vec<ArchiveRecord>, PoolError> {
        let mut records = Vec::new();
        let mut offset = 0u64;
        while offset + RECORD_HEADER_LEN as u64 <= self.data_end {
            let start = offset as usize;
            let len = u32::from_le_bytes(
                self.mmap[start..start + RECORD_HEADER_LEN]
                    .try_into()
                    .unwrap(),
            ) as u64;
            if len == 0 || len > MAX_REPORT_ENVELOPE_BYTES as u64 {
                return Err(PoolError::InvalidEnvelope);
            }
            let data_start = offset + RECORD_HEADER_LEN as u64;
            let end = data_start
                .checked_add(len)
                .ok_or(PoolError::InvalidEnvelope)?;
            if end > self.data_end {
                return Err(PoolError::InvalidEnvelope);
            }
            let bytes = &self.mmap[data_start as usize..end as usize];
            if let Some((timestamp_ms, stream_id, eid)) = event_record_meta(bytes)
                && stream_id == *room_or_tag
            {
                let cursor_allows = before
                    .is_none_or(|cursor| (timestamp_ms, eid) < (cursor.timestamp_ms, cursor.eid));
                if cursor_allows {
                    records.push(ArchiveRecord {
                        timestamp_ms,
                        eid,
                        envelope: bytes.to_vec(),
                    });
                }
            }
            offset = end;
        }
        records.sort_by_key(|record| std::cmp::Reverse((record.timestamp_ms, record.eid)));
        records.truncate(limit);
        Ok(records)
    }

    /// Compact cold hot-tier records into immutable archive segments and
    /// atomically swap in the retained hot tail.
    pub fn compact(&mut self, now_ms: u64) -> Result<CompactionReport, PoolError> {
        self.compact_with_fault(now_ms, None)
    }

    /// Compaction entry with optional crash-injection stage for recovery tests.
    pub fn compact_with_fault(
        &mut self,
        now_ms: u64,
        fault: Option<CompactionFault>,
    ) -> Result<CompactionReport, PoolError> {
        let timer = CostTimer::start(self.metrics.as_ref());
        let result = self.compact_with_fault_inner(now_ms, fault);
        if let Some(metrics) = &self.metrics {
            if let Ok(report) = &result {
                metrics.add_disk_read(self.data_end.min(self.capacity));
                metrics.add_disk_write(report.retained_hot_bytes);
            }
        }
        timer.finish(result.is_err());
        result
    }

    fn compact_with_fault_inner(
        &mut self,
        now_ms: u64,
        fault: Option<CompactionFault>,
    ) -> Result<CompactionReport, PoolError> {
        if !self.tiered.enabled {
            return Ok(CompactionReport::default());
        }
        let mut metas: Vec<HotRecordMeta> = Vec::new();
        let mut offset = 0u64;
        while offset + RECORD_HEADER_LEN as u64 <= self.data_end {
            let start = offset as usize;
            let len = u32::from_le_bytes(
                self.mmap[start..start + RECORD_HEADER_LEN]
                    .try_into()
                    .unwrap(),
            ) as u64;
            if len == 0 || len > MAX_REPORT_ENVELOPE_BYTES as u64 {
                return Err(PoolError::InvalidEnvelope);
            }
            let data_start = offset + RECORD_HEADER_LEN as u64;
            let end = data_start
                .checked_add(len)
                .ok_or(PoolError::InvalidEnvelope)?;
            if end > self.data_end {
                return Err(PoolError::InvalidEnvelope);
            }
            let bytes = &self.mmap[data_start as usize..end as usize];
            let (timestamp_ms, stream_id, eid) = record_meta(bytes, self.registry.as_ref())?;
            metas.push(HotRecordMeta {
                offset,
                len: len as u32,
                timestamp_ms,
                stream_id,
                eid,
            });
            offset = end;
        }
        if metas.is_empty() {
            return Ok(CompactionReport::default());
        }
        let cutoff = if now_ms == 0 {
            0
        } else {
            now_ms.saturating_sub(self.tiered.hot_retention_ms)
        };
        let mut eligible = vec![false; metas.len()];
        let mut archived_bytes = 0u64;
        for (index, meta) in metas.iter().enumerate() {
            if meta.timestamp_ms <= cutoff {
                eligible[index] = true;
                archived_bytes = archived_bytes.saturating_add(meta.len as u64 + 4);
            }
        }
        let mut remaining_bytes = self.data_end.saturating_sub(archived_bytes);
        if self.data_end > self.tiered.hot_max_bytes && remaining_bytes > self.tiered.hot_max_bytes
        {
            let target = self
                .tiered
                .hot_max_bytes
                .saturating_mul(3)
                .checked_div(4)
                .unwrap_or(self.tiered.hot_max_bytes);
            let mut order: Vec<usize> = metas
                .iter()
                .enumerate()
                .filter(|(index, _)| !eligible[*index])
                .map(|(index, _)| index)
                .collect();
            order.sort_by_key(|index| {
                (
                    metas[*index].timestamp_ms,
                    metas[*index].eid,
                    metas[*index].offset,
                )
            });
            for index in order {
                if remaining_bytes <= target {
                    break;
                }
                eligible[index] = true;
                archived_bytes = archived_bytes.saturating_add(metas[index].len as u64 + 4);
                remaining_bytes = remaining_bytes.saturating_sub(metas[index].len as u64 + 4);
            }
        }
        if !eligible.iter().any(|value| *value) {
            return Ok(CompactionReport::default());
        }

        let mut days: std::collections::BTreeMap<i64, Vec<usize>> =
            std::collections::BTreeMap::new();
        for (index, meta) in metas.iter().enumerate() {
            if eligible[index] {
                days.entry(crate::server::archive::archive_bucket_day(
                    meta.timestamp_ms,
                ))
                .or_default()
                .push(index);
            }
        }
        let mut archived_entries = Vec::new();
        let mut archived_records = 0u64;
        for (bucket_day, mut indices) in days {
            indices.sort_by_key(|index| {
                (
                    metas[*index].stream_id,
                    metas[*index].timestamp_ms,
                    metas[*index].eid,
                    metas[*index].offset,
                )
            });
            let mut records: Vec<ArchiveWriteRecord<'_>> = Vec::with_capacity(indices.len());
            for index in &indices {
                let meta = &metas[*index];
                let start = (meta.offset + RECORD_HEADER_LEN as u64) as usize;
                let end = start + meta.len as usize;
                records.push(ArchiveWriteRecord {
                    stream_id: meta.stream_id,
                    timestamp_ms: meta.timestamp_ms,
                    eid: meta.eid,
                    envelope: &self.mmap[start..end],
                });
            }
            let mut entries = self.archive.write_bucket_day(bucket_day, &records)?;
            archived_records += records.len() as u64;
            archived_entries.append(&mut entries);
        }
        let segments_created = archived_entries.len() as u64;
        let mut new_manifest = ArchiveManifest {
            entries: self.archive.manifest().to_vec(),
        };
        new_manifest.upsert(archived_entries.clone());

        // Stage the new hot pool and the new manifest without touching the
        // active pool or manifest.
        let compact_path = self.path.with_extension("compact");
        let mut staged_pool = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&compact_path)?;
        let retained_count = metas.len().saturating_sub(archived_records as usize);
        let mut new_index = FlatIndex::with_capacity_power_of_two((retained_count * 3).max(16));
        let mut new_data_end = 0u64;
        let mut retained_records = 0u64;
        for (index, meta) in metas.iter().enumerate() {
            if eligible[index] {
                continue;
            }
            let start = (meta.offset + RECORD_HEADER_LEN as u64) as usize;
            let end = start + meta.len as usize;
            let bytes = &self.mmap[start..end];
            staged_pool.write_all(&meta.len.to_le_bytes())?;
            staged_pool.write_all(bytes)?;
            new_index.insert(FlatIndex::fingerprint(&meta.eid), new_data_end);
            new_data_end = new_data_end.saturating_add(meta.len as u64 + 4);
            retained_records += 1;
        }
        staged_pool.sync_all()?;
        drop(staged_pool);
        if new_data_end > self.capacity {
            abort_before_transaction(&self.path)?;
            return Err(PoolError::Full);
        }
        let archive_dir = self.archive.archive_dir().to_path_buf();
        let staged_manifest_path = archive_dir.join("manifest.idx.new");
        write_manifest_staged(&staged_manifest_path, &new_manifest)?;
        if fault == Some(CompactionFault::AfterArchiveStaging) {
            return Err(ArchiveError::Interrupted("after archive staging").into());
        }
        let segment_ids: Vec<u64> = archived_entries
            .iter()
            .map(|entry| entry.segment_id)
            .collect();
        begin_compaction_transaction(&self.path, &segment_ids)?;
        if fault == Some(CompactionFault::AfterTransactionMarker) {
            return Err(ArchiveError::Interrupted("after transaction marker").into());
        }
        commit_staged_manifest(&archive_dir)?;
        if fault == Some(CompactionFault::AfterManifestCommit) {
            return Err(ArchiveError::Interrupted("after manifest commit").into());
        }
        let backup_path = self.path.with_extension("old");
        if self.path.exists() {
            std::fs::rename(&self.path, &backup_path)?;
        }
        if fault == Some(CompactionFault::AfterPoolBackup) {
            return Err(ArchiveError::Interrupted("after pool backup").into());
        }
        swap_compact_pool(&self.path, &backup_path)?;
        finalize_compaction_transaction(&self.path, &self.snapshot_path, &self.tiered)?;

        // Re-open the active hot file with the retained tail and rebuild the
        // live mmap/index in memory.
        let file = OpenOptions::new().read(true).write(true).open(&self.path)?;
        let fd = file.as_raw_fd();
        let ret = unsafe { libc::fallocate(fd, 0, 0, self.capacity as libc::off_t) };
        if ret != 0 {
            file.set_len(self.capacity)?;
        }
        let mmap = unsafe {
            MmapOptions::new()
                .len(self.capacity as usize)
                .map_mut(&file)?
        };
        self._file = file;
        self.mmap = mmap;
        self.data_end = new_data_end;
        self.index = new_index;
        self.appended_since_checkpoint = 0;
        self.archive.set_manifest(new_manifest);
        self.checkpoint()?;

        Ok(CompactionReport {
            archived_records,
            archived_bytes,
            segments_created,
            retained_hot_records: retained_records,
            retained_hot_bytes: new_data_end,
        })
    }

    /// Write an atomic `index.snap` checkpoint next to the pool file.
    ///
    /// The snapshot carries a BLAKE3 hash of the active `pool.dat` prefix and
    /// a self-checksum. On startup a stale/torn snapshot falls back to a full
    /// pool scan that truncates any partial torn write.
    pub fn checkpoint(&mut self) -> Result<(), PoolError> {
        let tmp_path = self.snapshot_path.with_extension("snap.tmp");
        let tail_checksum = *blake3::hash(&self.mmap[..self.data_end as usize]).as_bytes();
        let mut bytes = Vec::with_capacity(8 + 24 + self.index.len.saturating_mul(16) + 64);
        bytes.extend_from_slice(SNAPSHOT_MAGIC);
        bytes.extend_from_slice(&self.capacity.to_le_bytes());
        bytes.extend_from_slice(&self.data_end.to_le_bytes());
        bytes.extend_from_slice(&(self.index.len as u64).to_le_bytes());
        for (fingerprint, offset) in self.index.entries() {
            bytes.extend_from_slice(&fingerprint.to_le_bytes());
            bytes.extend_from_slice(&offset.to_le_bytes());
        }
        bytes.extend_from_slice(&tail_checksum);
        let snapshot_checksum = blake3::hash(&bytes);
        bytes.extend_from_slice(snapshot_checksum.as_bytes());
        let mut tmp = File::create(&tmp_path)?;
        tmp.write_all(&bytes)?;
        tmp.sync_all()?;
        std::fs::rename(&tmp_path, &self.snapshot_path)?;
        self.appended_since_checkpoint = 0;
        Ok(())
    }

    /// Flush dirty mmap pages back to `pool.dat`.
    pub fn flush(&mut self) -> Result<(), PoolError> {
        self.mmap.flush()?;
        Ok(())
    }

    fn load_snapshot(&mut self) -> bool {
        let Ok(bytes) = std::fs::read(&self.snapshot_path) else {
            return false;
        };
        if bytes.len() < 8 + 24 + 32 + 32 || &bytes[..8] != SNAPSHOT_MAGIC {
            return false;
        }
        let body_len = bytes.len() - 32;
        let expected = blake3::hash(&bytes[..body_len]);
        if expected.as_bytes().as_slice() != &bytes[body_len..] {
            return false;
        }
        let capacity = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let data_end = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let count = u64::from_le_bytes(bytes[24..32].try_into().unwrap()) as usize;
        if capacity != self.capacity || data_end > self.capacity || data_end > self.max_pool_bytes()
        {
            return false;
        }
        let entries_end = 32usize.checked_add(count.saturating_mul(16));
        let Some(entries_end) = entries_end else {
            return false;
        };
        if entries_end + 32 + 32 != bytes.len() {
            return false;
        }
        let stored_tail: [u8; 32] = bytes[entries_end..entries_end + 32].try_into().unwrap();
        let actual_tail = *blake3::hash(&self.mmap[..data_end as usize]).as_bytes();
        if stored_tail != actual_tail {
            return false;
        }
        let mut index = FlatIndex::with_capacity_power_of_two((count * 3).max(16));
        let mut offset = 32usize;
        for _ in 0..count {
            if offset + 16 > entries_end {
                return false;
            }
            let fingerprint = u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
            let record_offset =
                u64::from_le_bytes(bytes[offset + 8..offset + 16].try_into().unwrap());
            offset += 16;
            if record_offset >= data_end {
                return false;
            }
            index.insert(fingerprint, record_offset);
        }
        self.data_end = data_end;
        self.index = index;
        true
    }

    fn rebuild_index_from_pool(&mut self) -> Result<(), PoolError> {
        let mut offset = 0u64;
        let mut index = FlatIndex::with_capacity_power_of_two(16);
        while offset
            .checked_add(RECORD_HEADER_LEN as u64)
            .is_some_and(|end| end <= self.capacity)
        {
            let start = offset as usize;
            let len = u32::from_le_bytes(
                self.mmap[start..start + RECORD_HEADER_LEN]
                    .try_into()
                    .map_err(|_| PoolError::InvalidEnvelope)?,
            ) as u64;
            if len == 0 || len > MAX_REPORT_ENVELOPE_BYTES as u64 {
                break;
            }
            let data_start = offset + RECORD_HEADER_LEN as u64;
            let end = data_start
                .checked_add(len)
                .ok_or(PoolError::InvalidEnvelope)?;
            if end > self.capacity {
                break;
            }
            let bytes = &self.mmap[data_start as usize..end as usize];
            let Ok(envelope) = parse_validated_envelope(bytes, self.registry.as_ref()) else {
                break;
            };
            let id = envelope.id();
            index.insert(FlatIndex::fingerprint(&id), offset);
            offset = end;
        }
        self.data_end = offset;
        self.index = index;
        if (offset as usize) < self.mmap.len() {
            let had_torn_tail = self.mmap[offset as usize..].iter().any(|byte| *byte != 0);
            self.mmap[offset as usize..].fill(0);
            if had_torn_tail {
                self.mmap.flush()?;
            }
        }
        if self.data_end > 0 {
            self.checkpoint()?;
        }
        Ok(())
    }
}

struct HotRecordMeta {
    offset: u64,
    len: u32,
    timestamp_ms: u64,
    stream_id: [u8; 32],
    eid: [u8; 32],
}

fn event_record_meta(bytes: &[u8]) -> Option<(u64, [u8; 32], [u8; 32])> {
    if bytes.len() < EVENT_HEADER_BYTES {
        return None;
    }
    let type_id = u16::from_le_bytes([bytes[0], bytes[1]]);
    if EnvelopeClass::from_type_id(type_id) != Some(EnvelopeClass::Event) {
        return None;
    }
    let header = EventHeader::decode(&bytes[..EVENT_HEADER_BYTES]).ok()?;
    let eid = compute_eid(&bytes[..EVENT_HEADER_BYTES], &bytes[EVENT_HEADER_BYTES..]);
    Some((header.timestamp_ms, header.room_or_tag, eid))
}

fn statement_stream_id(signer_pk: [u8; 32], type_id: u16) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-statement-stream-v1:");
    hasher.update(&type_id.to_le_bytes());
    hasher.update(&signer_pk);
    *hasher.finalize().as_bytes()
}

fn record_meta(
    bytes: &[u8],
    registry: Option<&VerifiedRegistry>,
) -> Result<(u64, [u8; 32], [u8; 32]), PoolError> {
    if let Some(event) = event_record_meta(bytes) {
        return Ok(event);
    }
    let envelope =
        parse_validated_envelope(bytes, registry).map_err(|_| PoolError::InvalidEnvelope)?;
    let eid = envelope.id();
    match envelope {
        Envelope::Statement(statement) => Ok((
            statement.header.timestamp_ms,
            statement_stream_id(statement.header.signer_pk, statement.type_id),
            eid,
        )),
        Envelope::Identity(record) => Ok((record.issued_at_ms, record.subject_pk, eid)),
        Envelope::Report(report) => Ok((report.created_at_ms, report.issuer_pk, eid)),
        Envelope::Event(event) => Ok((event.header.timestamp_ms, event.header.room_or_tag, eid)),
    }
}

impl Drop for StoragePool {
    fn drop(&mut self) {
        let _ = self.mmap.flush();
        if self.appended_since_checkpoint > 0 {
            let _ = self.checkpoint();
        }
    }
}

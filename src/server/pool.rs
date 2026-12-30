//! Record-framed flat-log storage pool with a Struct-of-Arrays index.
//!
//! `pool.dat` is pre-allocated with `fallocate` and mapped with `memmap2`.
//! Sequential storage uses the same 4-byte record framing as `.toloo` files:
//! `[record_len: u32 LE][envelope bytes]`. EVENT lifecycle signatures are
//! upgraded in-place through the mutable mapping.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{Ordering, fence};

use memmap2::{MmapMut, MmapOptions};

use crate::protocol::envelope::{
    EVENT_HEADER_BYTES, MAX_ENVELOPE_BYTES, MAX_REPORT_ENVELOPE_BYTES,
};
use crate::protocol::registry::VerifiedRegistry;
use crate::protocol::types::EnvelopeClass;
use crate::protocol::validation::parse_validated_envelope;

const DEFAULT_CAPACITY: u64 = 64 * 1024 * 1024;
const DEFAULT_CHECKPOINT_EVERY: u64 = 1024;
const SNAPSHOT_MAGIC: &[u8; 8] = b"TLOOIDX2";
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
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "storage pool I/O error: {error}"),
            Self::InvalidEnvelope => f.write_str("invalid envelope bytes"),
            Self::Full => f.write_str("storage pool is full"),
            Self::OffsetOutOfBounds => f.write_str("storage offset is out of bounds"),
            Self::IndexSnapshot(message) => write!(f, "invalid index snapshot: {message}"),
        }
    }
}

impl std::error::Error for PoolError {}

impl From<std::io::Error> for PoolError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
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
        let path = path.as_ref();
        let snapshot_path = snapshot_path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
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
        let id = {
            let envelope = parse_validated_envelope(bytes, registry.or(self.registry.as_ref()))
                .map_err(|_| PoolError::InvalidEnvelope)?;
            envelope.id()
        };
        let fingerprint = FlatIndex::fingerprint(&id);
        if let Some(offset) = self.index.find(fingerprint) {
            return Ok(offset);
        }
        let offset = self.data_end;
        let record_len = (RECORD_HEADER_LEN as u64)
            .checked_add(bytes.len() as u64)
            .ok_or(PoolError::Full)?;
        let end = offset.checked_add(record_len).ok_or(PoolError::Full)?;
        if end > self.capacity {
            return Err(PoolError::Full);
        }

        let start = offset as usize;
        self.mmap[start..start + RECORD_HEADER_LEN]
            .copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        self.mmap[start + RECORD_HEADER_LEN..end as usize].copy_from_slice(bytes);
        fence(Ordering::Release);
        self.data_end = end;
        self.index.insert(fingerprint, offset);
        self.appended_since_checkpoint += 1;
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

    /// Write an atomic `index.snap` checkpoint next to the pool file.
    pub fn checkpoint(&mut self) -> Result<(), PoolError> {
        let tmp_path = self.snapshot_path.with_extension("snap.tmp");
        let mut tmp = File::create(&tmp_path)?;
        tmp.write_all(SNAPSHOT_MAGIC)?;
        tmp.write_all(&self.capacity.to_le_bytes())?;
        tmp.write_all(&self.data_end.to_le_bytes())?;
        tmp.write_all(&(self.index.len as u64).to_le_bytes())?;
        for (fingerprint, offset) in self.index.entries() {
            tmp.write_all(&fingerprint.to_le_bytes())?;
            tmp.write_all(&offset.to_le_bytes())?;
        }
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
        let Ok(mut file) = File::open(&self.snapshot_path) else {
            return false;
        };
        let mut magic = [0u8; 8];
        if file.read_exact(&mut magic).is_err() || &magic != SNAPSHOT_MAGIC {
            return false;
        }
        let mut fixed = [0u8; 24];
        if file.read_exact(&mut fixed).is_err() {
            return false;
        }
        let capacity = u64::from_le_bytes(fixed[0..8].try_into().unwrap());
        let data_end = u64::from_le_bytes(fixed[8..16].try_into().unwrap());
        let count = u64::from_le_bytes(fixed[16..24].try_into().unwrap()) as usize;
        if capacity != self.capacity || data_end > self.capacity {
            return false;
        }
        let mut index = FlatIndex::with_capacity_power_of_two((count * 3).max(16));
        for _ in 0..count {
            let mut entry = [0u8; 16];
            if file.read_exact(&mut entry).is_err() {
                return false;
            }
            let fingerprint = u64::from_le_bytes(entry[0..8].try_into().unwrap());
            let offset = u64::from_le_bytes(entry[8..16].try_into().unwrap());
            if offset >= data_end {
                return false;
            }
            index.insert(fingerprint, offset);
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
        if self.data_end > 0 {
            self.checkpoint()?;
        }
        Ok(())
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

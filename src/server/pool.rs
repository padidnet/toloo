//! Zero-copy flat-log storage pool with a Struct-of-Arrays open-addressed index.
//!
//! `pool.dat` is pre-allocated with `fallocate` and mapped with `memmap2`.
//! Envelopes are appended contiguously as `[296-byte header][payload]`; Depth 2
//! and Depth 3 signatures are upgraded in-place through the mutable mapping.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{Ordering, fence};

use memmap2::{MmapMut, MmapOptions};
use zerocopy::FromBytes;

use crate::proto::envelope::{
    EnvelopeHeader, HEADER_LEN, MAX_ENVELOPE_BYTES, compute_eid, parse_envelope,
};

const DEFAULT_CAPACITY: u64 = 64 * 1024 * 1024;
const DEFAULT_CHECKPOINT_EVERY: u64 = 1024;
const SNAPSHOT_MAGIC: &[u8; 8] = b"TLOOIDX1";
const EMPTY_OFFSET: u64 = u64::MAX;
const OFFSET_COMMIT_TS: usize = 0xa0;
const OFFSET_SIG_DEPTH2: usize = 0xa8;
const OFFSET_SIG_DEPTH3: usize = 0xe8;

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
///
/// `eids` stores a 64-bit content fingerprint and `offsets` stores the byte
/// offset in `pool.dat`. Both arrays are `Box<[u64]>`; at a 0.4 load factor a
/// million messages occupy roughly 40 MB including probe headroom.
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
        let path = path.as_ref();
        let snapshot_path = snapshot_path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let existing_len = file.metadata()?.len();
        let capacity = capacity.max(existing_len).max(MAX_ENVELOPE_BYTES as u64);

        // Pre-allocate with fallocate so append never hits sparse allocation
        // latency; fall back to set_len on filesystems without fallocate.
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

    pub fn stats(&self) -> PoolStats {
        PoolStats {
            capacity_bytes: self.capacity,
            data_end: self.data_end,
            envelope_count: self.index.len,
            index_slots: self.index.capacity(),
        }
    }

    /// Append an envelope unless its content-addressed eid already exists.
    pub fn append_envelope(&mut self, bytes: &[u8]) -> Result<u64, PoolError> {
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(PoolError::InvalidEnvelope);
        }
        let envelope = parse_envelope(bytes).map_err(|_| PoolError::InvalidEnvelope)?;
        if envelope.header.version != crate::proto::PROTOCOL_VERSION {
            return Err(PoolError::InvalidEnvelope);
        }
        let eid = envelope.eid();
        let fingerprint = FlatIndex::fingerprint(&eid);
        if let Some(offset) = self.index.find(fingerprint) {
            return Ok(offset);
        }
        let offset = self.data_end;
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or(PoolError::Full)?;
        if end > self.capacity {
            return Err(PoolError::Full);
        }

        let start = offset as usize;
        self.mmap[start..start + bytes.len()].copy_from_slice(bytes);
        fence(Ordering::Release);
        self.data_end = end;
        self.index.insert(fingerprint, offset);
        self.appended_since_checkpoint += 1;
        if self.appended_since_checkpoint >= self.checkpoint_every {
            self.checkpoint()?;
        }
        Ok(offset)
    }

    /// Return the stored envelope bytes by offset.
    pub fn envelope_at(&self, offset: u64) -> Result<&[u8], PoolError> {
        if offset + HEADER_LEN as u64 > self.data_end {
            return Err(PoolError::OffsetOutOfBounds);
        }
        let start = offset as usize;
        let header = EnvelopeHeader::ref_from_bytes(&self.mmap[start..start + HEADER_LEN])
            .map_err(|_| PoolError::InvalidEnvelope)?;
        let end = start
            .checked_add(HEADER_LEN + header.payload_len())
            .ok_or(PoolError::OffsetOutOfBounds)?;
        if end as u64 > self.data_end {
            return Err(PoolError::OffsetOutOfBounds);
        }
        Ok(&self.mmap[start..end])
    }

    /// Find a stored envelope offset by its 32-byte eid.
    pub fn lookup_eid(&self, eid: &[u8; 32]) -> Option<u64> {
        self.index.find(FlatIndex::fingerprint(eid))
    }

    /// Upgrade the lifecycle block in-place through the memory mapping.
    ///
    /// Writes `commit_ts_ms`, `sig_depth2`, and `sig_depth3` followed by an
    /// `Ordering::Release` fence so concurrent readers observe the complete
    /// upgrade once they acquire the mapping.
    pub fn upgrade_lifecycle(
        &mut self,
        offset: u64,
        commit_ts_ms: u64,
        sig_depth2: &[u8; 64],
        sig_depth3: &[u8; 64],
    ) -> Result<(), PoolError> {
        if offset + HEADER_LEN as u64 > self.data_end {
            return Err(PoolError::OffsetOutOfBounds);
        }
        let base = offset as usize;
        self.mmap[base + OFFSET_COMMIT_TS..base + OFFSET_COMMIT_TS + 8]
            .copy_from_slice(&commit_ts_ms.to_le_bytes());
        self.mmap[base + OFFSET_SIG_DEPTH2..base + OFFSET_SIG_DEPTH2 + 64]
            .copy_from_slice(sig_depth2);
        self.mmap[base + OFFSET_SIG_DEPTH3..base + OFFSET_SIG_DEPTH3 + 64]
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
        while offset + HEADER_LEN as u64 <= self.capacity {
            let start = offset as usize;
            let Ok(header) = EnvelopeHeader::ref_from_bytes(&self.mmap[start..start + HEADER_LEN])
            else {
                break;
            };
            let payload_len = header.payload_len();
            if header.version != crate::proto::PROTOCOL_VERSION
                || payload_len > crate::proto::MAX_PAYLOAD_BYTES
            {
                break;
            }
            let end = offset + (HEADER_LEN + payload_len) as u64;
            if end > self.capacity {
                break;
            }
            let envelope = &self.mmap[start..end as usize];
            let eid = compute_eid(&envelope[..HEADER_LEN], &envelope[HEADER_LEN..]);
            index.insert(FlatIndex::fingerprint(&eid), offset);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::envelope::{EVENT_TYPE_TEXT, build_depth1_envelope};
    use ed25519_dalek::SigningKey;
    use zerocopy::byteorder::little_endian::{U16, U64};

    fn temp_path(suffix: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "toloo-pool-{}-{}-{}.dat",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            suffix
        ))
    }

    fn make_envelope(key: &SigningKey, text: &[u8]) -> Vec<u8> {
        let mut header = EnvelopeHeader {
            event_type: U16::new(EVENT_TYPE_TEXT),
            timestamp_ms: U64::new(1_800_000_000_000),
            room_or_tag: [0x55; 32],
            ..Default::default()
        };
        build_depth1_envelope(&mut header, text, key, 0).unwrap()
    }

    #[test]
    fn append_lookup_and_lifecycle_upgrade_roundtrip() {
        let path = temp_path("basic");
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let first = make_envelope(&key, b"first");
        let second = make_envelope(&key, b"second");
        let eid_first = parse_envelope(&first).unwrap().eid();

        let (offset_first, offset_second) = {
            let mut pool = StoragePool::open_with_capacity(&path, 64 * 1024).unwrap();
            pool.set_checkpoint_every(1);
            let first_offset = pool.append_envelope(&first).unwrap();
            let again = pool.append_envelope(&first).unwrap();
            assert_eq!(
                first_offset, again,
                "content-addressed duplicate is deduplicated"
            );
            let second_offset = pool.append_envelope(&second).unwrap();
            assert!(second_offset > first_offset);
            assert_eq!(pool.lookup_eid(&eid_first), Some(first_offset));
            assert_eq!(pool.envelope_at(first_offset).unwrap(), first.as_slice());

            let mut sig2 = [0x22u8; 64];
            let mut sig3 = [0x33u8; 64];
            pool.upgrade_lifecycle(first_offset, 42, &sig2, &sig3)
                .unwrap();
            let stored = pool.envelope_at(first_offset).unwrap();
            assert_eq!(&stored[0xa0..0xa8], &42u64.to_le_bytes());
            assert_eq!(&stored[0xa8..0xe8], &sig2);
            assert_eq!(&stored[0xe8..0x128], &sig3);
            sig2[0] = 0;
            sig3[0] = 0;
            pool.flush().unwrap();
            (first_offset, second_offset)
        };

        // Reopen from the snapshot and verify both records and the upgrade.
        let mut pool = StoragePool::open_with_capacity(&path, 64 * 1024).unwrap();
        assert_eq!(pool.stats().envelope_count, 2);
        assert_eq!(pool.envelope_at(offset_first).unwrap(), {
            let mut expected = first.clone();
            expected[0xa0..0xa8].copy_from_slice(&42u64.to_le_bytes());
            expected[0xa8..0xe8].copy_from_slice(&[0x22; 64]);
            expected[0xe8..0x128].copy_from_slice(&[0x33; 64]);
            expected
        });
        assert_eq!(pool.envelope_at(offset_second).unwrap(), second.as_slice());

        drop(pool);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("snap"));
    }

    #[test]
    fn rebuilds_index_when_snapshot_is_missing() {
        let path = temp_path("rebuild");
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let envelope = make_envelope(&key, b"persisted");
        let eid = parse_envelope(&envelope).unwrap().eid();
        let offset = {
            let mut pool = StoragePool::open_with_capacity(&path, 32 * 1024).unwrap();
            pool.set_checkpoint_every(100);
            let offset = pool.append_envelope(&envelope).unwrap();
            pool.flush().unwrap();
            offset
        };
        let _ = std::fs::remove_file(path.with_extension("snap"));
        let pool = StoragePool::open_with_capacity(&path, 32 * 1024).unwrap();
        assert_eq!(pool.lookup_eid(&eid), Some(offset));
        assert_eq!(pool.envelope_at(offset).unwrap(), envelope.as_slice());
        drop(pool);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("snap"));
    }

    #[test]
    fn full_pool_rejects_append() {
        let path = temp_path("full");
        let mut pool = StoragePool::open_with_capacity(&path, 4096).unwrap();
        let key = SigningKey::from_bytes(&[11u8; 32]);
        let envelope = make_envelope(&key, &[b'x'; 3800]);
        assert!(pool.append_envelope(&envelope).is_ok());
        let mut other_header = EnvelopeHeader::default();
        let other = build_depth1_envelope(&mut other_header, b"x", &key, 0).unwrap();
        assert!(matches!(pool.append_envelope(&other), Err(PoolError::Full)));
        drop(pool);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("snap"));
    }
}

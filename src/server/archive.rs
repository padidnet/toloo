//! Tiered cold-archive segments, sparse footer indexing, and room-history
//! reads for [`StoragePool`](crate::server::pool::StoragePool).
//!
//! Archive files are immutable zstd-compressed chunks grouped by room/stream
//! and UTC day. Each segment ends with a sorted 72-byte-entry room/chunk footer
//! plus a checksummed trailer, so random-date page loads only read the trailer,
//! footer, and one compressed chunk instead of a whole month or year.

use core::fmt;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;

use crate::protocol::chunk::{AuthenticatedChunkDescriptor, ChunkDescriptor, RoomChunkManifest};
use crate::protocol::envelope::MAX_REPORT_ENVELOPE_BYTES;
use crate::protocol::{compress_with_dictionary, decompress_with_dictionary};
use crate::server::metrics::Metrics;

/// Milliseconds in one UTC archive bucket day.
pub const ARCHIVE_DAY_MS: u64 = 86_400_000;
/// Segment file alignment / chunk start alignment.
pub const ARCHIVE_PAGE_SIZE: usize = 4096;
/// Fixed archive segment header size.
pub const ARCHIVE_HEADER_BYTES: usize = 64;
/// Fixed archive segment trailer size.
pub const ARCHIVE_TRAILER_BYTES: usize = 84;
/// Fixed footer entry size.
pub const ARCHIVE_ENTRY_BYTES: usize = 136;
/// Default archive chunk target (uncompressed bytes).
pub const DEFAULT_ARCHIVE_CHUNK_BYTES: usize = 64 * 1024;
/// Default archive segment target (uncompressed bytes).
pub const DEFAULT_ARCHIVE_SEGMENT_BYTES: u64 = 512 * 1024 * 1024;
/// Default hot-retention window (72 hours).
pub const DEFAULT_HOT_RETENTION_MS: u64 = 72 * 60 * 60 * 1000;
/// Default hot-tier byte threshold (256 MiB).
pub const DEFAULT_HOT_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// Default reconstructed-chunk cache size (64 MiB).
pub const DEFAULT_ARCHIVE_CACHE_BYTES: usize = 64 * 1024 * 1024;

const ARCHIVE_MAGIC: &[u8; 8] = b"TLOOAR02";
const ARCHIVE_TRAILER_MAGIC: &[u8; 8] = b"TLOOAFT2";
const MANIFEST_MAGIC: &[u8; 8] = b"TLOOMNF2";
const TX_MAGIC: &[u8; 8] = b"TLOOTX01";
const ARCHIVE_VERSION: u16 = 1;
const FLAG_COMPRESSED: u16 = 1 << 0;

/// Tiered-storage configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TieredConfig {
    /// Enable archive compaction and archive reads. Disabled for router profile.
    pub enabled: bool,
    /// Archive directory; defaults to `<pool-path>.archive` sibling directory.
    pub archive_dir: Option<PathBuf>,
    /// Records older than this age are moved to archives during compaction.
    pub hot_retention_ms: u64,
    /// Hot pool byte threshold that triggers size-based compaction.
    pub hot_max_bytes: u64,
    /// Target uncompressed bytes written per immutable archive segment.
    pub segment_max_bytes: u64,
    /// Target uncompressed bytes in one zstd-compressed chunk.
    pub chunk_target_bytes: usize,
    /// Compress archive chunks with the protocol zstd dictionary.
    pub compress: bool,
    /// Bounded in-memory cache for decoded archive chunks.
    pub cache_bytes: usize,
    /// Enable opt-in cost accounting counters (`toloo-server --metrics`).
    pub metrics_enabled: bool,
    /// Bounded rolling hot pool mode for router/low-resource deployments.
    pub ring_mode: bool,
}

impl Default for TieredConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            archive_dir: None,
            hot_retention_ms: DEFAULT_HOT_RETENTION_MS,
            hot_max_bytes: DEFAULT_HOT_MAX_BYTES,
            segment_max_bytes: DEFAULT_ARCHIVE_SEGMENT_BYTES,
            chunk_target_bytes: DEFAULT_ARCHIVE_CHUNK_BYTES,
            compress: true,
            cache_bytes: DEFAULT_ARCHIVE_CACHE_BYTES,
            metrics_enabled: false,
            ring_mode: false,
        }
    }
}

impl TieredConfig {
    /// Disable archive tiering (single legacy hot pool).
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            hot_retention_ms: 0,
            hot_max_bytes: u64::MAX,
            segment_max_bytes: DEFAULT_ARCHIVE_SEGMENT_BYTES,
            chunk_target_bytes: DEFAULT_ARCHIVE_CHUNK_BYTES,
            compress: true,
            cache_bytes: DEFAULT_ARCHIVE_CACHE_BYTES,
            archive_dir: None,
            metrics_enabled: false,
            ring_mode: false,
        }
    }

    /// Router/OpenWrt profile: bounded rolling hot pool, no archive writes.
    pub fn router() -> Self {
        Self {
            enabled: false,
            ring_mode: true,
            hot_max_bytes: 16 * 1024 * 1024,
            cache_bytes: 0,
            ..Self::disabled()
        }
    }

    /// Low-memory self-host preset.
    pub fn low_memory() -> Self {
        Self {
            hot_max_bytes: 32 * 1024 * 1024,
            chunk_target_bytes: 32 * 1024,
            cache_bytes: 2 * 1024 * 1024,
            ..Self::default()
        }
    }

    /// Low-CPU self-host preset: skip archive zstd compression.
    pub fn low_cpu() -> Self {
        Self {
            compress: false,
            chunk_target_bytes: 128 * 1024,
            cache_bytes: 4 * 1024 * 1024,
            ..Self::default()
        }
    }

    pub fn archive_dir_for(&self, pool_path: &Path) -> PathBuf {
        match &self.archive_dir {
            Some(dir) => dir.clone(),
            None => pool_path.with_extension("archive"),
        }
    }

    pub fn manifest_path_for(&self, pool_path: &Path) -> PathBuf {
        self.archive_dir_for(pool_path).join("manifest.idx")
    }
}

/// Archive/tiered-storage errors.
#[derive(Debug)]
pub enum ArchiveError {
    Io(std::io::Error),
    Corrupt(&'static str),
    Unsupported(&'static str),
    Interrupted(&'static str),
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "archive I/O error: {error}"),
            Self::Corrupt(reason) => write!(f, "corrupt archive: {reason}"),
            Self::Unsupported(reason) => write!(f, "unsupported archive: {reason}"),
            Self::Interrupted(stage) => write!(f, "compaction interrupted at {stage}"),
        }
    }
}

impl std::error::Error for ArchiveError {}

impl From<std::io::Error> for ArchiveError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Archive bucket day for a millisecond timestamp.
pub const fn archive_bucket_day(timestamp_ms: u64) -> i64 {
    (timestamp_ms / ARCHIVE_DAY_MS) as i64
}

/// One manifest entry mapping a UTC bucket day to an immutable segment file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveManifestEntry {
    pub bucket_day: i64,
    pub segment_id: u64,
    pub file_name: String,
    pub min_timestamp_ms: u64,
    pub max_timestamp_ms: u64,
    pub record_count: u64,
    pub file_size: u64,
}

/// Sparse footer directory entry for one stream/room chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveFooterEntry {
    pub stream_id: [u8; 32],
    pub min_timestamp_ms: u64,
    pub max_timestamp_ms: u64,
    pub chunk_offset: u64,
    pub stored_len: u32,
    pub raw_len: u32,
    pub record_count: u32,
    pub stored_checksum: [u8; 32],
    pub merkle_root: [u8; 32],
}

impl ArchiveFooterEntry {
    pub fn encode(&self) -> [u8; ARCHIVE_ENTRY_BYTES] {
        let mut out = [0u8; ARCHIVE_ENTRY_BYTES];
        out[..32].copy_from_slice(&self.stream_id);
        out[32..40].copy_from_slice(&self.min_timestamp_ms.to_le_bytes());
        out[40..48].copy_from_slice(&self.max_timestamp_ms.to_le_bytes());
        out[48..56].copy_from_slice(&self.chunk_offset.to_le_bytes());
        out[56..60].copy_from_slice(&self.stored_len.to_le_bytes());
        out[60..64].copy_from_slice(&self.raw_len.to_le_bytes());
        out[64..68].copy_from_slice(&self.record_count.to_le_bytes());
        out[72..104].copy_from_slice(&self.stored_checksum);
        out[104..136].copy_from_slice(&self.merkle_root);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ArchiveError> {
        if bytes.len() != ARCHIVE_ENTRY_BYTES {
            return Err(ArchiveError::Corrupt("footer entry length"));
        }
        Ok(Self {
            stream_id: bytes[..32].try_into().unwrap(),
            min_timestamp_ms: u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
            max_timestamp_ms: u64::from_le_bytes(bytes[40..48].try_into().unwrap()),
            chunk_offset: u64::from_le_bytes(bytes[48..56].try_into().unwrap()),
            stored_len: u32::from_le_bytes(bytes[56..60].try_into().unwrap()),
            raw_len: u32::from_le_bytes(bytes[60..64].try_into().unwrap()),
            record_count: u32::from_le_bytes(bytes[64..68].try_into().unwrap()),
            stored_checksum: bytes[72..104].try_into().unwrap(),
            merkle_root: bytes[104..136].try_into().unwrap(),
        })
    }

    fn order_key(&self) -> ([u8; 32], u64, u64, u64) {
        (
            self.stream_id,
            self.min_timestamp_ms,
            self.max_timestamp_ms,
            self.chunk_offset,
        )
    }
}

/// Reconstructed historical envelope with its stored timestamp and eid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveRecord {
    pub timestamp_ms: u64,
    pub eid: [u8; 32],
    pub envelope: Vec<u8>,
}

/// Cursor for descending tail-first room history pagination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoomHistoryCursor {
    pub timestamp_ms: u64,
    pub eid: [u8; 32],
}

impl RoomHistoryCursor {
    /// Cursor positioned immediately after every message at `timestamp_ms`
    /// (use with `room_slice` to fetch the newest messages at/before a date).
    pub const fn through_timestamp(timestamp_ms: u64) -> Self {
        Self {
            timestamp_ms: timestamp_ms.saturating_add(1),
            eid: [0u8; 32],
        }
    }

    fn is_older_than_cursor(&self, record: &ArchiveRecord) -> bool {
        (record.timestamp_ms, record.eid) < (self.timestamp_ms, self.eid)
    }
}

/// One insulated record input for archive writing.
#[derive(Clone, Copy, Debug)]
pub struct ArchiveWriteRecord<'a> {
    pub stream_id: [u8; 32],
    pub timestamp_ms: u64,
    pub eid: [u8; 32],
    pub envelope: &'a [u8],
}

/// Persisted archive manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArchiveManifest {
    pub entries: Vec<ArchiveManifestEntry>,
}

impl ArchiveManifest {
    pub fn upsert(&mut self, new_entries: Vec<ArchiveManifestEntry>) {
        self.entries.extend(new_entries);
        self.entries
            .sort_by_key(|entry| (entry.bucket_day, entry.min_timestamp_ms, entry.segment_id));
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(18 + self.entries.len() * 80 + 32);
        out.extend_from_slice(MANIFEST_MAGIC);
        out.extend_from_slice(&ARCHIVE_VERSION.to_le_bytes());
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for entry in &self.entries {
            out.extend_from_slice(&entry.bucket_day.to_le_bytes());
            out.extend_from_slice(&entry.segment_id.to_le_bytes());
            let path = entry.file_name.as_bytes();
            out.extend_from_slice(&(path.len() as u16).to_le_bytes());
            out.extend_from_slice(path);
            out.extend_from_slice(&entry.min_timestamp_ms.to_le_bytes());
            out.extend_from_slice(&entry.max_timestamp_ms.to_le_bytes());
            out.extend_from_slice(&entry.record_count.to_le_bytes());
            out.extend_from_slice(&entry.file_size.to_le_bytes());
        }
        let checksum = blake3::hash(&out);
        out.extend_from_slice(checksum.as_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ArchiveError> {
        if bytes.len() < 8 + 2 + 4 + 32 || &bytes[..8] != MANIFEST_MAGIC {
            return Err(ArchiveError::Corrupt("manifest header"));
        }
        let body_len = bytes.len() - 32;
        let expected = blake3::hash(&bytes[..body_len]);
        if expected.as_bytes().as_slice() != &bytes[body_len..] {
            return Err(ArchiveError::Corrupt("manifest checksum"));
        }
        let version = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
        if version != ARCHIVE_VERSION {
            return Err(ArchiveError::Unsupported("manifest version"));
        }
        let count = u32::from_le_bytes(bytes[10..14].try_into().unwrap()) as usize;
        let mut offset = 14usize;
        let mut entries = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            if offset + 8 + 8 + 2 > body_len {
                return Err(ArchiveError::Corrupt("manifest entry"));
            }
            let bucket_day = i64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
            offset += 8;
            let segment_id = u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
            offset += 8;
            let name_len =
                u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap()) as usize;
            offset += 2;
            if name_len == 0 || name_len > 128 || offset + name_len + 32 > body_len {
                return Err(ArchiveError::Corrupt("manifest path"));
            }
            let file_name = std::str::from_utf8(&bytes[offset..offset + name_len])
                .map_err(|_| ArchiveError::Corrupt("manifest path utf8"))?
                .to_owned();
            if file_name
                .chars()
                .any(|character| matches!(character, '/' | '\\' | ':' | '\0'))
                || file_name.contains("..")
            {
                return Err(ArchiveError::Corrupt("manifest path unsafe"));
            }
            offset += name_len;
            let min_timestamp_ms =
                u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
            offset += 8;
            let max_timestamp_ms =
                u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
            offset += 8;
            let record_count = u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
            offset += 8;
            let file_size = u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
            offset += 8;
            entries.push(ArchiveManifestEntry {
                bucket_day,
                segment_id,
                file_name,
                min_timestamp_ms,
                max_timestamp_ms,
                record_count,
                file_size,
            });
        }
        if offset != body_len {
            return Err(ArchiveError::Corrupt("manifest trailing bytes"));
        }
        entries.sort_by_key(|entry| (entry.bucket_day, entry.min_timestamp_ms, entry.segment_id));
        Ok(Self { entries })
    }

    pub fn load(path: &Path) -> Result<Self, ArchiveError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let bytes = std::fs::read(path)?;
        Self::decode(&bytes)
    }
}

struct ArchiveSegment {
    entry: ArchiveManifestEntry,
    flags: u16,
    footer: Vec<ArchiveFooterEntry>,
}

impl ArchiveSegment {
    fn open(path: &Path, entry: &ArchiveManifestEntry) -> Result<Self, ArchiveError> {
        let mut file = File::open(path)?;
        let length = file.metadata()?.len();
        if length < (ARCHIVE_HEADER_BYTES + ARCHIVE_TRAILER_BYTES) as u64 {
            return Err(ArchiveError::Corrupt("segment too short"));
        }
        let mut header = [0u8; ARCHIVE_HEADER_BYTES];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut header)?;
        if &header[..8] != ARCHIVE_MAGIC {
            return Err(ArchiveError::Corrupt("segment magic"));
        }
        let version = u16::from_le_bytes(header[8..10].try_into().unwrap());
        if version != ARCHIVE_VERSION {
            return Err(ArchiveError::Unsupported("segment version"));
        }
        let flags = u16::from_le_bytes(header[10..12].try_into().unwrap());
        let header_day = i64::from_le_bytes(header[12..20].try_into().unwrap());
        let header_segment = u64::from_le_bytes(header[20..28].try_into().unwrap());
        if header_day != entry.bucket_day || header_segment != entry.segment_id {
            return Err(ArchiveError::Corrupt("segment header mismatch"));
        }

        let mut trailer = [0u8; ARCHIVE_TRAILER_BYTES];
        file.seek(SeekFrom::Start(length - ARCHIVE_TRAILER_BYTES as u64))?;
        file.read_exact(&mut trailer)?;
        if &trailer[..8] != ARCHIVE_TRAILER_MAGIC {
            return Err(ArchiveError::Corrupt("segment trailer magic"));
        }
        let trailer_version = u16::from_le_bytes(trailer[8..10].try_into().unwrap());
        if trailer_version != ARCHIVE_VERSION {
            return Err(ArchiveError::Unsupported("trailer version"));
        }
        let trailer_flags = u16::from_le_bytes(trailer[10..12].try_into().unwrap());
        if trailer_flags != flags {
            return Err(ArchiveError::Corrupt("segment flags mismatch"));
        }
        let trailer_day = i64::from_le_bytes(trailer[12..20].try_into().unwrap());
        let trailer_segment = u64::from_le_bytes(trailer[20..28].try_into().unwrap());
        if trailer_day != entry.bucket_day || trailer_segment != entry.segment_id {
            return Err(ArchiveError::Corrupt("trailer header mismatch"));
        }
        let entry_count = u64::from_le_bytes(trailer[28..36].try_into().unwrap()) as usize;
        let footer_offset = u64::from_le_bytes(trailer[36..44].try_into().unwrap());
        let footer_len = u64::from_le_bytes(trailer[44..52].try_into().unwrap()) as usize;
        if footer_len != entry_count.saturating_mul(ARCHIVE_ENTRY_BYTES) {
            return Err(ArchiveError::Corrupt("footer length"));
        }
        if footer_offset
            .checked_add(footer_len as u64)
            .and_then(|end| end.checked_add(ARCHIVE_TRAILER_BYTES as u64))
            != Some(length)
        {
            return Err(ArchiveError::Corrupt("footer bounds"));
        }
        let mut footer_bytes = vec![0u8; footer_len];
        file.seek(SeekFrom::Start(footer_offset))?;
        file.read_exact(&mut footer_bytes)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(&header);
        hasher.update(&footer_bytes);
        let checksum = hasher.finalize();
        if checksum.as_bytes().as_slice() != &trailer[52..84] {
            return Err(ArchiveError::Corrupt("segment checksum"));
        }
        let mut footer = Vec::with_capacity(entry_count);
        for chunk in footer_bytes.chunks_exact(ARCHIVE_ENTRY_BYTES) {
            footer.push(ArchiveFooterEntry::decode(chunk)?);
        }
        footer.sort_by_key(ArchiveFooterEntry::order_key);
        Ok(Self {
            entry: entry.clone(),
            flags,
            footer,
        })
    }
}

struct FooterCache {
    entries: HashMap<u64, Arc<ArchiveSegment>>,
    order: VecDeque<u64>,
    max_entries: usize,
}

impl FooterCache {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
        }
    }
    fn get(&mut self, segment_id: u64) -> Option<Arc<ArchiveSegment>> {
        let value = self.entries.get(&segment_id)?.clone();
        self.order.retain(|id| *id != segment_id);
        self.order.push_back(segment_id);
        Some(value)
    }
    fn insert(&mut self, segment_id: u64, segment: Arc<ArchiveSegment>) {
        if self.entries.contains_key(&segment_id) {
            return;
        }
        while self.entries.len() >= self.max_entries {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.entries.insert(segment_id, segment);
        self.order.push_back(segment_id);
    }
}

struct CacheEntry {
    records: Arc<Vec<ArchiveRecord>>,
    size: usize,
}

struct ArchiveCache {
    max_bytes: usize,
    used_bytes: usize,
    entries: HashMap<(u64, u64), CacheEntry>,
    order: VecDeque<(u64, u64)>,
}

impl ArchiveCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            used_bytes: 0,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&mut self, key: (u64, u64)) -> Option<Arc<Vec<ArchiveRecord>>> {
        let records = self.entries.get(&key)?.records.clone();
        self.order.retain(|existing| *existing != key);
        self.order.push_back(key);
        Some(records)
    }

    fn insert(&mut self, key: (u64, u64), records: Arc<Vec<ArchiveRecord>>, size: usize) {
        if self.max_bytes == 0 || size > self.max_bytes || self.entries.contains_key(&key) {
            return;
        }
        while self.used_bytes.saturating_add(size) > self.max_bytes {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest) {
                self.used_bytes = self.used_bytes.saturating_sub(removed.size);
            }
        }
        self.used_bytes = self.used_bytes.saturating_add(size);
        self.entries.insert(key, CacheEntry { records, size });
        self.order.push_back(key);
    }
}

/// Persistent archive store with sparse footer reads and bounded chunk cache.
pub struct ArchiveStore {
    config: TieredConfig,
    archive_dir: PathBuf,
    manifest: ArchiveManifest,
    next_segment_id: u64,
    cache: Mutex<ArchiveCache>,
    footer_cache: Mutex<FooterCache>,
    signing_key: SigningKey,
    metrics: Option<Arc<Metrics>>,
}

impl ArchiveStore {
    pub fn open(
        pool_path: &Path,
        config: &TieredConfig,
        metrics: Option<Arc<Metrics>>,
    ) -> Result<Self, ArchiveError> {
        let archive_dir = config.archive_dir_for(pool_path);
        let manifest_path = archive_dir.join("manifest.idx");
        let manifest = ArchiveManifest::load(&manifest_path)?;
        let next_segment_id = manifest
            .entries
            .iter()
            .map(|entry| entry.segment_id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let signing_key = if config.enabled {
            load_or_create_signing_key(&archive_dir)?
        } else {
            SigningKey::from_bytes(&[0u8; 32])
        };
        Ok(Self {
            config: config.clone(),
            archive_dir,
            manifest,
            next_segment_id,
            cache: Mutex::new(ArchiveCache::new(config.cache_bytes)),
            footer_cache: Mutex::new(FooterCache::new(64)),
            signing_key,
            metrics,
        })
    }

    pub fn manifest(&self) -> &[ArchiveManifestEntry] {
        &self.manifest.entries
    }

    pub fn archive_dir(&self) -> &Path {
        &self.archive_dir
    }

    fn load_segment(
        &self,
        entry: &ArchiveManifestEntry,
    ) -> Result<Arc<ArchiveSegment>, ArchiveError> {
        if let Some(cached) = self
            .footer_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(entry.segment_id)
        {
            return Ok(cached);
        }
        let segment = Arc::new(ArchiveSegment::open(
            &self.archive_dir.join(&entry.file_name),
            entry,
        )?);
        self.footer_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(entry.segment_id, segment.clone());
        Ok(segment)
    }

    pub fn chunk_file_path(&self, chunk: &ArchiveRawChunk) -> PathBuf {
        self.archive_dir.join(&chunk.file_name)
    }

    pub fn chunk_signer_public(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Find the exact immutable chunk addressed by a resume range request.
    pub fn find_raw_chunk_by_range(
        &self,
        segment_id: u64,
        chunk_offset: u64,
        stored_len: u32,
        expected_checksum: [u8; 32],
    ) -> Result<Option<ArchiveRawChunk>, ArchiveError> {
        let Some(entry) = self
            .manifest
            .entries
            .iter()
            .find(|entry| entry.segment_id == segment_id)
        else {
            return Ok(None);
        };
        let segment = self.load_segment(entry)?;
        let Some(footer) = segment.footer.iter().find(|footer| {
            footer.chunk_offset == chunk_offset
                && footer.stored_len == stored_len
                && footer.stored_checksum == expected_checksum
        }) else {
            return Ok(None);
        };
        Ok(Some(ArchiveRawChunk {
            file_name: entry.file_name.clone(),
            bucket_day: entry.bucket_day,
            segment_id: entry.segment_id,
            compressed: segment.flags & FLAG_COMPRESSED != 0,
            footer: footer.clone(),
        }))
    }

    /// Build and sign the room/epoch manifest containing every archive chunk
    /// for `stream_id` on `bucket_day`.
    pub fn room_chunk_manifest(
        &self,
        stream_id: &[u8; 32],
        bucket_day: i64,
    ) -> Result<RoomChunkManifest, ArchiveError> {
        let room_epoch = u64::try_from(bucket_day)
            .ok()
            .filter(|epoch| *epoch != 0)
            .ok_or(ArchiveError::Corrupt("archive bucket epoch"))?;
        let mut descriptors = Vec::new();
        for entry in self
            .manifest
            .entries
            .iter()
            .filter(|entry| entry.bucket_day == bucket_day)
        {
            let segment = self.load_segment(entry)?;
            let compressed = segment.flags & FLAG_COMPRESSED != 0;
            for footer in &segment.footer {
                if footer.stream_id != *stream_id {
                    continue;
                }
                descriptors.push(ChunkDescriptor {
                    room_or_tag: *stream_id,
                    room_epoch,
                    manifest_root: [0u8; 32],
                    segment_id: entry.segment_id,
                    bucket_day,
                    stream_id: *stream_id,
                    min_timestamp_ms: footer.min_timestamp_ms,
                    max_timestamp_ms: footer.max_timestamp_ms,
                    chunk_offset: footer.chunk_offset,
                    stored_len: footer.stored_len,
                    raw_len: footer.raw_len,
                    record_count: footer.record_count,
                    compressed,
                    stored_checksum: footer.stored_checksum,
                    merkle_root: footer.merkle_root,
                });
            }
        }
        if descriptors.is_empty() {
            return Err(ArchiveError::Corrupt("missing chunk manifest"));
        }
        let mut manifest = RoomChunkManifest::new(*stream_id, room_epoch, descriptors)
            .map_err(|_| ArchiveError::Corrupt("chunk manifest"))?;
        manifest
            .sign(&self.signing_key)
            .map_err(|_| ArchiveError::Corrupt("chunk manifest signature"))?;
        Ok(manifest)
    }

    /// Return an authenticated descriptor for one stored chunk.
    pub fn authenticate_chunk(
        &self,
        chunk: &ArchiveRawChunk,
    ) -> Result<AuthenticatedChunkDescriptor, ArchiveError> {
        let manifest = self.room_chunk_manifest(&chunk.footer.stream_id, chunk.bucket_day)?;
        let descriptor = manifest
            .descriptors
            .iter()
            .find(|descriptor| {
                descriptor.segment_id == chunk.segment_id
                    && descriptor.chunk_offset == chunk.footer.chunk_offset
                    && descriptor.stored_len == chunk.footer.stored_len
                    && descriptor.stored_checksum == chunk.footer.stored_checksum
            })
            .cloned()
            .ok_or(ArchiveError::Corrupt("chunk descriptor lookup"))?;
        AuthenticatedChunkDescriptor::sign(descriptor, &self.signing_key)
            .map_err(|_| ArchiveError::Corrupt("chunk descriptor signature"))
    }

    pub fn set_manifest(&mut self, manifest: ArchiveManifest) {
        self.next_segment_id = self
            .manifest
            .entries
            .iter()
            .chain(manifest.entries.iter())
            .map(|entry| entry.segment_id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        self.manifest = manifest;
    }

    pub fn cache_bytes(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .used_bytes
    }

    /// Write compressed immutable segment(s) for one UTC bucket day.
    pub fn write_bucket_day(
        &mut self,
        bucket_day: i64,
        records: &[ArchiveWriteRecord<'_>],
    ) -> Result<Vec<ArchiveManifestEntry>, ArchiveError> {
        if records.is_empty() {
            return Ok(Vec::new());
        }
        std::fs::create_dir_all(&self.archive_dir)?;
        let chunk_target = self.config.chunk_target_bytes.max(4096);
        let segment_target = self.config.segment_max_bytes.max(64 * 1024);
        let mut entries = Vec::new();
        let mut writer: Option<SegmentWriter> = None;
        let mut stream_start = 0usize;
        while stream_start < records.len() {
            let stream_id = records[stream_start].stream_id;
            let mut stream_end = stream_start;
            while stream_end < records.len() && records[stream_end].stream_id == stream_id {
                stream_end += 1;
            }
            let mut cursor = stream_start;
            while cursor < stream_end {
                let mut end = cursor;
                let mut raw_size = 0usize;
                while end < stream_end {
                    let record_size = 48usize.saturating_add(records[end].envelope.len());
                    if end > cursor && raw_size.saturating_add(record_size) > chunk_target {
                        break;
                    }
                    raw_size = raw_size.saturating_add(record_size);
                    end += 1;
                }
                let chunk_records = &records[cursor..end];
                let needs_new_segment = writer.as_ref().is_some_and(|active| {
                    active.raw_total > 0
                        && active.raw_total.saturating_add(raw_size as u64) > segment_target
                });
                if needs_new_segment {
                    let finished = writer.take().expect("writer present");
                    entries.push(finished.finish()?);
                }
                if writer.is_none() {
                    let segment_id = self.next_segment_id;
                    self.next_segment_id = self.next_segment_id.saturating_add(1);
                    writer = Some(SegmentWriter::create(
                        &self.archive_dir,
                        segment_id,
                        bucket_day,
                        self.config.compress,
                        self.metrics.clone(),
                    )?);
                }
                writer
                    .as_mut()
                    .expect("writer present")
                    .write_chunk(stream_id, chunk_records)?;
                cursor = end;
            }
            stream_start = stream_end;
        }
        if let Some(writer) = writer {
            entries.push(writer.finish()?);
        }
        entries.sort_by_key(|entry| (entry.bucket_day, entry.min_timestamp_ms, entry.segment_id));
        Ok(entries)
    }

    /// Tail-first room/stream history records from immutable archives.
    pub fn room_records(
        &self,
        stream_id: &[u8; 32],
        cursor: Option<RoomHistoryCursor>,
        limit: usize,
    ) -> Result<Vec<ArchiveRecord>, ArchiveError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let max_day = cursor
            .map(|cursor| archive_bucket_day(cursor.timestamp_ms))
            .unwrap_or(i64::MAX);
        let mut manifest_index = self
            .manifest
            .entries
            .partition_point(|entry| entry.bucket_day <= max_day);
        let mut collected: Vec<ArchiveRecord> = Vec::new();
        let mut seen_eids = HashSet::new();
        let mut current_day: Option<i64> = None;
        let mut day_entries: Vec<ArchiveManifestEntry> = Vec::new();
        while manifest_index > 0 {
            manifest_index -= 1;
            let entry = self.manifest.entries[manifest_index].clone();
            if current_day.is_some() && current_day != Some(entry.bucket_day) {
                let mut day_records =
                    self.read_day_records(&day_entries, stream_id, cursor, limit)?;
                day_records
                    .sort_by_key(|record| std::cmp::Reverse((record.timestamp_ms, record.eid)));
                for record in day_records {
                    if seen_eids.insert(record.eid) {
                        collected.push(record);
                    }
                }
                if collected.len() >= limit {
                    collected
                        .sort_by_key(|record| std::cmp::Reverse((record.timestamp_ms, record.eid)));
                    collected.truncate(limit);
                    return Ok(collected);
                }
                day_entries.clear();
            }
            current_day = Some(entry.bucket_day);
            day_entries.push(entry);
        }
        if !day_entries.is_empty() {
            let mut day_records = self.read_day_records(&day_entries, stream_id, cursor, limit)?;
            day_records.sort_by_key(|record| std::cmp::Reverse((record.timestamp_ms, record.eid)));
            for record in day_records {
                if seen_eids.insert(record.eid) {
                    collected.push(record);
                }
            }
        }
        collected.sort_by_key(|record| std::cmp::Reverse((record.timestamp_ms, record.eid)));
        collected.truncate(limit);
        Ok(collected)
    }

    fn read_day_records(
        &self,
        entries: &[ArchiveManifestEntry],
        stream_id: &[u8; 32],
        cursor: Option<RoomHistoryCursor>,
        limit: usize,
    ) -> Result<Vec<ArchiveRecord>, ArchiveError> {
        let mut records = Vec::new();
        for entry in entries {
            if let Some(cursor) = cursor
                && entry.min_timestamp_ms > cursor.timestamp_ms
            {
                continue;
            }
            let segment = self.load_segment(entry)?;
            let mut matching: Vec<ArchiveFooterEntry> = segment
                .footer
                .iter()
                .filter(|footer| footer.stream_id == *stream_id)
                .cloned()
                .collect();
            matching.sort_by_key(ArchiveFooterEntry::order_key);
            if matching.is_empty() {
                continue;
            }
            let start = match cursor {
                None => matching.len().saturating_sub(1),
                Some(cursor) => {
                    let count = matching
                        .partition_point(|footer| footer.min_timestamp_ms <= cursor.timestamp_ms);
                    if count == 0 {
                        continue;
                    }
                    count - 1
                }
            };
            let mut from_entry = Vec::new();
            for footer in matching[..=start].iter().rev() {
                let chunk = self.read_chunk(&segment, footer)?;
                for record in chunk.iter().rev() {
                    if cursor.is_none_or(|cursor| cursor.is_older_than_cursor(record)) {
                        from_entry.push(record.clone());
                        if from_entry.len() >= limit {
                            break;
                        }
                    }
                }
                if from_entry.len() >= limit {
                    break;
                }
            }
            from_entry.sort_by_key(|record| std::cmp::Reverse((record.timestamp_ms, record.eid)));
            records.extend(from_entry);
        }
        records.sort_by_key(|record| std::cmp::Reverse((record.timestamp_ms, record.eid)));
        records.truncate(limit);
        Ok(records)
    }

    fn read_chunk(
        &self,
        segment: &ArchiveSegment,
        footer: &ArchiveFooterEntry,
    ) -> Result<Arc<Vec<ArchiveRecord>>, ArchiveError> {
        let key = (segment.entry.segment_id, footer.chunk_offset);
        if let Some(records) = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(key)
        {
            return Ok(records);
        }
        let path = self.archive_dir.join(&segment.entry.file_name);
        let mut file = File::open(path)?;
        file.seek(SeekFrom::Start(footer.chunk_offset))?;
        let mut stored = vec![0u8; footer.stored_len as usize];
        file.read_exact(&mut stored)?;
        let raw_len = footer.raw_len as usize;
        if let Some(metrics) = &self.metrics {
            metrics.add_request_and_cpu(0, false);
            metrics.add_disk_read(footer.stored_len as u64);
            metrics.add_alloc(footer.stored_len as u64 + raw_len as u64);
            metrics.add_syscalls(2);
        }
        if raw_len == 0 || raw_len > 32 * 1024 * 1024 {
            return Err(ArchiveError::Corrupt("chunk raw length"));
        }
        let raw = if segment.flags & FLAG_COMPRESSED != 0 {
            if let Some(metrics) = &self.metrics {
                metrics.add_zstd_decompress(raw_len as u64);
            }
            decompress_with_dictionary(&stored, raw_len)
                .map_err(|_| ArchiveError::Corrupt("chunk decompression"))?
        } else {
            stored
        };
        if raw.len() != raw_len {
            return Err(ArchiveError::Corrupt("chunk decompressed length"));
        }
        let records = decode_chunk_records(&raw, footer.record_count as usize)?;
        let records = Arc::new(records);
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(key, records.clone(), raw_len);
        Ok(records)
    }
}

fn archive_merkle_root(records: &[ArchiveWriteRecord<'_>]) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = records
        .iter()
        .map(|record| {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"toloo-archive-leaf-v1:");
            hasher.update(&record.timestamp_ms.to_le_bytes());
            hasher.update(&record.eid);
            hasher.update(record.envelope);
            *hasher.finalize().as_bytes()
        })
        .collect();
    if level.is_empty() {
        return [0u8; 32];
    }
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"toloo-archive-node-v1:");
            hasher.update(&pair[0]);
            hasher.update(pair.get(1).unwrap_or(&pair[0]));
            next.push(*hasher.finalize().as_bytes());
        }
        level = next;
    }
    level[0]
}

/// Location/metadata for one raw compressed archive chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveRawChunk {
    pub file_name: String,
    pub bucket_day: i64,
    pub segment_id: u64,
    pub compressed: bool,
    pub footer: ArchiveFooterEntry,
}

impl ArchiveStore {
    /// Find the latest raw compressed chunk for a room without decoding it.
    pub fn latest_raw_chunk(
        &self,
        stream_id: &[u8; 32],
        before_timestamp_ms: Option<u64>,
    ) -> Result<Option<ArchiveRawChunk>, ArchiveError> {
        let max_day = before_timestamp_ms
            .map(archive_bucket_day)
            .unwrap_or(i64::MAX);
        let mut best: Option<ArchiveRawChunk> = None;
        for entry in self.manifest.entries.iter().rev() {
            if entry.bucket_day > max_day {
                continue;
            }
            if let Some(current) = &best
                && entry.bucket_day < current.bucket_day
            {
                break;
            }
            let segment = self.load_segment(entry)?;
            for footer in segment.footer.iter().rev() {
                if footer.stream_id != *stream_id {
                    continue;
                }
                if before_timestamp_ms.is_some_and(|before| footer.min_timestamp_ms > before) {
                    continue;
                }
                let candidate = ArchiveRawChunk {
                    file_name: entry.file_name.clone(),
                    bucket_day: entry.bucket_day,
                    segment_id: entry.segment_id,
                    compressed: segment.flags & FLAG_COMPRESSED != 0,
                    footer: footer.clone(),
                };
                if best.as_ref().is_none_or(|current| {
                    candidate.footer.max_timestamp_ms > current.footer.max_timestamp_ms
                }) {
                    best = Some(candidate);
                }
                break;
            }
        }
        Ok(best)
    }

    /// Read raw stored chunk bytes into a caller-supplied buffer (no zstd,
    /// no hex, no JSON, no envelope reconstruction inside the server).
    pub fn read_raw_chunk_into(
        &self,
        chunk: &ArchiveRawChunk,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ArchiveError> {
        let remaining = (chunk.footer.stored_len as u64).saturating_sub(offset) as usize;
        let len = out.len().min(remaining);
        let mut file = File::open(self.archive_dir.join(&chunk.file_name))?;
        file.seek(SeekFrom::Start(
            chunk.footer.chunk_offset.saturating_add(offset),
        ))?;
        file.read_exact(&mut out[..len])?;
        if let Some(metrics) = &self.metrics {
            metrics.add_disk_read(len as u64);
            metrics.add_syscalls(2);
        }
        Ok(len)
    }
}

fn decode_chunk_records(
    raw: &[u8],
    expected_count: usize,
) -> Result<Vec<ArchiveRecord>, ArchiveError> {
    let mut offset = 0usize;
    let mut records = Vec::with_capacity(expected_count.min(4096));
    while offset < raw.len() {
        if offset + 44 > raw.len() {
            return Err(ArchiveError::Corrupt("chunk record header"));
        }
        let timestamp_ms = u64::from_le_bytes(raw[offset..offset + 8].try_into().unwrap());
        let eid: [u8; 32] = raw[offset + 8..offset + 40].try_into().unwrap();
        let len = u32::from_le_bytes(raw[offset + 40..offset + 44].try_into().unwrap()) as usize;
        offset += 44;
        if len == 0 || len > MAX_REPORT_ENVELOPE_BYTES || offset + len > raw.len() {
            return Err(ArchiveError::Corrupt("chunk record length"));
        }
        records.push(ArchiveRecord {
            timestamp_ms,
            eid,
            envelope: raw[offset..offset + len].to_vec(),
        });
        offset += len;
    }
    if records.len() != expected_count {
        return Err(ArchiveError::Corrupt("chunk record count"));
    }
    Ok(records)
}

struct SegmentWriter {
    temp_path: PathBuf,
    final_path: PathBuf,
    file: File,
    header: [u8; ARCHIVE_HEADER_BYTES],
    pos: u64,
    flags: u16,
    bucket_day: i64,
    segment_id: u64,
    footer: Vec<ArchiveFooterEntry>,
    raw_total: u64,
    min_timestamp_ms: u64,
    max_timestamp_ms: u64,
    record_count: u64,
    metrics: Option<Arc<Metrics>>,
}

impl SegmentWriter {
    fn create(
        archive_dir: &Path,
        segment_id: u64,
        bucket_day: i64,
        compress: bool,
        metrics: Option<Arc<Metrics>>,
    ) -> Result<Self, ArchiveError> {
        let file_name = format!("archive-{segment_id:012}.dat");
        let final_path = archive_dir.join(&file_name);
        let temp_path = archive_dir.join(format!("{file_name}.tmp"));
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .read(true)
            .open(&temp_path)?;
        let flags = if compress { FLAG_COMPRESSED } else { 0 };
        let mut header = [0u8; ARCHIVE_HEADER_BYTES];
        header[..8].copy_from_slice(ARCHIVE_MAGIC);
        header[8..10].copy_from_slice(&ARCHIVE_VERSION.to_le_bytes());
        header[10..12].copy_from_slice(&flags.to_le_bytes());
        header[12..20].copy_from_slice(&bucket_day.to_le_bytes());
        header[20..28].copy_from_slice(&segment_id.to_le_bytes());
        file.write_all(&header)?;
        Ok(Self {
            temp_path,
            final_path,
            file,
            header,
            pos: ARCHIVE_HEADER_BYTES as u64,
            flags,
            bucket_day,
            segment_id,
            footer: Vec::new(),
            raw_total: 0,
            min_timestamp_ms: u64::MAX,
            max_timestamp_ms: 0,
            record_count: 0,
            metrics,
        })
    }

    fn align_page(&mut self) -> Result<(), ArchiveError> {
        let remainder = (self.pos as usize) % ARCHIVE_PAGE_SIZE;
        if remainder != 0 {
            let padding = ARCHIVE_PAGE_SIZE - remainder;
            let zeros = vec![0u8; padding];
            self.file.write_all(&zeros)?;
            self.pos += padding as u64;
        }
        Ok(())
    }

    fn write_chunk(
        &mut self,
        stream_id: [u8; 32],
        records: &[ArchiveWriteRecord<'_>],
    ) -> Result<(), ArchiveError> {
        if records.is_empty() {
            return Ok(());
        }
        self.align_page()?;
        let chunk_offset = self.pos;
        let mut raw = Vec::new();
        let mut min_ts = u64::MAX;
        let mut max_ts = 0u64;
        for record in records {
            if record.envelope.is_empty() || record.envelope.len() > MAX_REPORT_ENVELOPE_BYTES {
                return Err(ArchiveError::Corrupt("envelope size"));
            }
            let len = record.envelope.len() as u32;
            raw.extend_from_slice(&record.timestamp_ms.to_le_bytes());
            raw.extend_from_slice(&record.eid);
            raw.extend_from_slice(&len.to_le_bytes());
            raw.extend_from_slice(record.envelope);
            min_ts = min_ts.min(record.timestamp_ms);
            max_ts = max_ts.max(record.timestamp_ms);
        }
        let raw_len = u32::try_from(raw.len()).map_err(|_| ArchiveError::Corrupt("chunk size"))?;
        let stored = if self.flags & FLAG_COMPRESSED != 0 {
            if let Some(metrics) = &self.metrics {
                metrics.add_zstd_compress(raw.len() as u64);
                metrics.add_alloc(raw.len() as u64);
            }
            compress_with_dictionary(&raw)
                .map_err(|_| ArchiveError::Corrupt("chunk compression"))?
        } else {
            raw
        };
        let stored_len =
            u32::try_from(stored.len()).map_err(|_| ArchiveError::Corrupt("chunk size"))?;
        let stored_checksum = *blake3::hash(&stored).as_bytes();
        let merkle_root = archive_merkle_root(records);
        self.file.write_all(&stored)?;
        self.pos += stored.len() as u64;
        self.footer.push(ArchiveFooterEntry {
            stream_id,
            min_timestamp_ms: min_ts,
            max_timestamp_ms: max_ts,
            chunk_offset,
            stored_len,
            raw_len,
            record_count: records.len() as u32,
            stored_checksum,
            merkle_root,
        });
        self.raw_total = self.raw_total.saturating_add(raw_len as u64);
        self.min_timestamp_ms = self.min_timestamp_ms.min(min_ts);
        self.max_timestamp_ms = self.max_timestamp_ms.max(max_ts);
        self.record_count = self.record_count.saturating_add(records.len() as u64);
        Ok(())
    }

    fn finish(mut self) -> Result<ArchiveManifestEntry, ArchiveError> {
        self.align_page()?;
        let footer_offset = self.pos;
        self.footer.sort_by_key(ArchiveFooterEntry::order_key);
        let mut footer_bytes = Vec::with_capacity(self.footer.len() * ARCHIVE_ENTRY_BYTES);
        for entry in &self.footer {
            footer_bytes.extend_from_slice(&entry.encode());
        }
        self.file.write_all(&footer_bytes)?;
        self.pos += footer_bytes.len() as u64;
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.header);
        hasher.update(&footer_bytes);
        let checksum = hasher.finalize();
        let mut trailer = [0u8; ARCHIVE_TRAILER_BYTES];
        trailer[..8].copy_from_slice(ARCHIVE_TRAILER_MAGIC);
        trailer[8..10].copy_from_slice(&ARCHIVE_VERSION.to_le_bytes());
        trailer[10..12].copy_from_slice(&self.flags.to_le_bytes());
        trailer[12..20].copy_from_slice(&self.bucket_day.to_le_bytes());
        trailer[20..28].copy_from_slice(&self.segment_id.to_le_bytes());
        trailer[28..36].copy_from_slice(&(self.footer.len() as u64).to_le_bytes());
        trailer[36..44].copy_from_slice(&footer_offset.to_le_bytes());
        trailer[44..52].copy_from_slice(&(footer_bytes.len() as u64).to_le_bytes());
        trailer[52..84].copy_from_slice(checksum.as_bytes());
        self.file.write_all(&trailer)?;
        self.pos += ARCHIVE_TRAILER_BYTES as u64;
        self.file.sync_all()?;
        let file_name = self
            .final_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(ArchiveError::Corrupt("segment file name"))?
            .to_owned();
        drop(self.file);
        std::fs::rename(&self.temp_path, &self.final_path)?;
        sync_parent_dir(&self.final_path)?;
        Ok(ArchiveManifestEntry {
            bucket_day: self.bucket_day,
            segment_id: self.segment_id,
            file_name,
            min_timestamp_ms: self.min_timestamp_ms,
            max_timestamp_ms: self.max_timestamp_ms,
            record_count: self.record_count,
            file_size: self.pos,
        })
    }
}

fn sync_parent_dir(path: &Path) -> Result<(), ArchiveError> {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let dir = File::open(parent)?;
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn tx_path(pool_path: &Path) -> PathBuf {
    pool_path.with_extension("compaction.tx")
}

fn compact_pool_path(pool_path: &Path) -> PathBuf {
    pool_path.with_extension("compact")
}

fn old_pool_path(pool_path: &Path) -> PathBuf {
    pool_path.with_extension("old")
}

fn load_or_create_signing_key(archive_dir: &Path) -> Result<SigningKey, ArchiveError> {
    std::fs::create_dir_all(archive_dir)?;
    let path = archive_dir.join("chunk-signer.key");
    if let Ok(bytes) = std::fs::read(&path)
        && bytes.len() == 32
    {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        return Ok(SigningKey::from_bytes(&seed));
    }
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|_| ArchiveError::Corrupt("signing key random"))?;
    match OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(mut file) => {
            file.write_all(&seed)?;
            file.sync_all()?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = std::fs::read(&path)?;
            if existing.len() != 32 {
                return Err(ArchiveError::Corrupt("chunk signer key length"));
            }
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&existing);
            return Ok(SigningKey::from_bytes(&seed));
        }
        Err(error) => return Err(ArchiveError::Io(error)),
    }
    Ok(SigningKey::from_bytes(&seed))
}

fn write_tx_file(path: &Path, segment_ids: &[u64]) -> Result<(), ArchiveError> {
    let mut bytes = Vec::with_capacity(12 + segment_ids.len() * 8);
    bytes.extend_from_slice(TX_MAGIC);
    bytes.extend_from_slice(&(segment_ids.len() as u32).to_le_bytes());
    for id in segment_ids {
        bytes.extend_from_slice(&id.to_le_bytes());
    }
    let temp = path.with_extension("tx.tmp");
    let mut file = File::create(&temp)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temp, path)?;
    sync_parent_dir(path)?;
    Ok(())
}

fn read_tx_file(path: &Path) -> Result<Option<Vec<u64>>, ArchiveError> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(path)?;
    if bytes.len() < 12 || &bytes[..8] != TX_MAGIC {
        return Err(ArchiveError::Corrupt("compaction transaction"));
    }
    let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    if bytes.len() != 12 + count * 8 {
        return Err(ArchiveError::Corrupt("compaction transaction length"));
    }
    let mut ids = Vec::with_capacity(count);
    for chunk in bytes[12..].chunks_exact(8) {
        ids.push(u64::from_le_bytes(chunk.try_into().unwrap()));
    }
    Ok(Some(ids))
}

/// Remove stale pre-transaction staging files and orphan archive segments.
fn cleanup_orphans(pool_path: &Path, config: &TieredConfig) -> Result<(), ArchiveError> {
    let compact_path = compact_pool_path(pool_path);
    if compact_path.exists() {
        let _ = std::fs::remove_file(&compact_path);
    }
    let archive_dir = config.archive_dir_for(pool_path);
    let new_manifest = archive_dir.join("manifest.idx.new");
    if new_manifest.exists() {
        let _ = std::fs::remove_file(&new_manifest);
    }
    if !archive_dir.exists() {
        return Ok(());
    }
    let manifest_path = archive_dir.join("manifest.idx");
    let known: HashSet<String> = ArchiveManifest::load(&manifest_path)?
        .entries
        .into_iter()
        .map(|entry| entry.file_name)
        .collect();
    for entry in std::fs::read_dir(&archive_dir)? {
        let entry = entry?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        let orphan_archive = file_name.starts_with("archive-")
            && file_name.ends_with(".dat")
            && !known.contains(&file_name);
        if file_name.ends_with(".tmp") || orphan_archive {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    Ok(())
}

/// Recover from a crash during compaction before opening the hot pool.
pub fn recover_compaction(
    pool_path: &Path,
    snapshot_path: &Path,
    config: &TieredConfig,
) -> Result<(), ArchiveError> {
    if !config.enabled {
        return Ok(());
    }
    let tx_file = tx_path(pool_path);
    let compact_path = compact_pool_path(pool_path);
    let old_path = old_pool_path(pool_path);
    let archive_dir = config.archive_dir_for(pool_path);
    let manifest_path = archive_dir.join("manifest.idx");
    let new_manifest = archive_dir.join("manifest.idx.new");
    if let Some(segment_ids) = read_tx_file(&tx_file)? {
        let manifest = ArchiveManifest::load(&manifest_path)?;
        let committed = segment_ids
            .iter()
            .all(|id| manifest.entries.iter().any(|entry| entry.segment_id == *id));
        if committed {
            if compact_path.exists() {
                if pool_path.exists() {
                    let _ = std::fs::rename(pool_path, &old_path);
                }
                std::fs::rename(&compact_path, pool_path)?;
                sync_parent_dir(pool_path)?;
            }
            if old_path.exists() {
                let _ = std::fs::remove_file(&old_path);
            }
            if snapshot_path.exists() {
                let _ = std::fs::remove_file(snapshot_path);
            }
            if new_manifest.exists() {
                let _ = std::fs::remove_file(&new_manifest);
            }
            let _ = std::fs::remove_file(&tx_file);
            sync_parent_dir(pool_path)?;
        } else {
            if old_path.exists() && !pool_path.exists() {
                std::fs::rename(&old_path, pool_path)?;
            }
            if old_path.exists() {
                let _ = std::fs::remove_file(&old_path);
            }
            if compact_path.exists() {
                let _ = std::fs::remove_file(&compact_path);
            }
            if new_manifest.exists() {
                let _ = std::fs::remove_file(&new_manifest);
            }
            for id in segment_ids {
                let path = archive_dir.join(format!("archive-{id:012}.dat"));
                if path.exists() {
                    let _ = std::fs::remove_file(path);
                }
            }
            let _ = std::fs::remove_file(&tx_file);
            sync_parent_dir(pool_path)?;
        }
    } else {
        cleanup_orphans(pool_path, config)?;
    }
    Ok(())
}

/// Helpers used by StoragePool compaction transaction.
pub fn write_manifest_staged(path: &Path, manifest: &ArchiveManifest) -> Result<(), ArchiveError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let temp = path.with_extension("new.tmp");
    let bytes = manifest.encode();
    let mut file = File::create(&temp)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temp, path)?;
    sync_parent_dir(path)?;
    Ok(())
}

pub fn begin_compaction_transaction(
    pool_path: &Path,
    segment_ids: &[u64],
) -> Result<(), ArchiveError> {
    write_tx_file(&tx_path(pool_path), segment_ids)
}

/// Commit the staged manifest over `manifest.idx`.
pub fn commit_staged_manifest(archive_dir: &Path) -> Result<(), ArchiveError> {
    let manifest_path = archive_dir.join("manifest.idx");
    let staged_manifest = archive_dir.join("manifest.idx.new");
    if staged_manifest.exists() {
        std::fs::rename(&staged_manifest, &manifest_path)?;
        sync_parent_dir(&manifest_path)?;
    }
    Ok(())
}

/// Swap staged compact pool over the active pool, keeping a backup path during
/// the window before the transaction record is removed.
pub fn swap_compact_pool(pool_path: &Path, backup_path: &Path) -> Result<(), ArchiveError> {
    let compact_path = compact_pool_path(pool_path);
    if compact_path.exists() {
        std::fs::rename(&compact_path, pool_path)?;
        sync_parent_dir(pool_path)?;
    }
    if backup_path.exists() {
        let _ = std::fs::remove_file(backup_path);
    }
    Ok(())
}

/// Remove the visible snapshot and transaction marker after the hot pool swap.
pub fn finalize_compaction_transaction(
    pool_path: &Path,
    snapshot_path: &Path,
    config: &TieredConfig,
) -> Result<(), ArchiveError> {
    let _ = config;
    let new_manifest = config.archive_dir_for(pool_path).join("manifest.idx.new");
    if new_manifest.exists() {
        let _ = std::fs::remove_file(&new_manifest);
    }
    if snapshot_path.exists() {
        let _ = std::fs::remove_file(snapshot_path);
    }
    let _ = std::fs::remove_file(tx_path(pool_path));
    sync_parent_dir(pool_path)?;
    Ok(())
}

pub fn abort_before_transaction(pool_path: &Path) -> Result<(), ArchiveError> {
    let compact_path = compact_pool_path(pool_path);
    if compact_path.exists() {
        let _ = std::fs::remove_file(compact_path);
    }
    Ok(())
}

pub fn write_staged_pool(pool_path: &Path, records: &[Vec<u8>]) -> Result<(), ArchiveError> {
    let compact_path = compact_pool_path(pool_path);
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&compact_path)?;
    for bytes in records {
        let len = u32::try_from(bytes.len()).map_err(|_| ArchiveError::Corrupt("pool record"))?;
        file.write_all(&len.to_le_bytes())?;
        file.write_all(bytes)?;
    }
    file.sync_all()?;
    Ok(())
}

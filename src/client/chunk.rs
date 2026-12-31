//! Waste-less resumable raw-chunk transfer client state.
//!
//! Compressed archive chunks are immutable byte blobs. Each partial download
//! persists complete authenticated frame offsets in [`LocalStore`] and writes
//! bytes into a `.part` file. On reconnect the client truncates any corrupt or
//! incomplete tail, requests the remaining range from `received_offset`, and
//! atomically renames the `.part` file only after the full BLAKE3 checksum and
//! descriptor authentication succeed.

use core::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::api::ApiError;
use crate::api::sync::{MAX_RAW_CHUNK_FRAGMENT_BYTES, RawChunkFrameHeader, RawChunkRangeRequest};
use crate::client::store::{ChunkPartRecord, LocalStore};
use crate::protocol::chunk::{ChunkAuthError, ChunkDescriptor};
use crate::protocol::decompress_with_dictionary;

/// Errors from partial chunk persistence/resumption.
#[derive(Debug)]
pub enum ChunkResumeError {
    Store(String),
    Io(std::io::Error),
    Api(ApiError),
    Auth(ChunkAuthError),
    DescriptorMismatch,
    OutOfOrderFrame,
    InvalidFrame(&'static str),
    Incomplete,
    ChecksumMismatch,
    PartialFileTooShort,
}

impl fmt::Display for ChunkResumeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(message) => write!(f, "chunk resume store error: {message}"),
            Self::Io(error) => write!(f, "chunk resume I/O error: {error}"),
            Self::Api(error) => write!(f, "chunk resume API error: {error}"),
            Self::Auth(error) => write!(f, "chunk descriptor auth error: {error}"),
            Self::DescriptorMismatch => {
                f.write_str("chunk resume descriptor does not match persisted .part state")
            }
            Self::OutOfOrderFrame => f.write_str("chunk resume received out-of-order fragment"),
            Self::InvalidFrame(reason) => write!(f, "invalid chunk resume frame: {reason}"),
            Self::Incomplete => f.write_str("chunk resume is not complete"),
            Self::ChecksumMismatch => f.write_str("chunk resume BLAKE3 checksum mismatch"),
            Self::PartialFileTooShort => {
                f.write_str("partial chunk file is shorter than persisted received_offset")
            }
        }
    }
}

impl std::error::Error for ChunkResumeError {}

impl From<std::io::Error> for ChunkResumeError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ApiError> for ChunkResumeError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

impl From<ChunkAuthError> for ChunkResumeError {
    fn from(error: ChunkAuthError) -> Self {
        Self::Auth(error)
    }
}

fn store_error(error: redb::Error) -> ChunkResumeError {
    ChunkResumeError::Store(error.to_string())
}

/// One resumable chunk download backed by a persisted `.part` file.
pub struct ChunkPartWriter<'a> {
    store: &'a LocalStore,
    descriptor: ChunkDescriptor,
    record: ChunkPartRecord,
    partial_path: PathBuf,
    final_path: PathBuf,
    committed: bool,
}

impl<'a> ChunkPartWriter<'a> {
    /// Open an existing `.part` resumed state or create a fresh one.
    ///
    /// A persisted state for another checksum/len is rejected as descriptor
    /// substitution. Extra bytes past the last committed frame are truncated.
    pub fn open_or_resume(
        store: &'a LocalStore,
        descriptor: ChunkDescriptor,
        partial_file_path: impl AsRef<Path>,
        final_file_path: impl AsRef<Path>,
    ) -> Result<Self, ChunkResumeError> {
        descriptor.validate()?;
        let partial_path = partial_file_path.as_ref().to_path_buf();
        let final_path = final_file_path.as_ref().to_path_buf();
        if let Some(parent) = partial_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let existing = store
            .get_chunk_part(descriptor.segment_id, descriptor.chunk_offset)
            .map_err(store_error)?;
        let record = if let Some(mut record) = existing {
            if record.stored_len != descriptor.stored_len
                || record.stored_checksum != descriptor.stored_checksum
                || record.segment_id != descriptor.segment_id
                || record.chunk_offset != descriptor.chunk_offset
                || record.received_offset > record.stored_len
            {
                return Err(ChunkResumeError::DescriptorMismatch);
            }
            let path_string = partial_path.to_string_lossy().into_owned();
            let file_path = PathBuf::from(&record.partial_file_path);
            if !file_path.exists() && partial_path.exists() {
                record.partial_file_path = path_string;
            }
            let path_to_use = PathBuf::from(&record.partial_file_path);
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path_to_use)?;
            let len = file.metadata()?.len();
            if len < u64::from(record.received_offset) {
                return Err(ChunkResumeError::PartialFileTooShort);
            }
            if len > u64::from(record.received_offset) {
                file.set_len(u64::from(record.received_offset))?;
                file.sync_data()?;
            }
            store.put_chunk_part(&record).map_err(store_error)?;
            let actual_path = path_to_use;
            return Ok(Self {
                store,
                descriptor,
                record,
                partial_path: actual_path,
                final_path,
                committed: false,
            });
        } else {
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&partial_path)?;
            file.sync_data()?;
            ChunkPartRecord {
                segment_id: descriptor.segment_id,
                chunk_offset: descriptor.chunk_offset,
                stored_len: descriptor.stored_len,
                stored_checksum: descriptor.stored_checksum,
                received_offset: 0,
                partial_file_path: partial_path.to_string_lossy().into_owned(),
            }
        };
        store.put_chunk_part(&record).map_err(store_error)?;
        Ok(Self {
            store,
            descriptor,
            record,
            partial_path,
            final_path,
            committed: false,
        })
    }

    /// Open using a `ChunkPartWriter` only after verifying an authenticated
    /// descriptor against an optional pinned signer/manifest root.
    pub fn open_verified(
        store: &'a LocalStore,
        descriptor: crate::protocol::chunk::AuthenticatedChunkDescriptor,
        expected_signer: Option<[u8; 32]>,
        expected_manifest_root: Option<[u8; 32]>,
        partial_file_path: impl AsRef<Path>,
        final_file_path: impl AsRef<Path>,
    ) -> Result<Self, ChunkResumeError> {
        descriptor.verify(expected_signer, expected_manifest_root)?;
        Self::open_or_resume(
            store,
            descriptor.descriptor,
            partial_file_path,
            final_file_path,
        )
    }

    pub fn descriptor(&self) -> &ChunkDescriptor {
        &self.descriptor
    }

    pub fn record(&self) -> &ChunkPartRecord {
        &self.record
    }

    pub fn received_offset(&self) -> u32 {
        self.record.received_offset
    }

    pub fn partial_path(&self) -> &Path {
        &self.partial_path
    }

    pub fn final_path(&self) -> &Path {
        &self.final_path
    }

    pub fn is_complete(&self) -> bool {
        self.record.received_offset == self.descriptor.stored_len
    }

    pub fn is_committed(&self) -> bool {
        self.committed
    }

    /// Build the exact stateless range request to resume from the next missing
    /// authenticated byte offset. Works against any server/peer holding the
    /// same authenticated descriptor.
    pub fn next_request(
        &self,
        request_id: u32,
        max_fragment_len: u32,
    ) -> Result<RawChunkRangeRequest, ChunkResumeError> {
        let request = RawChunkRangeRequest {
            request_id,
            segment_id: self.descriptor.segment_id,
            chunk_offset: self.descriptor.chunk_offset,
            stored_len: self.descriptor.stored_len,
            expected_checksum: self.descriptor.stored_checksum,
            byte_offset: self.record.received_offset,
            max_fragment_len,
        };
        request.validate()?;
        Ok(request)
    }

    /// Truncate any bytes past the last complete authenticated frame.
    pub fn truncate_corrupt_tail(&mut self) -> Result<(), ChunkResumeError> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.partial_path)?;
        let len = file.metadata()?.len();
        let expected = u64::from(self.record.received_offset);
        if len > expected {
            file.set_len(expected)?;
            file.sync_data()?;
        } else if len < expected {
            return Err(ChunkResumeError::PartialFileTooShort);
        }
        Ok(())
    }

    /// Validate and append one complete authenticated frame payload.
    ///
    /// Out-of-order, overlapping, mismatched-descriptor, and oversized frames
    /// are rejected before touching the `.part` file. When the final byte
    /// arrives the full BLAKE3 checksum is verified and the file is atomically
    /// renamed to the committed path.
    pub fn apply_frame(
        &mut self,
        frame: &RawChunkFrameHeader,
        payload: &[u8],
    ) -> Result<Option<PathBuf>, ChunkResumeError> {
        if self.committed {
            return Err(ChunkResumeError::InvalidFrame("already committed"));
        }
        if frame.segment_id != self.descriptor.segment_id
            || frame.chunk_offset != self.descriptor.chunk_offset
            || frame.total_len != self.descriptor.stored_len
            || frame.stored_checksum != self.descriptor.stored_checksum
            || frame.compressed != self.descriptor.compressed
        {
            return Err(ChunkResumeError::DescriptorMismatch);
        }
        if payload.is_empty()
            || payload.len() > MAX_RAW_CHUNK_FRAGMENT_BYTES
            || payload.len() != frame.fragment_len as usize
        {
            return Err(ChunkResumeError::InvalidFrame("fragment length"));
        }
        if frame.fragment_offset != self.record.received_offset {
            return Err(ChunkResumeError::OutOfOrderFrame);
        }
        let end = frame
            .fragment_offset
            .checked_add(frame.fragment_len)
            .ok_or(ChunkResumeError::InvalidFrame("offset overflow"))?;
        if end > self.descriptor.stored_len {
            return Err(ChunkResumeError::InvalidFrame("range overflow"));
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.partial_path)?;
        // Drop any corrupt/uncommitted tail before appending the next
        // authenticated fragment.
        file.set_len(u64::from(self.record.received_offset))?;
        file.seek(SeekFrom::Start(u64::from(self.record.received_offset)))?;
        file.write_all(payload)?;
        file.sync_data()?;
        self.record.received_offset = end;
        self.store
            .put_chunk_part(&self.record)
            .map_err(store_error)?;
        if self.record.received_offset == self.descriptor.stored_len {
            return self.verify_and_commit().map(Some);
        }
        Ok(None)
    }

    /// Verify the completed `.part` checksum and atomically rename it into the
    /// committed chunk path. Removes persisted resume state on success.
    pub fn verify_and_commit(&mut self) -> Result<PathBuf, ChunkResumeError> {
        if self.record.received_offset != self.descriptor.stored_len {
            return Err(ChunkResumeError::Incomplete);
        }
        let mut file = File::open(&self.partial_path)?;
        let mut hasher = blake3::Hasher::new();
        let mut buffer = [0u8; 16 * 1024];
        let mut total = 0u64;
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            total = total.saturating_add(read as u64);
            hasher.update(&buffer[..read]);
        }
        if total != u64::from(self.descriptor.stored_len)
            || hasher.finalize().as_bytes().as_slice() != self.descriptor.stored_checksum
        {
            return Err(ChunkResumeError::ChecksumMismatch);
        }
        drop(file);
        if let Some(parent) = self.final_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::rename(&self.partial_path, &self.final_path)?;
        self.store
            .delete_chunk_part(self.descriptor.segment_id, self.descriptor.chunk_offset)
            .map_err(store_error)?;
        self.committed = true;
        Ok(self.final_path.clone())
    }

    /// Remove the partial file and persisted resume state to restart cleanly.
    pub fn reset(&mut self) -> Result<(), ChunkResumeError> {
        match std::fs::remove_file(&self.partial_path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(ChunkResumeError::Io(error)),
        }
        self.store
            .delete_chunk_part(self.descriptor.segment_id, self.descriptor.chunk_offset)
            .map_err(store_error)?;
        self.record.received_offset = 0;
        self.store
            .put_chunk_part(&self.record)
            .map_err(store_error)?;
        Ok(())
    }
}

/// Verify a completed stored chunk blob against its authenticated descriptor,
/// decompressing it when needed and returning raw archive chunk bytes.
pub fn decode_verified_chunk(
    descriptor: &ChunkDescriptor,
    stored: &[u8],
) -> Result<Vec<u8>, ChunkResumeError> {
    descriptor.validate()?;
    if stored.len() != descriptor.stored_len as usize {
        return Err(ChunkResumeError::ChecksumMismatch);
    }
    if blake3::hash(stored).as_bytes().as_slice() != descriptor.stored_checksum {
        return Err(ChunkResumeError::ChecksumMismatch);
    }
    let raw = if descriptor.compressed {
        decompress_with_dictionary(stored, descriptor.raw_len as usize)
            .map_err(|_| ChunkResumeError::InvalidFrame("zstd decompression"))?
    } else {
        stored.to_vec()
    };
    if raw.len() != descriptor.raw_len as usize {
        return Err(ChunkResumeError::InvalidFrame("raw length"));
    }
    Ok(raw)
}

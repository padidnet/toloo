//! Bounded byte-chunk assembly and lowercase hex helpers for API messages.

use crate::api::ApiError;

/// Maximum bytes in one API chunk payload before hex encoding.
pub const MAX_API_CHUNK_BYTES: usize = 1024;

/// Encode bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Decode strict lowercase hexadecimal.
pub fn decode_hex(value: &str, field: &'static str) -> Result<Vec<u8>, ApiError> {
    if value.len() % 2 != 0 {
        return Err(ApiError::InvalidHex(field));
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().chunks_exact(2) {
        let high = decode_nibble(pair[0]).ok_or(ApiError::InvalidHex(field))?;
        let low = decode_nibble(pair[1]).ok_or(ApiError::InvalidHex(field))?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

/// Decode exactly 32 bytes from strict lowercase hexadecimal.
pub fn decode_hash32(value: &str, field: &'static str) -> Result<[u8; 32], ApiError> {
    if value.len() != 64 {
        return Err(ApiError::InvalidHex(field));
    }
    let bytes = decode_hex(value, field)?;
    bytes.try_into().map_err(|_| ApiError::InvalidHex(field))
}

/// Validate a 64-character lowercase hex digest field.
pub fn validate_hash32(value: &str, field: &'static str) -> Result<[u8; 32], ApiError> {
    decode_hash32(value, field)
}

fn decode_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Assemble ordered chunk messages into one bounded byte buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkAssembly {
    total_size: usize,
    data: Vec<u8>,
}

impl ChunkAssembly {
    /// Start assembling a buffer of `total_size` bytes, bounded by `max_size`.
    pub fn new(total_size: u32, max_size: usize) -> Result<Self, ApiError> {
        let total = total_size as usize;
        if total == 0 || total > max_size {
            return Err(ApiError::InvalidChunk("total size"));
        }
        Ok(Self {
            total_size: total,
            data: Vec::with_capacity(total.min(4096)),
        })
    }

    /// Append the next contiguous chunk. `last` must be true exactly on the
    /// chunk that completes `total_size`.
    pub fn push(&mut self, offset: u32, chunk: &[u8], last: bool) -> Result<(), ApiError> {
        let offset = offset as usize;
        if offset != self.data.len() {
            return Err(ApiError::InvalidChunk("offset"));
        }
        if chunk.is_empty() || chunk.len() > MAX_API_CHUNK_BYTES {
            return Err(ApiError::InvalidChunk("chunk length"));
        }
        let end = offset
            .checked_add(chunk.len())
            .ok_or(ApiError::InvalidChunk("offset overflow"))?;
        if end > self.total_size {
            return Err(ApiError::InvalidChunk("exceeds total size"));
        }
        if last != (end == self.total_size) {
            return Err(ApiError::InvalidChunk("last flag"));
        }
        self.data.extend_from_slice(chunk);
        Ok(())
    }

    /// Number of bytes received so far.
    pub fn received(&self) -> usize {
        self.data.len()
    }

    /// Declared total size.
    pub fn total_size(&self) -> usize {
        self.total_size
    }

    /// Whether all declared bytes have been received.
    pub fn is_complete(&self) -> bool {
        self.data.len() == self.total_size
    }

    /// Return the assembled bytes, failing if the buffer is incomplete.
    pub fn finish(self) -> Result<Vec<u8>, ApiError> {
        if self.data.len() != self.total_size {
            return Err(ApiError::Incomplete);
        }
        Ok(self.data)
    }
}

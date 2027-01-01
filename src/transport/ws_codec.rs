//! Pure RFC 6455 WebSocket binary framing and path helpers shared by native
//! and wasm32 Noise_IKpsk2-over-WebSocket clients/servers.

use std::io;

#[cfg(not(target_arch = "wasm32"))]
use crate::transport::noise::TransportError;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
pub(crate) const MAX_WS_MESSAGE_BYTES: usize = 512 * 1024;
/// Maximum encrypted frames coalesced into one WS binary message.
pub const MAX_WS_COALESCED_FRAMES: usize = 32;

/// Encode one RFC 6455 frame (masking client->server frames when `client` is
/// true). Used by multiplexed proxy writers that hold a cloned TCP handle.
pub fn encode_ws_frame(client: bool, opcode: u8, payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.len() > MAX_WS_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "websocket payload too large",
        ));
    }
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | (opcode & 0x0f));
    let mask_bit = if client { 0x80 } else { 0 };
    let len = payload.len();
    if len < 126 {
        frame.push(mask_bit | len as u8);
    } else if len <= u16::MAX as usize {
        frame.push(mask_bit | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(mask_bit | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if client {
        let mut mask = [0u8; 4];
        getrandom::getrandom(&mut mask).map_err(|_| io::Error::other("websocket mask random"))?;
        frame.extend_from_slice(&mask);
        frame.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ mask[index % 4]),
        );
    } else {
        frame.extend_from_slice(payload);
    }
    Ok(frame)
}

/// Deterministic CDN-facing WebSocket ingress path:
/// `/ws/<hex(BLAKE3("toloo-ws-path" || pk || psk)[0..16])>`.
pub fn ws_path_for(public_key: &[u8; 32], psk: &[u8; 32]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-ws-path");
    hasher.update(public_key);
    hasher.update(psk);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(35);
    hex.push_str("/ws/");
    for byte in &digest.as_bytes()[..16] {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Encode a batch of small encrypted frames into one WS binary message.
/// Format: `[0xFE][u16 count][u16 len + frame bytes]...`.
pub fn encode_ws_frame_batch(frames: &[&[u8]]) -> io::Result<Option<Vec<u8>>> {
    if frames.is_empty() || frames.len() > MAX_WS_COALESCED_FRAMES {
        return Ok(None);
    }
    let total: usize = frames.iter().map(|frame| 2 + frame.len()).sum();
    if total + 3 > MAX_WS_MESSAGE_BYTES {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(3 + total);
    out.push(0xFE);
    out.extend_from_slice(&(frames.len() as u16).to_le_bytes());
    for frame in frames {
        if frame.len() > u16::MAX as usize {
            return Ok(None);
        }
        out.extend_from_slice(&(frame.len() as u16).to_le_bytes());
        out.extend_from_slice(frame);
    }
    Ok(Some(out))
}

/// Decode a coalesced WS binary message, or return `None` for a single frame.
pub fn decode_ws_frame_batch(message: &[u8]) -> io::Result<Option<Vec<Vec<u8>>>> {
    if message.first() != Some(&0xFE) {
        return Ok(None);
    }
    if message.len() < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short websocket frame batch",
        ));
    }
    let count = u16::from_le_bytes([message[1], message[2]]) as usize;
    if count == 0 || count > MAX_WS_COALESCED_FRAMES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid websocket frame batch count",
        ));
    }
    let mut offset = 3usize;
    let mut frames = Vec::with_capacity(count);
    for _ in 0..count {
        if offset + 2 > message.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated websocket frame batch",
            ));
        }
        let len = u16::from_le_bytes([message[offset], message[offset + 1]]) as usize;
        offset += 2;
        if len == 0 || offset + len > message.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated websocket frame batch item",
            ));
        }
        frames.push(message[offset..offset + len].to_vec());
        offset += len;
    }
    if offset != message.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing websocket frame batch bytes",
        ));
    }
    Ok(Some(frames))
}

/// Decode a binary WebSocket message into Noise transport frames.
///
/// A single encrypted frame has a random first byte, so it can start with
/// `0xFE` by chance (~1 in 256). Only treat the message as a coalesced batch
/// when its batch structure actually parses; otherwise pass the original
/// single frame through unchanged.
pub fn decode_ws_message_frames(message: &[u8]) -> Vec<Vec<u8>> {
    match decode_ws_frame_batch(message) {
        Ok(Some(frames)) => frames,
        Ok(None) | Err(_) => vec![message.to_vec()],
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn ws_client_key() -> Result<String, TransportError> {
    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce)
        .map_err(|_| TransportError::Noise("websocket key random failed".to_owned()))?;
    Ok(base64_standard(&nonce))
}

/// Compute the RFC 6455 `Sec-WebSocket-Accept` value for a client key.
pub fn ws_accept_key(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    base64_standard(&sha1(&input))
}

fn base64_standard(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn sha1(input: &[u8]) -> [u8; 20] {
    let mut h0 = 0x67452301u32;
    let mut h1 = 0xefcdab89u32;
    let mut h2 = 0x98badcfeu32;
    let mut h3 = 0x10325476u32;
    let mut h4 = 0xc3d2e1f0u32;
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = input.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (index, word) in chunk.chunks_exact(4).enumerate() {
            w[index] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for index in 16..80 {
            w[index] = (w[index - 3] ^ w[index - 8] ^ w[index - 14] ^ w[index - 16]).rotate_left(1);
        }
        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;
        for (index, word) in w.iter().enumerate() {
            let (f, k) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32),
                _ => (b ^ c ^ d, 0xca62c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (slot, word) in [h0, h1, h2, h3, h4].iter().enumerate() {
        out[slot * 4..slot * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

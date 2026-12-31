//! Minimal RFC 6455 WebSocket binary framing for Noise_IKpsk2-over-WebSocket
//! ingress behind Caddy/Nginx/CDN TLS termination.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::transport::noise::TransportError;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_MESSAGE_BYTES: usize = 512 * 1024;
/// WebSocket keepalive Ping cadence in seconds.
pub const WS_PING_INTERVAL_SECS: u64 = 20;
/// Maximum encrypted frames coalesced into one WS binary message.
pub const MAX_WS_COALESCED_FRAMES: usize = 32;
const MAX_WS_HEADER_BYTES: usize = 16 * 1024;
const OPCODE_CONTINUATION: u8 = 0x0;
const OPCODE_TEXT: u8 = 0x1;
const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xa;

/// One established WebSocket connection over a TCP stream.
pub struct WebSocket {
    reader: TcpStream,
    writer: Arc<Mutex<TcpStream>>,
    client: bool,
}

impl WebSocket {
    /// Accept a server-side WebSocket upgrade on `stream`.
    pub fn accept(stream: TcpStream) -> Result<Self, TransportError> {
        Self::accept_with_path(stream, None)
    }

    /// Accept a WebSocket upgrade and require the exact request path.
    pub fn accept_with_path(
        stream: TcpStream,
        expected_path: Option<&str>,
    ) -> Result<Self, TransportError> {
        let mut stream = stream;
        let headers = read_http_headers(&mut stream, false)?;
        let text = String::from_utf8_lossy(&headers);
        let mut lines = text.split("\r\n");
        let request_line = lines.next().unwrap_or_default();
        let mut request_parts = request_line.split_whitespace();
        if request_parts.next() != Some("GET")
            || request_parts.next().is_none()
            || request_parts.next() != Some("HTTP/1.1")
        {
            return Err(TransportError::InvalidHandshake("websocket request line"));
        }
        let request_path = request_line.split_whitespace().nth(1).unwrap_or_default();
        if let Some(expected) = expected_path
            && request_path != expected
        {
            return Err(TransportError::InvalidHandshake("websocket path mismatch"));
        }
        let mut key = None;
        let mut upgrade_ok = false;
        let mut connection_ok = false;
        let mut version_ok = false;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            match name.as_str() {
                "sec-websocket-key" => key = Some(value.to_owned()),
                "upgrade" => upgrade_ok = value.eq_ignore_ascii_case("websocket"),
                "connection" => {
                    connection_ok = value
                        .split(',')
                        .any(|part| part.trim().eq_ignore_ascii_case("upgrade"))
                }
                "sec-websocket-version" => version_ok = value == "13",
                _ => {}
            }
        }
        let key = key.ok_or(TransportError::InvalidHandshake("missing websocket key"))?;
        if !upgrade_ok || !connection_ok || !version_ok {
            return Err(TransportError::InvalidHandshake(
                "invalid websocket upgrade headers",
            ));
        }
        let accept = ws_accept_key(&key);
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream.write_all(response.as_bytes())?;
        stream.flush()?;
        let _ = stream.set_nodelay(true);
        let writer_stream = stream.try_clone()?;
        Ok(Self {
            reader: stream,
            writer: Arc::new(Mutex::new(writer_stream)),
            client: false,
        })
    }

    /// Connect a client-side WebSocket upgrade to `stream`.
    pub fn connect(mut stream: TcpStream, host: &str, path: &str) -> Result<Self, TransportError> {
        let key = ws_client_key()?;
        let accept = ws_accept_key(&key);
        let path = if path.is_empty() { "/" } else { path };
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(request.as_bytes())?;
        stream.flush()?;
        let headers = read_http_headers(&mut stream, true)?;
        let text = String::from_utf8_lossy(&headers);
        let mut lines = text.split("\r\n");
        let status = lines.next().unwrap_or_default();
        if !status.contains(" 101") {
            return Err(TransportError::InvalidHandshake(
                "websocket upgrade rejected",
            ));
        }
        let mut server_accept = None;
        for line in lines {
            if let Some((name, value)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("sec-websocket-accept")
            {
                server_accept = Some(value.trim().to_owned());
            }
        }
        if server_accept.as_deref() != Some(accept.as_str()) {
            return Err(TransportError::InvalidHandshake(
                "websocket accept mismatch",
            ));
        }
        let _ = stream.set_nodelay(true);
        let writer_stream = stream.try_clone()?;
        Ok(Self {
            reader: stream,
            writer: Arc::new(Mutex::new(writer_stream)),
            client: true,
        })
    }

    /// Send a WebSocket Ping control frame (used for 20s CDN keepalives).
    pub fn send_ping(&mut self, payload: &[u8]) -> io::Result<()> {
        self.send_frame(OPCODE_PING, payload)
    }

    /// Clone the underlying TCP handle for lock-protected frame writers.
    pub fn try_clone_stream(&self) -> io::Result<TcpStream> {
        self.writer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .try_clone()
    }

    pub fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        self.reader.set_read_timeout(timeout)
    }

    /// Spawn a lightweight 20s Ping keepalive tied to this connection lifetime.
    /// The thread holds only a weak writer reference so dropping the
    /// WebSocket immediately allows the socket to close.
    pub fn start_keepalive(&self, interval: Duration) {
        let writer = Arc::downgrade(&self.writer);
        let client = self.client;
        let _ = std::thread::Builder::new()
            .name("toloo-ws-keepalive".to_owned())
            .stack_size(64 * 1024)
            .spawn(move || {
                loop {
                    std::thread::sleep(interval);
                    let Some(writer) = writer.upgrade() else {
                        break;
                    };
                    let Ok(frame) = encode_ws_frame(client, OPCODE_PING, b"toloo-keepalive") else {
                        break;
                    };
                    let mut stream = writer
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if stream.write_all(&frame).is_err() || stream.flush().is_err() {
                        break;
                    }
                }
            });
    }

    /// Send one binary message.
    pub fn send_binary(&mut self, payload: &[u8]) -> io::Result<()> {
        self.send_frame(OPCODE_BINARY, payload)
    }

    fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let frame = encode_ws_frame(self.client, opcode, payload)?;
        let mut stream = self
            .writer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        stream.write_all(&frame)?;
        stream.flush()
    }

    /// Receive the next complete binary message. Control frames are handled
    /// transparently and clean close/EOF returns `Ok(None)`.
    pub fn recv_binary(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut assembled: Option<Vec<u8>> = None;
        loop {
            let Some((fin, opcode, payload)) = self.read_frame()? else {
                return Ok(None);
            };
            match opcode {
                OPCODE_BINARY | OPCODE_CONTINUATION => {
                    let buffer = assembled.get_or_insert_with(Vec::new);
                    buffer.extend_from_slice(&payload);
                    if buffer.len() > MAX_WS_MESSAGE_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "websocket message too large",
                        ));
                    }
                    if fin {
                        return Ok(assembled);
                    }
                }
                OPCODE_TEXT => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "websocket text frames are not accepted",
                    ));
                }
                OPCODE_CLOSE => {
                    let _ = self.send_frame(OPCODE_CLOSE, &payload);
                    return Ok(None);
                }
                OPCODE_PING => {
                    self.send_frame(OPCODE_PONG, &payload)?;
                }
                OPCODE_PONG => {}
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unknown websocket opcode",
                    ));
                }
            }
        }
    }

    fn read_frame(&mut self) -> io::Result<Option<(bool, u8, Vec<u8>)>> {
        let mut head = [0u8; 2];
        match self.reader.read_exact(&mut head) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(error),
        }
        let fin = head[0] & 0x80 != 0;
        if head[0] & 0x70 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "websocket RSV bits set",
            ));
        }
        let opcode = head[0] & 0x0f;
        let masked = head[1] & 0x80 != 0;
        let mut len = u64::from(head[1] & 0x7f);
        if len == 126 {
            let mut ext = [0u8; 2];
            self.reader.read_exact(&mut ext)?;
            len = u64::from(u16::from_be_bytes(ext));
        } else if len == 127 {
            let mut ext = [0u8; 8];
            self.reader.read_exact(&mut ext)?;
            len = u64::from_be_bytes(ext);
        }
        if len > MAX_WS_MESSAGE_BYTES as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "websocket frame too large",
            ));
        }
        let mask = if masked {
            let mut mask = [0u8; 4];
            self.reader.read_exact(&mut mask)?;
            Some(mask)
        } else {
            None
        };
        let mut payload = vec![0u8; len as usize];
        self.reader.read_exact(&mut payload)?;
        if let Some(mask) = mask {
            for (index, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[index % 4];
            }
        }
        Ok(Some((fin, opcode, payload)))
    }

    /// Consume the WebSocket framing layer and return the raw TCP stream for
    /// zero-copy proxy byte splicing.
    pub fn into_inner(self) -> TcpStream {
        let Self { reader, writer, .. } = self;
        drop(writer);
        reader
    }

    pub fn stream_mut(&mut self) -> &mut TcpStream {
        &mut self.reader
    }
}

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

fn read_http_headers(stream: &mut TcpStream, _client: bool) -> io::Result<Vec<u8>> {
    let mut headers = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while headers.len() < MAX_WS_HEADER_BYTES {
        stream.read_exact(&mut byte)?;
        headers.push(byte[0]);
        if headers.ends_with(b"\r\n\r\n") {
            return Ok(headers);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "websocket HTTP headers too large",
    ))
}

fn ws_client_key() -> Result<String, TransportError> {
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

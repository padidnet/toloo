//! Minimal RFC 6455 WebSocket binary framing for Noise_IKpsk2-over-WebSocket
//! ingress behind Caddy/Nginx/CDN TLS termination.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::transport::noise::TransportError;
use crate::transport::ws_codec::{MAX_WS_MESSAGE_BYTES, ws_client_key};

pub use crate::transport::ws_codec::{
    MAX_WS_COALESCED_FRAMES, decode_ws_frame_batch, decode_ws_message_frames, encode_ws_frame,
    encode_ws_frame_batch, ws_accept_key, ws_path_for,
};

/// WebSocket keepalive Ping cadence in seconds.
pub const WS_PING_INTERVAL_SECS: u64 = 20;
const MAX_WS_HEADER_BYTES: usize = 16 * 1024;
const OPCODE_CONTINUATION: u8 = 0x0;
const OPCODE_TEXT: u8 = 0x1;
const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xa;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
type WsTlsStream = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

enum WsReader {
    Tcp(TcpStream),
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Tls {
        stream: Arc<Mutex<WsTlsStream>>,
        timeout: TcpStream,
    },
}

impl WsReader {
    fn read_exact(&mut self, buffer: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.read_exact(buffer),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            Self::Tls { stream, .. } => stream
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .read_exact(buffer),
        }
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.set_read_timeout(timeout),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            Self::Tls {
                timeout: handle, ..
            } => handle.set_read_timeout(timeout),
        }
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.set_write_timeout(timeout),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            Self::Tls {
                timeout: handle, ..
            } => handle.set_write_timeout(timeout),
        }
    }
}

enum WsWriter {
    Tcp(Arc<Mutex<TcpStream>>),
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Tls(Arc<Mutex<WsTlsStream>>),
}

impl WsWriter {
    fn write_all(&self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .write_all(bytes),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            Self::Tls(stream) => stream
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .write_all(bytes),
        }
    }

    fn flush(&self) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .flush(),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            Self::Tls(stream) => stream
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .flush(),
        }
    }
}

/// One established WebSocket connection over a TCP or TLS stream.
pub struct WebSocket {
    reader: WsReader,
    writer: WsWriter,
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
        let headers = read_http_headers_tcp(&mut stream)?;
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
            reader: WsReader::Tcp(stream),
            writer: WsWriter::Tcp(Arc::new(Mutex::new(writer_stream))),
            client: false,
        })
    }

    /// Connect a client-side WebSocket upgrade over plain TCP.
    pub fn connect(stream: TcpStream, host: &str, path: &str) -> Result<Self, TransportError> {
        let writer_stream = stream.try_clone()?;
        let _ = stream.set_nodelay(true);
        let mut ws = Self {
            reader: WsReader::Tcp(stream),
            writer: WsWriter::Tcp(Arc::new(Mutex::new(writer_stream))),
            client: true,
        };
        ws.client_upgrade(host, path)?;
        Ok(ws)
    }

    /// Connect a client-side WebSocket upgrade over TLS (`wss://`). The TCP
    /// stream is connected by the caller and `host` is used for both SNI and
    /// certificate hostname verification.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn connect_tls(stream: TcpStream, host: &str, path: &str) -> Result<Self, TransportError> {
        let _ = stream.set_nodelay(true);
        let timeout_handle = stream.try_clone()?;
        let loaded = rustls_native_certs::load_native_certs();
        let mut roots = rustls::RootCertStore::empty();
        for cert in loaded.certs {
            let _ = roots.add(cert);
        }
        if roots.is_empty() {
            return Err(TransportError::InvalidHandshake(
                "no trusted TLS roots available",
            ));
        }
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|_| TransportError::InvalidHandshake("TLS protocol versions unavailable"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
            .map_err(|_| TransportError::InvalidHandshake("invalid TLS server name"))?;
        let connection = rustls::ClientConnection::new(Arc::new(config), server_name)
            .map_err(|_| TransportError::InvalidHandshake("TLS client setup failed"))?;
        let tls = Arc::new(Mutex::new(rustls::StreamOwned::new(connection, stream)));
        let mut ws = Self {
            reader: WsReader::Tls {
                stream: tls.clone(),
                timeout: timeout_handle,
            },
            writer: WsWriter::Tls(tls),
            client: true,
        };
        ws.client_upgrade(host, path)?;
        Ok(ws)
    }

    /// TLS (`wss://`) is currently enabled on desktop platforms only.
    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub fn connect_tls(
        _stream: TcpStream,
        _host: &str,
        _path: &str,
    ) -> Result<Self, TransportError> {
        Err(TransportError::InvalidHandshake(
            "TLS WebSocket unsupported on this platform",
        ))
    }

    fn client_upgrade(&mut self, host: &str, path: &str) -> Result<(), TransportError> {
        let key = ws_client_key()?;
        let accept = ws_accept_key(&key);
        let path = if path.is_empty() { "/" } else { path };
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        self.writer.write_all(request.as_bytes())?;
        self.writer.flush()?;
        let headers = read_http_headers_ws(&mut self.reader)?;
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
        Ok(())
    }

    /// Send a WebSocket Ping control frame (used for 20s CDN keepalives).
    pub fn send_ping(&mut self, payload: &[u8]) -> io::Result<()> {
        self.send_frame(OPCODE_PING, payload)
    }

    /// Clone the underlying TCP handle for lock-protected frame writers.
    pub fn try_clone_stream(&self) -> io::Result<TcpStream> {
        match &self.writer {
            WsWriter::Tcp(writer) => writer
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .try_clone(),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            WsWriter::Tls(_) => match &self.reader {
                WsReader::Tls { timeout, .. } => timeout.try_clone(),
                WsReader::Tcp(stream) => stream.try_clone(),
            },
        }
    }

    pub fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        self.reader.set_read_timeout(timeout)
    }

    pub fn set_write_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        self.reader.set_write_timeout(timeout)
    }

    /// Spawn a lightweight 20s Ping keepalive tied to this connection lifetime.
    /// The thread holds only a weak writer reference so dropping the
    /// WebSocket immediately allows the socket to close.
    pub fn start_keepalive(&self, interval: Duration) {
        let writer = match &self.writer {
            WsWriter::Tcp(writer) => Arc::downgrade(writer),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            WsWriter::Tls(_) => return,
        };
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
        self.writer.write_all(&frame)?;
        self.writer.flush()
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
        match reader {
            WsReader::Tcp(stream) => stream,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            WsReader::Tls { timeout, .. } => timeout,
        }
    }

    pub fn stream_mut(&mut self) -> &mut TcpStream {
        match &mut self.reader {
            WsReader::Tcp(stream) => stream,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            WsReader::Tls { timeout, .. } => timeout,
        }
    }
}

fn read_http_headers_tcp(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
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

fn read_http_headers_ws(reader: &mut WsReader) -> io::Result<Vec<u8>> {
    let mut headers = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while headers.len() < MAX_WS_HEADER_BYTES {
        reader.read_exact(&mut byte)?;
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

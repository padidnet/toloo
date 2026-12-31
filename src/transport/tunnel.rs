//! Mode 1 multiplexed proxy tunnel frames and 0-RTT probe racing helpers.
//!
//! One outer Noise_IKpsk2 session (Native Stealth or WebSocket) carries
//! `[frame_type: u8][stream_id: u16][payload]` frames. Each stream_id is a
//! virtual ProxyDial with independent target connection, Data relay, and
//! immediate StreamClose cleanup.

use core::fmt;
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use snow::{HandshakeState, StatelessTransportState};

use crate::transport::noise::{
    TransportError, build_initiator_with_cipher, build_responder_with_cipher, read_tcp_packet,
    read_ws_handshake_response, write_init_packet_with_payload, write_response_packet,
    write_ws_handshake_init_with_payload, write_ws_handshake_response,
};
use crate::transport::proxy_dial::{
    PROXY_ADDR_DOMAIN, PROXY_ADDR_IPV4, PROXY_ADDR_IPV6, PROXY_TARGET_WEBSOCKET, ProxyDialError,
    ProxyDialHeader, resolve_target_spec,
};
use crate::transport::stealth::{CipherMode, MAGIC_DATA, RelayConfig, StealthConfig};
use crate::transport::tcp::{
    read_tcp_packet as read_native_packet, tcp_length_mask, write_tcp_packet,
};
use crate::transport::ws::{WebSocket, encode_ws_frame, ws_path_for};

/// Mode 1 ProxyDial virtual-stream open frame.
pub const TUNNEL_FRAME_PROXY_DIAL: u8 = 0x10;
/// Mode 1 bidirectional inner stream payload frame.
pub const TUNNEL_FRAME_STREAM_DATA: u8 = 0x11;
/// Mode 1 immediate virtual-stream close frame.
pub const TUNNEL_FRAME_STREAM_CLOSE: u8 = 0x12;
/// Proxy listen_ws first binary message discriminator for Mode 1.
pub const PROXY_WS_MODE_TUNNEL: u8 = 0x01;
/// Proxy listen_ws first binary message discriminator for Mode 2 ProxyDial.
pub const PROXY_WS_MODE_SPLICE: u8 = 0x02;
/// Maximum inner flight-1 payload accepted in one ProxyDialOpen frame.
pub const MAX_TUNNEL_DIAL_INNER_BYTES: usize = 64 * 1024;

/// Tunnel framing/probe errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TunnelError {
    Noise(String),
    Io(String),
    InvalidFrame(&'static str),
    Proxy(ProxyDialError),
    Timeout,
}

impl fmt::Display for TunnelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Noise(message) => write!(f, "tunnel Noise error: {message}"),
            Self::Io(message) => write!(f, "tunnel I/O error: {message}"),
            Self::InvalidFrame(reason) => write!(f, "invalid tunnel frame: {reason}"),
            Self::Proxy(error) => write!(f, "tunnel ProxyDial error: {error}"),
            Self::Timeout => f.write_str("tunnel probe timed out"),
        }
    }
}

impl std::error::Error for TunnelError {}

impl From<std::io::Error> for TunnelError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<TransportError> for TunnelError {
    fn from(error: TransportError) -> Self {
        match error {
            TransportError::Noise(message) => Self::Noise(message),
            other => Self::Io(other.to_string()),
        }
    }
}

impl From<snow::Error> for TunnelError {
    fn from(error: snow::Error) -> Self {
        Self::Noise(error.to_string())
    }
}

impl From<ProxyDialError> for TunnelError {
    fn from(error: ProxyDialError) -> Self {
        Self::Proxy(error)
    }
}

/// One outer-tunnel frame: `[frame_type][stream_id u16 LE][payload]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelFrame {
    pub frame_type: u8,
    pub stream_id: u16,
    pub payload: Vec<u8>,
}

impl TunnelFrame {
    pub fn new(frame_type: u8, stream_id: u16, payload: Vec<u8>) -> Self {
        Self {
            frame_type,
            stream_id,
            payload,
        }
    }

    pub fn proxy_dial(stream_id: u16, open: &ProxyDialOpen) -> Result<Self, TunnelError> {
        Ok(Self {
            frame_type: TUNNEL_FRAME_PROXY_DIAL,
            stream_id,
            payload: open.encode()?,
        })
    }

    pub fn stream_data(stream_id: u16, payload: Vec<u8>) -> Self {
        Self {
            frame_type: TUNNEL_FRAME_STREAM_DATA,
            stream_id,
            payload,
        }
    }

    pub fn stream_close(stream_id: u16) -> Self {
        Self {
            frame_type: TUNNEL_FRAME_STREAM_CLOSE,
            stream_id,
            payload: Vec::new(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 + self.payload.len());
        out.push(self.frame_type);
        out.extend_from_slice(&self.stream_id.to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, TunnelError> {
        if bytes.len() < 3 {
            return Err(TunnelError::InvalidFrame("short header"));
        }
        if !matches!(
            bytes[0],
            TUNNEL_FRAME_PROXY_DIAL | TUNNEL_FRAME_STREAM_DATA | TUNNEL_FRAME_STREAM_CLOSE
        ) {
            return Err(TunnelError::InvalidFrame("unknown frame_type"));
        }
        Ok(Self {
            frame_type: bytes[0],
            stream_id: u16::from_le_bytes([bytes[1], bytes[2]]),
            payload: bytes[3..].to_vec(),
        })
    }
}

/// Mode 1 virtual-stream ProxyDial open request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyDialOpen {
    pub target_proto: u8,
    pub target_pk: [u8; 32],
    pub target_port: u16,
    pub addr_type: u8,
    pub target_addr: String,
    pub inner_flight_1: Vec<u8>,
}

impl ProxyDialOpen {
    pub fn new(
        target_proto: u8,
        target_pk: [u8; 32],
        target_port: u16,
        target_addr: impl Into<String>,
        inner_flight_1: Vec<u8>,
    ) -> Self {
        let target_addr = target_addr.into();
        let addr_type = if target_addr.parse::<std::net::Ipv4Addr>().is_ok() {
            PROXY_ADDR_IPV4
        } else if target_addr.parse::<std::net::Ipv6Addr>().is_ok() {
            PROXY_ADDR_IPV6
        } else {
            PROXY_ADDR_DOMAIN
        };
        Self {
            target_proto,
            target_pk,
            target_port,
            addr_type,
            target_addr,
            inner_flight_1,
        }
    }

    pub fn validate_shape(&self) -> Result<(), TunnelError> {
        if self.target_proto > PROXY_TARGET_WEBSOCKET
            || self.target_pk == [0u8; 32]
            || self.target_port == 0
            || self.target_addr.is_empty()
            || self.target_addr.len() > 255
            || self.inner_flight_1.is_empty()
            || self.inner_flight_1.len() > MAX_TUNNEL_DIAL_INNER_BYTES
        {
            return Err(TunnelError::InvalidFrame("ProxyDialOpen"));
        }
        match self.addr_type {
            PROXY_ADDR_IPV4 => {
                self.target_addr
                    .parse::<std::net::Ipv4Addr>()
                    .map_err(|_| TunnelError::InvalidFrame("ipv4"))?;
            }
            PROXY_ADDR_IPV6 => {
                self.target_addr
                    .parse::<std::net::Ipv6Addr>()
                    .map_err(|_| TunnelError::InvalidFrame("ipv6"))?;
            }
            PROXY_ADDR_DOMAIN => {
                if self.target_addr.parse::<std::net::IpAddr>().is_ok() {
                    return Err(TunnelError::InvalidFrame("domain"));
                }
            }
            _ => return Err(TunnelError::InvalidFrame("addr_type")),
        }
        Ok(())
    }

    /// Resolve under anti-SSRF policy.
    pub fn resolve(&self, allow_private_targets: bool) -> Result<SocketAddr, ProxyDialError> {
        self.validate_shape()
            .map_err(|_| ProxyDialError::InvalidHeader("ProxyDialOpen"))?;
        resolve_target_spec(
            self.addr_type,
            &self.target_addr,
            self.target_port,
            allow_private_targets,
        )
    }

    pub fn encode(&self) -> Result<Vec<u8>, TunnelError> {
        self.validate_shape()?;
        let addr = self.target_addr.as_bytes();
        let mut out =
            Vec::with_capacity(1 + 32 + 2 + 1 + 2 + addr.len() + 4 + self.inner_flight_1.len());
        out.push(self.target_proto);
        out.extend_from_slice(&self.target_pk);
        out.extend_from_slice(&self.target_port.to_le_bytes());
        out.push(self.addr_type);
        out.extend_from_slice(&(addr.len() as u16).to_le_bytes());
        out.extend_from_slice(addr);
        out.extend_from_slice(&(self.inner_flight_1.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.inner_flight_1);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, TunnelError> {
        if bytes.len() < 1 + 32 + 2 + 1 + 2 + 4 {
            return Err(TunnelError::InvalidFrame("short ProxyDialOpen"));
        }
        let target_proto = bytes[0];
        let target_pk: [u8; 32] = bytes[1..33].try_into().unwrap();
        let target_port = u16::from_le_bytes(bytes[33..35].try_into().unwrap());
        let addr_type = bytes[35];
        let addr_len = u16::from_le_bytes(bytes[36..38].try_into().unwrap()) as usize;
        let addr_end = 38
            .checked_add(addr_len)
            .filter(|end| end.checked_add(4).is_some_and(|end2| end2 <= bytes.len()))
            .ok_or(TunnelError::InvalidFrame("ProxyDialOpen addr"))?;
        let target_addr = std::str::from_utf8(&bytes[38..addr_end])
            .map_err(|_| TunnelError::InvalidFrame("ProxyDialOpen utf8"))?
            .to_owned();
        let inner_len =
            u32::from_le_bytes(bytes[addr_end..addr_end + 4].try_into().unwrap()) as usize;
        let inner_start = addr_end + 4;
        let inner_end = inner_start
            .checked_add(inner_len)
            .filter(|end| *end == bytes.len())
            .ok_or(TunnelError::InvalidFrame("ProxyDialOpen inner length"))?;
        let open = Self {
            target_proto,
            target_pk,
            target_port,
            addr_type,
            target_addr,
            inner_flight_1: bytes[inner_start..inner_end].to_vec(),
        };
        open.validate_shape()?;
        Ok(open)
    }
}

/// Concurrent-safe stateless Noise transport cipher for an outer Mode 1
/// tunnel. `CipherMode::None` is auth-only and passes frames as raw bytes.
pub struct TunnelCipher {
    state: Option<StatelessTransportState>,
    mode: CipherMode,
    read_nonce: AtomicU64,
    write_nonce: AtomicU64,
}

impl fmt::Debug for TunnelCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelCipher")
            .field("mode", &self.mode)
            .finish()
    }
}

impl TunnelCipher {
    pub fn from_handshake(
        handshake: HandshakeState,
        mode: CipherMode,
    ) -> Result<Self, TransportError> {
        let state = match mode {
            CipherMode::ChaChaPoly => Some(handshake.into_stateless_transport_mode()?),
            CipherMode::None => {
                let _ = handshake.into_transport_mode()?;
                None
            }
        };
        Ok(Self {
            state,
            mode,
            read_nonce: AtomicU64::new(0),
            write_nonce: AtomicU64::new(0),
        })
    }

    pub fn mode(&self) -> CipherMode {
        self.mode
    }

    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, TransportError> {
        let Some(state) = &self.state else {
            return Ok(plaintext.to_vec());
        };
        let nonce = self.write_nonce.fetch_add(1, Ordering::Relaxed);
        let mut out = vec![0u8; plaintext.len() + crate::transport::NOISE_TAG_LEN];
        let len = state.write_message(nonce, plaintext, &mut out)?;
        out.truncate(len);
        Ok(out)
    }

    pub fn open(&self, ciphertext: &[u8]) -> Result<Vec<u8>, TransportError> {
        let Some(state) = &self.state else {
            return Ok(ciphertext.to_vec());
        };
        let nonce = self.read_nonce.fetch_add(1, Ordering::Relaxed);
        let mut out = vec![0u8; ciphertext.len()];
        let len = state.read_message(nonce, ciphertext, &mut out)?;
        out.truncate(len);
        Ok(out)
    }
}

/// Concurrent outer tunnel writer (WS or native TCP).
pub enum TunnelWriter {
    Ws {
        stream: Mutex<TcpStream>,
        client: bool,
        cipher: Arc<TunnelCipher>,
    },
    Native {
        stream: Mutex<TcpStream>,
        mask: u16,
        magic: [u32; 4],
        cipher: Arc<TunnelCipher>,
    },
}

impl TunnelWriter {
    pub fn ws(stream: TcpStream, client: bool, cipher: Arc<TunnelCipher>) -> Self {
        Self::Ws {
            stream: Mutex::new(stream),
            client,
            cipher,
        }
    }

    pub fn native(stream: TcpStream, stealth: &StealthConfig, cipher: Arc<TunnelCipher>) -> Self {
        Self::Native {
            stream: Mutex::new(stream),
            mask: tcp_length_mask(stealth),
            magic: stealth.magic,
            cipher,
        }
    }

    pub fn send_frame(&self, frame: &TunnelFrame) -> Result<(), TunnelError> {
        let plain = frame.encode();
        match self {
            Self::Ws {
                stream,
                client,
                cipher,
            } => {
                let sealed = cipher.seal(&plain)?;
                let encoded = encode_ws_frame(*client, 0x2, &sealed)?;
                let mut stream = stream
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                stream.write_all(&encoded)?;
                stream.flush()?;
            }
            Self::Native {
                stream,
                mask,
                magic,
                cipher,
            } => {
                let sealed = cipher.seal(&plain)?;
                let mut packet = Vec::with_capacity(4 + sealed.len());
                packet.extend_from_slice(&magic[MAGIC_DATA].to_le_bytes());
                packet.extend_from_slice(&sealed);
                let mut stream = stream
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                write_tcp_packet(&mut stream, &packet, *mask)?;
            }
        }
        Ok(())
    }
}

/// Read one outer tunnel frame from a WebSocket reader.
pub fn read_ws_tunnel_frame(
    ws: &mut WebSocket,
    cipher: &TunnelCipher,
) -> Result<Option<TunnelFrame>, TunnelError> {
    let Some(message) = ws.recv_binary()? else {
        return Ok(None);
    };
    let plain = cipher.open(&message)?;
    TunnelFrame::decode(&plain).map(Some)
}

/// Read one outer tunnel frame from a native TCP stream.
pub fn read_native_tunnel_frame(
    stream: &mut TcpStream,
    mask: u16,
    magic: [u32; 4],
    cipher: &TunnelCipher,
) -> Result<Option<TunnelFrame>, TunnelError> {
    let Some(packet) = read_native_packet(stream, mask)? else {
        return Ok(None);
    };
    if packet.len() < 4 || packet[..4] != magic[MAGIC_DATA].to_le_bytes() {
        return Err(TunnelError::InvalidFrame("native tunnel magic"));
    }
    let plain = cipher.open(&packet[4..])?;
    TunnelFrame::decode(&plain).map(Some)
}

enum TunnelReader {
    Ws(WebSocket),
    Native {
        stream: TcpStream,
        mask: u16,
        magic: [u32; 4],
    },
}

impl TunnelReader {
    fn recv_frame(&mut self, cipher: &TunnelCipher) -> Result<Option<TunnelFrame>, TunnelError> {
        match self {
            Self::Ws(ws) => read_ws_tunnel_frame(ws, cipher),
            Self::Native {
                stream,
                mask,
                magic,
            } => read_native_tunnel_frame(stream, *mask, *magic, cipher),
        }
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<(), TunnelError> {
        match self {
            Self::Ws(ws) => Ok(ws.set_read_timeout(timeout)?),
            Self::Native { stream, .. } => Ok(stream.set_read_timeout(timeout)?),
        }
    }
}

/// Client-side Mode 1 outer Noise_IKpsk2 tunnel session.
pub struct ProxyTunnelClient {
    reader: TunnelReader,
    writer: Arc<TunnelWriter>,
    cipher: Arc<TunnelCipher>,
}

impl ProxyTunnelClient {
    /// Open a Mode 1 tunnel over a WebSocket connection, sending the `0x01`
    /// mode discriminator on the first binary message.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_websocket(
        stream: TcpStream,
        host: &str,
        proxy_public_key: &[u8; 32],
        psk: &[u8; 32],
        cipher_mode: CipherMode,
        client_private_key: &[u8; 32],
        device_id: u64,
        initial_payload: &[u8],
    ) -> Result<Self, TunnelError> {
        let path = ws_path_for(proxy_public_key, psk);
        let mut ws = WebSocket::connect(stream, host, &path)?;
        let mut handshake =
            build_initiator_with_cipher(client_private_key, proxy_public_key, psk, cipher_mode)?;
        let init =
            write_ws_handshake_init_with_payload(&mut handshake, device_id, initial_payload)?;
        let mut first = Vec::with_capacity(1 + init.len());
        first.push(PROXY_WS_MODE_TUNNEL);
        first.extend_from_slice(&init);
        ws.send_binary(&first)?;
        let response = ws
            .recv_binary()?
            .ok_or_else(|| TunnelError::InvalidFrame("missing tunnel flight2"))?;
        let _ = read_ws_handshake_response(&mut handshake, &response)?;
        let cipher = Arc::new(TunnelCipher::from_handshake(handshake, cipher_mode)?);
        let writer_stream = ws.try_clone_stream()?;
        let writer = Arc::new(TunnelWriter::ws(writer_stream, true, cipher.clone()));
        Ok(Self {
            reader: TunnelReader::Ws(ws),
            writer,
            cipher,
        })
    }

    /// Open a Mode 1 tunnel over Native Stealth TCP.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_native_tcp(
        mut stream: TcpStream,
        proxy: &RelayConfig,
        cipher_mode: CipherMode,
        client_private_key: &[u8; 32],
        device_id: u64,
        initial_payload: &[u8],
    ) -> Result<Self, TunnelError> {
        let _ = stream.set_nodelay(true);
        let mut handshake = build_initiator_with_cipher(
            client_private_key,
            &proxy.public_key,
            &proxy.psk,
            cipher_mode,
        )?;
        let init = write_init_packet_with_payload(
            &proxy.stealth,
            &mut handshake,
            device_id,
            initial_payload,
        )?;
        let mask = tcp_length_mask(&proxy.stealth);
        write_tcp_packet(&mut stream, &init, mask)?;
        let response = read_native_packet(&mut stream, mask)?
            .ok_or_else(|| TunnelError::InvalidFrame("missing tunnel flight2"))?;
        let _ = crate::transport::noise::read_response_packet(
            &proxy.stealth,
            &mut handshake,
            &response,
        )?;
        let cipher = Arc::new(TunnelCipher::from_handshake(handshake, cipher_mode)?);
        let writer_stream = stream.try_clone()?;
        let writer = Arc::new(TunnelWriter::native(
            writer_stream,
            &proxy.stealth,
            cipher.clone(),
        ));
        Ok(Self {
            reader: TunnelReader::Native {
                stream,
                mask,
                magic: proxy.stealth.magic,
            },
            writer,
            cipher,
        })
    }

    pub fn send_frame(&self, frame: &TunnelFrame) -> Result<(), TunnelError> {
        self.writer.send_frame(frame)
    }

    pub fn recv_frame(&mut self) -> Result<Option<TunnelFrame>, TunnelError> {
        self.reader.recv_frame(&self.cipher)
    }

    pub fn open_stream(&self, stream_id: u16, open: &ProxyDialOpen) -> Result<(), TunnelError> {
        self.send_frame(&TunnelFrame::proxy_dial(stream_id, open)?)
    }

    pub fn send_stream_data(&self, stream_id: u16, payload: Vec<u8>) -> Result<(), TunnelError> {
        self.send_frame(&TunnelFrame::stream_data(stream_id, payload))
    }

    pub fn close_stream(&self, stream_id: u16) -> Result<(), TunnelError> {
        self.send_frame(&TunnelFrame::stream_close(stream_id))
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<(), TunnelError> {
        self.reader.set_read_timeout(timeout)
    }
}

/// Winner of a multiplexed proxy relay probe race.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeWinner {
    pub stream_id: u16,
    pub rtt_ms: u64,
    pub first_flight2: Vec<u8>,
}

/// Race N candidate relays in parallel over one Mode 1 tunnel. Once
/// `winner_count` streams have returned their first flight-2 payload, losers
/// receive immediate `StreamClose` frames. Remaining winners stay open for
/// stream data.
pub fn race_proxy_probes(
    client: &mut ProxyTunnelClient,
    opens: Vec<(u16, ProxyDialOpen)>,
    winner_count: usize,
    timeout_ms: u64,
) -> Result<Vec<ProbeWinner>, TunnelError> {
    let start = Instant::now();
    let deadline = start + Duration::from_millis(timeout_ms.max(1));
    let mut sent_ids = Vec::with_capacity(opens.len());
    for (stream_id, open) in &opens {
        client.open_stream(*stream_id, open)?;
        sent_ids.push(*stream_id);
    }
    let mut winners: Vec<ProbeWinner> = Vec::new();
    let mut pending: Vec<u16> = sent_ids.clone();
    while !pending.is_empty() && winners.len() < winner_count.max(1) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        client.set_read_timeout(Some(deadline.saturating_duration_since(now)))?;
        let frame = match client.recv_frame() {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(TunnelError::Io(message))
                if message.contains("WouldBlock") || message.contains("timed out") =>
            {
                break;
            }
            Err(error) => return Err(error),
        };
        match frame.frame_type {
            TUNNEL_FRAME_STREAM_DATA => {
                if let Some(index) = pending.iter().position(|id| *id == frame.stream_id) {
                    pending.remove(index);
                    winners.push(ProbeWinner {
                        stream_id: frame.stream_id,
                        rtt_ms: start.elapsed().as_millis() as u64,
                        first_flight2: frame.payload,
                    });
                }
            }
            TUNNEL_FRAME_STREAM_CLOSE => {
                pending.retain(|id| *id != frame.stream_id);
            }
            TUNNEL_FRAME_PROXY_DIAL => {}
            _ => {}
        }
    }
    let _ = client.set_read_timeout(None);
    for loser in pending {
        let _ = client.close_stream(loser);
    }
    Ok(winners)
}

/// Construct a Mode 2 ProxyDial header from a Mode 1 open (unused helper for
/// clients that offload a heavy transfer to a dedicated splice connection).
pub fn proxy_dial_header_from_open(
    open: &ProxyDialOpen,
    timestamp_ms: u64,
) -> Result<ProxyDialHeader, TunnelError> {
    let mut header = ProxyDialHeader::new(
        open.target_proto,
        open.target_pk,
        open.target_port,
        open.target_addr.clone(),
        timestamp_ms,
    );
    header.addr_type = open.addr_type;
    header
        .validate()
        .map_err(|error| TunnelError::Proxy(error))?;
    Ok(header)
}

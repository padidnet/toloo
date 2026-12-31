//! 0-RTT ProxyDial session handling and opaque byte splicing.
//!
//! The proxy validates the Noise_Npsk0 ProxyDial header (timestamp, 60s nonce
//! replay window, anti-SSRF target policy), forwards the inner Noise_IKpsk2
//! flight 1 to the target, verifies/relays flight 2, and then leaves the
//! crypto path completely: steady-state bytes are spliced opaquely with
//! optional `max_rate_kbps` pacing for both native stealth and WebSocket.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::transport::noise::{
    build_responder_with_cipher, handshake_ephemeral_key, read_init_packet_with_payload,
    read_ws_handshake_init_with_payload, write_response_packet, write_ws_handshake_response,
};
use crate::transport::proxy_dial::{
    PROXY_TARGET_STEALTH_TCP, PROXY_TARGET_STEALTH_UDP, PROXY_TARGET_WEBSOCKET, ProxyDialError,
    ProxyReplayGuard, open_native_first_flight, open_websocket_first_flight, validate_proxy_header,
};
use crate::transport::stealth::{CipherMode, MAGIC_HANDSHAKE_INIT, RelayConfig};
use crate::transport::tcp::{read_tcp_packet, tcp_length_mask, write_tcp_packet};
use crate::transport::tunnel::{
    PROXY_WS_MODE_SPLICE, PROXY_WS_MODE_TUNNEL, ProxyDialOpen, TUNNEL_FRAME_PROXY_DIAL,
    TUNNEL_FRAME_STREAM_CLOSE, TUNNEL_FRAME_STREAM_DATA, TunnelCipher, TunnelError, TunnelFrame,
    TunnelWriter, read_native_tunnel_frame, read_ws_tunnel_frame,
};
use crate::transport::ws::{WebSocket, encode_ws_frame, ws_path_for};

/// Runtime policy for proxy target dialing and byte splicing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyPolicy {
    pub allow_private_targets: bool,
    pub max_rate_kbps: u32,
    pub connect_timeout_ms: u64,
    pub max_streams_per_conn: usize,
    pub cipher: CipherMode,
    pub udp_anti_amplification: bool,
}

impl Default for ProxyPolicy {
    fn default() -> Self {
        Self {
            allow_private_targets: false,
            max_rate_kbps: 0,
            connect_timeout_ms: 5000,
            max_streams_per_conn: 128,
            cipher: CipherMode::ChaChaPoly,
            udp_anti_amplification: true,
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

enum ProxyCheckRequest<'a> {
    Header(&'a crate::transport::proxy_dial::ProxyDialHeader),
    Ephemeral(&'a [u8; 32]),
}

const ZERO_SOCKET: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);

fn check_header(
    request: ProxyCheckRequest<'_>,
    allow_private_targets: bool,
    now_ms: u64,
    replay: &mut ProxyReplayGuard,
) -> Result<SocketAddr, ProxyDialError> {
    match request {
        ProxyCheckRequest::Header(header) => {
            validate_proxy_header(header, now_ms, replay, allow_private_targets)
        }
        ProxyCheckRequest::Ephemeral(ephemeral) => {
            if replay.check_ephemeral_key(ephemeral, now_ms) {
                Ok(ZERO_SOCKET)
            } else {
                Err(ProxyDialError::Replay)
            }
        }
    }
}

/// Serve one WebSocket proxy ingress connection until the spliced session ends.
pub fn serve_proxy_websocket(
    stream: TcpStream,
    config: &RelayConfig,
    policy: &ProxyPolicy,
    replay: &mut ProxyReplayGuard,
) -> Result<(), ProxyDialError> {
    serve_proxy_websocket_at(stream, config, policy, replay, now_ms())
}

pub fn serve_proxy_websocket_at(
    stream: TcpStream,
    config: &RelayConfig,
    policy: &ProxyPolicy,
    replay: &mut ProxyReplayGuard,
    now_ms: u64,
) -> Result<(), ProxyDialError> {
    let mut checks = |request: ProxyCheckRequest<'_>| {
        check_header(request, policy.allow_private_targets, now_ms, replay)
    };
    serve_proxy_websocket_core(stream, config, policy, &mut checks)
}

/// Shared replay guard variant used by multi-worker proxy pools.
pub fn serve_proxy_websocket_shared(
    stream: TcpStream,
    config: &RelayConfig,
    policy: &ProxyPolicy,
    replay: &Arc<Mutex<ProxyReplayGuard>>,
) -> Result<(), ProxyDialError> {
    let now = now_ms();
    let mut checks = |request: ProxyCheckRequest<'_>| {
        let mut guard = replay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        check_header(request, policy.allow_private_targets, now, &mut guard)
    };
    serve_proxy_websocket_core(stream, config, policy, &mut checks)
}

fn serve_proxy_websocket_core(
    stream: TcpStream,
    config: &RelayConfig,
    policy: &ProxyPolicy,
    checks: &mut dyn FnMut(ProxyCheckRequest<'_>) -> Result<SocketAddr, ProxyDialError>,
) -> Result<(), ProxyDialError> {
    let expected_path = ws_path_for(&config.public_key, &config.psk);
    let mut ws = WebSocket::accept_with_path(stream, Some(&expected_path)).map_err(|error| {
        ProxyDialError::Handshake(match error {
            crate::transport::TransportError::InvalidHandshake(reason) => reason,
            _ => "websocket accept failed",
        })
    })?;
    ws.start_keepalive(Duration::from_secs(crate::transport::WS_PING_INTERVAL_SECS));
    let first = ws
        .recv_binary()
        .map_err(|error| ProxyDialError::Io(error.to_string()))?
        .ok_or(ProxyDialError::Handshake("missing proxy first flight"))?;
    if first.is_empty() {
        return Err(ProxyDialError::Handshake("empty proxy first flight"));
    }
    if first[0] == PROXY_WS_MODE_TUNNEL {
        let body = &first[1..];
        if body.len() < 48 {
            return Err(ProxyDialError::Handshake("short mode1 handshake"));
        }
        let ephemeral: [u8; 32] = body[..32].try_into().unwrap();
        checks(ProxyCheckRequest::Ephemeral(&ephemeral))?;
        let mut handshake =
            build_responder_with_cipher(&config.private_key, &config.psk, policy.cipher)?;
        let (_device_id, _initial) = read_ws_handshake_init_with_payload(&mut handshake, body)
            .map_err(|_| ProxyDialError::Handshake("mode1 handshake failed"))?;
        let response = write_ws_handshake_response(&mut handshake, now_ms() / 1000)?;
        ws.send_binary(&response)
            .map_err(|error| ProxyDialError::Io(error.to_string()))?;
        let cipher = Arc::new(TunnelCipher::from_handshake(handshake, policy.cipher)?);
        let writer_stream = ws
            .try_clone_stream()
            .map_err(|error| ProxyDialError::Io(error.to_string()))?;
        let writer = Arc::new(TunnelWriter::ws(writer_stream, false, cipher.clone()));
        return run_ws_tunnel_server(ws, cipher, writer, config, policy);
    }
    let legacy_payload = if first[0] == PROXY_WS_MODE_SPLICE {
        &first[1..]
    } else {
        &first[..]
    };
    if legacy_payload.len() >= 32 {
        let ephemeral: [u8; 32] = legacy_payload[..32].try_into().unwrap();
        checks(ProxyCheckRequest::Ephemeral(&ephemeral))?;
    }
    let (header, inner) =
        open_websocket_first_flight(&config.private_key, &config.psk, legacy_payload)?;
    let target_addr = checks(ProxyCheckRequest::Header(&header))?;
    if header.target_proto != PROXY_TARGET_WEBSOCKET {
        return Err(ProxyDialError::Handshake(
            "websocket proxy requires ws target",
        ));
    }
    let timeout = Duration::from_millis(policy.connect_timeout_ms.max(1));
    let target_stream = TcpStream::connect_timeout(&target_addr, timeout)?;
    let _ = target_stream.set_nodelay(true);
    let host = if target_addr.is_ipv6() {
        format!("[{}]:{}", header.target_addr, header.target_port)
    } else {
        format!("{}:{}", header.target_addr, header.target_port)
    };
    let target_path = ws_path_for(&config.public_key, &config.psk);
    let mut target_ws =
        WebSocket::connect(target_stream, &host, &target_path).map_err(|error| {
            ProxyDialError::Handshake(match error {
                crate::transport::TransportError::InvalidHandshake(reason) => reason,
                _ => "target websocket connect failed",
            })
        })?;
    target_ws
        .send_binary(&inner)
        .map_err(|error| ProxyDialError::Io(error.to_string()))?;
    let response = target_ws
        .recv_binary()
        .map_err(|error| ProxyDialError::Io(error.to_string()))?
        .ok_or(ProxyDialError::Handshake("target closed before flight 2"))?;
    if response.len() < 32 {
        return Err(ProxyDialError::Handshake("short target flight 2"));
    }
    ws.send_binary(&response)
        .map_err(|error| ProxyDialError::Io(error.to_string()))?;
    let client_stream = ws.into_inner();
    let target_stream = target_ws.into_inner();
    splice_tcp(client_stream, target_stream, policy.max_rate_kbps)
}

/// Serve one Native Stealth TCP proxy ingress connection.
pub fn serve_proxy_native_tcp(
    stream: TcpStream,
    config: &RelayConfig,
    policy: &ProxyPolicy,
    replay: &mut ProxyReplayGuard,
) -> Result<(), ProxyDialError> {
    serve_proxy_native_tcp_at(stream, config, policy, replay, now_ms())
}

pub fn serve_proxy_native_tcp_at(
    client: TcpStream,
    config: &RelayConfig,
    policy: &ProxyPolicy,
    replay: &mut ProxyReplayGuard,
    now_ms: u64,
) -> Result<(), ProxyDialError> {
    let mut checks = |request: ProxyCheckRequest<'_>| {
        check_header(request, policy.allow_private_targets, now_ms, replay)
    };
    serve_proxy_native_tcp_core(client, config, policy, &mut checks)
}

/// Shared replay guard variant used by multi-worker proxy pools.
pub fn serve_proxy_native_tcp_shared(
    stream: TcpStream,
    config: &RelayConfig,
    policy: &ProxyPolicy,
    replay: &Arc<Mutex<ProxyReplayGuard>>,
) -> Result<(), ProxyDialError> {
    let now = now_ms();
    let mut checks = |request: ProxyCheckRequest<'_>| {
        let mut guard = replay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        check_header(request, policy.allow_private_targets, now, &mut guard)
    };
    serve_proxy_native_tcp_core(stream, config, policy, &mut checks)
}

fn serve_proxy_native_tcp_core(
    mut client: TcpStream,
    config: &RelayConfig,
    policy: &ProxyPolicy,
    checks: &mut dyn FnMut(ProxyCheckRequest<'_>) -> Result<SocketAddr, ProxyDialError>,
) -> Result<(), ProxyDialError> {
    let _ = client.set_nodelay(true);
    let mask = tcp_length_mask(&config.stealth);
    let packet = read_tcp_packet(&mut client, mask)
        .map_err(|error| ProxyDialError::Io(error.to_string()))?
        .ok_or(ProxyDialError::Handshake("missing TCP first flight"))?;
    if packet.len() >= 4
        && packet[..4] == config.stealth.magic[MAGIC_HANDSHAKE_INIT].to_le_bytes()
        && let Some(ephemeral) = handshake_ephemeral_key(&packet, config.stealth.s1 as usize)
    {
        checks(ProxyCheckRequest::Ephemeral(&ephemeral))?;
    }
    // Try Mode 1 Noise_IKpsk2 outer tunnel first; if the packet is a
    // Noise_Npsk0 Mode 2 ProxyDial, fall through to the single-stream path.
    if packet.len() >= 4
        && packet[..4] == config.stealth.magic[MAGIC_HANDSHAKE_INIT].to_le_bytes()
        && let Ok(mut handshake) =
            build_responder_with_cipher(&config.private_key, &config.psk, policy.cipher)
        && let Ok((_device_id, _initial)) =
            read_init_packet_with_payload(&config.stealth, &mut handshake, &packet)
    {
        let response = write_response_packet(&config.stealth, &mut handshake, now_ms() / 1000)?;
        write_tcp_packet(&mut client, &response, mask)
            .map_err(|error| ProxyDialError::Io(error.to_string()))?;
        let cipher = Arc::new(TunnelCipher::from_handshake(handshake, policy.cipher)?);
        let writer_stream = client
            .try_clone()
            .map_err(|error| ProxyDialError::Io(error.to_string()))?;
        let writer = Arc::new(TunnelWriter::native(
            writer_stream,
            &config.stealth,
            cipher.clone(),
        ));
        return run_native_tunnel_server(client, mask, config, cipher, writer, policy);
    }
    let (header, inner) =
        open_native_first_flight(&config.stealth, &config.private_key, &config.psk, &packet)?;
    let target_addr = checks(ProxyCheckRequest::Header(&header))?;
    if header.target_proto != PROXY_TARGET_STEALTH_TCP {
        return Err(ProxyDialError::Handshake(
            "tcp proxy requires native TCP target",
        ));
    }
    let timeout = Duration::from_millis(policy.connect_timeout_ms.max(1));
    let mut target = TcpStream::connect_timeout(&target_addr, timeout)?;
    let _ = target.set_nodelay(true);
    target.write_all(&inner)?;
    target.flush()?;
    let prefix = read_target_prefix(&mut target, 3000, 16)?;
    client.write_all(&prefix)?;
    client.flush()?;
    splice_tcp(client, target, policy.max_rate_kbps)
}

fn read_target_prefix(
    target: &mut TcpStream,
    timeout_ms: u64,
    min_bytes: usize,
) -> Result<Vec<u8>, ProxyDialError> {
    let mut prefix = Vec::new();
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut buffer = [0u8; 4096];
    while prefix.len() < 32 && prefix.len() < min_bytes.max(32) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        target.set_read_timeout(Some(remaining.max(Duration::from_millis(1))))?;
        match target.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                prefix.extend_from_slice(&buffer[..read]);
                if prefix.len() >= 32 {
                    break;
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(error) => return Err(ProxyDialError::Io(error.to_string())),
        }
    }
    target.set_read_timeout(None)?;
    if prefix.len() < min_bytes {
        return Err(ProxyDialError::Handshake("short target flight 2"));
    }
    Ok(prefix)
}

fn map_tunnel_error(error: TunnelError) -> ProxyDialError {
    ProxyDialError::Io(error.to_string())
}

fn run_ws_tunnel_server(
    mut ws: WebSocket,
    cipher: Arc<TunnelCipher>,
    writer: Arc<TunnelWriter>,
    config: &RelayConfig,
    policy: &ProxyPolicy,
) -> Result<(), ProxyDialError> {
    let mut streams: HashMap<u16, SyncSender<Vec<u8>>> = HashMap::new();
    loop {
        let frame = read_ws_tunnel_frame(&mut ws, &cipher).map_err(map_tunnel_error)?;
        let Some(frame) = frame else {
            break;
        };
        dispatch_tunnel_frame(frame, &mut streams, &writer, config, policy);
    }
    Ok(())
}

fn run_native_tunnel_server(
    mut client: TcpStream,
    mask: u16,
    config: &RelayConfig,
    cipher: Arc<TunnelCipher>,
    writer: Arc<TunnelWriter>,
    policy: &ProxyPolicy,
) -> Result<(), ProxyDialError> {
    let mut streams: HashMap<u16, SyncSender<Vec<u8>>> = HashMap::new();
    loop {
        let frame = read_native_tunnel_frame(&mut client, mask, config.stealth.magic, &cipher)
            .map_err(map_tunnel_error)?;
        let Some(frame) = frame else {
            break;
        };
        dispatch_tunnel_frame(frame, &mut streams, &writer, config, policy);
    }
    Ok(())
}

fn dispatch_tunnel_frame(
    frame: TunnelFrame,
    streams: &mut HashMap<u16, SyncSender<Vec<u8>>>,
    writer: &Arc<TunnelWriter>,
    config: &RelayConfig,
    policy: &ProxyPolicy,
) {
    let stream_id = frame.stream_id;
    match frame.frame_type {
        TUNNEL_FRAME_PROXY_DIAL => {
            let open = match ProxyDialOpen::decode(&frame.payload) {
                Ok(open) => open,
                Err(_) => {
                    let _ = writer.send_frame(&TunnelFrame::stream_close(stream_id));
                    return;
                }
            };
            if streams.contains_key(&stream_id)
                || streams.len() >= policy.max_streams_per_conn.max(1)
            {
                let _ = writer.send_frame(&TunnelFrame::stream_close(stream_id));
                return;
            }
            let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(256);
            streams.insert(stream_id, sender);
            let writer_clone = writer.clone();
            let config_clone = config.clone();
            let policy_copy = *policy;
            let writer_on_error = writer.clone();
            thread::spawn(move || {
                if let Err(_error) = spawn_tunnel_target_stream(
                    stream_id,
                    open,
                    writer_clone,
                    receiver,
                    policy_copy,
                    config_clone,
                ) {
                    let _ = writer_on_error.send_frame(&TunnelFrame::stream_close(stream_id));
                }
            });
        }
        TUNNEL_FRAME_STREAM_DATA => {
            if let Some(sender) = streams.get(&stream_id) {
                if sender.send(frame.payload).is_err() {
                    streams.remove(&stream_id);
                }
            }
        }
        TUNNEL_FRAME_STREAM_CLOSE => {
            streams.remove(&stream_id);
        }
        _ => {}
    }
}

fn spawn_tunnel_target_stream(
    stream_id: u16,
    open: ProxyDialOpen,
    writer: Arc<TunnelWriter>,
    receiver: mpsc::Receiver<Vec<u8>>,
    policy: ProxyPolicy,
    config: RelayConfig,
) -> Result<(), ProxyDialError> {
    let target_addr = open.resolve(policy.allow_private_targets)?;
    let timeout = Duration::from_millis(policy.connect_timeout_ms.max(1));
    match open.target_proto {
        PROXY_TARGET_STEALTH_TCP => {
            let mut target = TcpStream::connect_timeout(&target_addr, timeout)?;
            let _ = target.set_nodelay(true);
            target.write_all(&open.inner_flight_1)?;
            target.flush()?;
            let prefix = read_target_prefix(&mut target, 3000, 16)?;
            writer
                .send_frame(&TunnelFrame::stream_data(stream_id, prefix))
                .map_err(map_tunnel_error)?;
            let mut reader = target.try_clone()?;
            let mut writer_sock = target;
            let shutdown = writer_sock.try_clone()?;
            let writer_reader = writer.clone();
            thread::spawn(move || {
                let mut buffer = [0u8; 32 * 1024];
                loop {
                    match reader.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(read) => {
                            if writer_reader
                                .send_frame(&TunnelFrame::stream_data(
                                    stream_id,
                                    buffer[..read].to_vec(),
                                ))
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = writer_reader.send_frame(&TunnelFrame::stream_close(stream_id));
            });
            loop {
                match receiver.recv_timeout(Duration::from_millis(100)) {
                    Ok(data) => {
                        if writer_sock.write_all(&data).is_err() {
                            break;
                        }
                        let _ = writer_sock.flush();
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            let _ = shutdown.shutdown(Shutdown::Both);
            Ok(())
        }
        PROXY_TARGET_WEBSOCKET => {
            let tcp = TcpStream::connect_timeout(&target_addr, timeout)?;
            let _ = tcp.set_nodelay(true);
            let host = if target_addr.is_ipv6() {
                format!("[{}]:{}", open.target_addr, open.target_port)
            } else {
                format!("{}:{}", open.target_addr, open.target_port)
            };
            let path = ws_path_for(&config.public_key, &config.psk);
            let mut target_ws = WebSocket::connect(tcp, &host, &path).map_err(|error| {
                ProxyDialError::Handshake(match error {
                    crate::transport::TransportError::InvalidHandshake(reason) => reason,
                    _ => "target websocket connect failed",
                })
            })?;
            target_ws
                .send_binary(&open.inner_flight_1)
                .map_err(|error| ProxyDialError::Io(error.to_string()))?;
            let response = target_ws
                .recv_binary()
                .map_err(|error| ProxyDialError::Io(error.to_string()))?
                .ok_or(ProxyDialError::Handshake("target closed before flight 2"))?;
            if response.len() < 32 {
                return Err(ProxyDialError::Handshake("short target flight 2"));
            }
            writer
                .send_frame(&TunnelFrame::stream_data(stream_id, response))
                .map_err(map_tunnel_error)?;
            let writer_stream = target_ws
                .try_clone_stream()
                .map_err(|error| ProxyDialError::Io(error.to_string()))?;
            let shutdown = writer_stream
                .try_clone()
                .map_err(|error| ProxyDialError::Io(error.to_string()))?;
            let writer_reader = writer.clone();
            thread::spawn(move || {
                while let Ok(Some(message)) = target_ws.recv_binary() {
                    if writer_reader
                        .send_frame(&TunnelFrame::stream_data(stream_id, message))
                        .is_err()
                    {
                        break;
                    }
                }
                let _ = writer_reader.send_frame(&TunnelFrame::stream_close(stream_id));
            });
            let mut ws_writer = writer_stream;
            loop {
                match receiver.recv_timeout(Duration::from_millis(100)) {
                    Ok(data) => {
                        let encoded = encode_ws_frame(true, 0x2, &data)
                            .map_err(|error| ProxyDialError::Io(error.to_string()))?;
                        if ws_writer.write_all(&encoded).is_err() {
                            break;
                        }
                        let _ = ws_writer.flush();
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            let _ = shutdown.shutdown(Shutdown::Both);
            Ok(())
        }
        PROXY_TARGET_STEALTH_UDP => {
            let bind_addr = if target_addr.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let target = UdpSocket::bind(bind_addr)?;
            target.connect(target_addr)?;
            target.set_read_timeout(Some(timeout))?;
            target.send(&open.inner_flight_1)?;
            let mut response = [0u8; 65535];
            let read = target.recv(&mut response)?;
            if read < 16 {
                return Err(ProxyDialError::Handshake("short UDP target flight 2"));
            }
            writer
                .send_frame(&TunnelFrame::stream_data(
                    stream_id,
                    response[..read].to_vec(),
                ))
                .map_err(map_tunnel_error)?;
            target.set_read_timeout(None)?;
            let target_reader = target.try_clone()?;
            let writer_reader = writer.clone();
            let alive = Arc::new(AtomicBool::new(true));
            let alive_reader = alive.clone();
            thread::spawn(move || {
                let _ = target_reader.set_read_timeout(Some(Duration::from_millis(100)));
                let mut buffer = [0u8; 65535];
                while alive_reader.load(Ordering::Relaxed) {
                    match target_reader.recv(&mut buffer) {
                        Ok(read) if read > 0 => {
                            if writer_reader
                                .send_frame(&TunnelFrame::stream_data(
                                    stream_id,
                                    buffer[..read].to_vec(),
                                ))
                                .is_err()
                            {
                                break;
                            }
                        }
                        Ok(_) => break,
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) => {}
                        Err(_) => break,
                    }
                }
                let _ = writer_reader.send_frame(&TunnelFrame::stream_close(stream_id));
            });
            loop {
                match receiver.recv_timeout(Duration::from_millis(100)) {
                    Ok(data) => {
                        target.send(&data)?;
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            alive.store(false, Ordering::Relaxed);
            Ok(())
        }
        _ => Err(ProxyDialError::Handshake("unsupported tunnel target proto")),
    }
}

fn pace(start: Instant, sent: u64, max_rate_kbps: u32) {
    if max_rate_kbps == 0 {
        return;
    }
    let expected_ms = sent
        .saturating_mul(8)
        .checked_div(u64::from(max_rate_kbps))
        .unwrap_or(0);
    let elapsed_ms = start.elapsed().as_millis() as u64;
    if expected_ms > elapsed_ms {
        thread::sleep(Duration::from_millis(expected_ms - elapsed_ms));
    }
}

fn pump(source: &mut TcpStream, sink: &mut TcpStream, max_rate_kbps: u32) -> std::io::Result<u64> {
    let mut buffer = [0u8; 32 * 1024];
    let start = Instant::now();
    let mut sent = 0u64;
    loop {
        match source.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                sink.write_all(&buffer[..read])?;
                sink.flush()?;
                sent = sent.saturating_add(read as u64);
                pace(start, sent, max_rate_kbps);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                ) =>
            {
                break;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(sent)
}

/// Opaquely splice two already-handshaken TCP streams in both directions.
/// The proxy never decrypts, re-frames, or re-encrypts steady-state traffic.
pub fn splice_tcp(
    mut client: TcpStream,
    mut target: TcpStream,
    max_rate_kbps: u32,
) -> Result<(), ProxyDialError> {
    let mut client_reader = client.try_clone()?;
    let mut target_reader = target.try_clone()?;
    let handle = thread::spawn(move || {
        let result = pump(&mut client_reader, &mut target, max_rate_kbps);
        let _ = target.shutdown(Shutdown::Write);
        result
    });
    let result = pump(&mut target_reader, &mut client, max_rate_kbps);
    let _ = client.shutdown(Shutdown::Write);
    let _ = handle.join();
    result?;
    Ok(())
}

/// UDP proxy flow router for Native Stealth UDP ingress/target.
pub struct ProxyUdpRouter {
    flows: HashMap<SocketAddr, SyncSender<Vec<u8>>>,
}

impl Default for ProxyUdpRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyUdpRouter {
    pub fn new() -> Self {
        Self {
            flows: HashMap::new(),
        }
    }

    pub fn is_flow(&self, client: &SocketAddr) -> bool {
        self.flows.contains_key(client)
    }

    /// Route one datagram from `client` on the proxy's UDP socket.
    pub fn handle_packet(
        &mut self,
        socket: &UdpSocket,
        client: SocketAddr,
        packet: Vec<u8>,
        config: &RelayConfig,
        policy: &ProxyPolicy,
        replay: &mut ProxyReplayGuard,
    ) -> Result<(), ProxyDialError> {
        if let Some(sender) = self.flows.get(&client) {
            if sender.send(packet).is_err() {
                self.flows.remove(&client);
            }
            return Ok(());
        }
        if packet.len() < 4
            || packet[..4] != config.stealth.magic[MAGIC_HANDSHAKE_INIT].to_le_bytes()
        {
            return Err(ProxyDialError::InvalidHeader("udp first flight magic"));
        }
        let (header, inner) =
            open_native_first_flight(&config.stealth, &config.private_key, &config.psk, &packet)?;
        let target_addr =
            validate_proxy_header(&header, now_ms(), replay, policy.allow_private_targets)?;
        if header.target_proto != PROXY_TARGET_STEALTH_UDP {
            return Err(ProxyDialError::Handshake(
                "udp proxy requires native UDP target",
            ));
        }
        let bind_addr = if target_addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let target_socket = UdpSocket::bind(bind_addr)?;
        target_socket.connect(target_addr)?;
        target_socket.set_read_timeout(Some(Duration::from_millis(
            policy.connect_timeout_ms.max(1),
        )))?;
        target_socket.send(&inner)?;
        let mut response = [0u8; 65535];
        let read = target_socket.recv(&mut response)?;
        if read < 16 {
            return Err(ProxyDialError::Handshake("short UDP target flight 2"));
        }
        socket.send_to(&response[..read], client)?;
        target_socket.set_read_timeout(None)?;
        let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(64);
        let client_socket = socket.try_clone()?;
        let target_socket_clone = target_socket.try_clone()?;
        let max_rate = policy.max_rate_kbps;
        thread::spawn(move || {
            let start = Instant::now();
            let mut sent = 0u64;
            let mut buffer = [0u8; 65535];
            let _ = target_socket_clone.set_read_timeout(Some(Duration::from_millis(100)));
            loop {
                match target_socket_clone.recv(&mut buffer) {
                    Ok(read) if read > 0 => {
                        let _ = client_socket.send_to(&buffer[..read], client);
                        sent = sent.saturating_add(read as u64);
                        pace(start, sent, max_rate);
                    }
                    Ok(_) => break,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }
                loop {
                    match receiver.try_recv() {
                        Ok(data) => {
                            if target_socket_clone.send(&data).is_err() {
                                return;
                            }
                            sent = sent.saturating_add(data.len() as u64);
                            pace(start, sent, max_rate);
                        }
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => return,
                    }
                }
            }
        });
        self.flows.insert(client, sender);
        Ok(())
    }
}

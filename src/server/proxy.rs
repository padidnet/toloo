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
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::transport::proxy_dial::{
    PROXY_TARGET_STEALTH_TCP, PROXY_TARGET_STEALTH_UDP, PROXY_TARGET_WEBSOCKET, ProxyDialError,
    ProxyReplayGuard, open_native_first_flight, open_websocket_first_flight, validate_proxy_header,
};
use crate::transport::stealth::{MAGIC_HANDSHAKE_INIT, RelayConfig};
use crate::transport::tcp::{read_tcp_packet, tcp_length_mask};
use crate::transport::ws::WebSocket;

/// Runtime policy for proxy target dialing and byte splicing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyPolicy {
    pub allow_private_targets: bool,
    pub max_rate_kbps: u32,
    pub connect_timeout_ms: u64,
}

impl Default for ProxyPolicy {
    fn default() -> Self {
        Self {
            allow_private_targets: false,
            max_rate_kbps: 0,
            connect_timeout_ms: 5000,
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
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
    serve_proxy_websocket_core(stream, config, policy, now_ms, |header| {
        validate_proxy_header(header, now_ms, replay, policy.allow_private_targets)
    })
}

/// Shared replay guard variant used by multi-worker proxy pools.
pub fn serve_proxy_websocket_shared(
    stream: TcpStream,
    config: &RelayConfig,
    policy: &ProxyPolicy,
    replay: &Arc<Mutex<ProxyReplayGuard>>,
) -> Result<(), ProxyDialError> {
    let now = now_ms();
    serve_proxy_websocket_core(stream, config, policy, now, |header| {
        let mut guard = replay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        validate_proxy_header(header, now, &mut guard, policy.allow_private_targets)
    })
}

fn serve_proxy_websocket_core<F>(
    stream: TcpStream,
    config: &RelayConfig,
    policy: &ProxyPolicy,
    now_ms: u64,
    validate: F,
) -> Result<(), ProxyDialError>
where
    F: FnOnce(&crate::transport::proxy_dial::ProxyDialHeader) -> Result<SocketAddr, ProxyDialError>,
{
    let _ = now_ms;
    let mut ws = WebSocket::accept(stream).map_err(|error| {
        ProxyDialError::Handshake(match error {
            crate::transport::TransportError::InvalidHandshake(reason) => reason,
            _ => "websocket accept failed",
        })
    })?;
    let first = ws
        .recv_binary()
        .map_err(|error| ProxyDialError::Io(error.to_string()))?
        .ok_or(ProxyDialError::Handshake("missing ProxyDial first flight"))?;
    let (header, inner) = open_websocket_first_flight(&config.private_key, &config.psk, &first)?;
    let target_addr = validate(&header)?;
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
    let mut target_ws = WebSocket::connect(target_stream, &host, "/").map_err(|error| {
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
    serve_proxy_native_tcp_core(client, config, policy, now_ms, |header| {
        validate_proxy_header(header, now_ms, replay, policy.allow_private_targets)
    })
}

/// Shared replay guard variant used by multi-worker proxy pools.
pub fn serve_proxy_native_tcp_shared(
    stream: TcpStream,
    config: &RelayConfig,
    policy: &ProxyPolicy,
    replay: &Arc<Mutex<ProxyReplayGuard>>,
) -> Result<(), ProxyDialError> {
    let now = now_ms();
    serve_proxy_native_tcp_core(stream, config, policy, now, |header| {
        let mut guard = replay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        validate_proxy_header(header, now, &mut guard, policy.allow_private_targets)
    })
}

fn serve_proxy_native_tcp_core<F>(
    mut client: TcpStream,
    config: &RelayConfig,
    policy: &ProxyPolicy,
    now_ms: u64,
    validate: F,
) -> Result<(), ProxyDialError>
where
    F: FnOnce(&crate::transport::proxy_dial::ProxyDialHeader) -> Result<SocketAddr, ProxyDialError>,
{
    let _ = now_ms;
    let _ = client.set_nodelay(true);
    let mask = tcp_length_mask(&config.stealth);
    let packet = read_tcp_packet(&mut client, mask)
        .map_err(|error| ProxyDialError::Io(error.to_string()))?
        .ok_or(ProxyDialError::Handshake("missing TCP first flight"))?;
    let (header, inner) =
        open_native_first_flight(&config.stealth, &config.private_key, &config.psk, &packet)?;
    let target_addr = validate(&header)?;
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
    let mut prefix = Vec::new();
    let deadline = Instant::now() + Duration::from_millis(3000);
    let mut buffer = [0u8; 4096];
    while prefix.len() < 32 {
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
    if prefix.is_empty() {
        return Err(ProxyDialError::Handshake("target sent no flight 2"));
    }
    client.write_all(&prefix)?;
    client.flush()?;
    splice_tcp(client, target, policy.max_rate_kbps)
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
        if read == 0 {
            return Err(ProxyDialError::Handshake("empty UDP target flight 2"));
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

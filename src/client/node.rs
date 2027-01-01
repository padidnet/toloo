//! Native Stealth TCP and Noise-over-WebSocket client sessions for a relay node.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::api::hello::{Hello, local_hello, negotiate};
use crate::api::message::{ApiMessage, decode_message, encode_message};
use crate::api::sync::{
    RoomHistoryChunkRequest, RoomHistoryIdsRequest, RoomHistoryRequest, RoomHistoryStatus,
};
use crate::api::{API_STREAM_ID, decode_hash32, decode_hex, encode_hex};
use crate::client::ssh_tunnel::SshTunnel;
use crate::config::RELEASE_PUBLISHER;
use crate::protocol::registry::verify_baseline_registry;
use crate::transport::noise::{
    DataPacketBuffer, build_initiator_with_cipher, read_data_packet_with_cipher,
    read_response_packet, read_ws_data_frame_with_cipher, read_ws_handshake_response,
    write_data_packet_buffered_with_cipher, write_init_packet_with_payload,
    write_ws_data_frame_with_cipher, write_ws_handshake_init_with_payload,
};
use crate::transport::proxy::ProxyEndpoint;
use crate::transport::ssh_mimic;
use crate::transport::stealth::{
    CipherMode, FRAME_TYPE_DATA, FrameHeader, RelayUri, StealthConfig,
};
use crate::transport::tcp::{read_tcp_packet, tcp_length_mask, write_tcp_packet};
use crate::transport::ws::WebSocket;
use crate::transport::ws_client::WsNoiseClient;
use crate::transport::ws_codec::ws_path_for;

#[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
use socket2::{Domain, Protocol, Socket, Type};

static NODE_VERBOSE: AtomicBool = AtomicBool::new(false);

/// Enable or disable verbose transport/frame diagnostics.
pub fn set_node_verbose(enabled: bool) {
    NODE_VERBOSE.store(enabled, Ordering::Relaxed);
}

fn node_log(message: impl AsRef<str>) {
    if NODE_VERBOSE.load(Ordering::Relaxed) {
        eprintln!("toloo node: {}", message.as_ref());
    }
}

/// Transport stream ID used for raw envelope submission (not API stream 0).
pub const ENVELOPE_STREAM_ID: u16 = 1;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(25);
const IO_TIMEOUT: Duration = Duration::from_secs(20);

/// One assembled envelope returned by a RoomHistory request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomHistoryEnvelope {
    pub eid: [u8; 32],
    pub timestamp_ms: u64,
    pub bytes: Vec<u8>,
}

/// One IDs-only RoomHistory entry returned by a compact probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoomHistoryIdEntry {
    pub eid: [u8; 32],
    pub timestamp_ms: u64,
}

/// One raw-envelope byte range returned by the compact chunk request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomHistoryChunkData {
    pub total_size: u32,
    pub offset: u32,
    pub bytes: Vec<u8>,
    pub last: bool,
}

enum NodeTransport {
    Native {
        stream: TcpStream,
        transport: snow::TransportState,
        stealth: StealthConfig,
        cipher: CipherMode,
        tcp_mask: u16,
        buffer: DataPacketBuffer,
    },
    WebSocket {
        ws: WebSocket,
        session: Box<WsNoiseClient>,
    },
    SshMimic {
        stream: TcpStream,
        transport: snow::TransportState,
        cipher: CipherMode,
    },
}

impl NodeTransport {
    fn label(&self) -> &'static str {
        match self {
            Self::Native { .. } => "native-tcp",
            Self::WebSocket { .. } => "websocket",
            Self::SshMimic { .. } => "ssh-mimic",
        }
    }
}

/// Synchronous Noise_IKpsk2 native or WebSocket node session.
pub struct NodeClient {
    transport: NodeTransport,
    pending_frames: VecDeque<(FrameHeader, Vec<u8>)>,
    next_request_id: u32,
    io_timeout: Duration,
    ssh_tunnel: Option<SshTunnel>,
}

impl NodeClient {
    /// Connect over direct native Stealth TCP and complete Noise flight 1/2.
    pub fn connect(
        relay_uri: &str,
        local_private_key: &[u8; 32],
        device_id: u64,
    ) -> Result<Self, String> {
        let relay = RelayUri::parse(relay_uri).map_err(|error| error.to_string())?;
        let stream = connect_tcp(&relay.host, relay.port)?;
        Self::connect_native_stream(relay, stream, local_private_key, device_id)
    }

    /// Connect over native Stealth TCP through a SOCKS5/HTTP proxy endpoint.
    pub fn connect_via_proxy(
        relay_uri: &str,
        local_private_key: &[u8; 32],
        device_id: u64,
        proxy: &ProxyEndpoint,
    ) -> Result<Self, String> {
        let relay = RelayUri::parse(relay_uri).map_err(|error| error.to_string())?;
        let stream = proxy
            .connect(&relay.host, relay.port, CONNECT_TIMEOUT.as_millis() as u64)
            .map_err(|error| format!("proxy {} dial failed: {error}", proxy.canonical_uri()))?;
        Self::connect_native_stream(relay, stream, local_private_key, device_id)
    }

    fn connect_native_stream(
        relay: RelayUri,
        mut stream: TcpStream,
        local_private_key: &[u8; 32],
        device_id: u64,
    ) -> Result<Self, String> {
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
        let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

        let mut handshake = build_initiator_with_cipher(
            local_private_key,
            &relay.public_key,
            &relay.psk,
            relay.cipher,
        )
        .map_err(|error| format!("noise initiator: {error}"))?;
        let init = write_init_packet_with_payload(&relay.stealth, &mut handshake, device_id, &[])
            .map_err(|error| format!("noise first flight: {error}"))?;
        let mask = tcp_length_mask(&relay.stealth);
        write_tcp_packet(&mut stream, &init, mask).map_err(|error| {
            format!("handshake send: {}", io_message(&error, HANDSHAKE_TIMEOUT))
        })?;
        let response = read_tcp_packet(&mut stream, mask)
            .map_err(|error| format!("handshake read: {}", io_message(&error, HANDSHAKE_TIMEOUT)))?
            .ok_or_else(|| "relay closed connection during handshake".to_owned())?;
        read_response_packet(&relay.stealth, &mut handshake, &response)
            .map_err(|error| format!("noise response: {error}"))?;
        let transport = handshake
            .into_transport_mode()
            .map_err(|error| format!("noise transport: {error}"))?;
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
        Ok(Self {
            transport: NodeTransport::Native {
                stream,
                transport,
                stealth: relay.stealth,
                cipher: relay.cipher,
                tcp_mask: mask,
                buffer: DataPacketBuffer::default(),
            },
            pending_frames: VecDeque::new(),
            next_request_id: 1,
            io_timeout: IO_TIMEOUT,
            ssh_tunnel: None,
        })
    }

    /// Connect over Noise_IKpsk2-on-WebSocket using a `ws://` or desktop
    /// `wss://` base URL.
    pub fn connect_websocket(
        relay_uri: &str,
        ws_base_url: &str,
        local_private_key: &[u8; 32],
        device_id: u64,
    ) -> Result<Self, String> {
        let relay = RelayUri::parse(relay_uri).map_err(|error| error.to_string())?;
        let base = ws_base_url.trim().trim_end_matches('/');
        let (secure, authority, default_port) = if let Some(rest) = base.strip_prefix("ws://") {
            (false, rest, 80u16)
        } else if let Some(rest) = base.strip_prefix("wss://") {
            (true, rest, 443u16)
        } else {
            return Err(format!("unsupported WebSocket base URL `{ws_base_url}`"));
        };
        let authority = authority.split('/').next().unwrap_or(authority);
        let (host, port) = parse_authority(authority, default_port)?;
        // The release WSS endpoints are reached by the pinned relay IP while
        // keeping the real hostname for SNI/Host/certificate validation,
        // avoiding a DNS dependency while looking like ordinary HTTPS.
        let pinned_wss_host = matches!(
            host.as_str(),
            "de-1.netblocks-radar.com" | "o3.w4r.app" | "control-api.mehrnet.com"
        );
        let connect_host = if secure && pinned_wss_host {
            relay.host.as_str()
        } else {
            host.as_str()
        };
        let path = ws_path_for(&relay.public_key, &relay.psk);
        let (mut session, first) =
            WsNoiseClient::connect_parsed(&relay, Some(base), local_private_key, device_id, &[])
                .map_err(|error| format!("ws noise initiator: {error}"))?;
        let stream = connect_tcp(connect_host, port)?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
        let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
        let mut ws = if secure {
            WebSocket::connect_tls(stream, &host, &path)
        } else {
            WebSocket::connect(stream, authority, &path)
        }
        .map_err(|error| format!("websocket upgrade: {error}"))?;
        ws.set_read_timeout(Some(HANDSHAKE_TIMEOUT))
            .map_err(|error| format!("websocket timeout: {error}"))?;
        ws.set_write_timeout(Some(HANDSHAKE_TIMEOUT))
            .map_err(|error| format!("websocket timeout: {error}"))?;
        ws.send_binary(&first).map_err(|error| {
            format!(
                "websocket send handshake: {}",
                io_message(&error, HANDSHAKE_TIMEOUT)
            )
        })?;
        let response = ws
            .recv_binary()
            .map_err(|error| {
                format!(
                    "websocket read handshake: {}",
                    io_message(&error, HANDSHAKE_TIMEOUT)
                )
            })?
            .ok_or_else(|| "websocket closed during handshake".to_owned())?;
        session
            .accept_handshake_response(&response)
            .map_err(|error| format!("ws noise response: {error}"))?;
        ws.set_read_timeout(Some(IO_TIMEOUT))
            .map_err(|error| format!("websocket timeout: {error}"))?;
        ws.set_write_timeout(Some(IO_TIMEOUT))
            .map_err(|error| format!("websocket timeout: {error}"))?;
        Ok(Self {
            transport: NodeTransport::WebSocket {
                ws,
                session: Box::new(session),
            },
            pending_frames: VecDeque::new(),
            next_request_id: 1,
            io_timeout: IO_TIMEOUT,
            ssh_tunnel: None,
        })
    }

    /// Connect through a real OpenSSH `-L` tunnel to the relay's internal
    /// WebSocket listener, then run Noise_IKpsk2-over-WebSocket over it.
    pub fn connect_via_ssh_tunnel(
        relay_uri: &str,
        ssh_host: &str,
        local_private_key: &[u8; 32],
        device_id: u64,
    ) -> Result<Self, String> {
        let tunnel = SshTunnel::spawn(ssh_host, crate::bootstrap::BOOTSTRAP_RELAY_SSH_PORT)?;
        let base = tunnel.ws_base_url();
        let mut client = Self::connect_websocket(relay_uri, &base, local_private_key, device_id)
            .map_err(|error| format!("ssh tunnel websocket: {error}"))?;
        client.ssh_tunnel = Some(tunnel);
        Ok(client)
    }

    /// Connect over an SSH-2.0-shaped TCP transport carrying Noise_IKpsk2
    /// inside SSH binary packets. Uses the relay URI port.
    pub fn connect_ssh_mimic(
        relay_uri: &str,
        local_private_key: &[u8; 32],
        device_id: u64,
    ) -> Result<Self, String> {
        Self::connect_ssh_mimic_at(relay_uri, None, local_private_key, device_id)
    }

    /// Connect over the SSH-mimic transport, optionally overriding the TCP
    /// port (used when the bootstrap relay exposes SSH mimic on another port).
    pub fn connect_ssh_mimic_at(
        relay_uri: &str,
        port_override: Option<u16>,
        local_private_key: &[u8; 32],
        device_id: u64,
    ) -> Result<Self, String> {
        let mut relay = RelayUri::parse(relay_uri).map_err(|error| error.to_string())?;
        if let Some(port) = port_override {
            relay.port = port;
        }
        let mut stream = connect_tcp(&relay.host, relay.port)?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
        let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
        ssh_mimic::exchange_banners(&mut stream, true)
            .map_err(|error| format!("ssh banner exchange: {error}"))?;
        let mut handshake = build_initiator_with_cipher(
            local_private_key,
            &relay.public_key,
            &relay.psk,
            relay.cipher,
        )
        .map_err(|error| format!("noise initiator: {error}"))?;
        let init = write_ws_handshake_init_with_payload(&mut handshake, device_id, &[])
            .map_err(|error| format!("noise first flight: {error}"))?;
        ssh_mimic::write_packet(&mut stream, &init)
            .map_err(|error| format!("ssh handshake send: {error}"))?;
        let response = ssh_mimic::read_packet(&mut stream)
            .map_err(|error| format!("ssh handshake read: {error}"))?;
        read_ws_handshake_response(&mut handshake, &response)
            .map_err(|error| format!("noise response: {error}"))?;
        let transport = handshake
            .into_transport_mode()
            .map_err(|error| format!("noise transport: {error}"))?;
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
        Ok(Self {
            transport: NodeTransport::SshMimic {
                stream,
                transport,
                cipher: relay.cipher,
            },
            pending_frames: VecDeque::new(),
            next_request_id: 1,
            io_timeout: IO_TIMEOUT,
            ssh_tunnel: None,
        })
    }

    /// Transport name for verbose diagnostics.
    pub fn transport_label(&self) -> &'static str {
        self.transport.label()
    }

    /// Adjust the per-frame IO timeout used by adaptive path probing.
    pub fn set_io_timeout(&mut self, timeout: Duration) -> Result<(), String> {
        match &mut self.transport {
            NodeTransport::Native { stream, .. } => {
                stream
                    .set_read_timeout(Some(timeout))
                    .map_err(|error| format!("native read timeout: {error}"))?;
                stream
                    .set_write_timeout(Some(timeout))
                    .map_err(|error| format!("native write timeout: {error}"))?;
            }
            NodeTransport::WebSocket { ws, .. } => {
                ws.set_read_timeout(Some(timeout))
                    .map_err(|error| format!("websocket read timeout: {error}"))?;
                ws.set_write_timeout(Some(timeout))
                    .map_err(|error| format!("websocket write timeout: {error}"))?;
            }
            NodeTransport::SshMimic { stream, .. } => {
                stream
                    .set_read_timeout(Some(timeout))
                    .map_err(|error| format!("ssh read timeout: {error}"))?;
                stream
                    .set_write_timeout(Some(timeout))
                    .map_err(|error| format!("ssh write timeout: {error}"))?;
            }
        }
        self.io_timeout = timeout;
        Ok(())
    }

    /// Current per-frame IO timeout.
    pub fn io_timeout(&self) -> Duration {
        self.io_timeout
    }

    /// Exchange API Hello with the relay and verify protocol compatibility.
    pub fn hello(&mut self) -> Result<Hello, String> {
        let registry = verify_baseline_registry(&RELEASE_PUBLISHER)
            .map_err(|error| format!("baseline registry unavailable: {error}"))?;
        let hello = local_hello(
            registry.payload.epoch,
            &registry.digest,
            format!("toloo-{}", env!("CARGO_PKG_VERSION")),
        )
        .map_err(|error| error.to_string())?;
        let started = Instant::now();
        node_log(format!(
            "[{}] API Hello request software={}",
            self.transport.label(),
            env!("CARGO_PKG_VERSION")
        ));
        self.send_api(&ApiMessage::Hello {
            hello: hello.clone(),
        })?;
        loop {
            let (header, payload) = self.recv_frame()?;
            if header.stream_id != API_STREAM_ID {
                continue;
            }
            let message = decode_message(&payload).map_err(|error| error.to_string())?;
            if let ApiMessage::Hello { hello: peer } = message {
                let negotiated = negotiate(hello, peer).map_err(|error| error.to_string())?;
                if !negotiated.data_protocol_compatible {
                    return Err("relay data protocol version is incompatible".to_owned());
                }
                if !negotiated.transport_compatible {
                    return Err("relay transport version is incompatible".to_owned());
                }
                node_log(format!(
                    "[{}] API Hello response API v{} software={} ({} ms)",
                    self.transport.label(),
                    negotiated.peer.api_version,
                    negotiated.peer.software_version,
                    started.elapsed().as_millis()
                ));
                return Ok(negotiated.peer);
            }
        }
    }

    /// Send one raw signed envelope on the envelope stream.
    pub fn send_envelope(&mut self, envelope: &[u8]) -> Result<(), String> {
        self.send_frame(ENVELOPE_STREAM_ID, FRAME_TYPE_DATA, envelope)
    }

    /// Request and assemble a RoomHistory page for `room_id`.
    pub fn room_history(
        &mut self,
        room_id: &[u8; 32],
        limit: u16,
    ) -> Result<Vec<RoomHistoryEnvelope>, String> {
        self.room_history_before(room_id, limit, None)
    }

    /// Request a RoomHistory page at or before `before_timestamp_ms` (inclusive).
    pub fn room_history_before(
        &mut self,
        room_id: &[u8; 32],
        limit: u16,
        before_timestamp_ms: Option<u64>,
    ) -> Result<Vec<RoomHistoryEnvelope>, String> {
        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1).max(1);
        let started = Instant::now();
        let stream_hex = crate::api::encode_hex(room_id);
        node_log(format!(
            "[{}] RoomHistory request id={} stream={} limit={} before={:?}",
            self.transport.label(),
            request_id,
            stream_hex,
            limit,
            before_timestamp_ms
        ));
        self.send_api(&ApiMessage::RoomHistoryRequest {
            request: RoomHistoryRequest {
                request_id,
                room_or_tag: *room_id,
                before_timestamp_ms,
                limit,
            },
        })?;
        let mut chunks = 0usize;
        struct Assembly {
            timestamp_ms: u64,
            total_size: u32,
            chunks: BTreeMap<u32, Vec<u8>>,
        }
        let mut assemblies: BTreeMap<[u8; 32], Assembly> = BTreeMap::new();
        loop {
            let (header, payload) = self.recv_frame()?;
            if header.stream_id != API_STREAM_ID {
                continue;
            }
            let message = decode_message(&payload).map_err(|error| error.to_string())?;
            match message {
                ApiMessage::RoomHistoryRecord { record } if record.request_id == request_id => {
                    chunks = chunks.saturating_add(1);
                    let chunk = decode_hex(&record.data, "room_history.data")
                        .map_err(|error| error.to_string())?;
                    let entry = assemblies.entry(record.eid).or_insert_with(|| Assembly {
                        timestamp_ms: record.timestamp_ms,
                        total_size: record.total_size,
                        chunks: BTreeMap::new(),
                    });
                    entry.timestamp_ms = record.timestamp_ms;
                    entry.total_size = record.total_size;
                    entry.chunks.insert(record.offset, chunk);
                }
                ApiMessage::RoomHistoryStatus {
                    status:
                        RoomHistoryStatus {
                            request_id: status_id,
                            returned,
                            has_more,
                            ..
                        },
                } if status_id == request_id => {
                    node_log(format!(
                        "[{}] RoomHistory response id={} stream={} records={} chunks={} more={} ({} ms)",
                        self.transport.label(),
                        request_id,
                        stream_hex,
                        returned,
                        chunks,
                        has_more,
                        started.elapsed().as_millis()
                    ));
                    break;
                }
                _ => {}
            }
        }

        let mut out = Vec::with_capacity(assemblies.len());
        for (eid, assembly) in assemblies {
            let mut bytes = Vec::with_capacity(assembly.total_size as usize);
            for chunk in assembly.chunks.values() {
                bytes.extend_from_slice(chunk);
            }
            if bytes.len() != assembly.total_size as usize {
                return Err(format!(
                    "room history chunk assembly mismatch for eid {}: got {} expected {}",
                    crate::api::encode_hex(&eid),
                    bytes.len(),
                    assembly.total_size
                ));
            }
            out.push(RoomHistoryEnvelope {
                eid,
                timestamp_ms: assembly.timestamp_ms,
                bytes,
            });
        }
        out.sort_by_key(|record| (record.timestamp_ms, record.eid));
        Ok(out)
    }

    /// Request only EIDs and timestamps for a RoomHistory page. The response
    /// is intentionally tiny (hex IDs, no envelope data) so identity
    /// verification and steady-state probes survive severely degraded links.
    pub fn room_history_ids_before(
        &mut self,
        room_id: &[u8; 32],
        limit: u16,
        before_timestamp_ms: Option<u64>,
    ) -> Result<(Vec<RoomHistoryIdEntry>, bool), String> {
        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1).max(1);
        let started = Instant::now();
        let stream_hex = encode_hex(room_id);
        node_log(format!(
            "[{}] RoomHistoryIds request id={} stream={} limit={} before={:?}",
            self.transport.label(),
            request_id,
            stream_hex,
            limit,
            before_timestamp_ms
        ));
        self.send_api(&ApiMessage::RoomHistoryIdsRequest {
            request: RoomHistoryIdsRequest {
                request_id,
                room_or_tag: stream_hex.clone(),
                before_timestamp_ms,
                limit,
            },
        })?;
        loop {
            let (header, payload) = self.recv_frame()?;
            if header.stream_id != API_STREAM_ID {
                continue;
            }
            let message = decode_message(&payload).map_err(|error| error.to_string())?;
            if let ApiMessage::RoomHistoryIdsStatus { status } = message
                && status.request_id == request_id
            {
                if status.eids.len() != status.timestamps_ms.len() {
                    return Err("room history ids/timestamps length mismatch".to_owned());
                }
                let mut entries = Vec::with_capacity(status.eids.len());
                for (eid_hex, timestamp_ms) in status.eids.iter().zip(status.timestamps_ms.iter()) {
                    let eid = decode_hash32(eid_hex, "eid").map_err(|error| error.to_string())?;
                    entries.push(RoomHistoryIdEntry {
                        eid,
                        timestamp_ms: *timestamp_ms,
                    });
                }
                entries.sort_by_key(|entry| (entry.timestamp_ms, entry.eid));
                node_log(format!(
                    "[{}] RoomHistoryIds response id={} stream={} records={} more={} ({} ms)",
                    self.transport.label(),
                    request_id,
                    stream_hex,
                    entries.len(),
                    status.has_more,
                    started.elapsed().as_millis()
                ));
                return Ok((entries, status.has_more));
            }
        }
    }

    /// Fetch one bounded byte range of a known RoomHistory envelope. Small
    /// adaptive chunks keep every response inside a single tiny WS message.
    pub fn room_history_chunk(
        &mut self,
        room_id: &[u8; 32],
        timestamp_ms: u64,
        eid: &[u8; 32],
        offset: u32,
        max_bytes: u16,
    ) -> Result<RoomHistoryChunkData, String> {
        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1).max(1);
        let started = Instant::now();
        let stream_hex = encode_hex(room_id);
        let eid_hex = encode_hex(eid);
        node_log(format!(
            "[{}] RoomHistoryChunk request id={} stream={} eid={} offset={} max={}",
            self.transport.label(),
            request_id,
            stream_hex,
            &eid_hex[..12],
            offset,
            max_bytes
        ));
        self.send_api(&ApiMessage::RoomHistoryChunkRequest {
            request: RoomHistoryChunkRequest {
                request_id,
                room_or_tag: stream_hex.clone(),
                timestamp_ms,
                eid: eid_hex,
                offset,
                max_bytes,
            },
        })?;
        loop {
            let (header, payload) = self.recv_frame()?;
            if header.stream_id != API_STREAM_ID {
                continue;
            }
            let message = decode_message(&payload).map_err(|error| error.to_string())?;
            if let ApiMessage::RoomHistoryChunk { chunk } = message
                && chunk.request_id == request_id
            {
                let bytes = decode_hex(&chunk.data, "room_history_chunk.data")
                    .map_err(|error| error.to_string())?;
                node_log(format!(
                    "[{}] RoomHistoryChunk response id={} total={} offset={} bytes={} last={} ({} ms)",
                    self.transport.label(),
                    request_id,
                    chunk.total_size,
                    chunk.offset,
                    bytes.len(),
                    chunk.last,
                    started.elapsed().as_millis()
                ));
                return Ok(RoomHistoryChunkData {
                    total_size: chunk.total_size,
                    offset: chunk.offset,
                    bytes,
                    last: chunk.last,
                });
            }
        }
    }

    fn send_api(&mut self, message: &ApiMessage) -> Result<(), String> {
        let payload = encode_message(message).map_err(|error| error.to_string())?;
        self.send_frame(API_STREAM_ID, FRAME_TYPE_DATA, &payload)
    }

    fn send_frame(&mut self, stream_id: u16, frame_type: u8, payload: &[u8]) -> Result<(), String> {
        if payload.len() > u16::MAX as usize {
            return Err("transport frame payload exceeds u16 length".to_owned());
        }
        let header = FrameHeader {
            frame_type,
            stream_id,
            payload_len: payload.len() as u16,
            flags: 0,
            reserved: 0,
        };
        let label = self.transport.label();
        let io_timeout = self.io_timeout;
        let result = match &mut self.transport {
            NodeTransport::Native {
                stream,
                transport,
                stealth,
                cipher,
                tcp_mask,
                buffer,
            } => {
                let mut local_buffer = std::mem::take(buffer);
                let result = match write_data_packet_buffered_with_cipher(
                    stealth,
                    *cipher,
                    transport,
                    &header,
                    payload,
                    &mut local_buffer,
                ) {
                    Ok(packet) => write_tcp_packet(stream, packet, *tcp_mask).map_err(|error| {
                        format!("frame write: {}", io_message(&error, io_timeout))
                    }),
                    Err(error) => Err(format!("frame seal: {error}")),
                };
                *buffer = local_buffer;
                result
            }
            NodeTransport::WebSocket { ws, session } => {
                let encrypted = session
                    .seal_frame(frame_type, stream_id, payload)
                    .map_err(|error| format!("ws frame seal: {error}"))?;
                node_log(format!(
                    "[{label}] send ws binary message={} bytes (stream={} type={} payload={})",
                    encrypted.len(),
                    stream_id,
                    frame_type,
                    payload.len()
                ));
                ws.send_binary(&encrypted)
                    .map_err(|error| format!("ws frame write: {}", io_message(&error, io_timeout)))
            }
            NodeTransport::SshMimic {
                stream,
                transport,
                cipher,
            } => {
                let encrypted =
                    write_ws_data_frame_with_cipher(*cipher, transport, &header, payload)
                        .map_err(|error| format!("ssh frame seal: {error}"))?;
                node_log(format!(
                    "[{label}] send ssh packet bytes={} (stream={} type={} payload={})",
                    encrypted.len() + 5,
                    stream_id,
                    frame_type,
                    payload.len()
                ));
                ssh_mimic::write_packet(stream, &encrypted)
                    .map_err(|error| format!("ssh frame write: {error}"))
            }
        };
        if result.is_ok() {
            node_log(format!(
                "[{label}] sent frame stream={} type={} payload={}",
                stream_id,
                frame_type,
                payload.len()
            ));
        }
        result
    }

    fn recv_frame(&mut self) -> Result<(FrameHeader, Vec<u8>), String> {
        if let Some(frame) = self.pending_frames.pop_front() {
            return Ok(frame);
        }
        let mut queued = Vec::new();
        let io_timeout = self.io_timeout;
        let result = match &mut self.transport {
            NodeTransport::Native {
                stream,
                transport,
                stealth,
                cipher,
                tcp_mask,
                ..
            } => loop {
                let packet = read_tcp_packet(stream, *tcp_mask)
                    .map_err(|error| format!("frame read: {}", io_message(&error, io_timeout)))?
                    .ok_or_else(|| "relay closed connection".to_owned())?;
                let packet_len = packet.len();
                let (header, payload) =
                    read_data_packet_with_cipher(stealth, *cipher, transport, &packet)
                        .map_err(|error| format!("frame open: {error}"))?;
                if header.frame_type == FRAME_TYPE_DATA {
                    node_log(format!(
                        "[native-tcp] recv frame stream={} type={} payload={} wire={}",
                        header.stream_id,
                        header.frame_type,
                        payload.len(),
                        packet_len
                    ));
                    break Ok((header, payload));
                }
            },
            NodeTransport::WebSocket { ws, session } => loop {
                let message = ws
                    .recv_binary()
                    .map_err(|error| format!("ws frame read: {}", io_message(&error, io_timeout)))?
                    .ok_or_else(|| "relay closed connection".to_owned())?;
                let message_len = message.len();
                let frames = session
                    .open_message(&message)
                    .map_err(|error| format!("ws frame open: {error}"))?;
                node_log(format!(
                    "[websocket] recv ws binary message={} bytes frames={}",
                    message_len,
                    frames.len()
                ));
                let mut data_frames = frames
                    .into_iter()
                    .filter(|(header, _)| header.frame_type == FRAME_TYPE_DATA);
                if let Some(first) = data_frames.next() {
                    let rest: Vec<_> = data_frames.collect();
                    node_log(format!(
                        "[websocket] recv frame stream={} type={} payload={} queued={}",
                        first.0.stream_id,
                        first.0.frame_type,
                        first.1.len(),
                        rest.len()
                    ));
                    queued.extend(rest);
                    break Ok(first);
                }
            },
            NodeTransport::SshMimic {
                stream,
                transport,
                cipher,
            } => loop {
                let packet = ssh_mimic::read_packet(stream)
                    .map_err(|error| format!("ssh frame read: {error}"))?;
                let packet_len = packet.len();
                let (header, payload) = read_ws_data_frame_with_cipher(*cipher, transport, &packet)
                    .map_err(|error| format!("ssh frame open: {error}"))?;
                if header.frame_type == FRAME_TYPE_DATA {
                    node_log(format!(
                        "[ssh-mimic] recv frame stream={} type={} payload={} wire={}",
                        header.stream_id,
                        header.frame_type,
                        payload.len(),
                        packet_len + 5
                    ));
                    break Ok((header, payload));
                }
            },
        };
        for frame in queued {
            self.pending_frames.push_back(frame);
        }
        result
    }
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| "unclosed IPv6 WebSocket host".to_owned())?;
        let host = rest[..end].to_owned();
        let port = rest[end + 1..]
            .strip_prefix(':')
            .and_then(|port| port.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Ok((host, port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Ok((
            host.to_owned(),
            port.parse::<u16>()
                .map_err(|_| format!("invalid WebSocket port `{port}`"))?,
        )),
        _ => Ok((authority.to_owned(), default_port)),
    }
}

fn io_message(error: &io::Error, timeout: Duration) -> String {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            format!("timed out after {}s ({error})", timeout.as_secs())
        }
        _ => error.to_string(),
    }
}

#[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
fn configured_tcp_mss() -> Option<u16> {
    let mss = std::env::var("TOLOO_TCP_MSS")
        .ok()?
        .trim()
        .parse::<u16>()
        .ok()?;
    if mss == 0 { None } else { Some(mss.max(536)) }
}

#[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
fn connect_addr(addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    apply_tcp_maxseg(&socket);
    socket.connect_timeout(&addr.into(), timeout)?;
    Ok(socket.into())
}

#[cfg(all(
    unix,
    not(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))
))]
fn apply_tcp_maxseg(socket: &Socket) {
    use std::os::unix::io::AsRawFd;
    let Some(mss) = configured_tcp_mss() else {
        return;
    };
    let value = libc::c_int::from(mss);
    let _ = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_MAXSEG,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
}

#[cfg(all(
    not(unix),
    not(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))
))]
fn apply_tcp_maxseg(_socket: &Socket) {}

#[cfg(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))]
fn connect_addr(addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    TcpStream::connect_timeout(&addr, timeout)
}

fn connect_tcp(host: &str, port: u16) -> Result<TcpStream, String> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|error| format!("cannot resolve relay {host}:{port}: {error}"))?;
    let mut last_error = None;
    for addr in addrs {
        match connect_addr(addr, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                last_error = Some(format!(
                    "connect to {addr} timed out after {}s",
                    CONNECT_TIMEOUT.as_secs()
                ));
            }
            Err(error) => {
                last_error = Some(format!("connect to {addr} failed: {error}"));
            }
        }
    }
    Err(last_error.unwrap_or_else(|| format!("no address found for {host}:{port}")))
}

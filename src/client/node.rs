//! Native Stealth TCP client session for a Toloo relay node.
//!
//! The session performs the Noise_IKpsk2 handshake directly (no proxy tunnel
//! mode byte), exchanges canonical API messages on stream 0, and submits raw
//! signed envelopes on envelope stream 1.

use std::collections::BTreeMap;
use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use snow::TransportState;

use crate::api::hello::{Hello, local_hello, negotiate};
use crate::api::message::{ApiMessage, decode_message, encode_message};
use crate::api::sync::{RoomHistoryRequest, RoomHistoryStatus};
use crate::api::{API_STREAM_ID, decode_hex};
use crate::config::RELEASE_PUBLISHER;
use crate::protocol::registry::verify_baseline_registry;
use crate::transport::noise::{
    DataPacketBuffer, build_initiator_with_cipher, read_data_packet_with_cipher,
    read_response_packet, write_data_packet_buffered_with_cipher, write_init_packet_with_payload,
};
use crate::transport::stealth::{
    CipherMode, FRAME_TYPE_DATA, FrameHeader, RelayUri, StealthConfig,
};
use crate::transport::tcp::{read_tcp_packet, tcp_length_mask, write_tcp_packet};

/// Transport stream ID used for raw envelope submission (not API stream 0).
pub const ENVELOPE_STREAM_ID: u16 = 1;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

/// One assembled envelope returned by a RoomHistory request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomHistoryEnvelope {
    pub eid: [u8; 32],
    pub timestamp_ms: u64,
    pub bytes: Vec<u8>,
}

/// Synchronous Noise_IKpsk2 native TCP node session.
pub struct NodeClient {
    stream: TcpStream,
    transport: TransportState,
    stealth: StealthConfig,
    cipher: CipherMode,
    tcp_mask: u16,
    buffer: DataPacketBuffer,
    next_request_id: u32,
}

impl NodeClient {
    /// Connect and complete both Noise_IKpsk2 handshake flights.
    pub fn connect(
        relay_uri: &str,
        local_private_key: &[u8; 32],
        device_id: u64,
    ) -> Result<Self, String> {
        let relay = RelayUri::parse(relay_uri).map_err(|error| error.to_string())?;
        let stream = connect_tcp(&relay.host, relay.port)?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

        let mut handshake = build_initiator_with_cipher(
            local_private_key,
            &relay.public_key,
            &relay.psk,
            relay.cipher,
        )
        .map_err(|error| error.to_string())?;
        let init = write_init_packet_with_payload(&relay.stealth, &mut handshake, device_id, &[])
            .map_err(|error| error.to_string())?;
        let mask = tcp_length_mask(&relay.stealth);
        let mut stream = stream;
        write_tcp_packet(&mut stream, &init, mask).map_err(|error| error.to_string())?;
        let response = read_tcp_packet(&mut stream, mask)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "relay closed connection during handshake".to_owned())?;
        read_response_packet(&relay.stealth, &mut handshake, &response)
            .map_err(|error| error.to_string())?;
        let transport = handshake
            .into_transport_mode()
            .map_err(|error| error.to_string())?;

        Ok(Self {
            stream,
            transport,
            stealth: relay.stealth,
            cipher: relay.cipher,
            tcp_mask: mask,
            buffer: DataPacketBuffer::default(),
            next_request_id: 1,
        })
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
        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1).max(1);
        self.send_api(&ApiMessage::RoomHistoryRequest {
            request: RoomHistoryRequest {
                request_id,
                room_or_tag: *room_id,
                before_timestamp_ms: None,
                limit,
            },
        })?;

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
                            ..
                        },
                } if status_id == request_id => break,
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
        let mut buffer = std::mem::take(&mut self.buffer);
        let packet = write_data_packet_buffered_with_cipher(
            &self.stealth,
            self.cipher,
            &mut self.transport,
            &header,
            payload,
            &mut buffer,
        )
        .map_err(|error| error.to_string())?;
        let result = write_tcp_packet(&mut self.stream, packet, self.tcp_mask)
            .map_err(|error| error.to_string());
        self.buffer = buffer;
        result
    }

    fn recv_frame(&mut self) -> Result<(FrameHeader, Vec<u8>), String> {
        loop {
            let packet = read_tcp_packet(&mut self.stream, self.tcp_mask)
                .map_err(|error| error.to_string())?
                .ok_or_else(|| "relay closed connection".to_owned())?;
            let (header, payload) = read_data_packet_with_cipher(
                &self.stealth,
                self.cipher,
                &mut self.transport,
                &packet,
            )
            .map_err(|error| error.to_string())?;
            if header.frame_type == FRAME_TYPE_DATA {
                return Ok((header, payload));
            }
        }
    }
}

fn connect_tcp(host: &str, port: u16) -> Result<TcpStream, String> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|error| format!("cannot resolve relay {host}:{port}: {error}"))?;
    let mut last_error = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                last_error = Some(format!("connect to {addr} timed out"));
            }
            Err(error) => {
                last_error = Some(format!("connect to {addr} failed: {error}"));
            }
        }
    }
    Err(last_error.unwrap_or_else(|| format!("no address found for {host}:{port}")))
}

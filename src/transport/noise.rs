//! Noise_IKpsk2 handshake and multiplexed frame helpers.

use core::fmt;

use snow::{HandshakeState, TransportState};

use crate::transport::stealth::{
    CipherMode, FRAME_HEADER_LEN, FrameHeader, MAGIC_DATA, MAGIC_HANDSHAKE_INIT,
    MAGIC_HANDSHAKE_RESPONSE, StealthConfig,
};

/// Noise cipher suite used by Toloo Stealth Transport.
pub const NOISE_PATTERN: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
/// Maximum Noise transport overhead for ChaChaPoly/BLAKE2s IK (16-byte tag).
pub const NOISE_TAG_LEN: usize = 16;
/// Maximum handshake message payload buffer.
const HANDSHAKE_BUF_LEN: usize = 8192;
/// Maximum 0-RTT request bytes packed into Noise_IKpsk2 Flight 1.
pub const MAX_FLIGHT1_PAYLOAD_BYTES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    Noise(String),
    Io(String),
    InvalidMagic,
    Truncated,
    InvalidHandshake(&'static str),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Noise(message) => write!(f, "Noise protocol error: {message}"),
            Self::Io(message) => write!(f, "transport I/O error: {message}"),
            Self::InvalidMagic => f.write_str("packet magic header did not match relay config"),
            Self::Truncated => f.write_str("packet is shorter than its framed body"),
            Self::InvalidHandshake(message) => write!(f, "invalid handshake packet: {message}"),
        }
    }
}

impl std::error::Error for TransportError {}

impl From<std::io::Error> for TransportError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<snow::Error> for TransportError {
    fn from(error: snow::Error) -> Self {
        Self::Noise(error.to_string())
    }
}

/// Build a Noise_IKpsk2 initiator handshake (client side) with the default
/// ChaChaPoly prologue binding.
pub fn build_initiator(
    local_private_key: &[u8; 32],
    remote_public_key: &[u8; 32],
    psk: &[u8; 32],
) -> Result<HandshakeState, TransportError> {
    build_initiator_with_cipher(
        local_private_key,
        remote_public_key,
        psk,
        CipherMode::ChaChaPoly,
    )
}

/// Build a Noise_IKpsk2 initiator with the 1-byte cipher mode bound into the
/// Noise prologue.
pub fn build_initiator_with_cipher(
    local_private_key: &[u8; 32],
    remote_public_key: &[u8; 32],
    psk: &[u8; 32],
    cipher: CipherMode,
) -> Result<HandshakeState, TransportError> {
    Ok(snow::Builder::new(
        NOISE_PATTERN
            .parse()
            .map_err(|error| TransportError::Noise(format!("{error:?}")))?,
    )
    .prologue(&[cipher.as_u8()])
    .local_private_key(local_private_key)
    .remote_public_key(remote_public_key)
    .psk(2, psk)
    .build_initiator()?)
}

/// Build a Noise_IKpsk2 responder handshake (relay side) with the default
/// ChaChaPoly prologue binding.
pub fn build_responder(
    local_private_key: &[u8; 32],
    psk: &[u8; 32],
) -> Result<HandshakeState, TransportError> {
    build_responder_with_cipher(local_private_key, psk, CipherMode::ChaChaPoly)
}

/// Build a Noise_IKpsk2 responder with the 1-byte cipher mode bound into the
/// Noise prologue.
pub fn build_responder_with_cipher(
    local_private_key: &[u8; 32],
    psk: &[u8; 32],
    cipher: CipherMode,
) -> Result<HandshakeState, TransportError> {
    Ok(snow::Builder::new(
        NOISE_PATTERN
            .parse()
            .map_err(|error| TransportError::Noise(format!("{error:?}")))?,
    )
    .prologue(&[cipher.as_u8()])
    .local_private_key(local_private_key)
    .psk(2, psk)
    .build_responder()?)
}

fn encode_flight1_payload(
    device_id: u64,
    initial_payload: &[u8],
) -> Result<Vec<u8>, TransportError> {
    if initial_payload.len() > MAX_FLIGHT1_PAYLOAD_BYTES {
        return Err(TransportError::InvalidHandshake(
            "flight1 payload too large",
        ));
    }
    let mut payload = Vec::with_capacity(10 + initial_payload.len());
    payload.extend_from_slice(&device_id.to_le_bytes());
    if !initial_payload.is_empty() {
        payload.extend_from_slice(&(initial_payload.len() as u16).to_le_bytes());
        payload.extend_from_slice(initial_payload);
    }
    Ok(payload)
}

fn decode_flight1_payload(payload: &[u8]) -> Result<(u64, &[u8]), TransportError> {
    if payload.len() < 8 {
        return Err(TransportError::InvalidHandshake("missing device_id"));
    }
    let device_id = u64::from_le_bytes(payload[..8].try_into().unwrap());
    if payload.len() == 8 {
        return Ok((device_id, &[]));
    }
    if payload.len() < 10 {
        return Err(TransportError::InvalidHandshake("short flight1 payload"));
    }
    let len = u16::from_le_bytes(payload[8..10].try_into().unwrap()) as usize;
    if len == 0 || len > MAX_FLIGHT1_PAYLOAD_BYTES || payload.len() != 10 + len {
        return Err(TransportError::InvalidHandshake(
            "invalid flight1 payload length",
        ));
    }
    Ok((device_id, &payload[10..]))
}

/// Wrap Noise handshake message 1 with H1 magic and S1 junk padding.
pub fn write_init_packet(
    config: &StealthConfig,
    handshake: &mut HandshakeState,
    device_id: u64,
) -> Result<Vec<u8>, TransportError> {
    write_init_packet_with_payload(config, handshake, device_id, &[])
}

/// Wrap Noise handshake message 1 with an encrypted 0-RTT initial payload.
pub fn write_init_packet_with_payload(
    config: &StealthConfig,
    handshake: &mut HandshakeState,
    device_id: u64,
    initial_payload: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let payload = encode_flight1_payload(device_id, initial_payload)?;
    let mut noise = [0u8; HANDSHAKE_BUF_LEN + MAX_FLIGHT1_PAYLOAD_BYTES];
    let len = handshake.write_message(&payload, &mut noise)?;
    let junk = config
        .random_junk(config.s1 as usize)
        .map_err(|error| TransportError::Noise(error.to_string()))?;
    let mut packet = Vec::with_capacity(4 + junk.len() + len);
    packet.extend_from_slice(&config.magic[MAGIC_HANDSHAKE_INIT].to_le_bytes());
    packet.extend_from_slice(&junk);
    packet.extend_from_slice(&noise[..len]);
    Ok(packet)
}

/// Strip H1/S1 and read a Noise handshake Init, returning its device_id.
pub fn read_init_packet(
    config: &StealthConfig,
    handshake: &mut HandshakeState,
    packet: &[u8],
) -> Result<u64, TransportError> {
    Ok(read_init_packet_with_payload(config, handshake, packet)?.0)
}

/// Strip H1/S1 and read a Noise handshake Init plus optional 0-RTT payload.
pub fn read_init_packet_with_payload(
    config: &StealthConfig,
    handshake: &mut HandshakeState,
    packet: &[u8],
) -> Result<(u64, Vec<u8>), TransportError> {
    let body = strip_packet(
        packet,
        config.magic[MAGIC_HANDSHAKE_INIT],
        config.s1 as usize,
    )?;
    let mut payload = [0u8; HANDSHAKE_BUF_LEN + MAX_FLIGHT1_PAYLOAD_BYTES];
    let len = handshake.read_message(body, &mut payload)?;
    let (device_id, initial) = decode_flight1_payload(&payload[..len])?;
    Ok((device_id, initial.to_vec()))
}

/// Write Noise handshake response with H2 magic, S2 padding, and relay time.
pub fn write_response_packet(
    config: &StealthConfig,
    handshake: &mut HandshakeState,
    relay_timestamp: u64,
) -> Result<Vec<u8>, TransportError> {
    let mut noise = [0u8; HANDSHAKE_BUF_LEN];
    let len = handshake.write_message(&relay_timestamp.to_le_bytes(), &mut noise)?;
    let junk = config
        .random_junk(config.s2 as usize)
        .map_err(|error| TransportError::Noise(error.to_string()))?;
    let mut packet = Vec::with_capacity(4 + junk.len() + len);
    packet.extend_from_slice(&config.magic[MAGIC_HANDSHAKE_RESPONSE].to_le_bytes());
    packet.extend_from_slice(&junk);
    packet.extend_from_slice(&noise[..len]);
    Ok(packet)
}

/// Read a Noise handshake response and return the relay Unix timestamp.
pub fn read_response_packet(
    config: &StealthConfig,
    handshake: &mut HandshakeState,
    packet: &[u8],
) -> Result<u64, TransportError> {
    let body = strip_packet(
        packet,
        config.magic[MAGIC_HANDSHAKE_RESPONSE],
        config.s2 as usize,
    )?;
    let mut payload = [0u8; HANDSHAKE_BUF_LEN];
    let len = handshake.read_message(body, &mut payload)?;
    if len < 8 {
        return Err(TransportError::InvalidHandshake("missing relay timestamp"));
    }
    Ok(u64::from_le_bytes(payload[..8].try_into().unwrap()))
}

/// Reusable packet buffers for the streaming data path (no per-frame alloc).
#[derive(Clone, Debug, Default)]
pub struct DataPacketBuffer {
    plain: Vec<u8>,
    packet: Vec<u8>,
}

impl DataPacketBuffer {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            plain: Vec::with_capacity(capacity + FRAME_HEADER_LEN),
            packet: Vec::with_capacity(capacity + FRAME_HEADER_LEN + NOISE_TAG_LEN + 4),
        }
    }
}

/// Encrypt one multiplexed frame into caller-owned reusable buffers.
pub fn write_data_packet_buffered<'a>(
    config: &StealthConfig,
    transport: &mut TransportState,
    header: &FrameHeader,
    payload: &[u8],
    buffer: &'a mut DataPacketBuffer,
) -> Result<&'a [u8], TransportError> {
    write_data_packet_buffered_with_cipher(
        config,
        CipherMode::ChaChaPoly,
        transport,
        header,
        payload,
        buffer,
    )
}

/// Encrypt one multiplexed frame using the listener cipher mode. `None` emits
/// authenticated raw binary frames (`H4 magic + FrameHeader + payload`).
pub fn write_data_packet_buffered_with_cipher<'a>(
    config: &StealthConfig,
    cipher: CipherMode,
    transport: &mut TransportState,
    header: &FrameHeader,
    payload: &[u8],
    buffer: &'a mut DataPacketBuffer,
) -> Result<&'a [u8], TransportError> {
    let DataPacketBuffer { plain, packet } = buffer;
    plain.clear();
    plain.reserve(FRAME_HEADER_LEN + payload.len());
    plain.extend_from_slice(&header.encode_tcp_masked());
    plain.extend_from_slice(payload);
    packet.clear();
    match cipher {
        CipherMode::ChaChaPoly => {
            packet.resize(4 + plain.len() + NOISE_TAG_LEN, 0);
            packet[..4].copy_from_slice(&config.magic[MAGIC_DATA].to_le_bytes());
            let len = transport.write_message(plain, &mut packet[4..])?;
            packet.truncate(4 + len);
        }
        CipherMode::None => {
            packet.reserve(4 + plain.len());
            packet.extend_from_slice(&config.magic[MAGIC_DATA].to_le_bytes());
            packet.extend_from_slice(plain);
        }
    }
    Ok(packet)
}

/// Encrypt one multiplexed frame into an H4 packet (allocating wrapper).
pub fn write_data_packet(
    config: &StealthConfig,
    transport: &mut TransportState,
    header: &FrameHeader,
    payload: &[u8],
) -> Result<Vec<u8>, TransportError> {
    write_data_packet_with_cipher(config, CipherMode::ChaChaPoly, transport, header, payload)
}

pub fn write_data_packet_with_cipher(
    config: &StealthConfig,
    cipher: CipherMode,
    transport: &mut TransportState,
    header: &FrameHeader,
    payload: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let mut buffer = DataPacketBuffer::default();
    write_data_packet_buffered_with_cipher(config, cipher, transport, header, payload, &mut buffer)
        .map(|bytes| bytes.to_vec())
}

/// Decrypt an H4 packet into its frame header and payload.
pub fn read_data_packet(
    config: &StealthConfig,
    transport: &mut TransportState,
    packet: &[u8],
) -> Result<(FrameHeader, Vec<u8>), TransportError> {
    read_data_packet_with_cipher(config, CipherMode::ChaChaPoly, transport, packet)
}

pub fn read_data_packet_with_cipher(
    config: &StealthConfig,
    cipher: CipherMode,
    transport: &mut TransportState,
    packet: &[u8],
) -> Result<(FrameHeader, Vec<u8>), TransportError> {
    if packet.len() < 4
        || u32::from_le_bytes(packet[..4].try_into().unwrap()) != config.magic[MAGIC_DATA]
    {
        return Err(TransportError::InvalidMagic);
    }
    let body = &packet[4..];
    let plain = match cipher {
        CipherMode::ChaChaPoly => {
            let mut plain = vec![0u8; body.len()];
            let len = transport.read_message(body, &mut plain)?;
            plain.truncate(len);
            plain
        }
        CipherMode::None => body.to_vec(),
    };
    if plain.len() < FRAME_HEADER_LEN {
        return Err(TransportError::Truncated);
    }
    let header = FrameHeader::decode_tcp_masked(&plain[..FRAME_HEADER_LEN])
        .map_err(|_| TransportError::Truncated)?;
    let payload = plain[FRAME_HEADER_LEN..].to_vec();
    if payload.len() != header.payload_len as usize {
        return Err(TransportError::Truncated);
    }
    Ok((header, payload))
}

/// Write a Noise_IKpsk2 handshake Init message for WebSocket framing.
///
/// WebSocket transports ignore the native stealth H1/S1/H2/S2 magic and junk
/// flags; both sides share the same sans-IO Noise core.
pub fn write_ws_handshake_init(
    handshake: &mut HandshakeState,
    device_id: u64,
) -> Result<Vec<u8>, TransportError> {
    write_ws_handshake_init_with_payload(handshake, device_id, &[])
}

pub fn write_ws_handshake_init_with_payload(
    handshake: &mut HandshakeState,
    device_id: u64,
    initial_payload: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let payload = encode_flight1_payload(device_id, initial_payload)?;
    let mut noise = [0u8; HANDSHAKE_BUF_LEN + MAX_FLIGHT1_PAYLOAD_BYTES];
    let len = handshake.write_message(&payload, &mut noise)?;
    Ok(noise[..len].to_vec())
}

/// Read a Noise_IKpsk2 handshake Init message carried in a WebSocket frame.
pub fn read_ws_handshake_init(
    handshake: &mut HandshakeState,
    message: &[u8],
) -> Result<u64, TransportError> {
    Ok(read_ws_handshake_init_with_payload(handshake, message)?.0)
}

pub fn read_ws_handshake_init_with_payload(
    handshake: &mut HandshakeState,
    message: &[u8],
) -> Result<(u64, Vec<u8>), TransportError> {
    let mut payload = [0u8; HANDSHAKE_BUF_LEN + MAX_FLIGHT1_PAYLOAD_BYTES];
    let len = handshake.read_message(message, &mut payload)?;
    let (device_id, initial) = decode_flight1_payload(&payload[..len])?;
    Ok((device_id, initial.to_vec()))
}

/// Write a Noise_IKpsk2 handshake Response message for WebSocket framing.
pub fn write_ws_handshake_response(
    handshake: &mut HandshakeState,
    relay_timestamp: u64,
) -> Result<Vec<u8>, TransportError> {
    let mut noise = [0u8; HANDSHAKE_BUF_LEN];
    let len = handshake.write_message(&relay_timestamp.to_le_bytes(), &mut noise)?;
    Ok(noise[..len].to_vec())
}

/// Read a Noise_IKpsk2 handshake Response message from a WebSocket frame.
pub fn read_ws_handshake_response(
    handshake: &mut HandshakeState,
    message: &[u8],
) -> Result<u64, TransportError> {
    let mut payload = [0u8; HANDSHAKE_BUF_LEN];
    let len = handshake.read_message(message, &mut payload)?;
    if len < 8 {
        return Err(TransportError::InvalidHandshake("missing relay timestamp"));
    }
    Ok(u64::from_le_bytes(payload[..8].try_into().unwrap()))
}

/// Encrypt one multiplexed frame for a Noise_IKpsk2-over-WebSocket binary
/// message (no H4 magic prefix; the WebSocket frame is the outer envelope).
pub fn write_ws_data_frame(
    transport: &mut TransportState,
    header: &FrameHeader,
    payload: &[u8],
) -> Result<Vec<u8>, TransportError> {
    write_ws_data_frame_with_cipher(CipherMode::ChaChaPoly, transport, header, payload)
}

/// Encrypt/encode one WS transport frame using the listener cipher mode.
pub fn write_ws_data_frame_with_cipher(
    cipher: CipherMode,
    transport: &mut TransportState,
    header: &FrameHeader,
    payload: &[u8],
) -> Result<Vec<u8>, TransportError> {
    if payload.len() > u16::MAX as usize {
        return Err(TransportError::InvalidHandshake("frame payload too large"));
    }
    let mut plain = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    plain.extend_from_slice(&header.encode());
    plain.extend_from_slice(payload);
    match cipher {
        CipherMode::ChaChaPoly => {
            let mut ciphertext = vec![0u8; plain.len() + NOISE_TAG_LEN];
            let len = transport.write_message(&plain, &mut ciphertext)?;
            ciphertext.truncate(len);
            Ok(ciphertext)
        }
        CipherMode::None => Ok(plain),
    }
}

/// Decrypt one multiplexed frame from a Noise_IKpsk2-over-WebSocket message.
pub fn read_ws_data_frame(
    transport: &mut TransportState,
    message: &[u8],
) -> Result<(FrameHeader, Vec<u8>), TransportError> {
    read_ws_data_frame_with_cipher(CipherMode::ChaChaPoly, transport, message)
}

pub fn read_ws_data_frame_with_cipher(
    cipher: CipherMode,
    transport: &mut TransportState,
    message: &[u8],
) -> Result<(FrameHeader, Vec<u8>), TransportError> {
    let plain = match cipher {
        CipherMode::ChaChaPoly => {
            if message.len() < NOISE_TAG_LEN + FRAME_HEADER_LEN {
                return Err(TransportError::Truncated);
            }
            let mut plain = vec![0u8; message.len()];
            let len = transport.read_message(message, &mut plain)?;
            plain.truncate(len);
            plain
        }
        CipherMode::None => message.to_vec(),
    };
    if plain.len() < FRAME_HEADER_LEN {
        return Err(TransportError::Truncated);
    }
    let header =
        FrameHeader::decode(&plain[..FRAME_HEADER_LEN]).map_err(|_| TransportError::Truncated)?;
    let payload = plain[FRAME_HEADER_LEN..].to_vec();
    if payload.len() != header.payload_len as usize {
        return Err(TransportError::Truncated);
    }
    Ok((header, payload))
}

fn strip_packet(packet: &[u8], magic: u32, padding_len: usize) -> Result<&[u8], TransportError> {
    if packet.len() < 4 {
        return Err(TransportError::Truncated);
    }
    if u32::from_le_bytes(packet[..4].try_into().unwrap()) != magic {
        return Err(TransportError::InvalidMagic);
    }
    if packet.len() < 4 + padding_len {
        return Err(TransportError::Truncated);
    }
    Ok(&packet[4 + padding_len..])
}

/// Check whether a datagram starts with any of the relay's magic headers.
pub fn has_known_magic(config: &StealthConfig, packet: &[u8]) -> bool {
    packet.len() >= 4
        && config
            .magic
            .iter()
            .any(|magic| packet[..4] == magic.to_le_bytes())
}

/// Read the first Noise ephemeral public key for replay-filtering before the
/// full handshake MAC check.
pub fn handshake_ephemeral_key(packet: &[u8], padding_len: usize) -> Option<[u8; 32]> {
    let start = 4 + padding_len;
    packet
        .get(start..start + 32)
        .map(|slice| slice.try_into().unwrap())
}

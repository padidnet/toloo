//! Noise_IKpsk2 handshake and multiplexed frame helpers.

use core::fmt;

use snow::{HandshakeState, TransportState};

use crate::net::stealth::{
    FRAME_HEADER_LEN, FrameHeader, MAGIC_DATA, MAGIC_HANDSHAKE_INIT, MAGIC_HANDSHAKE_RESPONSE,
    StealthConfig,
};

/// Noise cipher suite used by Toloo v3.
pub const NOISE_PATTERN: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
/// Maximum Noise transport overhead for ChaChaPoly/BLAKE2s IK (16-byte tag).
pub const NOISE_TAG_LEN: usize = 16;
/// Maximum handshake message payload buffer.
const HANDSHAKE_BUF_LEN: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetError {
    Noise(String),
    InvalidMagic,
    Truncated,
    InvalidHandshake(&'static str),
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Noise(message) => write!(f, "Noise protocol error: {message}"),
            Self::InvalidMagic => f.write_str("packet magic header did not match relay config"),
            Self::Truncated => f.write_str("packet is shorter than its framed body"),
            Self::InvalidHandshake(message) => write!(f, "invalid handshake packet: {message}"),
        }
    }
}

impl std::error::Error for NetError {}

impl From<snow::Error> for NetError {
    fn from(error: snow::Error) -> Self {
        Self::Noise(error.to_string())
    }
}

/// Build a Noise_IKpsk2 initiator handshake (client side).
pub fn build_initiator(
    local_private_key: &[u8; 32],
    remote_public_key: &[u8; 32],
    psk: &[u8; 32],
) -> Result<HandshakeState, NetError> {
    Ok(snow::Builder::new(
        NOISE_PATTERN
            .parse()
            .map_err(|error| NetError::Noise(format!("{error:?}")))?,
    )
    .local_private_key(local_private_key)
    .remote_public_key(remote_public_key)
    .psk(2, psk)
    .build_initiator()?)
}

/// Build a Noise_IKpsk2 responder handshake (relay side).
pub fn build_responder(
    local_private_key: &[u8; 32],
    psk: &[u8; 32],
) -> Result<HandshakeState, NetError> {
    Ok(snow::Builder::new(
        NOISE_PATTERN
            .parse()
            .map_err(|error| NetError::Noise(format!("{error:?}")))?,
    )
    .local_private_key(local_private_key)
    .psk(2, psk)
    .build_responder()?)
}

/// Wrap Noise handshake message 1 with H1 magic and S1 junk padding.
pub fn write_init_packet(
    config: &StealthConfig,
    handshake: &mut HandshakeState,
    device_id: u64,
) -> Result<Vec<u8>, NetError> {
    let mut noise = [0u8; HANDSHAKE_BUF_LEN];
    let len = handshake.write_message(&device_id.to_le_bytes(), &mut noise)?;
    let junk = config
        .random_junk(config.s1 as usize)
        .map_err(|error| NetError::Noise(error.to_string()))?;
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
) -> Result<u64, NetError> {
    let body = strip_packet(
        packet,
        config.magic[MAGIC_HANDSHAKE_INIT],
        config.s1 as usize,
    )?;
    let mut payload = [0u8; HANDSHAKE_BUF_LEN];
    let len = handshake.read_message(body, &mut payload)?;
    if len < 8 {
        return Err(NetError::InvalidHandshake("missing device_id"));
    }
    Ok(u64::from_le_bytes(payload[..8].try_into().unwrap()))
}

/// Write Noise handshake response with H2 magic, S2 padding, and relay time.
pub fn write_response_packet(
    config: &StealthConfig,
    handshake: &mut HandshakeState,
    relay_timestamp: u64,
) -> Result<Vec<u8>, NetError> {
    let mut noise = [0u8; HANDSHAKE_BUF_LEN];
    let len = handshake.write_message(&relay_timestamp.to_le_bytes(), &mut noise)?;
    let junk = config
        .random_junk(config.s2 as usize)
        .map_err(|error| NetError::Noise(error.to_string()))?;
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
) -> Result<u64, NetError> {
    let body = strip_packet(
        packet,
        config.magic[MAGIC_HANDSHAKE_RESPONSE],
        config.s2 as usize,
    )?;
    let mut payload = [0u8; HANDSHAKE_BUF_LEN];
    let len = handshake.read_message(body, &mut payload)?;
    if len < 8 {
        return Err(NetError::InvalidHandshake("missing relay timestamp"));
    }
    Ok(u64::from_le_bytes(payload[..8].try_into().unwrap()))
}

/// Encrypt one multiplexed frame into an H4 packet.
pub fn write_data_packet(
    config: &StealthConfig,
    transport: &mut TransportState,
    header: &FrameHeader,
    payload: &[u8],
) -> Result<Vec<u8>, NetError> {
    let mut plain = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    plain.extend_from_slice(&header.encode_tcp_masked());
    plain.extend_from_slice(payload);
    let mut ciphertext = vec![0u8; plain.len() + NOISE_TAG_LEN];
    let len = transport.write_message(&plain, &mut ciphertext)?;
    ciphertext.truncate(len);
    let mut packet = Vec::with_capacity(4 + len);
    packet.extend_from_slice(&config.magic[MAGIC_DATA].to_le_bytes());
    packet.extend_from_slice(&ciphertext);
    Ok(packet)
}

/// Decrypt an H4 packet into its frame header and payload.
pub fn read_data_packet(
    config: &StealthConfig,
    transport: &mut TransportState,
    packet: &[u8],
) -> Result<(FrameHeader, Vec<u8>), NetError> {
    if packet.len() < 4
        || u32::from_le_bytes(packet[..4].try_into().unwrap()) != config.magic[MAGIC_DATA]
    {
        return Err(NetError::InvalidMagic);
    }
    let ciphertext = &packet[4..];
    let mut plain = vec![0u8; ciphertext.len()];
    let len = transport.read_message(ciphertext, &mut plain)?;
    plain.truncate(len);
    if plain.len() < FRAME_HEADER_LEN {
        return Err(NetError::Truncated);
    }
    let header = FrameHeader::decode_tcp_masked(&plain[..FRAME_HEADER_LEN])
        .map_err(|_| NetError::Truncated)?;
    let payload = plain[FRAME_HEADER_LEN..].to_vec();
    if payload.len() != header.payload_len as usize {
        return Err(NetError::Truncated);
    }
    Ok((header, payload))
}

fn strip_packet(packet: &[u8], magic: u32, padding_len: usize) -> Result<&[u8], NetError> {
    if packet.len() < 4 {
        return Err(NetError::Truncated);
    }
    if u32::from_le_bytes(packet[..4].try_into().unwrap()) != magic {
        return Err(NetError::InvalidMagic);
    }
    if packet.len() < 4 + padding_len {
        return Err(NetError::Truncated);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::stealth::{FRAME_TYPE_DATA, RelayConfig};

    fn relay_config() -> RelayConfig {
        RelayConfig::generate("localhost", 443).unwrap()
    }

    #[test]
    fn noise_ikpsk2_handshake_and_mux_frame_roundtrip() {
        let relay = relay_config();
        let client_private = [0x33u8; 32];
        let client_public =
            x25519_dalek::x25519(client_private, x25519_dalek::X25519_BASEPOINT_BYTES);
        let mut wrong_psk = relay.psk;
        wrong_psk[0] ^= 0xff;

        let mut client = build_initiator(&client_private, &relay.public_key, &relay.psk).unwrap();
        let mut server = build_responder(&relay.private_key, &relay.psk).unwrap();

        let init_packet = write_init_packet(&relay.stealth, &mut client, 0x1234).unwrap();
        assert!(has_known_magic(&relay.stealth, &init_packet));
        assert!(handshake_ephemeral_key(&init_packet, relay.stealth.s1 as usize).is_some());
        let device_id = read_init_packet(&relay.stealth, &mut server, &init_packet).unwrap();
        assert_eq!(device_id, 0x1234);

        let response = write_response_packet(&relay.stealth, &mut server, 1_800_000_000).unwrap();
        let timestamp = read_response_packet(&relay.stealth, &mut client, &response).unwrap();
        assert_eq!(timestamp, 1_800_000_000);

        let mut client_transport = client.into_transport_mode().unwrap();
        let mut server_transport = server.into_transport_mode().unwrap();

        let header = FrameHeader {
            frame_type: FRAME_TYPE_DATA,
            stream_id: 7,
            payload_len: 5,
            flags: 0,
            reserved: 0,
        };
        let packet =
            write_data_packet(&relay.stealth, &mut client_transport, &header, b"hello").unwrap();
        let (decoded_header, payload) =
            read_data_packet(&relay.stealth, &mut server_transport, &packet).unwrap();
        assert_eq!(decoded_header, header);
        assert_eq!(payload, b"hello");

        let mut client2 = build_initiator(&client_private, &relay.public_key, &relay.psk).unwrap();
        let init2 = write_init_packet(&relay.stealth, &mut client2, 99).unwrap();
        let mut mismatch = build_responder(&relay.private_key, &wrong_psk).unwrap();
        read_init_packet(&relay.stealth, &mut mismatch, &init2).unwrap();
        match write_response_packet(&relay.stealth, &mut mismatch, 1) {
            Ok(bad_response) => {
                assert!(read_response_packet(&relay.stealth, &mut client2, &bad_response).is_err());
            }
            Err(_) => {}
        }
        assert_eq!(client_public.len(), 32);
    }
}

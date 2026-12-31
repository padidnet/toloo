//! Sans-IO outbound Noise_IKpsk2-over-WebSocket client session.
//!
//! The same state machine runs natively and in wasm32: callers provide the
//! browser/network WebSocket and feed `first_flight()` as the first binary
//! message, then `accept_handshake_response()` and `seal_frame()/open_message()`.
//! Transport framing uses the canonical `/ws/<blake3(pk||psk)[0..16]>` path and
//! never depends on the protocol or API layers.

use core::fmt;

use snow::{HandshakeState, TransportState};

use crate::transport::noise::{
    TransportError, build_initiator_with_cipher, read_ws_data_frame_with_cipher,
    read_ws_handshake_response, write_ws_data_frame_with_cipher,
    write_ws_handshake_init_with_payload,
};
use crate::transport::stealth::{CipherMode, FrameHeader, RelayUri, StealthError};
use crate::transport::ws_codec::{decode_ws_frame_batch, ws_path_for};

/// Outbound WebSocket Noise client error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsClientError {
    Transport(TransportError),
    Stealth(StealthError),
    InvalidState(&'static str),
}

impl fmt::Display for WsClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => error.fmt(f),
            Self::Stealth(error) => error.fmt(f),
            Self::InvalidState(reason) => write!(f, "invalid outbound WS state: {reason}"),
        }
    }
}

impl std::error::Error for WsClientError {}

impl From<TransportError> for WsClientError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

impl From<StealthError> for WsClientError {
    fn from(error: StealthError) -> Self {
        Self::Stealth(error)
    }
}

/// Build the `wss://`/`ws://` WebSocket URL for a relay URI.
///
/// `ws_base_url` overrides the origin (for example `wss://relay.example` or
/// `ws://127.0.0.1:8080`); otherwise `wss://<host>[:port]` with port 443
/// omitted is used.
pub fn relay_ws_url(relay: &RelayUri, ws_base_url: Option<&str>) -> Result<String, WsClientError> {
    let path = ws_path_for(&relay.public_key, &relay.psk);
    if let Some(base) = ws_base_url {
        let base = base.trim().trim_end_matches('/');
        if !(base.starts_with("ws://") || base.starts_with("wss://")) {
            return Err(WsClientError::InvalidState(
                "ws_base_url must start with ws:// or wss://",
            ));
        }
        if base.is_empty() {
            return Err(WsClientError::InvalidState("empty ws_base_url"));
        }
        return Ok(format!("{base}{path}"));
    }
    let host = if relay.host.contains(':') && !relay.host.starts_with('[') {
        format!("[{}]", relay.host)
    } else {
        relay.host.clone()
    };
    let authority = if relay.port == 443 {
        host
    } else {
        format!("{host}:{}", relay.port)
    };
    Ok(format!("wss://{authority}{path}"))
}

/// Outbound Noise_IKpsk2-over-WebSocket session state machine.
pub struct WsNoiseClient {
    handshake: Option<HandshakeState>,
    transport: Option<TransportState>,
    cipher: CipherMode,
    ws_url: String,
    path: String,
    relay_public_key: [u8; 32],
    psk: [u8; 32],
}

impl WsNoiseClient {
    /// Start a new outbound WS Noise session and return `(session, first_flight)`.
    #[allow(clippy::too_many_arguments)]
    pub fn connect(
        relay_uri: &str,
        ws_base_url: Option<&str>,
        local_private_key: &[u8; 32],
        device_id: u64,
        initial_payload: &[u8],
    ) -> Result<(Self, Vec<u8>), WsClientError> {
        let relay = RelayUri::parse(relay_uri)?;
        Self::connect_parsed(
            &relay,
            ws_base_url,
            local_private_key,
            device_id,
            initial_payload,
        )
    }

    /// Start from an already parsed [`RelayUri`].
    pub fn connect_parsed(
        relay: &RelayUri,
        ws_base_url: Option<&str>,
        local_private_key: &[u8; 32],
        device_id: u64,
        initial_payload: &[u8],
    ) -> Result<(Self, Vec<u8>), WsClientError> {
        let path = ws_path_for(&relay.public_key, &relay.psk);
        let ws_url = relay_ws_url(relay, ws_base_url)?;
        let mut handshake = build_initiator_with_cipher(
            local_private_key,
            &relay.public_key,
            &relay.psk,
            relay.cipher,
        )?;
        let first =
            write_ws_handshake_init_with_payload(&mut handshake, device_id, initial_payload)?;
        Ok((
            Self {
                handshake: Some(handshake),
                transport: None,
                cipher: relay.cipher,
                ws_url,
                path,
                relay_public_key: relay.public_key,
                psk: relay.psk,
            },
            first,
        ))
    }

    pub fn ws_url(&self) -> &str {
        &self.ws_url
    }

    pub fn ws_path(&self) -> &str {
        &self.path
    }

    pub fn relay_public_key(&self) -> &[u8; 32] {
        &self.relay_public_key
    }

    pub fn psk(&self) -> &[u8; 32] {
        &self.psk
    }

    pub fn cipher(&self) -> CipherMode {
        self.cipher
    }

    pub fn is_established(&self) -> bool {
        self.transport.is_some()
    }

    /// Process the relay's WebSocket Noise handshake response and return its
    /// authenticated Unix timestamp in seconds.
    pub fn accept_handshake_response(&mut self, response: &[u8]) -> Result<u64, WsClientError> {
        let mut handshake = self
            .handshake
            .take()
            .ok_or(WsClientError::InvalidState("handshake already completed"))?;
        let timestamp = read_ws_handshake_response(&mut handshake, response)?;
        let transport = handshake
            .into_transport_mode()
            .map_err(TransportError::from)?;
        self.transport = Some(transport);
        Ok(timestamp)
    }

    /// Seal one multiplexed transport frame as a WS binary message.
    pub fn seal_frame(
        &mut self,
        frame_type: u8,
        stream_id: u16,
        payload: &[u8],
    ) -> Result<Vec<u8>, WsClientError> {
        if payload.len() > u16::MAX as usize {
            return Err(WsClientError::InvalidState("frame payload too large"));
        }
        let cipher = self.cipher;
        let transport = self
            .transport
            .as_mut()
            .ok_or(WsClientError::InvalidState("handshake not complete"))?;
        let header = FrameHeader {
            frame_type,
            stream_id,
            payload_len: payload.len() as u16,
            flags: 0,
            reserved: 0,
        };
        Ok(write_ws_data_frame_with_cipher(
            cipher, transport, &header, payload,
        )?)
    }

    /// Open one WS binary message, including server-side coalesced `0xFE`
    /// frame batches, preserving Noise nonce order.
    pub fn open_message(
        &mut self,
        message: &[u8],
    ) -> Result<Vec<(FrameHeader, Vec<u8>)>, WsClientError> {
        let batch = decode_ws_frame_batch(message)
            .map_err(|error| TransportError::Io(error.to_string()))?;
        let messages = match batch {
            Some(frames) => frames,
            None => vec![message.to_vec()],
        };
        let cipher = self.cipher;
        let transport = self
            .transport
            .as_mut()
            .ok_or(WsClientError::InvalidState("handshake not complete"))?;
        let mut out = Vec::with_capacity(messages.len());
        for raw in messages {
            let (header, payload) = read_ws_data_frame_with_cipher(cipher, transport, &raw)?;
            out.push((header, payload));
        }
        Ok(out)
    }
}

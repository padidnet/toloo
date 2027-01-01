//! Client-facing access to Mode 1 multiplexed proxy probes and Mode 2
//! dedicated 0-RTT splice helpers.
//!
//! The transport layer stays client-agnostic; this module re-exports the
//! probe-racing APIs and adds a convenience wrapper for racing `fanak://proxy`
//! endpoints while keeping winners open and closing losing virtual streams.

use crate::api::sync::RawChunkRangeRequest;
use crate::transport::proxy_dial::{ProxyDialError, resolve_target_spec};
use crate::transport::stealth::{CipherMode, ProxyUri};
pub use crate::transport::tunnel::{
    MAX_TUNNEL_DIAL_INNER_BYTES, PROXY_WS_MODE_SPLICE, PROXY_WS_MODE_TUNNEL, ProbeWinner,
    ProxyDialOpen, ProxyTunnelClient, TUNNEL_FRAME_PROXY_DIAL, TUNNEL_FRAME_STREAM_CLOSE,
    TUNNEL_FRAME_STREAM_DATA, TunnelCipher, TunnelError, TunnelFrame, TunnelWriter,
    proxy_dial_header_from_open, race_proxy_probes, read_native_tunnel_frame, read_ws_tunnel_frame,
};

/// Decide whether a raw archive download is large enough to prefer a dedicated
/// Mode 2 0-RTT zero-copy splice stream instead of the multiplexed tunnel.
pub const LARGE_RAW_CHUNK_OFFLOAD_BYTES: u32 = 64 * 1024;

/// Select Mode 2 offload for large resumable raw chunk fetches.
pub fn should_offload_raw_chunk(request: &RawChunkRangeRequest) -> bool {
    request.remaining_len() >= LARGE_RAW_CHUNK_OFFLOAD_BYTES
}

/// Imported proxy endpoint deduplicated by public key (cipher modes are kept
/// per endpoint and may differ across `&c=0` / `&c=1` URIs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyEndpoint {
    pub public_key: [u8; 32],
    pub ppsk: [u8; 32],
    pub uri: ProxyUri,
}

/// Deduplicate relay/proxy endpoints by public key while preserving the first
/// selected cipher/transport endpoint for each key.
pub fn dedup_relays_by_pk(uris: &[String]) -> Result<Vec<ProxyEndpoint>, TunnelError> {
    let mut endpoints: Vec<ProxyEndpoint> = Vec::new();
    for uri in uris {
        let parsed = if uri.starts_with("fanak://proxy/") || uri.starts_with("toloo://proxy/") {
            ProxyUri::parse(uri).map_err(|error| {
                TunnelError::InvalidFrame(match error {
                    crate::transport::StealthError::InvalidUri(_) => "invalid proxy uri",
                    _ => "proxy uri error",
                })
            })?
        } else {
            let relay = crate::transport::RelayUri::parse(uri)
                .map_err(|_| TunnelError::InvalidFrame("invalid relay uri"))?;
            ProxyUri {
                host: relay.host,
                port: relay.port,
                public_key: relay.public_key,
                ppsk: relay.psk,
                stealth: relay.stealth,
                transport: crate::transport::UriTransport::StealthTcp,
                cipher: relay.cipher,
            }
        };
        if endpoints
            .iter()
            .any(|existing| existing.public_key == parsed.public_key)
        {
            continue;
        }
        endpoints.push(ProxyEndpoint {
            public_key: parsed.public_key,
            ppsk: parsed.ppsk,
            uri: parsed,
        });
    }
    Ok(endpoints)
}

/// Race one WebSocket proxy connection over a candidate list of proxy URIs.
/// This opens the Mode 1 tunnel to the first URI and probes candidate relays.
pub fn open_proxy_tunnel_websocket(
    stream: std::net::TcpStream,
    uri: &ProxyUri,
    client_private_key: &[u8; 32],
    device_id: u64,
    initial_payload: &[u8],
) -> Result<ProxyTunnelClient, TunnelError> {
    let host = if uri.host.contains(':') {
        format!("[{}]:{}", uri.host, uri.port)
    } else {
        format!("{}:{}", uri.host, uri.port)
    };
    ProxyTunnelClient::connect_websocket(
        stream,
        &host,
        &uri.public_key,
        &uri.ppsk,
        uri.cipher,
        client_private_key,
        device_id,
        initial_payload,
    )
}

/// Resolve a Mode 1 open against anti-SSRF policy without dialing.
pub fn validate_dial_open(
    open: &ProxyDialOpen,
    allow_private_targets: bool,
) -> Result<std::net::SocketAddr, ProxyDialError> {
    resolve_target_spec(
        open.addr_type,
        &open.target_addr,
        open.target_port,
        allow_private_targets,
    )
}

/// Cipher mode helper for callers selecting an endpoint.
pub fn endpoint_cipher(uri: &ProxyUri) -> CipherMode {
    uri.cipher
}

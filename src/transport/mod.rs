//! Toloo Stealth Transport: an independent wire/transport layer.
//!
//! This layer owns Noise_IKpsk2 handshakes, AmneziaWG-style per-relay stealth
//! parameters, UDP/TCP packet framing, 0-RTT byte-exact resume, multiplexed
//! frames, and replay filtering. It treats envelope bytes and API messages as
//! opaque payloads and does not depend on the data protocol (`protocol`) or
//! the relay API (`api`).
//!
//! Transport upgrades are versioned independently from Toloo Protocol data
//! upgrades.

/// Branded name of the transport layer.
pub const TOLOO_TRANSPORT_NAME: &str = "Toloo Stealth Transport";
/// Independent transport wire version.
pub const TOLOO_TRANSPORT_VERSION: u16 = 1;

pub mod noise;
pub mod path;
pub mod proxy;
pub mod proxy_dial;
pub mod stealth;
pub mod tcp;
pub mod ws;

pub use noise::{
    DataPacketBuffer, NOISE_PATTERN, NOISE_TAG_LEN, TransportError, build_initiator,
    build_responder, handshake_ephemeral_key, has_known_magic, read_data_packet, read_init_packet,
    read_response_packet, read_ws_data_frame, read_ws_handshake_init, read_ws_handshake_response,
    write_data_packet, write_data_packet_buffered, write_init_packet, write_response_packet,
    write_ws_data_frame, write_ws_handshake_init, write_ws_handshake_response,
};
pub use path::{
    PATH_COOLDOWN_BACKOFF_SECS, PATH_ENTRY_LEN, PATH_HOT_RESUME_SECS, PATH_KEY_LEN,
    PATH_PRUNE_AGE_SECS, PathKey, PathScoreEntry, PathScoreError, PathScoreTable,
};
pub use proxy::{
    ProxyEndpoint, ProxyError, ProxyList, ProxyScheme, connect_proxy_target,
    encode_http_connect_request, encode_socks5_ip_request, encode_socks5_remote_request,
};
pub use proxy_dial::{
    MAX_PROXY_DIAL_INNER_BYTES, MAX_PROXY_DIAL_PAD_BYTES, PROXY_ADDR_DOMAIN, PROXY_ADDR_IPV4,
    PROXY_ADDR_IPV6, PROXY_CLOCK_SKEW_MS, PROXY_DIAL_VERSION, PROXY_NOISE_PATTERN,
    PROXY_REPLAY_SECS, PROXY_TARGET_STEALTH_TCP, PROXY_TARGET_STEALTH_UDP, PROXY_TARGET_WEBSOCKET,
    ProxyDialError, ProxyDialHeader, ProxyReplayGuard, build_native_first_flight,
    build_proxy_dial_message, build_websocket_first_flight, is_global_ip, open_native_first_flight,
    open_proxy_dial_message, open_websocket_first_flight, resolve_proxy_target,
    validate_proxy_header,
};
pub use stealth::{
    FRAME_HEADER_LEN, FRAME_TYPE_ARCHIVE_CHUNK, FRAME_TYPE_DATA, FRAME_TYPE_RESUME,
    FRAME_TYPE_SYNC_SLICE, FrameHeader, MAGIC_DATA, MAGIC_HANDSHAKE_INIT, MAGIC_HANDSHAKE_RESPONSE,
    MAGIC_RESUME, MimicTemplate, ProxyUri, RESUME_BODY_LEN, RESUME_PACKET_LEN, RelayConfig,
    RelayUri, ReplayFilter, ResumeBody, SYNC_SLICE_LEN, StealthConfig, StealthError, SyncSlice,
    TolooUri, UriTransport, decode_b64url, encode_b64url,
};
pub use tcp::{MAX_TCP_PACKET_BYTES, read_tcp_packet, tcp_length_mask, write_tcp_packet};
pub use ws::{WebSocket, ws_accept_key};

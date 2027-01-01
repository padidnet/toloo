//! Toloo Stealth Transport: an independent wire/transport layer.
//!
//! This layer owns Noise_IKpsk2 handshakes, AmneziaWG-style per-relay stealth
//! parameters, UDP/TCP packet framing, 0-RTT byte-exact resume, multiplexed
//! frames, and replay filtering. It treats envelope bytes and API messages as
//! opaque payloads and does not depend on the data protocol (`protocol`) or
//! the relay API (`api`).
//!
//! The sans-IO Noise-over-WebSocket outbound client (`ws_client`) compiles on
//! both native and wasm32 targets. Native TCP/UDP/proxy modules are gated off
//! on wasm32.

/// Branded name of the transport layer.
pub const TOLOO_TRANSPORT_NAME: &str = "Toloo Stealth Transport";
/// Independent transport wire version.
pub const TOLOO_TRANSPORT_VERSION: u16 = 1;

pub mod noise;
pub mod optical;
pub mod path;
#[cfg(not(target_arch = "wasm32"))]
pub mod proxy;
#[cfg(not(target_arch = "wasm32"))]
pub mod proxy_dial;
#[cfg(not(target_arch = "wasm32"))]
pub mod ssh_mimic;
pub mod stealth;
#[cfg(not(target_arch = "wasm32"))]
pub mod tcp;
#[cfg(not(target_arch = "wasm32"))]
pub mod tunnel;
#[cfg(not(target_arch = "wasm32"))]
pub mod ws;
pub mod ws_client;
pub mod ws_codec;

pub use noise::{
    DataPacketBuffer, MAX_FLIGHT1_PAYLOAD_BYTES, NOISE_PATTERN, NOISE_TAG_LEN, TransportError,
    build_initiator, build_initiator_with_cipher, build_responder, build_responder_with_cipher,
    handshake_ephemeral_key, has_known_magic, read_data_packet, read_data_packet_with_cipher,
    read_init_packet, read_init_packet_with_payload, read_response_packet, read_ws_data_frame,
    read_ws_data_frame_with_cipher, read_ws_handshake_init, read_ws_handshake_init_with_payload,
    read_ws_handshake_response, write_data_packet, write_data_packet_buffered,
    write_data_packet_buffered_with_cipher, write_data_packet_with_cipher, write_init_packet,
    write_init_packet_with_payload, write_response_packet, write_ws_data_frame,
    write_ws_data_frame_with_cipher, write_ws_handshake_init, write_ws_handshake_init_with_payload,
    write_ws_handshake_response,
};
pub use optical::{
    BASE45_ALPHABET, MAX_OPTICAL_FRAMES, OPTICAL_HEADER_RESERVED_CHARS, OPTICAL_URI_PREFIX,
    OpticalError, OpticalFrame, OpticalPreset, OpticalReassembler, ScanProgress,
    TV_BROADCAST_PLACEMENT_HINT, base45_decode, base45_encode, base45_encoded_len,
    five_pass_schedule, max_bytes_for_base45_chars, parse_frame, playback_schedule,
    playback_schedule_with_passes, qr_matrix, render_pdf, render_svg, slice_bundle,
};
pub use path::{
    PATH_COOLDOWN_BACKOFF_SECS, PATH_ENTRY_LEN, PATH_HOT_RESUME_SECS, PATH_KEY_LEN,
    PATH_PRUNE_AGE_SECS, PathKey, PathScoreEntry, PathScoreError, PathScoreTable,
};
#[cfg(not(target_arch = "wasm32"))]
pub use proxy::{
    ProxyEndpoint, ProxyError, ProxyList, ProxyScheme, connect_proxy_target,
    encode_http_connect_request, encode_socks5_ip_request, encode_socks5_remote_request,
};
#[cfg(not(target_arch = "wasm32"))]
pub use proxy_dial::{
    MAX_PROXY_DIAL_INNER_BYTES, MAX_PROXY_DIAL_PAD_BYTES, PROXY_ADDR_DOMAIN, PROXY_ADDR_IPV4,
    PROXY_ADDR_IPV6, PROXY_CLOCK_SKEW_MS, PROXY_DIAL_VERSION, PROXY_NOISE_PATTERN,
    PROXY_REPLAY_SECS, PROXY_TARGET_STEALTH_TCP, PROXY_TARGET_STEALTH_UDP, PROXY_TARGET_WEBSOCKET,
    ProxyDialError, ProxyDialHeader, ProxyReplayGuard, build_native_first_flight,
    build_proxy_dial_message, build_websocket_first_flight, is_global_ip, open_native_first_flight,
    open_proxy_dial_message, open_websocket_first_flight, resolve_proxy_target,
    resolve_target_spec, validate_proxy_header,
};
pub use stealth::{
    CipherMode, FRAME_HEADER_LEN, FRAME_TYPE_ARCHIVE_CHUNK, FRAME_TYPE_DATA, FRAME_TYPE_RESUME,
    FRAME_TYPE_SYNC_SLICE, FrameHeader, MAGIC_DATA, MAGIC_HANDSHAKE_INIT, MAGIC_HANDSHAKE_RESPONSE,
    MAGIC_RESUME, MimicTemplate, ProxyUri, RESUME_BODY_LEN, RESUME_PACKET_LEN, RelayConfig,
    RelayUri, ReplayFilter, ResumeBody, SYNC_SLICE_LEN, StealthConfig, StealthError, SyncSlice,
    TolooUri, UriTransport, decode_b64url, encode_b64url,
};
#[cfg(not(target_arch = "wasm32"))]
pub use tcp::{MAX_TCP_PACKET_BYTES, read_tcp_packet, tcp_length_mask, write_tcp_packet};
#[cfg(not(target_arch = "wasm32"))]
pub use tunnel::{
    MAX_TUNNEL_DIAL_INNER_BYTES, PROXY_WS_MODE_SPLICE, PROXY_WS_MODE_TUNNEL, ProbeWinner,
    ProxyDialOpen, ProxyTunnelClient, TUNNEL_FRAME_PROXY_DIAL, TUNNEL_FRAME_STREAM_CLOSE,
    TUNNEL_FRAME_STREAM_DATA, TunnelCipher, TunnelError, TunnelFrame, TunnelWriter,
    proxy_dial_header_from_open, race_proxy_probes, read_native_tunnel_frame, read_ws_tunnel_frame,
};
#[cfg(not(target_arch = "wasm32"))]
pub use ws::{WS_PING_INTERVAL_SECS, WebSocket};
pub use ws_client::{WsClientError, WsNoiseClient, relay_ws_url};
pub use ws_codec::{
    MAX_WS_COALESCED_FRAMES, decode_ws_frame_batch, decode_ws_message_frames, encode_ws_frame,
    encode_ws_frame_batch, ws_accept_key, ws_path_for,
};

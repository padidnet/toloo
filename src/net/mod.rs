//! Shared transport layer: AmneziaWG-stealth framing, Noise_IKpsk2 handshake,
//! 0-RTT byte-exact resume, and multiplexed streams.

pub mod noise;
pub mod stealth;

pub use noise::{
    NOISE_PATTERN, NOISE_TAG_LEN, NetError, build_initiator, build_responder,
    handshake_ephemeral_key, has_known_magic, read_data_packet, read_init_packet,
    read_response_packet, write_data_packet, write_init_packet, write_response_packet,
};
pub use stealth::{
    FRAME_HEADER_LEN, FRAME_TYPE_DATA, FRAME_TYPE_RESUME, FRAME_TYPE_SYNC_SLICE, FrameHeader,
    MAGIC_DATA, MAGIC_HANDSHAKE_INIT, MAGIC_HANDSHAKE_RESPONSE, MAGIC_RESUME, MimicTemplate,
    RESUME_BODY_LEN, RESUME_PACKET_LEN, RelayConfig, RelayUri, ReplayFilter, ResumeBody,
    SYNC_SLICE_LEN, StealthConfig, StealthError, SyncSlice, decode_b64url, encode_b64url,
};

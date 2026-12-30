//! Toloo data protocol layer.
//!
//! This module owns envelopes, the global type registry, IDs, signatures,
//! encryption, and payload primitives. It is always compiled (including in
//! server-only builds), has no OS or GUI dependencies, and does not depend on
//! the transport or relay API layers.

pub mod asset;
pub mod budget;
pub mod envelope;
pub mod events;
pub mod private;

pub use asset::{
    AssetError, AssetSource, EntityKind, MAX_ASSET_MIRRORS, MAX_TABLE_COLS, MAX_TABLE_ROWS,
    MAX_URL_BYTES, ParsedText, ParsedTextEntity, TextError, expand_source,
};
pub use budget::{
    BudgetStatus, ChatMode, DM_MAX_PLAINTEXT_BYTES, PUBLIC_MAX_PAYLOAD_BYTES,
    PUBLIC_MAX_PLAINTEXT_BYTES, measure_message_budget,
};
pub use envelope::{
    EID_HEADER_END, EID_LEN, Envelope, EnvelopeError, EnvelopeHeader, FLAG_BURN_AFTER_READ,
    FLAG_EPHEMERAL_NO_STORE, FLAG_HAS_REPLY, FLAG_IS_BOT_SENDER, FLAG_RESERVED_MASK,
    FLAG_SPONSORED, HEADER_BYTES, HEADER_LEN, MAX_ENVELOPE_BYTES, MAX_FUTURE_SKEW_MS,
    MAX_PAYLOAD_BYTES, MAX_TIMESTAMP_SKEW_MS, PROTOCOL_VERSION, RESERVED_LEN, RESERVED_OFFSET,
    build_depth1_envelope, compute_eid, depth1_digest, depth2_digest, depth3_digest, mine_pow,
    parse_envelope, pow_leading_zero_bits, sign_depth1, sign_depth2, sign_depth3,
    verify_depth1_batch,
};
pub use events::{
    AccessMode, EVENT_TYPE_APP_MARKET, EVENT_TYPE_ASSET_MARKET, EVENT_TYPE_CALL_SIGNAL,
    EVENT_TYPE_CONTACT_CARD, EVENT_TYPE_CURATOR_LIST, EVENT_TYPE_CUSTOM_END,
    EVENT_TYPE_CUSTOM_START, EVENT_TYPE_LOCATION, EVENT_TYPE_MESSAGE, EVENT_TYPE_POLL,
    EVENT_TYPE_POLL_VOTE, EVENT_TYPE_PRIVATE, EVENT_TYPE_REACTION, EVENT_TYPE_RELAY_ANNOUNCE,
    EVENT_TYPE_ROOM_MEMBER, EVENT_TYPE_ROOM_META, EVENT_TYPE_ROOM_PIN, EVENT_TYPE_ROOM_ROTATE,
    EVENT_TYPE_ROOM_RULES, EVENT_TYPE_STICKER, EVENT_TYPE_TOMBSTONE, EVENT_TYPE_TRUST_FLAG,
    EVENT_TYPE_TRUST_VOUCH, EVENT_TYPE_USER_META, EventType, FlagError, MAX_MEDIA_GROUP_ITEMS,
    MEDIA_KIND_AUDIO, MEDIA_KIND_DOCUMENT, MEDIA_KIND_PHOTO, MEDIA_KIND_VIDEO,
    MESSAGE_FRAMING_BYTES, MemberRole, RETENTION_LRU_MINS, UNCOMMITTED_TTL_MS,
};
pub use private::{
    DM_TAG_EPOCH_MS, DecryptedPrivate, MAX_PRIVATE_INNER_BYTES, MAX_PRIVATE_PLAINTEXT_BYTES,
    MIN_PRIVATE_PAYLOAD_BYTES, PRIVATE_HINT_LEN, PRIVATE_INNER_HEADER_LEN, PRIVATE_OVERHEAD,
    PRIVATE_SALT_LEN, PRIVATE_TAG_LEN, PrivateError, PrivateInnerHeader, day_epoch,
    decrypt_private, derive_pair_key, derive_private_key, encrypt_private, public_key_for,
    recipient_hint, recover_recipient_pub, rotating_dm_tag,
};

/// Pre-shared 4 KiB static zstd dictionary compiled into the protocol crate.
pub const ZSTD_DICTIONARY_SIZE: usize = 4096;
pub static ZSTD_DICTIONARY: &[u8; ZSTD_DICTIONARY_SIZE] = include_bytes!("zstd_dict.bin");

/// Compress bytes with the compiled-in 4 KiB zstd dictionary.
pub fn compress_with_dictionary(input: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut compressor = zstd::bulk::Compressor::with_dictionary(3, ZSTD_DICTIONARY)?;
    compressor.compress(input)
}

/// Decompress bytes produced with [`compress_with_dictionary`].
pub fn decompress_with_dictionary(
    input: &[u8],
    max_plaintext_bytes: usize,
) -> std::io::Result<Vec<u8>> {
    let mut decompressor = zstd::bulk::Decompressor::with_dictionary(ZSTD_DICTIONARY)?;
    decompressor.decompress(input, max_plaintext_bytes)
}

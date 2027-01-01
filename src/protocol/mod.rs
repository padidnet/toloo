//! Toloo Protocol 1.0 data layer.
//!
//! This module owns envelopes, the global type registry, IDs, signatures,
//! encryption, and payload primitives. It has no OS/GUI dependencies and does
//! not depend on the transport, API, or update layers.

pub mod asset;
pub mod authority;
pub mod budget;
pub mod bundle;
pub mod chunk;
pub mod directory;
pub mod envelope;
pub mod identity;
pub mod interactions;
pub mod media;
pub mod moderation;
pub mod payload;
pub mod primitives;
pub mod private;
pub mod registry;
pub mod rendezvous;
pub mod report;
pub mod schema;
pub mod sequencing;
pub mod types;
pub mod validation;

pub use asset::{
    ASSET_FORMAT_GENERIC, ASSET_FORMAT_JSON, ASSET_FORMAT_MEDIA_STREAM, ASSET_FORMAT_TGS,
    ASSET_FORMAT_WEBP, AssetError, AssetFormat, AssetSource, EntityKind, MAX_APPS_JSON_BYTES,
    MAX_ASSET_MIRRORS, MAX_CURATOR_LIST_BYTES, MAX_MARKET_JSON_BYTES, MAX_TABLE_COLS,
    MAX_TABLE_ROWS, MAX_THUMBHASH_BYTES, MAX_URI_DECOMPRESSED_BYTES, MAX_URL_BYTES,
    MIN_THUMBHASH_BYTES, ParsedText, ParsedTextEntity, TextError, decode_thumbhash_rgba,
    encode_thumbhash_rgba, expand_source, read_stream_capped, validate_thumbhash,
};
pub use authority::{AuthorityError, AuthorityRole, AuthoritySet, TrustedKey};
pub use budget::{
    BudgetStatus, ChatMode, DM_MAX_PLAINTEXT_BYTES, PUBLIC_MAX_PAYLOAD_BYTES,
    PUBLIC_MAX_PLAINTEXT_BYTES, measure_message_budget,
};
pub use bundle::{
    BUNDLE_MAGIC, BUNDLE_URI_PREFIX, Bundle, BundleError, BundleInfo, BundleInspection,
    COMPRESSION_NONE, COMPRESSION_ZSTD, COMPRESSION_ZSTD_DICT, MAX_BUNDLE_BYTES, MAX_BUNDLE_EVENTS,
    base64url_decode, base64url_encode,
};
pub use chunk::{
    AuthenticatedChunkDescriptor, CHUNK_DESCRIPTOR_VERSION, ChunkAuthError, ChunkDescriptor,
    ChunkMerkleProof, MAX_CHUNK_MERKLE_PROOF, RoomChunkManifest, compute_manifest_root,
};
pub use directory::{DirectoryError, DirectoryListing, ListingKind, verify_directory_listing};
pub use envelope::{
    EID_LEN, ENVELOPE_SHELL_BYTES, EVENT_HEADER_BYTES, EVENT_MAX_PAYLOAD_BYTES, Envelope,
    EnvelopeError, EventEnvelope, EventHeader, FLAG_AD_SPONSORED, FLAG_BURN_AFTER_READ,
    FLAG_EPHEMERAL_NO_STORE, FLAG_HAS_REPLY, FLAG_IS_BOT_SENDER, FLAG_RESERVED_MASK,
    FLAG_SPONSORED, INNER_FLAG_BURN_AFTER_READ, MAX_ENVELOPE_BYTES, MAX_FUTURE_SKEW_MS,
    MAX_PAYLOAD_BYTES, MAX_REPORT_ENVELOPE_BYTES, MAX_TIMESTAMP_SKEW_MS, PROTOCOL_VERSION,
    REPORT_FLAG_ANONYMOUS, REPORT_FLAG_SIGNED, REPORT_PREFIX_BYTES, STATEMENT_MAX_PAYLOAD_BYTES,
    STATEMENT_PREFIX_BYTES, StatementEnvelope, StatementHeader, build_depth1_envelope,
    build_statement_envelope, compute_eid, depth1_digest, depth2_digest, depth3_digest, mine_pow,
    open_report_body, parse_envelope, parse_event_envelope, parse_event_envelope_any,
    parse_report_envelope, parse_statement_envelope, pow_leading_zero_bits, seal_report_body,
    sign_depth1, sign_depth2, sign_depth3, statement_stream_id, verify_depth1_batch,
};
pub use identity::{
    AffiliationRecord, IDENTITY_HEADER_BYTES, IDENTITY_MAX_TERM_MS, IDENTITY_MIN_TERM_MS,
    IDENTITY_YEAR_MS, IdentityDirectory, IdentityError, IdentityKind, IdentityRecord,
    IdentityVerdict, MAX_IDENTITY_DISPLAY_NAME_BYTES, MAX_IDENTITY_HANDLE_BYTES,
};
pub use interactions::{
    PollTally, PollVotePayload, PollVoteRecord, REACTION_ADD, REACTION_REMOVE, ReactionKey,
    ReactionPayload, ReactionRecord, aggregate_reactions, resolve_poll_votes, same_event_scope,
    validate_poll_vote_mask,
};
pub use media::{
    AVATAR_LIMITS, CUSTOM_EMOJI_LIMITS, ICON_LIMITS, MediaError, MediaLimits, PHOTO_LIMITS,
    STICKER_LIMITS, TGS_LIMITS, TgsInfo, WebpInfo, default_media_limits, validate_tgs,
    validate_webp,
};
pub use moderation::{
    ClientEnforcement, ModerationAction, ModerationActionHint, ModerationCategory, ModerationError,
    ModerationTargetKind, ModerationTier, POLICY_UPDATE_DOMAIN, PolicyRegion, default_enforcement,
    policy_update_digest, sign_policy_update, verify_policy_update,
};
pub use payload::{
    ParsedRoomFork, ParsedRoomMeta, ParsedRoomRotate, ParsedTrustStatement, PayloadError,
    ROOM_ROTATE_DOMAIN, TRUST_STANCE_FLAG, TRUST_STANCE_REVOKE, TRUST_STANCE_VOUCH,
    parse_room_fork, parse_room_meta, parse_room_pin, parse_room_rotate, parse_room_rules_min_pow,
    parse_trust_statement, parse_user_status_expires, room_rotate_signing_digest,
    validate_event_payload, validate_statement_payload,
};
pub use primitives::{
    ATTACH_KIND_CONTACT_CARD, ATTACH_KIND_LOCATION, ATTACH_KIND_MEDIA, ATTACH_KIND_NONE,
    ATTACH_KIND_POLL, BADGE_AFFILIATE_DOMAIN, BADGE_ISSUER_DOMAIN, BADGE_TARGET_DOMAIN,
    ContactCardAttachment, DirectoryCatalog, EntityProfile, LocationAttachment,
    MAX_PROFILE_ABOUT_BYTES, MAX_PROFILE_NAME_BYTES, MediaAttachment, MessageAttachment,
    POLL_FLAG_ANONYMOUS, POLL_FLAG_MASK, POLL_FLAG_MULTIPLE_CHOICE, ParsedMessage, PollAttachment,
    PrimitiveError, VerificationBadge, badge_affiliate_digest, badge_issuer_digest,
    badge_target_id, decrypt_media_bytes, encrypt_media_bytes, parse_message_payload,
};
pub use private::{
    DM_TAG_EPOCH_MS, DecryptedPrivate, KEY_ROTATION_GRACE_MS, MAX_PRIVATE_INNER_BYTES,
    MAX_PRIVATE_PLAINTEXT_BYTES, MIN_PRIVATE_PAYLOAD_BYTES, PRIVATE_HINT_LEN,
    PRIVATE_INNER_HEADER_LEN, PRIVATE_OVERHEAD, PRIVATE_SALT_LEN, PRIVATE_TAG_LEN, PrivateError,
    PrivateInnerHeader, X25519KeyRing, day_epoch, decrypt_private, decrypt_private_sent,
    derive_pair_key, derive_private_key, dm_tag_candidates, encrypt_private, public_key_for,
    recipient_hint, recover_recipient_pub, recover_recipient_pub_checked, rotating_dm_tag,
    rotating_dm_tag_matches, validate_private_flag_propagation, validate_x25519_public_key,
};
pub use registry::{
    BASELINE_REGISTRY_JSON, MAX_REGISTRY_DOCUMENT_BYTES, MAX_REGISTRY_TYPES, REGISTRY_FORMAT,
    RegistryError, RegistryPayload, RegistryProof, SCHEMA_ENGINE_VERSION, TypeDefinition,
    TypeRegistryDocument, TypeStatus, VerifiedRegistry, registry_digest, sign_registry,
    verify_baseline_registry, verify_registry,
};
pub use rendezvous::{
    RENDEZVOUS_K, STRIPE_MIN_TARGETS, dm_inbox_servers, rendezvous_score, stripe_write_targets,
    top_k_servers, top_k_servers_with_homes,
};
pub use report::{
    FAULT_RULE_STATEMENT_EQUIVOCATION, MAX_REPORT_AGE_MS, REPORT_TARGET_ASSET_HASH,
    REPORT_TARGET_CUSTOM, REPORT_TARGET_EID, REPORT_TARGET_PUBKEY, REPORT_TARGET_ROOM_PK,
    ReportPayload, ReportPayloadError, ReportTarget, validate_report_tail,
};
pub use schema::{
    FieldKind, FieldSchema, MAX_SCHEMA_ARRAY_ITEMS, MAX_SCHEMA_DEPTH, MAX_SCHEMA_FIELDS,
    MAX_SCHEMA_PAYLOAD_BYTES, Schema, SchemaError,
};
pub use sequencing::{
    MAX_ROOM_GENESIS_HOME_SERVERS, MERGE_ENVELOPE_LEN, MergeEnvelope, PRIVATE_SEQUENCE_META_LEN,
    PrivateSequenceMeta, ROOM_SEQUENCE_LEN, ROOM_SEQUENCER_CERT_LEN, ROOM_SEQUENCER_MAX_LEASE_MS,
    ROOM_SEQUENCER_MIN_LEASE_MS, RoomGenesis, RoomSequence, RoomSequencerCert, SeqRange,
    SequenceError, SequenceObservation, SequenceTracker, SequencerState, tail_first_slice,
};
pub use types::{
    AccessMode, EnvelopeClass, FIRST_DYNAMIC_EVENT_TYPE, FlagError, MAX_MEDIA_GROUP_ITEMS,
    MAX_POW_BITS, MEDIA_KIND_AUDIO, MEDIA_KIND_DOCUMENT, MEDIA_KIND_PHOTO, MEDIA_KIND_STICKER,
    MEDIA_KIND_VIDEO, MESSAGE_FRAMING_BYTES, MemberState, RETENTION_LRU_MINS, TYPE_CALL_SIGNAL,
    TYPE_CURATOR_LIST, TYPE_DIRECTORY_CATALOG, TYPE_DIRECTORY_LISTING, TYPE_IDENTITY, TYPE_MESSAGE,
    TYPE_MODERATION_ACTION, TYPE_POLL_VOTE, TYPE_PRIVATE, TYPE_REACTION, TYPE_RELAY_ANNOUNCE,
    TYPE_REPORT_ABUSE, TYPE_REPORT_BUG, TYPE_REPORT_FAULT, TYPE_REPORT_MANUAL,
    TYPE_REPORT_TELEMETRY, TYPE_ROOM_ANNOUNCE, TYPE_ROOM_FORK, TYPE_ROOM_GENESIS, TYPE_ROOM_MEMBER,
    TYPE_ROOM_MERGE, TYPE_ROOM_META, TYPE_ROOM_PIN, TYPE_ROOM_ROTATE, TYPE_ROOM_RULES,
    TYPE_ROOM_SEQUENCER_CERT, TYPE_ROOM_STATE_CHECKPOINT, TYPE_TOMBSTONE, TYPE_TRUST_STATEMENT,
    TYPE_USER_STATUS, TypeId, UNCOMMITTED_TTL_MS, validate_unknown_event_flags,
};
pub use validation::{ValidationError, parse_validated_envelope};

/// Pre-shared 4 KiB static zstd dictionary compiled into the protocol crate.
pub const ZSTD_DICTIONARY_SIZE: usize = 4096;
pub static ZSTD_DICTIONARY: &[u8; ZSTD_DICTIONARY_SIZE] = include_bytes!("zstd_dict.bin");

/// Compress bytes with the compiled-in 4 KiB zstd dictionary.
#[cfg(feature = "compression")]
pub fn compress_with_dictionary(input: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut compressor = zstd::bulk::Compressor::with_dictionary(3, ZSTD_DICTIONARY)?;
    compressor.compress(input)
}

/// Compression stub when the native `compression` feature is disabled.
#[cfg(not(feature = "compression"))]
pub fn compress_with_dictionary(_input: &[u8]) -> std::io::Result<Vec<u8>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "zstd compression is disabled in this build",
    ))
}

/// Decompress bytes produced with [`compress_with_dictionary`].
#[cfg(feature = "compression")]
pub fn decompress_with_dictionary(
    input: &[u8],
    max_plaintext_bytes: usize,
) -> std::io::Result<Vec<u8>> {
    let mut decompressor = zstd::bulk::Decompressor::with_dictionary(ZSTD_DICTIONARY)?;
    decompressor.decompress(input, max_plaintext_bytes)
}

/// Decompression stub when the native `compression` feature is disabled.
#[cfg(not(feature = "compression"))]
pub fn decompress_with_dictionary(
    _input: &[u8],
    _max_plaintext_bytes: usize,
) -> std::io::Result<Vec<u8>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "zstd decompression is disabled in this build",
    ))
}

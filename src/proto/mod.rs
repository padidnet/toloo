//! Frozen shared protocol core.
//!
//! This module is always compiled (including in server-only builds) and has no
//! OS or GUI dependencies. The 296-byte envelope layout is intentionally
//! frozen; see [`envelope::EnvelopeHeader`] for the field offsets.

pub mod budget;
pub mod dm;
pub mod envelope;

pub use budget::{
    BudgetStatus, ChatMode, DM_MAX_PLAINTEXT_BYTES, PUBLIC_MAX_BYTES, measure_message_budget,
};
pub use dm::{
    DM_HINT_LEN, DM_OVERHEAD, DM_SALT_LEN, DmError, decrypt_dm, derive_dm_key, derive_pair_key,
    encrypt_dm, recipient_hint, recover_recipient_pub,
};
pub use envelope::{
    EID_HEADER_END, EID_LEN, EVENT_TYPE_BOT_META, EVENT_TYPE_CUSTOM_EXTENSION_START,
    EVENT_TYPE_ENCRYPTED_DM, EVENT_TYPE_MINI_APP_CARD, EVENT_TYPE_POLL, EVENT_TYPE_REACTION,
    EVENT_TYPE_REPLY, EVENT_TYPE_SIGNED_AD, EVENT_TYPE_TEXT, EVENT_TYPE_TRUST_VOUCH,
    EVENT_TYPE_VIDEO_MANIFEST, Envelope, EnvelopeError, EnvelopeHeader, FLAG_BOT_SENDER,
    FLAG_BURN_AFTER_READ, FLAG_EPHEMERAL_NO_STORE, FLAG_IS_ENCRYPTED_DM, FLAG_IS_ZSTD_COMPRESSED,
    FLAG_SPONSORED, HEADER_LEN, MAX_ENVELOPE_BYTES, MAX_PAYLOAD_BYTES, PROTOCOL_VERSION,
    build_depth1_envelope, compute_eid, depth1_digest, depth2_digest, depth3_digest, mine_pow,
    parse_envelope, pow_leading_zero_bits, sign_depth1, sign_depth2, sign_depth3,
    verify_depth1_batch,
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

#[cfg(test)]
mod dictionary_tests {
    use super::*;

    #[test]
    fn static_zstd_dictionary_is_4k_and_roundtrips() {
        assert_eq!(ZSTD_DICTIONARY.len(), ZSTD_DICTIONARY_SIZE);
        assert_eq!(ZSTD_DICTIONARY_SIZE, 4096);
        let plaintext = b"hello world hello world toloo relay message delivered";
        let compressed = compress_with_dictionary(plaintext).unwrap();
        assert!(compressed.len() < plaintext.len());
        let decompressed = decompress_with_dictionary(&compressed, 1024).unwrap();
        assert_eq!(decompressed, plaintext);
    }
}

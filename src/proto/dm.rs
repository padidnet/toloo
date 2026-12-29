//! Cold dual-decryption private messages.
//!
//! Both sender and recipient derive the same X25519 shared secret:
//! `X25519(sender_priv, recipient_pub) == X25519(recipient_priv, sender_pub)`.
//! The payload is `salt || recipient_hint || ChaCha20-Poly1305(plaintext)` and
//! fits inside the fixed 3800-byte envelope payload budget.

use core::fmt;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

use crate::proto::envelope::MAX_PAYLOAD_BYTES;

/// Random per-message salt length.
pub const DM_SALT_LEN: usize = 32;
/// Recipient hint length.
pub const DM_HINT_LEN: usize = 32;
/// Poly1305 authentication tag length.
pub const DM_TAG_LEN: usize = 16;
/// Fixed overhead in an encrypted DM payload.
pub const DM_OVERHEAD: usize = DM_SALT_LEN + DM_HINT_LEN + DM_TAG_LEN;
/// Maximum UTF-8 plaintext per encrypted DM part.
pub const DM_MAX_PLAINTEXT_BYTES: usize = MAX_PAYLOAD_BYTES - DM_OVERHEAD;

/// Errors from DM encryption or decryption.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmError {
    /// Plaintext does not fit one encrypted DM payload.
    PlaintextTooLarge,
    /// Payload is too short or has an invalid layout.
    InvalidPayload,
    /// AEAD decryption failed.
    DecryptionFailed,
    /// Encryption failed.
    EncryptionFailed,
}

impl fmt::Display for DmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PlaintextTooLarge => "DM plaintext exceeds 3720 bytes",
            Self::InvalidPayload => "invalid encrypted DM payload",
            Self::DecryptionFailed => "DM authentication failed",
            Self::EncryptionFailed => "DM encryption failed",
        })
    }
}

impl std::error::Error for DmError {}

/// Compute the commutative static-static X25519 pair key.
pub fn derive_pair_key(my_private_key: &[u8; 32], their_public_key: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*my_private_key, *their_public_key)
}

/// Derive the X25519 public key for a raw 32-byte private key.
pub fn public_key_for(private_key: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*private_key, x25519_dalek::X25519_BASEPOINT_BYTES)
}

/// Derive the symmetric DM key from the pair key and per-message salt.
pub fn derive_dm_key(pair_key: &[u8; 32], salt: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("toloo-v3-dm");
    hasher.update(pair_key);
    hasher.update(salt);
    *hasher.finalize().as_bytes()
}

fn hint_mask(sender_private_key: &[u8; 32], salt: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-v3-hint");
    hasher.update(sender_private_key);
    hasher.update(salt);
    *hasher.finalize().as_bytes()
}

/// Compute the 32-byte recipient hint stored in the DM payload.
pub fn recipient_hint(
    sender_private_key: &[u8; 32],
    salt: &[u8; 32],
    recipient_public_key: &[u8; 32],
) -> [u8; 32] {
    let mask = hint_mask(sender_private_key, salt);
    let mut hint = [0u8; 32];
    for index in 0..32 {
        hint[index] = recipient_public_key[index] ^ mask[index];
    }
    hint
}

/// Recover the recipient public key from a sender's own sent-message hint.
pub fn recover_recipient_pub(
    sender_private_key: &[u8; 32],
    salt: &[u8; 32],
    hint: &[u8; 32],
) -> [u8; 32] {
    let mask = hint_mask(sender_private_key, salt);
    let mut public_key = [0u8; 32];
    for index in 0..32 {
        public_key[index] = hint[index] ^ mask[index];
    }
    public_key
}

/// Derive the 96-bit AEAD nonce from the random per-message salt. Because the
/// key is also derived from the salt, each message gets a unique nonce/key pair
/// without storing an extra nonce field.
fn nonce_for_salt(salt: &[u8; 32]) -> Nonce {
    Nonce::from_slice(&salt[..12]).to_owned()
}

/// Encrypt a DM payload for `recipient_public_key` using a caller-supplied salt.
pub fn encrypt_dm(
    sender_private_key: &[u8; 32],
    recipient_public_key: &[u8; 32],
    salt: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, DmError> {
    if plaintext.len() > DM_MAX_PLAINTEXT_BYTES {
        return Err(DmError::PlaintextTooLarge);
    }

    let pair_key = derive_pair_key(sender_private_key, recipient_public_key);
    let key = derive_dm_key(&pair_key, salt);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let ciphertext = cipher
        .encrypt(&nonce_for_salt(salt), plaintext)
        .map_err(|_| DmError::EncryptionFailed)?;
    let hint = recipient_hint(sender_private_key, salt, recipient_public_key);

    let mut payload = Vec::with_capacity(DM_OVERHEAD + plaintext.len());
    payload.extend_from_slice(salt);
    payload.extend_from_slice(&hint);
    payload.extend_from_slice(&ciphertext);
    Ok(payload)
}

/// Decrypt a DM payload with the pair key derived from either side's private key.
pub fn decrypt_dm(
    my_private_key: &[u8; 32],
    other_public_key: &[u8; 32],
    payload: &[u8],
) -> Result<Vec<u8>, DmError> {
    if payload.len() < DM_OVERHEAD {
        return Err(DmError::InvalidPayload);
    }

    let salt: &[u8; 32] = payload[..DM_SALT_LEN]
        .try_into()
        .map_err(|_| DmError::InvalidPayload)?;
    let pair_key = derive_pair_key(my_private_key, other_public_key);
    let key = derive_dm_key(&pair_key, salt);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let ciphertext = &payload[DM_SALT_LEN + DM_HINT_LEN..];
    cipher
        .decrypt(&nonce_for_salt(salt), ciphertext)
        .map_err(|_| DmError::DecryptionFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE_PRIV: [u8; 32] = [0x11; 32];
    const BOB_PRIV: [u8; 32] = [0x22; 32];
    const SALT: [u8; 32] = [0x5a; 32];

    #[test]
    fn commutative_pair_key_matches_both_sides() {
        let alice_pub = public_key_for(&ALICE_PRIV);
        let bob_pub = public_key_for(&BOB_PRIV);
        assert_ne!(alice_pub, bob_pub);
        assert_eq!(
            derive_pair_key(&ALICE_PRIV, &bob_pub),
            derive_pair_key(&BOB_PRIV, &alice_pub)
        );
    }

    #[test]
    fn sender_and_recipient_cold_decrypt_the_same_payload() {
        let alice_pub = public_key_for(&ALICE_PRIV);
        let bob_pub = public_key_for(&BOB_PRIV);
        let plaintext = "سلام Toloo 👋".as_bytes();
        let payload = encrypt_dm(&ALICE_PRIV, &bob_pub, &SALT, plaintext).unwrap();
        assert_eq!(payload.len(), plaintext.len() + DM_OVERHEAD);

        let salt: &[u8; 32] = payload[..32].try_into().unwrap();
        let hint: &[u8; 32] = payload[32..64].try_into().unwrap();
        assert_eq!(
            recover_recipient_pub(&ALICE_PRIV, salt, hint),
            bob_pub,
            "sender can recover a one-off recipient public key from the hint"
        );

        assert_eq!(
            decrypt_dm(&BOB_PRIV, &alice_pub, &payload).unwrap(),
            plaintext
        );
        assert_eq!(
            decrypt_dm(&ALICE_PRIV, &bob_pub, &payload).unwrap(),
            plaintext
        );
    }

    #[test]
    fn rejects_tampered_ciphertext_and_oversized_plaintext() {
        let bob_pub = public_key_for(&BOB_PRIV);
        let mut payload = encrypt_dm(&ALICE_PRIV, &bob_pub, &SALT, b"secret").unwrap();
        *payload.last_mut().unwrap() ^= 0xff;
        assert_eq!(
            decrypt_dm(&BOB_PRIV, &public_key_for(&ALICE_PRIV), &payload),
            Err(DmError::DecryptionFailed)
        );

        let too_large = vec![b'a'; DM_MAX_PLAINTEXT_BYTES + 1];
        assert_eq!(
            encrypt_dm(&ALICE_PRIV, &bob_pub, &SALT, &too_large),
            Err(DmError::PlaintextTooLarge)
        );
    }

    #[test]
    fn deterministic_golden_vector_has_stable_layout() {
        let bob_pub = public_key_for(&BOB_PRIV);
        let payload = encrypt_dm(&ALICE_PRIV, &bob_pub, &SALT, b"hello").unwrap();
        assert_eq!(DM_MAX_PLAINTEXT_BYTES, 3720);
        assert_eq!(DM_OVERHEAD, 80);
        assert_eq!(payload.len(), 5 + DM_OVERHEAD);
        assert_eq!(&payload[..DM_SALT_LEN], &SALT);
        assert_eq!(
            &payload[DM_SALT_LEN..DM_SALT_LEN + DM_HINT_LEN],
            &recipient_hint(&ALICE_PRIV, &SALT, &bob_pub)
        );
    }
}

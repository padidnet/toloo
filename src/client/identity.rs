//! Client identity generation and storage in the local database.

use core::fmt;

use ed25519_dalek::SigningKey;

use crate::client::store::LocalStore;
use crate::protocol::private::public_key_for;
use crate::update::head::encode_hex;

/// Logical identity key name in [`LocalStore`].
pub const IDENTITY_KIND_ED25519: &str = "ed25519";
/// Ed25519 seed length in bytes.
pub const IDENTITY_SEED_LEN: usize = 32;

/// Error generating or loading a client identity.
#[derive(Debug)]
pub enum IdentityError {
    Store(Box<redb::Error>),
    Random,
    InvalidStoredIdentity,
    AlreadyExists,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "identity store error: {}", error.as_ref()),
            Self::Random => f.write_str("OS randomness unavailable"),
            Self::InvalidStoredIdentity => {
                f.write_str("stored identity is not a 32-byte Ed25519 seed")
            }
            Self::AlreadyExists => f.write_str("client identity already exists"),
        }
    }
}

impl std::error::Error for IdentityError {}

impl From<redb::Error> for IdentityError {
    fn from(error: redb::Error) -> Self {
        Self::Store(Box::new(error))
    }
}

/// Public identity material derived from the stored seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientIdentity {
    pub seed: [u8; IDENTITY_SEED_LEN],
    pub public_key: [u8; 32],
    pub encryption_key: [u8; 32],
}

impl ClientIdentity {
    /// Derive public Ed25519 and X25519 keys from a raw seed.
    pub fn from_seed(seed: [u8; IDENTITY_SEED_LEN]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        Self {
            seed,
            public_key: signing.verifying_key().to_bytes(),
            encryption_key: public_key_for(&seed),
        }
    }

    /// Lowercase hex Ed25519 public identity key.
    pub fn public_key_hex(&self) -> String {
        encode_hex(&self.public_key)
    }

    /// Lowercase hex X25519 encryption key used in unified Identity (`0x0101`).
    pub fn encryption_key_hex(&self) -> String {
        encode_hex(&self.encryption_key)
    }

    /// Lowercase hex private seed (only for explicit backup/export commands).
    pub fn seed_hex(&self) -> String {
        encode_hex(&self.seed)
    }
}

/// Generate a fresh random Ed25519 seed.
pub fn generate_seed() -> Result<[u8; IDENTITY_SEED_LEN], IdentityError> {
    let mut seed = [0u8; IDENTITY_SEED_LEN];
    getrandom::getrandom(&mut seed).map_err(|_| IdentityError::Random)?;
    Ok(seed)
}

/// Load the stored client identity if one exists.
pub fn load_identity(store: &LocalStore) -> Result<Option<ClientIdentity>, IdentityError> {
    let Some(bytes) = store.get_identity(IDENTITY_KIND_ED25519)? else {
        return Ok(None);
    };
    let seed: [u8; IDENTITY_SEED_LEN] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| IdentityError::InvalidStoredIdentity)?;
    Ok(Some(ClientIdentity::from_seed(seed)))
}

/// Create and store a fresh identity. If `overwrite` is false and an identity
/// already exists, returns [`IdentityError::AlreadyExists`].
pub fn create_identity(
    store: &LocalStore,
    overwrite: bool,
) -> Result<(ClientIdentity, bool), IdentityError> {
    let existed = load_identity(store)?.is_some();
    if existed && !overwrite {
        return Err(IdentityError::AlreadyExists);
    }
    let seed = generate_seed()?;
    let identity = ClientIdentity::from_seed(seed);
    store.put_identity(IDENTITY_KIND_ED25519, &seed)?;
    Ok((identity, existed))
}

/// Load an existing identity or create one on first launch.
pub fn ensure_identity(store: &LocalStore) -> Result<(ClientIdentity, bool), IdentityError> {
    if let Some(identity) = load_identity(store)? {
        return Ok((identity, false));
    }
    let seed = generate_seed()?;
    let identity = ClientIdentity::from_seed(seed);
    store.put_identity(IDENTITY_KIND_ED25519, &seed)?;
    Ok((identity, true))
}

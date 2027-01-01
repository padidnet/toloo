//! Build-time project and release trust configuration.
//!
//! Third-party implementations replace [`RELEASE_SIGNER`] and configure the
//! matching private key in their release CI secret. All release heads, registry
//! updates, and update announcements are verified against this identity.

/// ReleaseSigner Ed25519 public identity used to verify signed release heads.
///
/// This is a normal Toloo identity public key. Replace this single line to
/// operate an independent Toloo deployment.
pub const RELEASE_SIGNER: [u8; 32] = [
    0xb7, 0x5f, 0xf0, 0x03, 0x59, 0xb1, 0xba, 0x03, 0xf8, 0x96, 0xcb, 0xe9, 0x58, 0x84, 0x2f, 0x69,
    0xc4, 0x1d, 0x0a, 0x14, 0xe5, 0xf7, 0x32, 0x4d, 0xf4, 0x91, 0x21, 0x70, 0x0e, 0x10, 0xc7, 0x91,
];

/// Hard-coded IdentityIssuer Ed25519 public key recognized by Toloo clients
/// and relays for signing verified Identity envelopes (Depth 2 vouchers).
///
/// Replace this line for an independent Toloo deployment. The matching private
/// seed belongs to the IdentityIssuer service, not to client devices.
pub const IDENTITY_ISSUER: [u8; 32] = [
    0x66, 0xbe, 0x7e, 0x33, 0x2c, 0x7a, 0x45, 0x33, 0x32, 0xbd, 0x9d, 0x0a, 0x7f, 0x7d, 0xb0, 0x55,
    0xf5, 0xc5, 0xef, 0x1a, 0x06, 0xad, 0xa6, 0x6d, 0x98, 0xb3, 0x9f, 0xb6, 0x81, 0x0c, 0x47, 0x3a,
];

/// Canonical four authority public keys.
///
/// IdentityIssuer verifies Identity envelopes; ReleasePublisher signs release
/// heads; Moderator signs moderation actions; DirectoryCurator signs policy
/// and directory updates.
pub const RELEASE_PUBLISHER: [u8; 32] = RELEASE_SIGNER;

/// Moderator Ed25519 public key (development fixture; replace for production).
pub const MODERATOR: [u8; 32] = [
    0x5c, 0x9c, 0x6d, 0xf2, 0x61, 0xc9, 0xcb, 0x84, 0x04, 0x75, 0x77, 0x6a, 0xae, 0xfc, 0xd9, 0x44,
    0xb4, 0x05, 0x32, 0x8f, 0xab, 0x28, 0xf9, 0xb3, 0xa9, 0x5e, 0xf4, 0x04, 0x90, 0xd3, 0xde, 0x84,
];

/// DirectoryCurator Ed25519 public key (development fixture; replace for production).
pub const DIRECTORY_CURATOR: [u8; 32] = [
    0xd0, 0x4a, 0xb2, 0x32, 0x74, 0x2b, 0xb4, 0xab, 0x3a, 0x13, 0x68, 0xbd, 0x46, 0x15, 0xe4, 0xe6,
    0xd0, 0x22, 0x4a, 0xb7, 0x1a, 0x01, 0x6b, 0xaf, 0x85, 0x20, 0xa3, 0x32, 0xc9, 0x77, 0x87, 0x37,
];

/// Default upstream release asset base URL.
pub const DEFAULT_UPSTREAM_URL: &str = "https://github.com/padidnet/toloo/releases/latest/download";

/// Optional user/preconfigured default mirror URLs for release artifacts.
pub const DEFAULT_MIRROR_URLS: &[&str] = &[];

/// Release head asset name.
pub const RELEASE_HEAD_FILE: &str = "release-head.json";
/// Detached release proof/signature asset name.
pub const RELEASE_PROOF_FILE: &str = "release-head.sig";
/// Environment variable for replacing the upstream base URL at runtime.
pub const UPSTREAM_URL_ENV: &str = "TOLOO_UPSTREAM_URL";
/// Environment variable for a comma-separated mirror URL list at runtime.
pub const MIRROR_URLS_ENV: &str = "TOLOO_MIRROR_URLS";

pub use crate::protocol::authority::AuthoritySet;

/// File name for persisted per-user/relay authority trust configuration.
pub const AUTHORITIES_FILE: &str = "authorities.json";

/// Errors loading or updating persisted authority configuration.
#[derive(Debug)]
pub enum AuthorityConfigError {
    Io {
        path: std::path::PathBuf,
        error: std::io::Error,
    },
    Json(String),
    InvalidKeyHex,
    Authority(crate::protocol::authority::AuthorityError),
}

impl core::fmt::Display for AuthorityConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io { path, error } => {
                write!(
                    f,
                    "cannot access authority config {}: {error}",
                    path.display()
                )
            }
            Self::Json(message) => write!(f, "invalid authority config JSON: {message}"),
            Self::InvalidKeyHex => f.write_str("authority key must be 32 bytes of lowercase hex"),
            Self::Authority(error) => write!(f, "authority config error: {error}"),
        }
    }
}

impl std::error::Error for AuthorityConfigError {}

impl From<crate::protocol::authority::AuthorityError> for AuthorityConfigError {
    fn from(error: crate::protocol::authority::AuthorityError) -> Self {
        Self::Authority(error)
    }
}

/// Load an [`AuthoritySet`] from `path`, seeding built-in HQ keys when absent.
pub fn load_authorities(path: &std::path::Path) -> Result<AuthoritySet, AuthorityConfigError> {
    if !path.exists() {
        return Ok(AuthoritySet::with_builtin_hq());
    }
    let text = std::fs::read_to_string(path).map_err(|error| AuthorityConfigError::Io {
        path: path.to_path_buf(),
        error,
    })?;
    let mut authorities: AuthoritySet = serde_json::from_str(&text)
        .map_err(|error| AuthorityConfigError::Json(error.to_string()))?;
    authorities.normalize_builtins();
    Ok(authorities)
}

/// Persist an [`AuthoritySet`] as pretty JSON.
pub fn save_authorities(
    path: &std::path::Path,
    authorities: &AuthoritySet,
) -> Result<(), AuthorityConfigError> {
    let mut normalized = authorities.clone();
    normalized.normalize_builtins();
    let json = serde_json::to_string_pretty(&normalized)
        .map_err(|error| AuthorityConfigError::Json(error.to_string()))?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|error| AuthorityConfigError::Io {
            path: parent.to_path_buf(),
            error,
        })?;
    }
    std::fs::write(path, format!("{json}\n")).map_err(|error| AuthorityConfigError::Io {
        path: path.to_path_buf(),
        error,
    })
}

/// Parse a 32-byte authority public key from strict lowercase hex.
pub fn parse_authority_key(hex: &str) -> Result<[u8; 32], AuthorityConfigError> {
    let bytes = crate::api::decode_hex(hex, "authority_public_key")
        .map_err(|_| AuthorityConfigError::InvalidKeyHex)?;
    bytes
        .try_into()
        .map_err(|_| AuthorityConfigError::InvalidKeyHex)
}

/// Add a custom third-party authority key to the config file, returning the
/// explicit role-scoped warning string.
pub fn add_custom_authority(
    path: &std::path::Path,
    role: crate::protocol::authority::AuthorityRole,
    key_hex: &str,
) -> Result<String, AuthorityConfigError> {
    let public_key = parse_authority_key(key_hex)?;
    let canonical = crate::api::encode_hex(&public_key);
    let mut authorities = load_authorities(path)?;
    let warning = authorities.add_custom(role, public_key, &canonical)?;
    save_authorities(path, &authorities)?;
    Ok(warning)
}

/// Remove a custom third-party authority key from the config file.
pub fn remove_authority(
    path: &std::path::Path,
    role: crate::protocol::authority::AuthorityRole,
    key_hex: &str,
) -> Result<(), AuthorityConfigError> {
    let public_key = parse_authority_key(key_hex)?;
    let mut authorities = load_authorities(path)?;
    authorities.remove(role, &public_key)?;
    save_authorities(path, &authorities)
}

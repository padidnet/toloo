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
    0x55, 0xb9, 0x53, 0xa9, 0x61, 0xec, 0xf4, 0x29, 0x09, 0x10, 0xf4, 0xda, 0x3f, 0x0b, 0x73, 0x1a,
    0xa0, 0x4d, 0xe4, 0x3c, 0x78, 0x93, 0xcc, 0xaa, 0x40, 0x7a, 0xdb, 0xd3, 0x12, 0x08, 0x5c, 0xf2,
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

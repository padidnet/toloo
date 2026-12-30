//! Build-time project and release trust configuration.
//!
//! Third-party implementations replace [`DEVELOPER_IDENTITY`] and configure the
//! matching private key in their release CI secret. All release heads, registry
//! updates, and update announcements are verified against this identity.

/// Developer Ed25519 public identity used to verify signed release heads.
///
/// This is a normal Toloo identity public key. Replace this single line to
/// operate an independent Toloo deployment.
pub const DEVELOPER_IDENTITY: [u8; 32] = [
    0x55, 0xb9, 0x53, 0xa9, 0x61, 0xec, 0xf4, 0x29, 0x09, 0x10, 0xf4, 0xda, 0x3f, 0x0b, 0x73, 0x1a,
    0xa0, 0x4d, 0xe4, 0x3c, 0x78, 0x93, 0xcc, 0xaa, 0x40, 0x7a, 0xdb, 0xd3, 0x12, 0x08, 0x5c, 0xf2,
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

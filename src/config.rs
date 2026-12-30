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
    0xea, 0x4a, 0x6c, 0x63, 0xe2, 0x9c, 0x52, 0x0a, 0xbe, 0xf5, 0x50, 0x7b, 0x13, 0x2e, 0xc5, 0xf9,
    0x95, 0x47, 0x76, 0xae, 0xbe, 0xbe, 0x7b, 0x92, 0x42, 0x1e, 0xea, 0x69, 0x14, 0x46, 0xd2, 0x2c,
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

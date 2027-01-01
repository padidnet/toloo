//! Signed release heads, proofs, version transitions, and asset verification.
//!
//! There is no unsigned `lastupdate` file. A release head is authoritative only
//! after its canonical bytes are verified against the developer identity pinned
//! in [`crate::config::RELEASE_SIGNER`].

#[cfg(not(target_arch = "wasm32"))]
pub mod fetch;
pub mod head;
#[cfg(not(target_arch = "wasm32"))]
pub mod registry_store;
#[cfg(not(target_arch = "wasm32"))]
pub mod updater;
pub mod version;

pub use crate::config::{RELEASE_HEAD_FILE, RELEASE_PROOF_FILE};

/// Whether `name` is a safe single-component asset file name.
pub fn is_safe_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}
#[cfg(not(target_arch = "wasm32"))]
pub use fetch::{
    DownloadControl, DownloadOutcome, DownloadPhase, DownloadProgress, FetchError, FetchResponse,
    Fetcher, HttpFetcher, resolve_source_url,
};
pub use head::{
    AcceptedRelease, RELEASE_HEAD_FORMAT, RELEASE_HEAD_SIGNATURE_DOMAIN, ReleaseAsset, ReleaseHead,
    ReleaseProof, UpdateError, VerifiedReleaseHead, encode_hex, release_head_digest,
    sign_release_head, verify_asset, verify_release_head, verify_transition,
};
#[cfg(not(target_arch = "wasm32"))]
pub use registry_store::{
    REGISTRY_ACTIVE_FILE, REGISTRY_PREVIOUS_FILE, RegistryStore, RegistryStoreError,
};
#[cfg(not(target_arch = "wasm32"))]
pub use updater::{
    DEFAULT_POLL_INTERVAL_MS, DEFAULT_POLL_JITTER_MS, DEFAULT_REQUEST_TIMEOUT_MS,
    InstalledManifest, InstalledUpdate, PollOutcome, StagedUpdate, UpdateConfig, UpdatePoller,
    UpdaterError, install_staged_standalone, jittered_poll_delay, prune_installed,
    rollback_pointer, runtime_mirror_urls, runtime_update_config, runtime_upstream_url,
    validate_head_for_update,
};
pub use version::ReleaseVersion;

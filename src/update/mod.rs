//! Signed release heads, proofs, version transitions, and asset verification.
//!
//! There is no unsigned `lastupdate` file. A release head is authoritative only
//! after its canonical bytes are verified against the developer identity pinned
//! in [`crate::config::DEVELOPER_IDENTITY`].

pub mod head;
pub mod registry_store;
pub mod version;

pub use head::{
    AcceptedRelease, RELEASE_HEAD_FORMAT, RELEASE_HEAD_SIGNATURE_DOMAIN, ReleaseAsset, ReleaseHead,
    ReleaseProof, UpdateError, VerifiedReleaseHead, encode_hex, release_head_digest,
    sign_release_head, verify_asset, verify_release_head, verify_transition,
};
pub use registry_store::{
    REGISTRY_ACTIVE_FILE, REGISTRY_PREVIOUS_FILE, RegistryStore, RegistryStoreError,
};
pub use version::ReleaseVersion;

//! Canonical, developer-signed release heads and asset proofs.

use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::update::version::ReleaseVersion;

/// Format identifier for release-head documents and proofs.
pub const RELEASE_HEAD_FORMAT: u16 = 1;
/// Domain separator for release-head signatures and head hashes.
pub const RELEASE_HEAD_SIGNATURE_DOMAIN: &[u8] = b"toloo-release-head-v1";

/// Errors from release-head parsing, verification, and transition checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateError {
    Json(String),
    NonCanonical,
    UnsupportedFormat,
    InvalidField(&'static str),
    InvalidHex(&'static str),
    InvalidVersion,
    WrongSigner,
    HeadHashMismatch,
    InvalidSignature,
    NotNewer,
    PreviousHeadMismatch,
    AssetHashMismatch,
    AssetSizeMismatch,
    MissingAsset,
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(message) => write!(f, "invalid release JSON: {message}"),
            Self::NonCanonical => f.write_str("release head/proof bytes are not canonical"),
            Self::UnsupportedFormat => f.write_str("unsupported release head format"),
            Self::InvalidField(field) => write!(f, "invalid release field: {field}"),
            Self::InvalidHex(field) => write!(f, "invalid hex field: {field}"),
            Self::InvalidVersion => f.write_str("invalid release version"),
            Self::WrongSigner => {
                f.write_str("release proof signer does not match developer identity")
            }
            Self::HeadHashMismatch => f.write_str("release proof head hash does not match"),
            Self::InvalidSignature => f.write_str("release head signature is invalid"),
            Self::NotNewer => f.write_str("release head epoch is not newer"),
            Self::PreviousHeadMismatch => {
                f.write_str("release head does not reference the accepted previous head")
            }
            Self::AssetHashMismatch => f.write_str("release asset BLAKE3 hash mismatch"),
            Self::AssetSizeMismatch => f.write_str("release asset size mismatch"),
            Self::MissingAsset => f.write_str("required release asset is missing"),
        }
    }
}

impl std::error::Error for UpdateError {}

/// One platform artifact referenced by a signed release head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseAsset {
    pub name: String,
    pub platform: String,
    pub size: u64,
    pub blake3: String,
    pub url: String,
}

/// Canonical signed release head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseHead {
    pub format: u16,
    pub kind: String,
    pub channel: String,
    pub epoch: u64,
    pub version: String,
    pub protocol_version: u16,
    pub registry_epoch: u64,
    pub transport_version: u16,
    pub api_version: u16,
    pub minimum_from_version: Option<String>,
    pub previous_head_blake3: Option<String>,
    pub created_at_ms: u64,
    pub assets: Vec<ReleaseAsset>,
}

impl ReleaseHead {
    /// Validate field syntax and structural constraints.
    pub fn validate(&self) -> Result<(), UpdateError> {
        if self.format != RELEASE_HEAD_FORMAT {
            return Err(UpdateError::UnsupportedFormat);
        }
        if self.kind.is_empty() {
            return Err(UpdateError::InvalidField("kind"));
        }
        if self.channel.is_empty() {
            return Err(UpdateError::InvalidField("channel"));
        }
        if self.protocol_version == 0
            || self.transport_version == 0
            || self.api_version == 0
            || self.epoch == 0
        {
            return Err(UpdateError::InvalidField("version counters"));
        }
        ReleaseVersion::parse(&self.version).map_err(|_| UpdateError::InvalidVersion)?;
        if let Some(minimum) = &self.minimum_from_version {
            ReleaseVersion::parse(minimum).map_err(|_| UpdateError::InvalidVersion)?;
        }
        if let Some(previous) = &self.previous_head_blake3 {
            decode_hex_32(previous, "previous_head_blake3")?;
        }
        if self.assets.is_empty() {
            return Err(UpdateError::InvalidField("assets"));
        }
        let mut names = std::collections::BTreeSet::new();
        for asset in &self.assets {
            if !crate::update::fetch::is_safe_file_name(&asset.name)
                || !crate::update::fetch::is_safe_file_name(&asset.platform)
                || asset.platform.len() > 64
                || asset.url.is_empty()
                || asset.url.len() > 2048
                || asset.url.bytes().any(|byte| !byte.is_ascii_graphic())
                || asset.size == 0
            {
                return Err(UpdateError::InvalidField("asset"));
            }
            if let Some(scheme_end) = asset.url.find("://") {
                let scheme = &asset.url[..scheme_end];
                if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
                    return Err(UpdateError::InvalidField("asset.url"));
                }
            }
            decode_hex_32(&asset.blake3, "asset.blake3")?;
            if !names.insert(asset.name.as_str()) {
                return Err(UpdateError::InvalidField("duplicate asset"));
            }
        }
        Ok(())
    }

    /// Deterministic compact JSON bytes covered by the release signature.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, UpdateError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|error| UpdateError::Json(error.to_string()))
    }

    /// Parse a canonical release head; non-canonical bytes are rejected.
    pub fn parse(bytes: &[u8]) -> Result<Self, UpdateError> {
        let head: Self =
            serde_json::from_slice(bytes).map_err(|error| UpdateError::Json(error.to_string()))?;
        let canonical = head.canonical_bytes()?;
        if canonical != bytes {
            return Err(UpdateError::NonCanonical);
        }
        Ok(head)
    }

    /// Select the asset for a platform identifier.
    pub fn asset_for_platform(&self, platform: &str) -> Result<&ReleaseAsset, UpdateError> {
        self.assets
            .iter()
            .find(|asset| asset.platform == platform)
            .ok_or(UpdateError::MissingAsset)
    }
}

/// Detached proof for a release head, signed by the developer identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseProof {
    pub format: u16,
    pub signer: String,
    pub head_blake3: String,
    pub signature: String,
}

impl ReleaseProof {
    /// Deterministic compact JSON bytes for the proof file.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, UpdateError> {
        serde_json::to_vec(self).map_err(|error| UpdateError::Json(error.to_string()))
    }

    /// Parse a canonical proof.
    pub fn parse(bytes: &[u8]) -> Result<Self, UpdateError> {
        let proof: Self =
            serde_json::from_slice(bytes).map_err(|error| UpdateError::Json(error.to_string()))?;
        let canonical = proof.canonical_bytes()?;
        if canonical != bytes {
            return Err(UpdateError::NonCanonical);
        }
        if proof.format != RELEASE_HEAD_FORMAT {
            return Err(UpdateError::UnsupportedFormat);
        }
        Ok(proof)
    }
}

/// Verified release head together with its canonical digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedReleaseHead {
    pub head: ReleaseHead,
    pub digest: [u8; 32],
    pub canonical_bytes: Vec<u8>,
}

/// Accepted version state used for monotonic rollback protection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedRelease {
    pub epoch: u64,
    pub head_hash: [u8; 32],
    pub version: ReleaseVersion,
}

/// Compute the domain-separated digest of canonical release-head bytes.
pub fn release_head_digest(canonical_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(RELEASE_HEAD_SIGNATURE_DOMAIN);
    hasher.update(canonical_bytes);
    *hasher.finalize().as_bytes()
}

/// Sign a release head and produce canonical `(head.json, proof.json)` bytes.
pub fn sign_release_head(
    head: &ReleaseHead,
    signing_key: &SigningKey,
) -> Result<(Vec<u8>, Vec<u8>), UpdateError> {
    let canonical = head.canonical_bytes()?;
    let digest = release_head_digest(&canonical);
    let signature = signing_key.sign(&digest);
    let proof = ReleaseProof {
        format: RELEASE_HEAD_FORMAT,
        signer: encode_hex(&signing_key.verifying_key().to_bytes()),
        head_blake3: encode_hex(&digest),
        signature: encode_hex(&signature.to_bytes()),
    };
    let proof_bytes = proof.canonical_bytes()?;
    Ok((canonical, proof_bytes))
}

/// Verify canonical release-head bytes and proof against a pinned identity.
pub fn verify_release_head(
    head_bytes: &[u8],
    proof_bytes: &[u8],
    developer_identity: &[u8; 32],
) -> Result<VerifiedReleaseHead, UpdateError> {
    let head = ReleaseHead::parse(head_bytes)?;
    let proof = ReleaseProof::parse(proof_bytes)?;
    let expected_signer = encode_hex(developer_identity);
    if proof.signer != expected_signer {
        return Err(UpdateError::WrongSigner);
    }
    let digest = release_head_digest(head_bytes);
    let proof_digest = decode_hex_32(&proof.head_blake3, "head_blake3")?;
    if proof_digest != digest {
        return Err(UpdateError::HeadHashMismatch);
    }
    let signature_bytes = decode_hex_64(&proof.signature, "signature")?;
    let signature = Signature::from_bytes(&signature_bytes);
    let verifying_key =
        VerifyingKey::from_bytes(developer_identity).map_err(|_| UpdateError::WrongSigner)?;
    verifying_key
        .verify_strict(&digest, &signature)
        .map_err(|_| UpdateError::InvalidSignature)?;
    Ok(VerifiedReleaseHead {
        head,
        digest,
        canonical_bytes: head_bytes.to_vec(),
    })
}

/// Validate a monotonic transition from the last accepted head.
pub fn verify_transition(
    accepted: Option<&AcceptedRelease>,
    head: &ReleaseHead,
    digest: [u8; 32],
) -> Result<AcceptedRelease, UpdateError> {
    let version = ReleaseVersion::parse(&head.version).map_err(|_| UpdateError::InvalidVersion)?;
    if let Some(accepted) = accepted {
        if head.epoch <= accepted.epoch {
            return Err(UpdateError::NotNewer);
        }
        let previous = head
            .previous_head_blake3
            .as_deref()
            .ok_or(UpdateError::PreviousHeadMismatch)?;
        let previous = decode_hex_32(previous, "previous_head_blake3")?;
        if previous != accepted.head_hash {
            return Err(UpdateError::PreviousHeadMismatch);
        }
    }
    Ok(AcceptedRelease {
        epoch: head.epoch,
        head_hash: digest,
        version,
    })
}

/// Verify downloaded asset bytes against a signed asset entry.
pub fn verify_asset(asset: &ReleaseAsset, bytes: &[u8]) -> Result<(), UpdateError> {
    if bytes.len() as u64 != asset.size {
        return Err(UpdateError::AssetSizeMismatch);
    }
    let expected = decode_hex_32(&asset.blake3, "asset.blake3")?;
    let actual = *blake3::hash(bytes).as_bytes();
    if actual != expected {
        return Err(UpdateError::AssetHashMismatch);
    }
    Ok(())
}

/// Encode bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Decode exactly 32 bytes from lowercase hex.
pub fn decode_hex_32(value: &str, field: &'static str) -> Result<[u8; 32], UpdateError> {
    let bytes = decode_hex_exact(value, field)?;
    bytes.try_into().map_err(|_| UpdateError::InvalidHex(field))
}

fn decode_hex_64(value: &str, field: &'static str) -> Result<[u8; 64], UpdateError> {
    let bytes = decode_hex_exact(value, field)?;
    bytes.try_into().map_err(|_| UpdateError::InvalidHex(field))
}

fn decode_hex_exact(value: &str, field: &'static str) -> Result<Vec<u8>, UpdateError> {
    if value.len() % 2 != 0 {
        return Err(UpdateError::InvalidHex(field));
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    let bytes = value.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let high = decode_nibble(pair[0]).ok_or(UpdateError::InvalidHex(field))?;
        let low = decode_nibble(pair[1]).ok_or(UpdateError::InvalidHex(field))?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

fn decode_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

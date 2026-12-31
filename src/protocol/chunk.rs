//! Authenticated raw-chunk descriptors and room/epoch chunk manifests.
//!
//! Compaction stores immutable compressed chunks whose bytes are addressed by
//! `(segment_id, chunk_offset, stored_len, stored_checksum)`. This module binds
//! those fields to a room/day epoch manifest Merkle root and a signature so a
//! client can resume a `.part` file from any server or peer without allowing a
//! server to substitute a different chunk.

use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

const CHUNK_LEAF_DOMAIN: &[u8] = b"toloo-chunk-leaf-v1:";
const CHUNK_NODE_DOMAIN: &[u8] = b"toloo-chunk-node-v1:";
const CHUNK_DESCRIPTOR_DOMAIN: &[u8] = b"toloo-chunk-descriptor-v1:";
const CHUNK_MANIFEST_DOMAIN: &[u8] = b"toloo-room-chunk-manifest-v1:";

/// Chunk descriptor wire version.
pub const CHUNK_DESCRIPTOR_VERSION: u8 = 1;
/// Maximum Merkle proof depth accepted from peers.
pub const MAX_CHUNK_MERKLE_PROOF: usize = 32;

/// Descriptor/manifest authentication errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChunkAuthError {
    InvalidField(&'static str),
    InvalidSignature,
    ManifestRootMismatch,
    MerkleProof,
    UnsupportedVersion(u8),
}

impl fmt::Display for ChunkAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField(field) => write!(f, "invalid chunk descriptor field: {field}"),
            Self::InvalidSignature => f.write_str("invalid chunk descriptor signature"),
            Self::ManifestRootMismatch => f.write_str("chunk manifest root mismatch"),
            Self::MerkleProof => f.write_str("invalid chunk Merkle inclusion proof"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported chunk descriptor version {version}")
            }
        }
    }
}

impl std::error::Error for ChunkAuthError {}

/// Authenticated immutable raw chunk descriptor bound to a room epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkDescriptor {
    /// Room ID or rotating room/stream tag.
    pub room_or_tag: [u8; 32],
    /// Room archive epoch (the UTC archive bucket day).
    pub room_epoch: u64,
    /// Merkle root over all descriptors in `(room_or_tag, room_epoch)`.
    pub manifest_root: [u8; 32],
    pub segment_id: u64,
    pub bucket_day: i64,
    pub stream_id: [u8; 32],
    pub min_timestamp_ms: u64,
    pub max_timestamp_ms: u64,
    pub chunk_offset: u64,
    pub stored_len: u32,
    pub raw_len: u32,
    pub record_count: u32,
    pub compressed: bool,
    pub stored_checksum: [u8; 32],
    pub merkle_root: [u8; 32],
}

impl ChunkDescriptor {
    pub fn validate(&self) -> Result<(), ChunkAuthError> {
        if self.room_or_tag == [0u8; 32]
            || self.stream_id == [0u8; 32]
            || self.room_epoch == 0
            || self.segment_id == 0
            || self.stored_len == 0
            || self.raw_len == 0
            || self.record_count == 0
            || self.stored_checksum == [0u8; 32]
            || self.merkle_root == [0u8; 32]
            || self.manifest_root == [0u8; 32]
        {
            return Err(ChunkAuthError::InvalidField("chunk descriptor"));
        }
        if self.stream_id != self.room_or_tag {
            return Err(ChunkAuthError::InvalidField("stream/room mismatch"));
        }
        if self.bucket_day < 0 || self.bucket_day as u64 != self.room_epoch {
            return Err(ChunkAuthError::InvalidField("room epoch"));
        }
        if self.min_timestamp_ms > self.max_timestamp_ms {
            return Err(ChunkAuthError::InvalidField("timestamp range"));
        }
        Ok(())
    }

    fn update_core(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.room_or_tag);
        hasher.update(&self.room_epoch.to_le_bytes());
        hasher.update(&self.segment_id.to_le_bytes());
        hasher.update(&self.bucket_day.to_le_bytes());
        hasher.update(&self.stream_id);
        hasher.update(&self.min_timestamp_ms.to_le_bytes());
        hasher.update(&self.max_timestamp_ms.to_le_bytes());
        hasher.update(&self.chunk_offset.to_le_bytes());
        hasher.update(&self.stored_len.to_le_bytes());
        hasher.update(&self.raw_len.to_le_bytes());
        hasher.update(&self.record_count.to_le_bytes());
        hasher.update(&[u8::from(self.compressed)]);
        hasher.update(&self.stored_checksum);
        hasher.update(&self.merkle_root);
    }

    /// Merkle leaf digest for this descriptor (excluding its own manifest root).
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(CHUNK_LEAF_DOMAIN);
        hasher.update(&[CHUNK_DESCRIPTOR_VERSION]);
        self.update_core(&mut hasher);
        *hasher.finalize().as_bytes()
    }

    /// Bytes covered by an Ed25519 descriptor signature.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(CHUNK_DESCRIPTOR_DOMAIN);
        hasher.update(&[CHUNK_DESCRIPTOR_VERSION]);
        self.update_core(&mut hasher);
        hasher.update(&self.manifest_root);
        *hasher.finalize().as_bytes()
    }

    pub fn sign(self, signer: &SigningKey) -> AuthenticatedChunkDescriptor {
        let signature = signer.sign(&self.signing_digest()).to_bytes();
        AuthenticatedChunkDescriptor {
            descriptor: self,
            signer: signer.verifying_key().to_bytes(),
            signature,
        }
    }
}

/// Compute the manifest Merkle root for a set of chunk descriptors.
pub fn compute_manifest_root(descriptors: &[ChunkDescriptor]) -> [u8; 32] {
    if descriptors.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<[u8; 32]> = descriptors.iter().map(ChunkDescriptor::leaf_hash).collect();
    level.sort_unstable();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut hasher = blake3::Hasher::new();
            hasher.update(CHUNK_NODE_DOMAIN);
            hasher.update(&pair[0]);
            hasher.update(pair.get(1).unwrap_or(&pair[0]));
            next.push(*hasher.finalize().as_bytes());
        }
        level = next;
    }
    level[0]
}

/// A descriptor plus signer identity and Ed25519 signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatedChunkDescriptor {
    pub descriptor: ChunkDescriptor,
    pub signer: [u8; 32],
    pub signature: [u8; 64],
}

impl AuthenticatedChunkDescriptor {
    pub fn sign(descriptor: ChunkDescriptor, signer: &SigningKey) -> Result<Self, ChunkAuthError> {
        descriptor.validate()?;
        Ok(descriptor.sign(signer))
    }

    /// Verify shape, signature, optional pinned signer, and optional pinned
    /// room/epoch manifest root.
    pub fn verify(
        &self,
        expected_signer: Option<[u8; 32]>,
        expected_manifest_root: Option<[u8; 32]>,
    ) -> Result<(), ChunkAuthError> {
        self.descriptor.validate()?;
        if self.signer == [0u8; 32] {
            return Err(ChunkAuthError::InvalidField("signer"));
        }
        if let Some(expected) = expected_signer
            && expected != self.signer
        {
            return Err(ChunkAuthError::InvalidSignature);
        }
        if let Some(root) = expected_manifest_root
            && root != self.descriptor.manifest_root
        {
            return Err(ChunkAuthError::ManifestRootMismatch);
        }
        let key =
            VerifyingKey::from_bytes(&self.signer).map_err(|_| ChunkAuthError::InvalidSignature)?;
        let signature = Signature::from_bytes(&self.signature);
        key.verify_strict(&self.descriptor.signing_digest(), &signature)
            .map_err(|_| ChunkAuthError::InvalidSignature)
    }
}

/// A Merkle inclusion proof for one descriptor leaf in a room/epoch manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkMerkleProof {
    pub leaf_index: u32,
    pub siblings: Vec<[u8; 32]>,
}

/// Signed manifest for all archive chunks of a room/stream on one epoch day.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomChunkManifest {
    pub room_or_tag: [u8; 32],
    pub room_epoch: u64,
    pub manifest_root: [u8; 32],
    pub descriptors: Vec<ChunkDescriptor>,
    pub signer: [u8; 32],
    pub signature: [u8; 64],
}

impl RoomChunkManifest {
    /// Build an unsigned manifest and bind every descriptor to its root.
    pub fn new(
        room_or_tag: [u8; 32],
        room_epoch: u64,
        mut descriptors: Vec<ChunkDescriptor>,
    ) -> Result<Self, ChunkAuthError> {
        if room_or_tag == [0u8; 32] || room_epoch == 0 {
            return Err(ChunkAuthError::InvalidField("manifest room/epoch"));
        }
        descriptors.sort_by_key(|d| (d.segment_id, d.chunk_offset, d.stored_len));
        let root = compute_manifest_root(&descriptors);
        if root == [0u8; 32] {
            return Err(ChunkAuthError::InvalidField("empty manifest"));
        }
        for descriptor in &mut descriptors {
            if descriptor.room_or_tag != room_or_tag
                || descriptor.room_epoch != room_epoch
                || descriptor.stream_id != room_or_tag
            {
                return Err(ChunkAuthError::InvalidField(
                    "manifest descriptor room/epoch",
                ));
            }
            descriptor.manifest_root = root;
        }
        Ok(Self {
            room_or_tag,
            room_epoch,
            manifest_root: root,
            descriptors,
            signer: [0u8; 32],
            signature: [0u8; 64],
        })
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(CHUNK_MANIFEST_DOMAIN);
        hasher.update(&[CHUNK_DESCRIPTOR_VERSION]);
        hasher.update(&self.room_or_tag);
        hasher.update(&self.room_epoch.to_le_bytes());
        hasher.update(&self.manifest_root);
        hasher.update(&(self.descriptors.len() as u32).to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    pub fn sign(&mut self, signer: &SigningKey) -> Result<(), ChunkAuthError> {
        let root = compute_manifest_root(&self.descriptors);
        if root != self.manifest_root || root == [0u8; 32] {
            return Err(ChunkAuthError::ManifestRootMismatch);
        }
        for descriptor in &self.descriptors {
            descriptor.validate()?;
            if descriptor.manifest_root != self.manifest_root {
                return Err(ChunkAuthError::ManifestRootMismatch);
            }
        }
        self.signer = signer.verifying_key().to_bytes();
        self.signature = signer.sign(&self.signing_digest()).to_bytes();
        Ok(())
    }

    pub fn verify(&self, expected_signer: Option<[u8; 32]>) -> Result<(), ChunkAuthError> {
        if self.room_or_tag == [0u8; 32] || self.room_epoch == 0 || self.descriptors.is_empty() {
            return Err(ChunkAuthError::InvalidField("manifest"));
        }
        if self.signer == [0u8; 32] {
            return Err(ChunkAuthError::InvalidSignature);
        }
        if let Some(expected) = expected_signer
            && expected != self.signer
        {
            return Err(ChunkAuthError::InvalidSignature);
        }
        let root = compute_manifest_root(&self.descriptors);
        if root != self.manifest_root {
            return Err(ChunkAuthError::ManifestRootMismatch);
        }
        for descriptor in &self.descriptors {
            descriptor.validate()?;
            if descriptor.manifest_root != self.manifest_root
                || descriptor.room_or_tag != self.room_or_tag
                || descriptor.room_epoch != self.room_epoch
                || descriptor.stream_id != self.room_or_tag
            {
                return Err(ChunkAuthError::ManifestRootMismatch);
            }
        }
        let key =
            VerifyingKey::from_bytes(&self.signer).map_err(|_| ChunkAuthError::InvalidSignature)?;
        key.verify_strict(
            &self.signing_digest(),
            &Signature::from_bytes(&self.signature),
        )
        .map_err(|_| ChunkAuthError::InvalidSignature)
    }

    pub fn proof(&self, index: usize) -> Option<ChunkMerkleProof> {
        let descriptor = self.descriptors.get(index)?;
        let leaf = descriptor.leaf_hash();
        let mut leaves: Vec<[u8; 32]> = self
            .descriptors
            .iter()
            .map(ChunkDescriptor::leaf_hash)
            .collect();
        leaves.sort_unstable();
        let mut position = leaves.iter().position(|candidate| *candidate == leaf)?;
        let leaf_index = position as u32;
        let mut siblings = Vec::new();
        let mut level = leaves;
        while level.len() > 1 {
            let sibling_index = if position % 2 == 0 {
                (position + 1).min(level.len() - 1)
            } else {
                position - 1
            };
            siblings.push(level[sibling_index]);
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            for pair in level.chunks(2) {
                let mut hasher = blake3::Hasher::new();
                hasher.update(CHUNK_NODE_DOMAIN);
                hasher.update(&pair[0]);
                hasher.update(pair.get(1).unwrap_or(&pair[0]));
                next.push(*hasher.finalize().as_bytes());
            }
            level = next;
            position /= 2;
        }
        Some(ChunkMerkleProof {
            leaf_index,
            siblings,
        })
    }

    /// Verify a descriptor leaf against an explicit manifest root and proof.
    pub fn verify_proof(
        descriptor: &ChunkDescriptor,
        root: [u8; 32],
        proof: &ChunkMerkleProof,
    ) -> Result<(), ChunkAuthError> {
        if proof.siblings.len() > MAX_CHUNK_MERKLE_PROOF || descriptor.manifest_root != root {
            return Err(ChunkAuthError::MerkleProof);
        }
        let mut hash = descriptor.leaf_hash();
        let mut index = proof.leaf_index as usize;
        for sibling in &proof.siblings {
            let mut hasher = blake3::Hasher::new();
            hasher.update(CHUNK_NODE_DOMAIN);
            if index % 2 == 0 {
                hasher.update(&hash);
                hasher.update(sibling);
            } else {
                hasher.update(sibling);
                hasher.update(&hash);
            }
            hash = *hasher.finalize().as_bytes();
            index /= 2;
        }
        if index == 0 && hash == root {
            Ok(())
        } else {
            Err(ChunkAuthError::MerkleProof)
        }
    }

    /// Verify a descriptor against this manifest's root and signature.
    pub fn verify_descriptor(
        &self,
        descriptor: &ChunkDescriptor,
        expected_signer: Option<[u8; 32]>,
    ) -> Result<(), ChunkAuthError> {
        self.verify(expected_signer)?;
        descriptor.validate()?;
        if descriptor.manifest_root != self.manifest_root
            || descriptor.room_or_tag != self.room_or_tag
            || descriptor.room_epoch != self.room_epoch
        {
            return Err(ChunkAuthError::ManifestRootMismatch);
        }
        if !self.descriptors.contains(descriptor) {
            return Err(ChunkAuthError::MerkleProof);
        }
        Ok(())
    }

    /// Verify a descriptor leaf against an explicit manifest root and proof.
    pub fn verify_proof(
        descriptor: &ChunkDescriptor,
        root: [u8; 32],
        proof: &ChunkMerkleProof,
    ) -> Result<(), ChunkAuthError> {
        if proof.siblings.len() > MAX_CHUNK_MERKLE_PROOF
            || descriptor.manifest_root != root
            || proof.leaf_index as usize >= 1usize << proof.siblings.len().min(30)
        {
            return Err(ChunkAuthError::MerkleProof);
        }
        let mut hash = descriptor.leaf_hash();
        let mut index = proof.leaf_index as usize;
        let mut pending: Vec<[u8; 32]> = proof.siblings.clone();
        let mut level_size = (index + 1).next_power_of_two().max(2);
        while !pending.is_empty() {
            let sibling = pending.remove(0);
            let mut hasher = blake3::Hasher::new();
            hasher.update(CHUNK_NODE_DOMAIN);
            if index % 2 == 0 {
                hasher.update(&hash);
                if index + 1 < level_size && descriptor.manifest_root == root {
                    // A right sibling is provided by the proof; for an odd
                    // trailing leaf the prover supplies the leaf itself.
                    hasher.update(&[1]);
                    hasher.update(&sibling);
                } else {
                    hasher.update(&[0]);
                    hasher.update(&hash);
                }
            } else {
                hasher.update(&sibling);
                hasher.update(&[1]);
                hasher.update(&hash);
            }
            hash = *hasher.finalize().as_bytes();
            index /= 2;
            level_size = level_size.div_ceil(2).max(1);
        }
        if hash == root {
            Ok(())
        } else {
            Err(ChunkAuthError::MerkleProof)
        }
    }
}

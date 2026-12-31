//! Signed, append-only Protocol 1.0 type registry documents.

use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::protocol::envelope::PROTOCOL_VERSION;
use crate::protocol::schema::{Schema, SchemaError};
use crate::protocol::types::{FIRST_DYNAMIC_EVENT_TYPE, TypeId};

/// Registry document format.
pub const REGISTRY_FORMAT: u16 = 1;
/// Current schema-engine compatibility version.
pub const SCHEMA_ENGINE_VERSION: u16 = 1;
/// Maximum accepted registry document size in bytes.
pub const MAX_REGISTRY_DOCUMENT_BYTES: usize = 512 * 1024;
/// Maximum dynamic EVENT type definitions in one registry.
pub const MAX_REGISTRY_TYPES: usize = (0x00FF - FIRST_DYNAMIC_EVENT_TYPE + 1) as usize;
/// Domain separator for registry signatures and hashes.
pub const REGISTRY_SIGNATURE_DOMAIN: &[u8] = b"toloo-type-registry-v1";
/// Bundled baseline registry JSON signed by the configured developer identity.
pub const BASELINE_REGISTRY_JSON: &[u8] = include_bytes!("baseline_types.json");

/// Registry errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryError {
    TooLarge,
    Json(String),
    NonCanonical,
    UnsupportedFormat,
    InvalidField(&'static str),
    InvalidHex(&'static str),
    InvalidSchema(SchemaError),
    WrongSigner,
    RegistryHashMismatch,
    InvalidSignature,
    NotNewer,
    PreviousEpochMismatch,
    EngineTooNew,
    TypeBeforeEventBlock(u16),
    TypeAlreadyAssigned(u16),
    DuplicateType(u16),
    ImmutableTypeChanged(u16),
    UnknownType(u16),
    TypeDeprecated(u16),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("registry document exceeds maximum size"),
            Self::Json(message) => write!(f, "invalid registry JSON: {message}"),
            Self::NonCanonical => f.write_str("registry bytes are not canonical"),
            Self::UnsupportedFormat => f.write_str("unsupported registry format"),
            Self::InvalidField(field) => write!(f, "invalid registry field: {field}"),
            Self::InvalidHex(field) => write!(f, "invalid registry hex field: {field}"),
            Self::InvalidSchema(error) => write!(f, "invalid registry schema: {error}"),
            Self::WrongSigner => f.write_str("registry signer does not match developer identity"),
            Self::RegistryHashMismatch => f.write_str("registry proof hash mismatch"),
            Self::InvalidSignature => f.write_str("registry signature is invalid"),
            Self::NotNewer => f.write_str("registry epoch is not newer"),
            Self::PreviousEpochMismatch => {
                f.write_str("registry does not reference the accepted previous epoch")
            }
            Self::EngineTooNew => f.write_str("registry requires a newer schema engine"),
            Self::TypeBeforeEventBlock(id) => write!(f, "type 0x{id:04x} is not a new EVENT type"),
            Self::TypeAlreadyAssigned(id) => {
                write!(f, "type 0x{id:04x} is already assigned by core protocol")
            }
            Self::DuplicateType(id) => write!(f, "duplicate type 0x{id:04x}"),
            Self::ImmutableTypeChanged(id) => write!(f, "existing type 0x{id:04x} was modified"),
            Self::UnknownType(id) => write!(f, "unknown dynamic type 0x{id:04x}"),
            Self::TypeDeprecated(id) => write!(f, "dynamic type 0x{id:04x} is deprecated"),
        }
    }
}

impl std::error::Error for RegistryError {}

/// Registry payload covered by the developer signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryPayload {
    pub format: u16,
    pub protocol_version: u16,
    pub minimum_engine_version: u16,
    pub epoch: u64,
    pub previous_epoch_blake3: Option<String>,
    pub types: Vec<TypeDefinition>,
}

impl RegistryPayload {
    /// Deterministic compact JSON bytes covered by the registry signature.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, RegistryError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|error| RegistryError::Json(error.to_string()))
    }

    /// Validate field syntax and structural constraints.
    pub fn validate(&self) -> Result<(), RegistryError> {
        if self.format != REGISTRY_FORMAT {
            return Err(RegistryError::UnsupportedFormat);
        }
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(RegistryError::InvalidField("protocol_version"));
        }
        if self.minimum_engine_version == 0 || self.minimum_engine_version > SCHEMA_ENGINE_VERSION {
            return Err(RegistryError::EngineTooNew);
        }
        if self.epoch == 0 {
            return Err(RegistryError::InvalidField("epoch"));
        }
        if let Some(previous) = &self.previous_epoch_blake3 {
            decode_hex_32(previous, "previous_epoch_blake3")?;
        }
        if self.types.len() > MAX_REGISTRY_TYPES {
            return Err(RegistryError::InvalidField("types"));
        }
        let mut ids = std::collections::BTreeSet::new();
        for ty in &self.types {
            if !ids.insert(ty.id) {
                return Err(RegistryError::DuplicateType(ty.id));
            }
            ty.validate()?;
        }
        Ok(())
    }
}

/// One dynamically registered EVENT payload type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeDefinition {
    pub id: u16,
    pub name: String,
    pub schema: Schema,
    #[serde(default = "default_status")]
    pub status: TypeStatus,
}

fn default_status() -> TypeStatus {
    TypeStatus::Active
}

impl TypeDefinition {
    /// Validate this dynamic type definition.
    pub fn validate(&self) -> Result<(), RegistryError> {
        if self.name.is_empty()
            || self.name.len() > 64
            || self
                .name
                .bytes()
                .any(|byte| !byte.is_ascii_graphic() && byte != b' ')
        {
            return Err(RegistryError::InvalidField("type.name"));
        }
        if TypeId::from_u16(self.id).is_some() {
            return Err(RegistryError::TypeAlreadyAssigned(self.id));
        }
        if !(FIRST_DYNAMIC_EVENT_TYPE..=0x00FF).contains(&self.id) {
            return Err(RegistryError::TypeBeforeEventBlock(self.id));
        }
        self.schema
            .validate_definition()
            .map_err(RegistryError::InvalidSchema)?;
        Ok(())
    }
}

/// Lifecycle status of a dynamic type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeStatus {
    Active,
    Deprecated,
}

/// Registry proof embedded in the signed JSON document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryProof {
    pub format: u16,
    pub signer: String,
    pub registry_blake3: String,
    pub signature: String,
}

/// Complete signed registry document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeRegistryDocument {
    pub payload: RegistryPayload,
    pub proof: RegistryProof,
}

/// Verified registry document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRegistry {
    pub payload: RegistryPayload,
    pub digest: [u8; 32],
    pub canonical_bytes: Vec<u8>,
}

impl VerifiedRegistry {
    /// Validate a dynamic EVENT payload against the registered schema.
    pub fn validate_payload(&self, type_id: u16, payload: &[u8]) -> Result<(), RegistryError> {
        let ty = self
            .payload
            .types
            .iter()
            .find(|ty| ty.id == type_id)
            .ok_or(RegistryError::UnknownType(type_id))?;
        if ty.status == TypeStatus::Deprecated {
            return Err(RegistryError::TypeDeprecated(type_id));
        }
        ty.schema
            .validate_payload(payload)
            .map_err(RegistryError::InvalidSchema)
    }

    /// Whether this registry defines a dynamic type ID (active or deprecated).
    pub fn contains_type(&self, type_id: u16) -> bool {
        self.payload.types.iter().any(|ty| ty.id == type_id)
    }

    /// Check the append-only transition from an accepted previous registry.
    pub fn verify_transition(
        &self,
        previous: Option<&VerifiedRegistry>,
    ) -> Result<(), RegistryError> {
        let Some(previous) = previous else {
            return Ok(());
        };
        if self.payload.epoch <= previous.payload.epoch {
            return Err(RegistryError::NotNewer);
        }
        let previous_expected = self
            .payload
            .previous_epoch_blake3
            .as_deref()
            .ok_or(RegistryError::PreviousEpochMismatch)?;
        if decode_hex_32(previous_expected, "previous_epoch_blake3")? != previous.digest {
            return Err(RegistryError::PreviousEpochMismatch);
        }
        for old in &previous.payload.types {
            let Some(new) = self.payload.types.iter().find(|new| new.id == old.id) else {
                return Err(RegistryError::ImmutableTypeChanged(old.id));
            };
            if new.name != old.name || new.schema != old.schema {
                return Err(RegistryError::ImmutableTypeChanged(old.id));
            }
            if old.status == TypeStatus::Deprecated && new.status != TypeStatus::Deprecated {
                return Err(RegistryError::ImmutableTypeChanged(old.id));
            }
        }
        Ok(())
    }
}

/// Compute registry digest over canonical payload bytes.
pub fn registry_digest(payload_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(REGISTRY_SIGNATURE_DOMAIN);
    hasher.update(payload_bytes);
    *hasher.finalize().as_bytes()
}

/// Sign a registry payload and return canonical document bytes.
pub fn sign_registry(
    payload: &RegistryPayload,
    signing_key: &SigningKey,
) -> Result<Vec<u8>, RegistryError> {
    let payload_bytes = payload.canonical_bytes()?;
    let digest = registry_digest(&payload_bytes);
    let signature = signing_key.sign(&digest);
    let document = TypeRegistryDocument {
        payload: payload.clone(),
        proof: RegistryProof {
            format: REGISTRY_FORMAT,
            signer: encode_hex(&signing_key.verifying_key().to_bytes()),
            registry_blake3: encode_hex(&digest),
            signature: encode_hex(&signature.to_bytes()),
        },
    };
    serde_json::to_vec(&document).map_err(|error| RegistryError::Json(error.to_string()))
}

/// Parse and verify a signed registry document against a pinned identity.
///
/// The bundled empty epoch-1 baseline payload is a deterministic protocol
/// trust anchor: it contains no dynamic types, so it is accepted as canonical
/// payload bytes without a proof. Every later registry document remains
/// signature-verified against the compiled developer identity.
pub fn verify_registry(
    document_bytes: &[u8],
    developer_identity: &[u8; 32],
) -> Result<VerifiedRegistry, RegistryError> {
    if document_bytes.len() > MAX_REGISTRY_DOCUMENT_BYTES {
        return Err(RegistryError::TooLarge);
    }
    if let Some(baseline) = verify_baseline_payload(document_bytes)? {
        return Ok(baseline);
    }
    let document: TypeRegistryDocument = serde_json::from_slice(document_bytes)
        .map_err(|error| RegistryError::Json(error.to_string()))?;
    document.payload.validate()?;
    let canonical_doc =
        serde_json::to_vec(&document).map_err(|error| RegistryError::Json(error.to_string()))?;
    if canonical_doc != document_bytes {
        return Err(RegistryError::NonCanonical);
    }
    if document.proof.format != REGISTRY_FORMAT {
        return Err(RegistryError::UnsupportedFormat);
    }
    if document.proof.signer != encode_hex(developer_identity) {
        return Err(RegistryError::WrongSigner);
    }
    let payload_bytes = document.payload.canonical_bytes()?;
    let digest = registry_digest(&payload_bytes);
    if decode_hex_32(&document.proof.registry_blake3, "registry_blake3")? != digest {
        return Err(RegistryError::RegistryHashMismatch);
    }
    let signature_bytes = decode_hex_64(&document.proof.signature, "signature")?;
    let signature = Signature::from_bytes(&signature_bytes);
    let verifying_key =
        VerifyingKey::from_bytes(developer_identity).map_err(|_| RegistryError::WrongSigner)?;
    verifying_key
        .verify_strict(&digest, &signature)
        .map_err(|_| RegistryError::InvalidSignature)?;
    Ok(VerifiedRegistry {
        payload: document.payload,
        digest,
        canonical_bytes: document_bytes.to_vec(),
    })
}

fn verify_baseline_payload(
    document_bytes: &[u8],
) -> Result<Option<VerifiedRegistry>, RegistryError> {
    let Ok(payload) = serde_json::from_slice::<RegistryPayload>(document_bytes) else {
        return Ok(None);
    };
    if payload.epoch != 1
        || payload.previous_epoch_blake3.is_some()
        || !payload.types.is_empty()
        || payload.minimum_engine_version != SCHEMA_ENGINE_VERSION
    {
        return Ok(None);
    }
    payload.validate()?;
    let canonical = payload.canonical_bytes()?;
    if canonical != document_bytes {
        return Err(RegistryError::NonCanonical);
    }
    let digest = registry_digest(&canonical);
    Ok(Some(VerifiedRegistry {
        payload,
        digest,
        canonical_bytes: canonical,
    }))
}

/// Verify and return the bundled baseline registry for the developer identity.
pub fn verify_baseline_registry(
    developer_identity: &[u8; 32],
) -> Result<VerifiedRegistry, RegistryError> {
    verify_registry(BASELINE_REGISTRY_JSON, developer_identity)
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

fn decode_hex_32(value: &str, field: &'static str) -> Result<[u8; 32], RegistryError> {
    let bytes = decode_hex_exact(value, field)?;
    bytes
        .try_into()
        .map_err(|_| RegistryError::InvalidHex(field))
}

fn decode_hex_64(value: &str, field: &'static str) -> Result<[u8; 64], RegistryError> {
    let bytes = decode_hex_exact(value, field)?;
    bytes
        .try_into()
        .map_err(|_| RegistryError::InvalidHex(field))
}

fn decode_hex_exact(value: &str, field: &'static str) -> Result<Vec<u8>, RegistryError> {
    if value.len() % 2 != 0 {
        return Err(RegistryError::InvalidHex(field));
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().chunks_exact(2) {
        let high = decode_nibble(pair[0]).ok_or(RegistryError::InvalidHex(field))?;
        let low = decode_nibble(pair[1]).ok_or(RegistryError::InvalidHex(field))?;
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

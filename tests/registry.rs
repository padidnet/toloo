use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use toloo::protocol::asset::{ASSET_FORMAT_WEBP, AssetSource};
use toloo::protocol::registry::{
    MAX_REGISTRY_DOCUMENT_BYTES, REGISTRY_FORMAT, RegistryError, RegistryPayload, RegistryProof,
    SCHEMA_ENGINE_VERSION, TypeDefinition, TypeRegistryDocument, TypeStatus, encode_hex,
    registry_digest, sign_registry, verify_baseline_registry, verify_registry,
};
use toloo::protocol::schema::{FieldKind, FieldSchema, MAX_SCHEMA_DEPTH, Schema, SchemaError};
use toloo::update::registry_store::{
    REGISTRY_ACTIVE_FILE, REGISTRY_PREVIOUS_FILE, RegistryStore, RegistryStoreError,
};

fn test_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn other_key() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

fn gadget_schema() -> Schema {
    Schema {
        fields: vec![
            FieldSchema {
                name: "id".to_owned(),
                optional: false,
                kind: FieldKind::U32,
            },
            FieldSchema {
                name: "label".to_owned(),
                optional: false,
                kind: FieldKind::Utf8 { max_len: 16 },
            },
            FieldSchema {
                name: "mode".to_owned(),
                optional: true,
                kind: FieldKind::U8Enum {
                    values: vec![1, 2, 3],
                },
            },
            FieldSchema {
                name: "tags".to_owned(),
                optional: false,
                kind: FieldKind::Array {
                    items: Box::new(FieldKind::U8Enum {
                        values: vec![10, 20],
                    }),
                    max_items: 3,
                },
            },
            FieldSchema {
                name: "digest".to_owned(),
                optional: false,
                kind: FieldKind::Hash32,
            },
        ],
    }
}

fn gadget_payload() -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&7u32.to_le_bytes());
    payload.extend_from_slice(&2u16.to_le_bytes());
    payload.extend_from_slice(b"ok");
    payload.push(1);
    payload.push(2);
    payload.push(2);
    payload.push(10);
    payload.push(20);
    payload.extend_from_slice(&[0xab; 32]);
    payload
}

fn registry_payload(
    epoch: u64,
    previous: Option<[u8; 32]>,
    types: Vec<TypeDefinition>,
) -> RegistryPayload {
    RegistryPayload {
        format: REGISTRY_FORMAT,
        protocol_version: 1,
        minimum_engine_version: 1,
        epoch,
        previous_epoch_blake3: previous.map(|digest| encode_hex(&digest)),
        types,
    }
}

fn signed_registry(epoch: u64, previous: Option<[u8; 32]>) -> (Vec<u8>, [u8; 32]) {
    let payload = registry_payload(
        epoch,
        previous,
        vec![TypeDefinition {
            id: 0x000B,
            name: "Gadget".to_owned(),
            schema: gadget_schema(),
            status: TypeStatus::Active,
        }],
    );
    let bytes = sign_registry(&payload, &test_key()).unwrap();
    let verified = verify_registry(&bytes, &TEST_IDENTITY).unwrap();
    (bytes, verified.digest)
}

fn temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "toloo-registry-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn baseline_registry_verifies_and_rejects_wrong_identity() {
    let baseline = verify_baseline_registry(&TEST_IDENTITY).unwrap();
    assert_eq!(baseline.payload.epoch, 1);
    assert_eq!(baseline.payload.previous_epoch_blake3, None);
    assert!(baseline.payload.types.is_empty());
    assert_eq!(baseline.payload.minimum_engine_version, 1);

    let wrong_identity = other_key().verifying_key().to_bytes();
    let wrong_baseline = verify_baseline_registry(&wrong_identity).unwrap();
    assert_eq!(wrong_baseline.digest, baseline.digest);
    assert_eq!(wrong_baseline.payload, baseline.payload);
}

#[test]
fn schema_validates_dynamic_payload_fields_and_bounds() {
    let schema = gadget_schema();
    schema.validate_definition().unwrap();
    let valid = gadget_payload();
    schema.validate_payload(&valid).unwrap();

    let mut trailing = valid.clone();
    trailing.push(0);
    assert_eq!(
        schema.validate_payload(&trailing).unwrap_err(),
        SchemaError::TrailingBytes
    );
    assert_eq!(
        schema
            .validate_payload(&valid[..valid.len() - 1])
            .unwrap_err(),
        SchemaError::Truncated
    );

    let mut bad_optional = valid.clone();
    bad_optional[8] = 2;
    assert_eq!(
        schema.validate_payload(&bad_optional).unwrap_err(),
        SchemaError::InvalidValue("optional presence")
    );

    let mut bad_enum = valid.clone();
    bad_enum[9] = 9;
    assert_eq!(
        schema.validate_payload(&bad_enum).unwrap_err(),
        SchemaError::InvalidValue("enum value")
    );

    let mut bad_array = valid.clone();
    bad_array[10] = 4;
    assert_eq!(
        schema.validate_payload(&bad_array).unwrap_err(),
        SchemaError::InvalidValue("array count")
    );

    let mut bad_utf8 = valid.clone();
    bad_utf8[4] = 17;
    assert_eq!(
        schema.validate_payload(&bad_utf8).unwrap_err(),
        SchemaError::InvalidValue("utf8 length")
    );

    let mut invalid_utf8 = valid.clone();
    invalid_utf8[6] = 0xff;
    assert_eq!(
        schema.validate_payload(&invalid_utf8).unwrap_err(),
        SchemaError::InvalidUtf8
    );

    // Optional field absent is encoded as a single zero byte.
    let mut absent = Vec::new();
    absent.extend_from_slice(&7u32.to_le_bytes());
    absent.extend_from_slice(&0u16.to_le_bytes());
    absent.push(0);
    absent.push(0);
    absent.extend_from_slice(&[0xcd; 32]);
    schema.validate_payload(&absent).unwrap();
}

#[test]
fn schema_supports_shared_primitives_and_bitfields() {
    let schema = Schema {
        fields: vec![
            FieldSchema {
                name: "text".to_owned(),
                optional: false,
                kind: FieldKind::Text,
            },
            FieldSchema {
                name: "asset".to_owned(),
                optional: false,
                kind: FieldKind::AssetSource,
            },
            FieldSchema {
                name: "reply".to_owned(),
                optional: false,
                kind: FieldKind::ReplyHeader,
            },
            FieldSchema {
                name: "flags".to_owned(),
                optional: false,
                kind: FieldKind::Bitfield {
                    bits: 16,
                    allowed_mask: 0x0003,
                },
            },
            FieldSchema {
                name: "signature".to_owned(),
                optional: false,
                kind: FieldKind::Signature64,
            },
        ],
    };
    schema.validate_definition().unwrap();

    let mut payload = Vec::new();
    payload.extend_from_slice(&2u16.to_le_bytes());
    payload.extend_from_slice(b"hi");
    payload.push(0);
    let asset = AssetSource::new(
        [0x11; 32],
        ASSET_FORMAT_WEBP,
        Vec::new(),
        vec!["https://example.org/asset.webp".to_owned()],
    )
    .unwrap();
    payload.extend_from_slice(&asset.encode().unwrap());
    payload.extend_from_slice(&[0x42; 36]);
    payload.extend_from_slice(&2u16.to_le_bytes());
    payload.extend_from_slice(&[0x77; 64]);
    schema.validate_payload(&payload).unwrap();

    let flags_offset = payload.len() - 64 - 2;
    let mut bad_flags = payload.clone();
    bad_flags[flags_offset..flags_offset + 2].copy_from_slice(&4u16.to_le_bytes());
    assert_eq!(
        schema.validate_payload(&bad_flags).unwrap_err(),
        SchemaError::InvalidValue("bitfield bits")
    );

    let mut bad_asset = payload.clone();
    bad_asset[5 + 32] = 0x7f;
    assert!(matches!(
        schema.validate_payload(&bad_asset),
        Err(SchemaError::InvalidAssetSource)
    ));
}

#[test]
fn schema_definitions_reject_invalid_or_unbounded_shapes() {
    let empty = Schema { fields: vec![] };
    assert!(matches!(
        empty.validate_definition(),
        Err(SchemaError::InvalidSchema(_))
    ));

    let duplicate = Schema {
        fields: vec![
            FieldSchema {
                name: "x".to_owned(),
                optional: false,
                kind: FieldKind::U8,
            },
            FieldSchema {
                name: "x".to_owned(),
                optional: false,
                kind: FieldKind::U8,
            },
        ],
    };
    assert!(matches!(
        duplicate.validate_definition(),
        Err(SchemaError::InvalidSchema(_))
    ));

    let mut nested = FieldKind::U8;
    for _ in 0..=MAX_SCHEMA_DEPTH {
        nested = FieldKind::Array {
            items: Box::new(nested),
            max_items: 1,
        };
    }
    let too_deep = Schema {
        fields: vec![FieldSchema {
            name: "deep".to_owned(),
            optional: false,
            kind: nested,
        }],
    };
    assert_eq!(
        too_deep.validate_definition().unwrap_err(),
        SchemaError::TooDeep
    );

    for kind in [
        FieldKind::Bytes { len: 0 },
        FieldKind::Bytes { len: 4096 },
        FieldKind::Utf8 { max_len: 4000 },
        FieldKind::Array {
            items: Box::new(FieldKind::U8),
            max_items: 0,
        },
        FieldKind::U8Enum { values: vec![] },
        FieldKind::U8Enum { values: vec![1, 1] },
        FieldKind::Bitfield {
            bits: 7,
            allowed_mask: 1,
        },
        FieldKind::Bitfield {
            bits: 8,
            allowed_mask: 0x100,
        },
    ] {
        let schema = Schema {
            fields: vec![FieldSchema {
                name: "field".to_owned(),
                optional: false,
                kind,
            }],
        };
        assert!(matches!(
            schema.validate_definition(),
            Err(SchemaError::InvalidSchema(_))
        ));
    }

    let typed_arrays = Schema {
        fields: vec![FieldSchema {
            name: "blobs".to_owned(),
            optional: false,
            kind: FieldKind::Array {
                items: Box::new(FieldKind::BytesVar { max_len: 200 }),
                max_items: 64,
            },
        }],
    };
    assert!(matches!(
        typed_arrays.validate_definition(),
        Err(SchemaError::InvalidSchema(_))
    ));
}

#[test]
fn signed_dynamic_registry_validates_payloads_without_recompiling() {
    let (bytes, _) = signed_registry(2, None);
    let verified = verify_registry(&bytes, &TEST_IDENTITY).unwrap();
    assert!(verified.contains_type(0x000B));
    assert_eq!(verified.payload.types[0].name, "Gadget");
    verified
        .validate_payload(0x000B, &gadget_payload())
        .unwrap();
    assert_eq!(
        verified.validate_payload(0x000C, b"").unwrap_err(),
        RegistryError::UnknownType(0x000C)
    );
    assert!(matches!(
        verified.validate_payload(0x000B, b"\x00"),
        Err(RegistryError::InvalidSchema(_))
    ));
}

#[test]
fn registry_rejects_tampering_noncanonical_unknown_fields_and_wrong_signers() {
    let (bytes, _) = signed_registry(2, None);
    let verified = verify_registry(&bytes, &TEST_IDENTITY).unwrap();

    // Same-length payload mutation keeps canonical shape but breaks the hash proof.
    let mut mutated = bytes.clone();
    let position = mutated
        .windows(b"Gadget".len())
        .position(|window| window == b"Gadget")
        .unwrap();
    mutated[position] = b'H';
    assert_eq!(
        verify_registry(&mutated, &TEST_IDENTITY).unwrap_err(),
        RegistryError::RegistryHashMismatch
    );

    // Pretty-printed canonical-equivalent JSON is rejected as non-canonical.
    let document: TypeRegistryDocument = serde_json::from_slice(&bytes).unwrap();
    let pretty = serde_json::to_vec_pretty(&document).unwrap();
    assert_eq!(
        verify_registry(&pretty, &TEST_IDENTITY).unwrap_err(),
        RegistryError::NonCanonical
    );

    // Re-signed by a non-developer identity.
    let wrong_key = other_key();
    let wrong_bytes = sign_registry(&document.payload, &wrong_key).unwrap();
    assert_eq!(
        verify_registry(&wrong_bytes, &TEST_IDENTITY).unwrap_err(),
        RegistryError::WrongSigner
    );

    // Corrupted signature with a valid digest.
    let mut bad_sig = document.clone();
    let first = bad_sig.proof.signature.remove(0);
    bad_sig
        .proof
        .signature
        .insert(0, if first == '0' { '1' } else { '0' });
    let bad_sig_bytes = serde_json::to_vec(&bad_sig).unwrap();
    assert_eq!(
        verify_registry(&bad_sig_bytes, &TEST_IDENTITY).unwrap_err(),
        RegistryError::InvalidSignature
    );

    // Unknown top-level field fails closed.
    let mut unknown = Vec::new();
    unknown.extend_from_slice(b"{\"extra\":1,");
    unknown.extend_from_slice(&bytes[1..]);
    assert!(matches!(
        verify_registry(&unknown, &TEST_IDENTITY),
        Err(RegistryError::Json(_))
    ));

    // Oversized documents are rejected before parsing.
    let oversized = vec![b' '; MAX_REGISTRY_DOCUMENT_BYTES + 1];
    assert_eq!(
        verify_registry(&oversized, &TEST_IDENTITY).unwrap_err(),
        RegistryError::TooLarge
    );

    // Proof digest mismatch is distinct from signature failure.
    let mut bad_digest = document;
    bad_digest.proof.registry_blake3 = encode_hex(&[0x55; 32]);
    let bad_digest_bytes = serde_json::to_vec(&bad_digest).unwrap();
    assert_eq!(
        verify_registry(&bad_digest_bytes, &TEST_IDENTITY).unwrap_err(),
        RegistryError::RegistryHashMismatch
    );
    assert_eq!(verified.payload.epoch, 2);
}

#[test]
fn registry_rejects_engine_future_and_invalid_type_assignments() {
    let payload = RegistryPayload {
        minimum_engine_version: SCHEMA_ENGINE_VERSION + 1,
        ..registry_payload(2, None, vec![])
    };
    let payload_bytes = serde_json::to_vec(&payload).unwrap();
    let digest = registry_digest(&payload_bytes);
    let signature = test_key().sign(&digest);
    let document = TypeRegistryDocument {
        payload,
        proof: RegistryProof {
            format: REGISTRY_FORMAT,
            signer: encode_hex(&test_key().verifying_key().to_bytes()),
            registry_blake3: encode_hex(&digest),
            signature: encode_hex(&signature.to_bytes()),
        },
    };
    let bytes = serde_json::to_vec(&document).unwrap();
    assert_eq!(
        verify_registry(&bytes, &TEST_IDENTITY).unwrap_err(),
        RegistryError::EngineTooNew
    );

    for (id, expected) in [
        (0x0002, RegistryError::TypeAlreadyAssigned(0x0002)),
        (0x0101, RegistryError::TypeAlreadyAssigned(0x0101)),
        (0x0000, RegistryError::TypeBeforeEventBlock(0x0000)),
        (0x0600, RegistryError::TypeBeforeEventBlock(0x0600)),
    ] {
        let payload = registry_payload(
            2,
            None,
            vec![TypeDefinition {
                id,
                name: "Bad".to_owned(),
                schema: gadget_schema(),
                status: TypeStatus::Active,
            }],
        );
        assert_eq!(sign_registry(&payload, &test_key()).unwrap_err(), expected);
    }

    let duplicate = registry_payload(
        2,
        None,
        vec![
            TypeDefinition {
                id: 0x000B,
                name: "One".to_owned(),
                schema: gadget_schema(),
                status: TypeStatus::Active,
            },
            TypeDefinition {
                id: 0x000B,
                name: "Two".to_owned(),
                schema: gadget_schema(),
                status: TypeStatus::Deprecated,
            },
        ],
    );
    assert_eq!(
        sign_registry(&duplicate, &test_key()).unwrap_err(),
        RegistryError::DuplicateType(0x000B)
    );
}

#[test]
fn registry_transitions_are_append_only_and_epoch_monotonic() {
    let baseline = verify_baseline_registry(&TEST_IDENTITY).unwrap();
    let (bytes2, digest2) = signed_registry(2, Some(baseline.digest));
    let registry2 = verify_registry(&bytes2, &TEST_IDENTITY).unwrap();
    registry2.verify_transition(Some(&baseline)).unwrap();

    assert_eq!(registry2.verify_transition(None), Ok(()),);
    assert_eq!(
        registry2.verify_transition(Some(&registry2)).unwrap_err(),
        RegistryError::NotNewer
    );

    let (bytes_wrong_prev, _) = signed_registry(3, Some([0xaa; 32]));
    let wrong_prev = verify_registry(&bytes_wrong_prev, &TEST_IDENTITY).unwrap();
    assert_eq!(
        wrong_prev.verify_transition(Some(&registry2)).unwrap_err(),
        RegistryError::PreviousEpochMismatch
    );

    let (bytes_missing_prev, _) = signed_registry(3, None);
    let missing_prev = verify_registry(&bytes_missing_prev, &TEST_IDENTITY).unwrap();
    assert_eq!(
        missing_prev
            .verify_transition(Some(&registry2))
            .unwrap_err(),
        RegistryError::PreviousEpochMismatch
    );

    let (bytes_same_epoch, _) = signed_registry(2, Some(baseline.digest));
    let same_epoch = verify_registry(&bytes_same_epoch, &TEST_IDENTITY).unwrap();
    assert_eq!(
        same_epoch.verify_transition(Some(&registry2)).unwrap_err(),
        RegistryError::NotNewer
    );

    let deprecated_payload = registry_payload(
        3,
        Some(digest2),
        vec![TypeDefinition {
            id: 0x000B,
            name: "Gadget".to_owned(),
            schema: gadget_schema(),
            status: TypeStatus::Deprecated,
        }],
    );
    let deprecated_bytes = sign_registry(&deprecated_payload, &test_key()).unwrap();
    let deprecated = verify_registry(&deprecated_bytes, &TEST_IDENTITY).unwrap();
    deprecated.verify_transition(Some(&registry2)).unwrap();
    assert_eq!(
        deprecated
            .validate_payload(0x000B, &gadget_payload())
            .unwrap_err(),
        RegistryError::TypeDeprecated(0x000B)
    );

    let reactivated_payload = registry_payload(
        4,
        Some(deprecated.digest),
        vec![TypeDefinition {
            id: 0x000B,
            name: "Gadget".to_owned(),
            schema: gadget_schema(),
            status: TypeStatus::Active,
        }],
    );
    let reactivated_bytes = sign_registry(&reactivated_payload, &test_key()).unwrap();
    let reactivated = verify_registry(&reactivated_bytes, &TEST_IDENTITY).unwrap();
    assert_eq!(
        reactivated
            .verify_transition(Some(&deprecated))
            .unwrap_err(),
        RegistryError::ImmutableTypeChanged(0x000B)
    );

    let changed_schema_payload = registry_payload(
        4,
        Some(digest2),
        vec![TypeDefinition {
            id: 0x000B,
            name: "Gadget".to_owned(),
            schema: Schema {
                fields: vec![FieldSchema {
                    name: "id".to_owned(),
                    optional: false,
                    kind: FieldKind::U64,
                }],
            },
            status: TypeStatus::Active,
        }],
    );
    let changed_bytes = sign_registry(&changed_schema_payload, &test_key()).unwrap();
    let changed = verify_registry(&changed_bytes, &TEST_IDENTITY).unwrap();
    assert_eq!(
        changed.verify_transition(Some(&registry2)).unwrap_err(),
        RegistryError::ImmutableTypeChanged(0x000B)
    );

    let removed_payload = registry_payload(4, Some(digest2), vec![]);
    let removed_bytes = sign_registry(&removed_payload, &test_key()).unwrap();
    let removed = verify_registry(&removed_bytes, &TEST_IDENTITY).unwrap();
    assert_eq!(
        removed.verify_transition(Some(&registry2)).unwrap_err(),
        RegistryError::ImmutableTypeChanged(0x000B)
    );
}

#[test]
fn registry_store_persists_atomically_and_keeps_rollback_copy() {
    let dir = temp_dir("store");
    let baseline = verify_baseline_registry(&TEST_IDENTITY).unwrap();
    let mut store = RegistryStore::open_with_identity(&dir, &TEST_IDENTITY).unwrap();
    assert_eq!(store.current().payload.epoch, 1);

    let (bytes2, digest2) = signed_registry(2, Some(baseline.digest));
    let accepted = store.accept_with_identity(&bytes2, &TEST_IDENTITY).unwrap();
    assert_eq!(accepted.payload.epoch, 2);
    assert!(dir.join(REGISTRY_ACTIVE_FILE).exists());
    assert!(dir.join(REGISTRY_PREVIOUS_FILE).exists());
    assert!(matches!(
        store
            .accept_with_identity(&bytes2, &TEST_IDENTITY)
            .unwrap_err(),
        RegistryStoreError::Registry(RegistryError::NotNewer)
    ));

    let mut reopened = RegistryStore::open_with_identity(&dir, &TEST_IDENTITY).unwrap();
    assert_eq!(reopened.current().payload.epoch, 2);
    assert_eq!(reopened.current().digest, digest2);

    let (bytes3, digest3) = signed_registry(3, Some(digest2));
    assert!(matches!(
        reopened.accept_with_identity(&bytes3, &other_key().verifying_key().to_bytes()),
        Err(RegistryStoreError::Registry(RegistryError::WrongSigner))
    ));
    reopened
        .accept_with_identity(&bytes3, &TEST_IDENTITY)
        .unwrap();
    assert_eq!(reopened.current().payload.epoch, 3);

    let reopened_again = RegistryStore::open_with_identity(&dir, &TEST_IDENTITY).unwrap();
    assert_eq!(reopened_again.current().payload.epoch, 3);
    assert_eq!(reopened_again.current().digest, digest3);

    // A corrupt active file falls back to the verified previous copy.
    std::fs::write(dir.join(REGISTRY_ACTIVE_FILE), b"corrupted").unwrap();
    let recovered = RegistryStore::open_with_identity(&dir, &TEST_IDENTITY).unwrap();
    assert_eq!(recovered.current().payload.epoch, 2);
    assert_eq!(recovered.current().digest, digest2);
    let restored = std::fs::read(dir.join(REGISTRY_ACTIVE_FILE)).expect("active registry restored");
    assert_eq!(restored, bytes2);

    let _ = std::fs::remove_dir_all(&dir);
}

const TEST_IDENTITY: [u8; 32] = [
    0xea, 0x4a, 0x6c, 0x63, 0xe2, 0x9c, 0x52, 0x0a, 0xbe, 0xf5, 0x50, 0x7b, 0x13, 0x2e, 0xc5, 0xf9,
    0x95, 0x47, 0x76, 0xae, 0xbe, 0xbe, 0x7b, 0x92, 0x42, 0x1e, 0xea, 0x69, 0x14, 0x46, 0xd2, 0x2c,
];

use ed25519_dalek::SigningKey;
use toloo::api::*;
use toloo::protocol::envelope::{EventHeader, build_depth1_envelope};
use toloo::protocol::registry::{
    REGISTRY_FORMAT, RegistryPayload, TypeDefinition, TypeStatus, sign_registry, verify_registry,
};
use toloo::protocol::schema::{FieldKind, FieldSchema, Schema};
use toloo::protocol::{TYPE_MESSAGE, parse_envelope};

fn test_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn baseline() -> toloo::protocol::registry::VerifiedRegistry {
    toloo::protocol::registry::verify_baseline_registry(&TEST_IDENTITY).unwrap()
}

fn local() -> Hello {
    let registry = baseline();
    local_hello(registry.payload.epoch, &registry.digest, "1.0.0").unwrap()
}

fn big_registry_document() -> (Vec<u8>, [u8; 32]) {
    let fields = (0..20)
        .map(|index| FieldSchema {
            name: format!("field_{index}"),
            optional: false,
            kind: FieldKind::Utf8 { max_len: 32 },
        })
        .collect();
    let payload = RegistryPayload {
        format: REGISTRY_FORMAT,
        protocol_version: 1,
        minimum_engine_version: 1,
        epoch: 2,
        previous_epoch_blake3: Some(encode_hex(&baseline().digest)),
        types: vec![TypeDefinition {
            id: 0x000B,
            name: "LargeGadget".to_owned(),
            schema: Schema { fields },
            status: TypeStatus::Active,
        }],
    };
    let bytes = sign_registry(&payload, &test_key()).unwrap();
    let verified = verify_registry(&bytes, &TEST_IDENTITY).unwrap();
    assert!(bytes.len() > MAX_API_CHUNK_BYTES);
    (bytes, verified.digest)
}

fn split_chunks(bytes: &[u8]) -> Vec<(u32, &[u8], bool)> {
    let mut chunks = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let end = (offset + MAX_API_CHUNK_BYTES).min(bytes.len());
        chunks.push((offset as u32, &bytes[offset..end], end == bytes.len()));
        offset = end;
    }
    chunks
}

#[test]
fn hello_roundtrips_canonically_and_validates_fields() {
    let hello = local();
    assert_eq!(hello.api_version, TOLOO_API_VERSION);
    assert_eq!(hello.data_protocol_version, 1);
    assert_eq!(hello.transport_version, 1);
    assert_eq!(hello.software_version, "1.0.0");
    assert!(Capabilities::from_bits(hello.capabilities).contains(CAP_OPAQUE_SYNC_CACHE));
    assert!(Capabilities::from_bits(hello.capabilities).contains(CAP_REGISTRY_FETCH_APPLY));
    assert!(Capabilities::from_bits(hello.capabilities).contains(CAP_SIGNED_HEAD_EXCHANGE));
    assert!(Capabilities::from_bits(hello.capabilities).contains(CAP_RAW_ENVELOPE_SYNC));
    assert!(Capabilities::from_bits(hello.capabilities).contains(CAP_ARTIFACT_CHUNKS));
    assert!(!Capabilities::from_bits(hello.capabilities).contains(CAP_PEER_SIGNALING));
    assert!(!Capabilities::from_bits(hello.capabilities).contains(CAP_P2P_DIRECT));
    assert!(!Capabilities::from_bits(hello.capabilities).contains(CAP_TURN_RELAY));

    let message = ApiMessage::Hello {
        hello: hello.clone(),
    };
    let bytes = encode_message(&message).unwrap();
    assert!(bytes.len() <= MAX_API_MESSAGE_BYTES);
    assert_eq!(decode_message(&bytes).unwrap(), message);

    let pretty = serde_json::to_vec_pretty(&message).unwrap();
    assert_eq!(decode_message(&pretty).unwrap_err(), ApiError::NonCanonical);
    assert_eq!(
        decode_message(&vec![b' '; MAX_API_MESSAGE_BYTES + 1]).unwrap_err(),
        ApiError::TooLarge
    );

    let mut zero_api = hello.clone();
    zero_api.api_version = 0;
    assert!(matches!(
        zero_api.validate(),
        Err(ApiError::InvalidField(_))
    ));

    let mut zero_protocol = hello.clone();
    zero_protocol.data_protocol_version = 0;
    assert!(matches!(
        zero_protocol.validate(),
        Err(ApiError::InvalidField(_))
    ));

    let mut zero_epoch = hello.clone();
    zero_epoch.type_registry_epoch = 0;
    assert!(matches!(
        zero_epoch.validate(),
        Err(ApiError::InvalidField(_))
    ));

    let mut bad_hash = hello.clone();
    bad_hash.type_registry_hash = "AB".repeat(32);
    assert_eq!(
        bad_hash.validate().unwrap_err(),
        ApiError::InvalidHex("type_registry_hash")
    );

    let mut bad_software = hello.clone();
    bad_software.software_version = " bad ".to_owned();
    assert!(matches!(
        bad_software.validate(),
        Err(ApiError::InvalidField(_))
    ));
    bad_software.software_version = "x".repeat(65);
    assert!(matches!(
        bad_software.validate(),
        Err(ApiError::InvalidField(_))
    ));
    bad_software.software_version = "bad\nversion".to_owned();
    assert!(matches!(
        bad_software.validate(),
        Err(ApiError::InvalidField(_))
    ));
}

#[test]
fn capability_negotiation_intersects_and_gates_features() {
    let local = local();

    // Old relay only supports opaque sync and registry fetch.
    let old_relay = Hello {
        capabilities: CAP_OPAQUE_SYNC_CACHE | CAP_REGISTRY_FETCH_APPLY | CAP_RAW_ENVELOPE_SYNC,
        ..local.clone()
    };
    let session = negotiate(local.clone(), old_relay).unwrap();
    assert!(session.can_use_opaque_sync());
    assert!(session.can_sync_raw_envelopes());
    assert!(session.can_exchange_registry());
    assert!(session.can_apply_registry());
    assert!(!session.can_exchange_signed_heads());
    assert!(!session.can_exchange_artifacts());
    assert!(!session.can_attempt_p2p());
    assert!(!session.can_use_turn());
    assert!(!session.can_use_compression());
    assert!(session.can_enforce_room_rules());
    assert!(session.shares_registry());
    assert_eq!(session.api_version, 1);

    // Local build does not advertise P2P/signaling/TURN: peer advertising
    // them alone cannot enable them.
    let over_advertising_peer = Hello {
        capabilities: local.capabilities | CAP_PEER_SIGNALING | CAP_P2P_DIRECT | CAP_TURN_RELAY,
        ..local.clone()
    };
    let session = negotiate(local.clone(), over_advertising_peer).unwrap();
    assert!(!session.can_attempt_p2p());
    assert!(!session.can_use_turn());

    // Signaling without direct P2P is also insufficient for a call attempt.
    let both_implementations = Hello {
        capabilities: local.capabilities | CAP_PEER_SIGNALING,
        ..local.clone()
    };
    let signaling_only = Hello {
        capabilities: local.capabilities | CAP_PEER_SIGNALING,
        ..local.clone()
    };
    let session = negotiate(both_implementations, signaling_only).unwrap();
    assert!(!session.can_attempt_p2p());
    let direct = Hello {
        capabilities: local.capabilities | CAP_PEER_SIGNALING | CAP_P2P_DIRECT,
        ..local.clone()
    };
    let session = negotiate(direct.clone(), direct.clone()).unwrap();
    assert!(session.can_attempt_p2p());
    let turn = Hello {
        capabilities: local.capabilities | CAP_TURN_RELAY,
        ..local.clone()
    };
    let session = negotiate(turn.clone(), turn).unwrap();
    assert!(session.can_use_turn());

    // Future data protocol still permits opaque sync but not authoritative use.
    let next_protocol = Hello {
        data_protocol_version: 2,
        ..local.clone()
    };
    let session = negotiate(local.clone(), next_protocol).unwrap();
    assert!(!session.data_protocol_compatible);
    assert!(!session.can_apply_registry());
    assert!(!session.can_enforce_room_rules());
    assert!(session.can_use_opaque_sync());

    // Different registry epoch/hash is not authoritative-compatible either.
    let other_registry = Hello {
        type_registry_epoch: 2,
        type_registry_hash: encode_hex(&[0x33; 32]),
        ..local.clone()
    };
    let session = negotiate(local.clone(), other_registry).unwrap();
    assert!(!session.registry_compatible);
    assert!(!session.shares_registry());
    assert!(!session.can_enforce_room_rules());

    // Transport version is negotiated independently and does not break API Hello.
    let other_transport = Hello {
        transport_version: 2,
        ..local.clone()
    };
    let session = negotiate(local.clone(), other_transport).unwrap();
    assert!(!session.transport_compatible);
    assert!(session.data_protocol_compatible);
    assert!(session.registry_compatible);

    let wrong_api = Hello {
        api_version: 2,
        ..local.clone()
    };
    assert_eq!(
        negotiate(local.clone(), wrong_api).unwrap_err(),
        ApiError::UnsupportedApiVersion
    );

    let mut invalid = local.clone();
    invalid.schema_engine_version = 0;
    assert!(matches!(
        negotiate(local, invalid),
        Err(ApiError::InvalidField(_))
    ));
}

#[test]
fn registry_transfer_assembles_chunks_and_verifies_document() {
    let (document, digest) = big_registry_document();
    let hash = encode_hex(&digest);
    let mut assembly =
        ChunkAssembly::new(document.len() as u32, MAX_REGISTRY_TRANSFER_BYTES).unwrap();

    for (offset, chunk, last) in split_chunks(&document) {
        let message = ApiMessage::RegistryApply {
            transfer: RegistryTransfer {
                request_id: 42,
                epoch: 2,
                hash: hash.clone(),
                total_size: document.len() as u32,
                offset,
                data: encode_hex(chunk),
                last,
            },
        };
        let encoded = encode_message(&message).unwrap();
        assert!(encoded.len() <= MAX_API_MESSAGE_BYTES);
        let decoded = decode_message(&encoded).unwrap();
        assert_eq!(decoded, message);
        let ApiMessage::RegistryApply { transfer } = decoded else {
            panic!("expected registry apply");
        };
        let bytes = decode_hex(&transfer.data, "data").unwrap();
        assembly
            .push(transfer.offset, &bytes, transfer.last)
            .unwrap();
    }
    assert!(assembly.is_complete());
    let rebuilt = assembly.finish().unwrap();
    assert_eq!(rebuilt, document);
    let verified = verify_registry(&rebuilt, &TEST_IDENTITY).unwrap();
    assert_eq!(encode_hex(&verified.digest), hash);
    assert_eq!(verified.payload.epoch, 2);

    let chunk = &document[..MAX_API_CHUNK_BYTES];
    let bad_last = ApiMessage::RegistryChunk {
        transfer: RegistryTransfer {
            request_id: 1,
            epoch: 2,
            hash: hash.clone(),
            total_size: document.len() as u32,
            offset: 0,
            data: encode_hex(chunk),
            last: true,
        },
    };
    assert_eq!(
        bad_last.validate().unwrap_err(),
        ApiError::InvalidChunk("last flag")
    );

    let bad_offset = ApiMessage::RegistryChunk {
        transfer: RegistryTransfer {
            request_id: 1,
            epoch: 2,
            hash: hash.clone(),
            total_size: document.len() as u32,
            offset: document.len() as u32,
            data: encode_hex(b"x"),
            last: false,
        },
    };
    assert_eq!(
        bad_offset.validate().unwrap_err(),
        ApiError::InvalidChunk("exceeds total size")
    );

    let uppercase = ApiMessage::RegistryChunk {
        transfer: RegistryTransfer {
            request_id: 1,
            epoch: 2,
            hash,
            total_size: 1,
            offset: 0,
            data: "AB".to_owned(),
            last: true,
        },
    };
    assert_eq!(
        uppercase.validate().unwrap_err(),
        ApiError::InvalidHex("data")
    );

    let mut assembly = ChunkAssembly::new(5, 16).unwrap();
    assert_eq!(
        assembly.push(1, b"x", false).unwrap_err(),
        ApiError::InvalidChunk("offset")
    );
    assembly.push(0, b"abc", false).unwrap();
    assert_eq!(assembly.finish().unwrap_err(), ApiError::Incomplete);
    let mut assembly = ChunkAssembly::new(5, 16).unwrap();
    assembly.push(0, b"abc", false).unwrap();
    assembly.push(3, b"de", true).unwrap();
    assert_eq!(assembly.finish().unwrap().as_slice(), b"abcde");
    assert_eq!(
        ChunkAssembly::new(17, 16).unwrap_err(),
        ApiError::InvalidChunk("total size")
    );
    assert_eq!(
        ChunkAssembly::new(0, 16).unwrap_err(),
        ApiError::InvalidChunk("total size")
    );
}

#[test]
fn registry_get_and_apply_result_messages_validate() {
    let get = ApiMessage::RegistryGet {
        request: RegistryGetRequest {
            request_id: 7,
            want_epoch: Some(2),
            want_hash: Some(encode_hex(&[0x11; 32])),
        },
    };
    let bytes = encode_message(&get).unwrap();
    assert_eq!(decode_message(&bytes).unwrap(), get);

    let invalid_get = RegistryGetRequest {
        request_id: 7,
        want_epoch: Some(0),
        want_hash: None,
    };
    assert!(matches!(
        invalid_get.validate(),
        Err(ApiError::InvalidField(_))
    ));
    let invalid_hash = RegistryGetRequest {
        request_id: 7,
        want_epoch: None,
        want_hash: Some("abc".to_owned()),
    };
    assert!(matches!(
        invalid_hash.validate(),
        Err(ApiError::InvalidHex(_))
    ));

    let applied = ApiMessage::RegistryApplied {
        result: RegistryApplyResult {
            request_id: 7,
            accepted: true,
            epoch: 2,
            hash: encode_hex(&[0x22; 32]),
            reason: Some("ok".to_owned()),
        },
    };
    let bytes = encode_message(&applied).unwrap();
    assert_eq!(decode_message(&bytes).unwrap(), applied);

    let rejected = RegistryApplyResult {
        request_id: 7,
        accepted: false,
        epoch: 2,
        hash: encode_hex(&[0x22; 32]),
        reason: Some("bad\nreason".to_owned()),
    };
    assert!(matches!(
        rejected.validate(),
        Err(ApiError::InvalidField("reason"))
    ));
}

#[test]
fn opaque_sync_messages_carry_chunked_envelopes_with_status() {
    let key = test_key();
    let mut header = EventHeader {
        event_type: TYPE_MESSAGE,
        timestamp_ms: 1_800_000_000_000,
        room_or_tag: [0x44; 32],
        ..Default::default()
    };
    let envelope =
        build_depth1_envelope(&mut header, b"quarantined dynamic event", &key, 0).unwrap();
    let id = encode_hex(&parse_envelope(&envelope).unwrap().id());

    let request = ApiMessage::OpaqueSyncRequest {
        request: OpaqueSyncRequest {
            request_id: 9,
            after_id: Some(id.clone()),
            limit: 16,
            type_filter: Some(0x000B),
        },
    };
    let bytes = encode_message(&request).unwrap();
    assert_eq!(decode_message(&bytes).unwrap(), request);

    let mut assembly =
        ChunkAssembly::new(envelope.len() as u32, MAX_OPAQUE_ENVELOPE_BYTES).unwrap();
    let chunk_size = 64usize;
    for (index, chunk) in envelope.chunks(chunk_size).enumerate() {
        let offset = (index * chunk_size) as u32;
        let end = offset as usize + chunk.len();
        let message = ApiMessage::OpaqueSyncRecord {
            record: OpaqueSyncRecord {
                request_id: 9,
                id: id.clone(),
                type_id: 0x000B,
                status: ValidationStatus::Quarantined,
                received_at_ms: 1_800_000_100_000,
                total_size: envelope.len() as u32,
                offset,
                data: encode_hex(chunk),
                last: end == envelope.len(),
            },
        };
        let bytes = encode_message(&message).unwrap();
        assert_eq!(decode_message(&bytes).unwrap(), message);
        let ApiMessage::OpaqueSyncRecord { record } = message else {
            panic!("expected opaque record");
        };
        assembly
            .push(
                record.offset,
                &decode_hex(&record.data, "data").unwrap(),
                record.last,
            )
            .unwrap();
    }
    assert_eq!(assembly.finish().unwrap(), envelope);

    let status = ApiMessage::OpaqueSyncStatus {
        status: OpaqueSyncStatus {
            request_id: 9,
            cached_records: 3,
            capacity_bytes: 1024 * 1024,
            used_bytes: 4096,
            engine_unsupported: 1,
        },
    };
    let bytes = encode_message(&status).unwrap();
    assert_eq!(decode_message(&bytes).unwrap(), status);

    for value in [
        ValidationStatus::Validated,
        ValidationStatus::EngineUnsupported,
        ValidationStatus::Quarantined,
    ] {
        let json = serde_json::to_vec(&value).unwrap();
        assert_eq!(
            serde_json::from_slice::<ValidationStatus>(&json).unwrap(),
            value
        );
    }

    for bad in [
        OpaqueSyncRequest {
            request_id: 1,
            after_id: None,
            limit: 0,
            type_filter: None,
        },
        OpaqueSyncRequest {
            request_id: 1,
            after_id: None,
            limit: MAX_OPAQUE_SYNC_LIMIT + 1,
            type_filter: None,
        },
        OpaqueSyncRequest {
            request_id: 1,
            after_id: None,
            limit: 1,
            type_filter: Some(0),
        },
    ] {
        assert!(matches!(bad.validate(), Err(ApiError::InvalidField(_))));
    }

    let bad_record = OpaqueSyncRecord {
        request_id: 1,
        id: encode_hex(&[0x11; 32]),
        type_id: 0,
        status: ValidationStatus::Quarantined,
        received_at_ms: 1,
        total_size: 1,
        offset: 0,
        data: "00".to_owned(),
        last: true,
    };
    assert_eq!(
        bad_record.validate().unwrap_err(),
        ApiError::InvalidField("type_id")
    );

    let bad_status = OpaqueSyncStatus {
        request_id: 1,
        cached_records: 0,
        capacity_bytes: 10,
        used_bytes: 11,
        engine_unsupported: 0,
    };
    assert_eq!(
        bad_status.validate().unwrap_err(),
        ApiError::InvalidField("used_bytes")
    );
}

#[test]
fn signed_head_and_artifact_chunk_messages_enforce_bounds_and_names() {
    let head = vec![0x5a; 2500];
    let mut assembly = ChunkAssembly::new(head.len() as u32, MAX_RELEASE_HEAD_BYTES).unwrap();
    for (offset, chunk, last) in split_chunks(&head) {
        let message = ApiMessage::HeadOffer {
            offer: HeadOffer {
                request_id: 3,
                epoch: 4,
                part: HeadPart::Head,
                total_size: head.len() as u32,
                offset,
                data: encode_hex(chunk),
                last,
            },
        };
        let encoded = encode_message(&message).unwrap();
        assert_eq!(decode_message(&encoded).unwrap(), message);
        let ApiMessage::HeadOffer { offer } = message else {
            panic!("expected head offer");
        };
        assembly
            .push(
                offer.offset,
                &decode_hex(&offer.data, "data").unwrap(),
                offer.last,
            )
            .unwrap();
    }
    assert_eq!(assembly.finish().unwrap(), head);

    let request = ApiMessage::HeadRequest {
        request: HeadRequest {
            request_id: 3,
            epoch: 4,
            part: HeadPart::Proof,
        },
    };
    let bytes = encode_message(&request).unwrap();
    assert_eq!(decode_message(&bytes).unwrap(), request);

    let proof_too_large = ApiMessage::HeadOffer {
        offer: HeadOffer {
            request_id: 3,
            epoch: 4,
            part: HeadPart::Proof,
            total_size: (MAX_RELEASE_PROOF_BYTES + 1) as u32,
            offset: 0,
            data: encode_hex(&[0u8; 4]),
            last: false,
        },
    };
    assert!(matches!(
        proof_too_large.validate(),
        Err(ApiError::InvalidChunk("total size"))
    ));

    let hash = encode_hex(&[0x77; 32]);
    let offer = ApiMessage::ArtifactOffer {
        offer: ArtifactOffer {
            request_id: 5,
            epoch: 4,
            name: "toloo-server-v1.0.0-linux-x86_64-musl.tar.gz".to_owned(),
            platform: "linux-x86_64-musl".to_owned(),
            size: 4096,
            blake3: hash.clone(),
        },
    };
    let bytes = encode_message(&offer).unwrap();
    assert_eq!(decode_message(&bytes).unwrap(), offer);

    let request = ApiMessage::ArtifactRequest {
        request: ArtifactRequest {
            request_id: 5,
            name: "toloo-server-v1.0.0-linux-x86_64-musl.tar.gz".to_owned(),
            offset: 0,
            max_bytes: 1024,
        },
    };
    let bytes = encode_message(&request).unwrap();
    assert_eq!(decode_message(&bytes).unwrap(), request);

    let artifact = vec![0xab; 2500];
    let mut assembly =
        ChunkAssembly::new(artifact.len() as u32, MAX_ARTIFACT_BYTES as usize).unwrap();
    for (offset, chunk, last) in split_chunks(&artifact) {
        let chunk_message = ApiMessage::ArtifactChunk {
            chunk: ArtifactChunk {
                request_id: 5,
                name: "artifact.bin".to_owned(),
                epoch: 4,
                total_size: artifact.len() as u64,
                offset: offset as u64,
                data: encode_hex(chunk),
                last,
            },
        };
        let encoded = encode_message(&chunk_message).unwrap();
        assert_eq!(decode_message(&encoded).unwrap(), chunk_message);
        let ApiMessage::ArtifactChunk { chunk } = chunk_message else {
            panic!("expected artifact chunk");
        };
        assembly
            .push(
                chunk.offset as u32,
                &decode_hex(&chunk.data, "data").unwrap(),
                chunk.last,
            )
            .unwrap();
    }
    assert_eq!(assembly.finish().unwrap(), artifact);

    for bad_name in ["../evil", "dir/file", "", ".hidden", "name with space"] {
        let bad = ArtifactOffer {
            request_id: 1,
            epoch: 1,
            name: bad_name.to_owned(),
            platform: "linux-x86_64-musl".to_owned(),
            size: 1,
            blake3: hash.clone(),
        };
        assert!(matches!(bad.validate(), Err(ApiError::InvalidField(_))));
    }

    let bad_request = ArtifactRequest {
        request_id: 1,
        name: "artifact.bin".to_owned(),
        offset: 0,
        max_bytes: 0,
    };
    assert!(matches!(
        bad_request.validate(),
        Err(ApiError::InvalidField(_))
    ));
    let bad_request = ArtifactRequest {
        request_id: 1,
        name: "artifact.bin".to_owned(),
        offset: 0,
        max_bytes: (MAX_API_CHUNK_BYTES + 1) as u16,
    };
    assert!(matches!(
        bad_request.validate(),
        Err(ApiError::InvalidField(_))
    ));

    let bad_chunk = ArtifactChunk {
        request_id: 1,
        name: "artifact.bin".to_owned(),
        epoch: 1,
        total_size: MAX_ARTIFACT_BYTES + 1,
        offset: 0,
        data: "00".to_owned(),
        last: false,
    };
    assert!(matches!(
        bad_chunk.validate(),
        Err(ApiError::InvalidChunk("total size"))
    ));

    let bad_last = ApiMessage::ArtifactChunk {
        chunk: ArtifactChunk {
            request_id: 1,
            name: "artifact.bin".to_owned(),
            epoch: 1,
            total_size: 10,
            offset: 0,
            data: "0000".to_owned(),
            last: true,
        },
    };
    assert_eq!(
        bad_last.validate().unwrap_err(),
        ApiError::InvalidChunk("last flag")
    );
}

#[test]
fn messages_reject_unknown_fields_and_trailing_json() {
    let hello = local();
    let message = ApiMessage::Hello { hello };
    let mut bytes = encode_message(&message).unwrap();
    let position = bytes
        .windows(b"\"hello\"".len())
        .position(|window| window == b"\"hello\"")
        .unwrap();
    bytes.splice(position..position, b"\"extra\":1,".iter().copied());
    assert!(matches!(
        decode_message(&bytes),
        Err(ApiError::Json(_)) | Err(ApiError::NonCanonical)
    ));

    let valid = encode_message(&message).unwrap();
    let mut trailing = valid.clone();
    trailing.extend_from_slice(b"{}");
    assert!(matches!(
        decode_message(&trailing),
        Err(ApiError::Json(_)) | Err(ApiError::NonCanonical)
    ));
}

const TEST_IDENTITY: [u8; 32] = [
    0xea, 0x4a, 0x6c, 0x63, 0xe2, 0x9c, 0x52, 0x0a, 0xbe, 0xf5, 0x50, 0x7b, 0x13, 0x2e, 0xc5, 0xf9,
    0x95, 0x47, 0x76, 0xae, 0xbe, 0xbe, 0x7b, 0x92, 0x42, 0x1e, 0xea, 0x69, 0x14, 0x46, 0xd2, 0x2c,
];

#[test]
fn sync_refill_merge_and_push_api_messages_roundtrip_and_validate() {
    use toloo::api::push::{PushAckCursor, PushDeviceRegistration};
    use toloo::api::sync::{
        FetchByEidRequest, FetchSeqRangeRequest, GapReset, RefillBatch, RefillBatchAck,
        SyncSliceRecord, SyncSliceRequest, SyncSliceStatus,
    };
    use toloo::protocol::sequencing::MergeEnvelope;

    let stream = [0x44; 32];
    let slice = ApiMessage::SyncSliceRequest {
        request: SyncSliceRequest {
            request_id: 1,
            room_or_stream: stream,
            before_seq: Some(50),
            limit: 16,
            tail_first: true,
        },
    };
    let encoded = encode_message(&slice).unwrap();
    assert!(encoded.len() <= MAX_API_MESSAGE_BYTES);
    assert_eq!(decode_message(&encoded).unwrap(), slice);

    let record = ApiMessage::SyncSliceRecord {
        record: SyncSliceRecord {
            request_id: 1,
            room_or_stream: stream,
            room_seq: 49,
            prev_eid: [0x22; 32],
            eid: [0x33; 32],
            total_size: 4,
            offset: 0,
            data: "deadbeef".to_owned(),
            last: true,
        },
    };
    let encoded = encode_message(&record).unwrap();
    assert_eq!(decode_message(&encoded).unwrap(), record);
    let bad_record = SyncSliceRecord {
        request_id: 1,
        room_or_stream: stream,
        room_seq: 1,
        prev_eid: [0; 32],
        eid: [0x33; 32],
        total_size: 4,
        offset: 0,
        data: "deadbeef".to_owned(),
        last: false,
    };
    assert_eq!(
        bad_record.validate().unwrap_err(),
        ApiError::InvalidChunk("last flag")
    );

    let status = ApiMessage::SyncSliceStatus {
        status: SyncSliceStatus {
            request_id: 1,
            room_or_stream: stream,
            returned: 3,
            oldest_available_seq: 10,
            latest_seq: 50,
            has_more: true,
        },
    };
    assert_eq!(
        decode_message(&encode_message(&status).unwrap()).unwrap(),
        status
    );
    let reset = ApiMessage::GapReset {
        reset: GapReset {
            request_id: 1,
            room_or_stream: stream,
            oldest_available_seq: 20,
            latest_seq: 50,
            requested_before_seq: Some(5),
        },
    };
    assert_eq!(
        decode_message(&encode_message(&reset).unwrap()).unwrap(),
        reset
    );
    let range = ApiMessage::FetchSeqRange {
        request: FetchSeqRangeRequest {
            request_id: 2,
            room_or_stream: stream,
            from_seq: 10,
            to_seq: 19,
        },
    };
    assert_eq!(
        decode_message(&encode_message(&range).unwrap()).unwrap(),
        range
    );
    let by_eid = ApiMessage::FetchByEid {
        request: FetchByEidRequest {
            request_id: 3,
            room_or_stream: Some(stream),
            eid: [0x55; 32],
        },
    };
    assert_eq!(
        decode_message(&encode_message(&by_eid).unwrap()).unwrap(),
        by_eid
    );

    let entries = vec![b"cold-envelope-one".to_vec(), b"cold-envelope-two".to_vec()];
    let batch = RefillBatch::from_entries(4, [0x66; 32], stream, &entries, 2).unwrap();
    assert_eq!(batch.decode_entries().unwrap(), entries);
    let batch_message = ApiMessage::RefillBatch { batch };
    let encoded = encode_message(&batch_message).unwrap();
    assert!(encoded.len() <= MAX_API_MESSAGE_BYTES);
    assert_eq!(decode_message(&encoded).unwrap(), batch_message);
    let ack = ApiMessage::RefillBatchAck {
        ack: RefillBatchAck {
            request_id: 4,
            batch_id: [0x66; 32],
            accepted: 2,
            rejected: 0,
            rate_limited: 0,
        },
    };
    assert_eq!(decode_message(&encode_message(&ack).unwrap()).unwrap(), ack);

    let merge = MergeEnvelope::new_signed(
        [0x77; 32],
        [0x88; 32],
        [0x99; 32],
        12,
        4,
        1_800_000_000_000,
        &ed25519_dalek::SigningKey::from_bytes(&[0x7a; 32]),
    )
    .unwrap();
    let merge_message = ApiMessage::MergeEnvelope { merge };
    let encoded = encode_message(&merge_message).unwrap();
    assert!(encoded.len() <= MAX_API_MESSAGE_BYTES);
    assert_eq!(decode_message(&encoded).unwrap(), merge_message);

    let registration = PushDeviceRegistration {
        subject_pubkey: [0x12; 32],
        server_pubkey: [0x13; 32],
        device_token: "opaque-token-123".to_owned(),
        initial_acked_offset: 0,
    };
    let register = ApiMessage::PushRegister { registration };
    assert_eq!(
        decode_message(&encode_message(&register).unwrap()).unwrap(),
        register
    );
    let ack_cursor = ApiMessage::PushAckCursor {
        ack: PushAckCursor {
            subject_pubkey: [0x12; 32],
            server_pubkey: [0x13; 32],
            device_token: "opaque-token-123".to_owned(),
            acked_offset: 42,
        },
    };
    assert_eq!(
        decode_message(&encode_message(&ack_cursor).unwrap()).unwrap(),
        ack_cursor
    );
    let webhook = PushDeviceRegistration {
        subject_pubkey: [0x12; 32],
        server_pubkey: [0x13; 32],
        device_token: "https://evil.example/hook".to_owned(),
        initial_acked_offset: 0,
    };
    assert_eq!(
        webhook.validate().unwrap_err(),
        ApiError::InvalidField("device_token")
    );
    assert_eq!(toloo::api::PUSH_GATEWAY_URL, "https://toloo.org");
    assert_eq!(toloo::api::MAX_UNACKED_PUSHES, 3);
    assert_eq!(toloo::api::PUSH_LEASE_MS, 7 * 24 * 60 * 60 * 1000);
}

#[test]
fn raw_chunk_range_request_and_header_validate_canonically() {
    use toloo::protocol::chunk::{AuthenticatedChunkDescriptor, ChunkDescriptor};

    let request = toloo::api::sync::RawChunkRangeRequest {
        request_id: 7,
        segment_id: 1,
        chunk_offset: 4096,
        stored_len: 2048,
        expected_checksum: [9; 32],
        byte_offset: 1024,
        max_fragment_len: 512,
    };
    let message = ApiMessage::RawChunkRangeRequest {
        request: request.clone(),
    };
    let encoded = encode_message(&message).unwrap();
    assert_eq!(decode_message(&encoded).unwrap(), message);

    let mut invalid = request.clone();
    invalid.byte_offset = 2049;
    assert!(invalid.validate().is_err());
    let mut invalid_len = request;
    invalid_len.max_fragment_len = 0;
    assert!(invalid_len.validate().is_err());

    let descriptor = ChunkDescriptor {
        room_or_tag: [0x42; 32],
        room_epoch: 21_000,
        manifest_root: [0x33; 32],
        segment_id: 1,
        bucket_day: 21_000,
        stream_id: [0x42; 32],
        min_timestamp_ms: 1_814_400_000_000,
        max_timestamp_ms: 1_814_400_001_000,
        chunk_offset: 4096,
        stored_len: 2048,
        raw_len: 4096,
        record_count: 2,
        compressed: true,
        stored_checksum: [9; 32],
        merkle_root: [8; 32],
    };
    let key = SigningKey::from_bytes(&[5; 32]);
    let authenticated = AuthenticatedChunkDescriptor::sign(descriptor, &key).unwrap();
    authenticated.verify(None, None).unwrap();
    let header = toloo::api::sync::RawChunkRangeHeader {
        request_id: 7,
        byte_offset: 1024,
        max_fragment_len: 512,
        descriptor: authenticated,
    };
    let message = ApiMessage::RawChunkRangeHeader { header };
    let encoded = encode_message(&message).unwrap();
    assert_eq!(decode_message(&encoded).unwrap(), message);
}

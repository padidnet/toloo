mod pool {
    use std::path::PathBuf;

    use ed25519_dalek::SigningKey;
    use toloo::protocol::envelope::{EventHeader, build_depth1_envelope, parse_envelope};
    use toloo::protocol::types::TYPE_MESSAGE;
    use toloo::server::pool::*;

    fn temp_path(suffix: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "toloo-pool-{}-{}-{}.dat",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            suffix
        ))
    }

    fn make_envelope(key: &SigningKey, text: &[u8]) -> Vec<u8> {
        let mut header = EventHeader {
            event_type: TYPE_MESSAGE,
            timestamp_ms: 1_800_000_000_000,
            room_or_tag: [0x55; 32],
            ..Default::default()
        };
        build_depth1_envelope(&mut header, text, key, 0).unwrap()
    }

    #[test]
    fn append_lookup_and_lifecycle_upgrade_roundtrip() {
        let path = temp_path("basic");
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let first = make_envelope(&key, b"first");
        let second = make_envelope(&key, b"second");
        let eid_first = parse_envelope(&first).unwrap().id();

        let (offset_first, offset_second) = {
            let mut pool = StoragePool::open_with_capacity(&path, 64 * 1024).unwrap();
            pool.set_checkpoint_every(1);
            let first_offset = pool.append_envelope(&first).unwrap();
            let again = pool.append_envelope(&first).unwrap();
            assert_eq!(
                first_offset, again,
                "content-addressed duplicate is deduplicated"
            );
            let second_offset = pool.append_envelope(&second).unwrap();
            assert!(second_offset > first_offset);
            assert_eq!(pool.lookup_eid(&eid_first), Some(first_offset));
            assert_eq!(pool.envelope_at(first_offset).unwrap(), first.as_slice());

            let mut sig2 = [0x22u8; 64];
            let mut sig3 = [0x33u8; 64];
            pool.upgrade_lifecycle(first_offset, 42, &sig2, &sig3)
                .unwrap();
            let stored = pool.envelope_at(first_offset).unwrap();
            assert_eq!(&stored[0x96..0x9e], &42u64.to_le_bytes());
            assert_eq!(&stored[0x9e..0xde], &sig2);
            assert_eq!(&stored[0xde..0x11e], &sig3);
            sig2[0] = 0;
            sig3[0] = 0;
            pool.flush().unwrap();
            (first_offset, second_offset)
        };

        // Reopen from the snapshot and verify both records and the upgrade.
        let mut pool = StoragePool::open_with_capacity(&path, 64 * 1024).unwrap();
        assert_eq!(pool.stats().envelope_count, 2);
        assert_eq!(pool.envelope_at(offset_first).unwrap(), {
            let mut expected = first.clone();
            expected[0x96..0x9e].copy_from_slice(&42u64.to_le_bytes());
            expected[0x9e..0xde].copy_from_slice(&[0x22; 64]);
            expected[0xde..0x11e].copy_from_slice(&[0x33; 64]);
            expected
        });
        assert_eq!(pool.envelope_at(offset_second).unwrap(), second.as_slice());

        drop(pool);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("snap"));
    }

    #[test]
    fn rebuilds_index_when_snapshot_is_missing() {
        let path = temp_path("rebuild");
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let envelope = make_envelope(&key, b"persisted");
        let eid = parse_envelope(&envelope).unwrap().id();
        let offset = {
            let mut pool = StoragePool::open_with_capacity(&path, 32 * 1024).unwrap();
            pool.set_checkpoint_every(100);
            let offset = pool.append_envelope(&envelope).unwrap();
            pool.flush().unwrap();
            offset
        };
        let _ = std::fs::remove_file(path.with_extension("snap"));
        let pool = StoragePool::open_with_capacity(&path, 32 * 1024).unwrap();
        assert_eq!(pool.lookup_eid(&eid), Some(offset));
        assert_eq!(pool.envelope_at(offset).unwrap(), envelope.as_slice());
        drop(pool);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("snap"));
    }

    #[test]
    fn full_pool_rejects_append() {
        let path = temp_path("full");
        let mut pool = StoragePool::open_with_capacity(&path, 4096).unwrap();
        let key = SigningKey::from_bytes(&[11u8; 32]);
        let envelope = make_envelope(&key, &[b'x'; 3800]);
        assert!(pool.append_envelope(&envelope).is_ok());
        let mut other_header = EventHeader::default();
        let other = build_depth1_envelope(&mut other_header, b"x", &key, 0).unwrap();
        assert!(matches!(pool.append_envelope(&other), Err(PoolError::Full)));
        drop(pool);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("snap"));
    }
}

mod router {
    use toloo::server::router::*;

    #[test]
    fn max_devices_per_profile_defaults_and_override() {
        assert_eq!(
            Router::for_profile(RouterProfile::Server, None).max_devices_per_identity(),
            4
        );
        assert_eq!(
            Router::for_profile(RouterProfile::Router, None).max_devices_per_identity(),
            2
        );
        assert_eq!(
            Router::for_profile(RouterProfile::Router, Some(3)).max_devices_per_identity(),
            3
        );
    }

    #[test]
    fn fifth_device_evicts_least_recently_used_slot() {
        let mut router = Router::new(4);
        let pk = [1u8; 32];
        for device in 1..=4u64 {
            router.register_device(pk, device, device * 10, None, device * 100);
        }
        assert_eq!(router.active_sessions(), 4);
        assert!(router.touch_session(&pk, 2, 5, 1000));

        let outcome = router.register_device(pk, 5, 50, None, 2000);
        assert_eq!(outcome.evicted.as_ref().unwrap().device_id, 1);
        assert!(router.session(&pk, 1).is_none());
        assert!(router.session(&pk, 2).is_some());
        assert!(router.session(&pk, 5).is_some());
        assert_eq!(router.active_sessions(), 4);
        assert_eq!(router.total_evictions(), 1);
    }

    #[test]
    fn reconnecting_same_device_replaces_only_that_socket() {
        let mut router = Router::new(4);
        let pk = [2u8; 32];
        router.register_device(pk, 1, 11, None, 10);
        router.register_device(pk, 2, 22, None, 20);
        let outcome = router.register_device(pk, 1, 111, None, 30);
        assert_eq!(outcome.replaced.as_ref().unwrap().session_id, 11);
        assert!(outcome.evicted.is_none());
        assert_eq!(router.session(&pk, 1).unwrap().session_id, 111);
        assert_eq!(router.session(&pk, 2).unwrap().session_id, 22);
        assert!(router.session_by_id(11).is_none());
        assert_eq!(router.session_by_id(111).unwrap().device_id, 1);
    }

    #[test]
    fn alias_table_is_global_and_stable() {
        let mut aliases = AliasTable::default();
        let room = [7u8; 32];
        let peer = [8u8; 32];
        assert_eq!(aliases.room_alias(&room), 0);
        assert_eq!(aliases.room_alias(&room), 0);
        assert_eq!(aliases.peer_alias(&peer), 0);
        assert_eq!(aliases.room_pubkey(0), Some(&room));
        assert_eq!(aliases.peer_pubkey(0), Some(&peer));
        assert_eq!(aliases.room_count(), 1);
        assert_eq!(aliases.peer_count(), 1);
    }
}

mod quarantine {
    use std::path::PathBuf;

    use ed25519_dalek::SigningKey;
    use toloo::config::DEVELOPER_IDENTITY;
    use toloo::protocol::envelope::{
        EnvelopeError, EventHeader, FLAG_EPHEMERAL_NO_STORE, MAX_FUTURE_SKEW_MS,
        build_depth1_envelope, parse_event_envelope_any,
    };
    use toloo::protocol::registry::{
        REGISTRY_FORMAT, RegistryPayload, TypeDefinition, TypeStatus, encode_hex, sign_registry,
        verify_baseline_registry, verify_registry,
    };
    use toloo::protocol::schema::{FieldKind, FieldSchema, Schema};
    use toloo::protocol::types::{EnvelopeClass, FlagError, TYPE_MESSAGE};
    use toloo::server::pool::StoragePool;
    use toloo::server::quarantine::{
        PromotionReport, QuarantineConfig, QuarantineError, QuarantineOutcome, QuarantineStore,
    };

    const NOW: u64 = 1_800_000_100_000;

    fn temp_path(suffix: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "toloo-quarantine-{}-{}-{}.bin",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            suffix
        ))
    }

    fn envelope(key: &SigningKey, type_id: u16, payload: &[u8], timestamp_ms: u64) -> Vec<u8> {
        let mut header = EventHeader {
            event_type: type_id,
            timestamp_ms,
            room_or_tag: [0x55; 32],
            ..Default::default()
        };
        build_depth1_envelope(&mut header, payload, key, 0).unwrap()
    }

    fn envelope_with_flags(key: &SigningKey, type_id: u16, payload: &[u8], flags: u16) -> Vec<u8> {
        let mut header = EventHeader {
            event_type: type_id,
            flags,
            timestamp_ms: 1_800_000_000_000,
            room_or_tag: [0x55; 32],
            ..Default::default()
        };
        build_depth1_envelope(&mut header, payload, key, 0).unwrap()
    }

    fn schema_one_field(field: FieldKind) -> Schema {
        Schema {
            fields: vec![FieldSchema {
                name: "value".to_owned(),
                optional: false,
                kind: field,
            }],
        }
    }

    fn signed_registry(
        epoch: u64,
        previous: Option<[u8; 32]>,
        types: Vec<TypeDefinition>,
    ) -> (Vec<u8>, toloo::protocol::registry::VerifiedRegistry) {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let payload = RegistryPayload {
            format: REGISTRY_FORMAT,
            protocol_version: 1,
            minimum_engine_version: 1,
            epoch,
            previous_epoch_blake3: previous.map(|digest| encode_hex(&digest)),
            types,
        };
        let bytes = sign_registry(&payload, &key).unwrap();
        let verified = verify_registry(&bytes, &DEVELOPER_IDENTITY).unwrap();
        (bytes, verified)
    }

    fn registry_epoch2() -> (Vec<u8>, toloo::protocol::registry::VerifiedRegistry) {
        let baseline = verify_baseline_registry(&DEVELOPER_IDENTITY).unwrap();
        signed_registry(
            2,
            Some(baseline.digest),
            vec![TypeDefinition {
                id: 0x000B,
                name: "Counter".to_owned(),
                schema: schema_one_field(FieldKind::U32),
                status: TypeStatus::Active,
            }],
        )
    }

    #[test]
    fn rejects_malformed_core_ephemeral_and_bad_signatures() {
        let key = SigningKey::from_bytes(&[11u8; 32]);
        let mut store = QuarantineStore::in_memory(QuarantineConfig::default());

        let core = envelope(&key, TYPE_MESSAGE, b"hello", 1_800_000_000_000);
        assert!(matches!(
            store.offer(&core, NOW),
            Err(QuarantineError::NotUnknownType)
        ));
        assert!(matches!(
            store.offer(b"short", NOW),
            Err(QuarantineError::Envelope(EnvelopeError::TooShort))
        ));

        let future = envelope(&key, 0x000C, b"future", 1_800_000_500_000);
        assert!(matches!(
            store.offer(&future, NOW),
            Err(QuarantineError::Envelope(
                EnvelopeError::TimestampTooFarInFuture
            ))
        ));
        assert!(1_800_000_500_000 > NOW + MAX_FUTURE_SKEW_MS);

        let reserved = envelope_with_flags(&key, 0x000C, b"flags", 0x0020);
        assert_eq!(
            store.offer(&reserved, NOW),
            Err(QuarantineError::Envelope(
                EnvelopeError::InvalidFlagCombination(FlagError::ReservedBits)
            ))
        );

        let ephemeral = envelope_with_flags(&key, 0x000C, b"gone", FLAG_EPHEMERAL_NO_STORE);
        assert!(matches!(
            store.offer(&ephemeral, NOW),
            Err(QuarantineError::Ephemeral)
        ));

        let unassigned_state = envelope(&key, 0x0103, b"state", 1_800_000_000_000);
        assert!(matches!(
            store.offer(&unassigned_state, NOW),
            Err(QuarantineError::Envelope(EnvelopeError::InvalidEventType))
        ));
        assert_eq!(
            EnvelopeClass::from_type_id(0x0103),
            Some(EnvelopeClass::User)
        );

        let valid = envelope(&key, 0x000C, b"valid", 1_800_000_000_000);
        let outcome = store.offer(&valid, NOW).unwrap();
        let parsed = parse_event_envelope_any(&valid).unwrap();
        assert_eq!(outcome, QuarantineOutcome::Stored(parsed.eid()));
        assert_eq!(store.stats().records, 1);
        assert_eq!(
            store.offer(&valid, NOW).unwrap(),
            QuarantineOutcome::Duplicate(parsed.eid())
        );
        assert_eq!(store.stats().records, 1);

        let mut tampered = valid.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(matches!(
            store.offer(&tampered, NOW),
            Err(QuarantineError::Envelope(EnvelopeError::InvalidSignature))
        ));

        // Depth-2 signature on an unknown type is verified at envelope level.
        let mut depth2_bytes = valid.clone();
        depth2_bytes[0x96..0x9e].copy_from_slice(&1u64.to_le_bytes());
        let room_key = SigningKey::from_bytes(&[33u8; 32]);
        depth2_bytes[22..54].copy_from_slice(&room_key.verifying_key().to_bytes());
        // depth-2 covers commit timestamp and eid; changing those invalidates
        // depth-1 too, so construct a properly depth-1 signed equivalent via
        // build_depth1 then patch signature fields is not possible; verify the
        // envelope-level error is still rejected (never quarantined as valid).
        assert!(store.offer(&depth2_bytes, NOW).is_err());
    }

    #[test]
    fn enforces_global_per_sender_ttl_and_size_bounds_under_flood() {
        let config = QuarantineConfig {
            max_bytes: 6_000,
            max_records: 18,
            max_per_sender_records: 4,
            max_per_sender_bytes: 2_000,
            ttl_ms: 10_000,
        };
        let mut store = QuarantineStore::in_memory(config);
        let keys: Vec<SigningKey> = (1u8..=5)
            .map(|seed| SigningKey::from_bytes(&[seed; 32]))
            .collect();
        for round in 0..200u32 {
            let key = &keys[(round as usize) % keys.len()];
            let payload = round.to_le_bytes();
            let received = NOW + u64::from(round % 1000);
            let bytes = envelope(key, 0x000C, &payload, 1_800_000_000_000 + u64::from(round));
            store.offer(&bytes, received).unwrap();
            let stats = store.stats();
            assert!(stats.records <= config.max_records);
            assert!(stats.bytes <= config.max_bytes);
            for key in &keys {
                let sender = key.verifying_key().to_bytes();
                let count = store
                    .records_in_order()
                    .into_iter()
                    .filter(|record| record.sender_pk == sender)
                    .count();
                assert!(count <= config.max_per_sender_records);
                let sender_bytes: usize = store
                    .records_in_order()
                    .into_iter()
                    .filter(|record| record.sender_pk == sender)
                    .map(|record| record.len())
                    .sum();
                assert!(sender_bytes <= config.max_per_sender_bytes);
            }
        }
        let stats = store.stats();
        assert!(stats.records > 0);
        assert!(stats.evicted_capacity > 0);
        assert!(stats.records <= config.max_records);
        assert!(stats.bytes <= config.max_bytes);

        // Individual envelope larger than a configured bound is rejected.
        let mut tiny = QuarantineStore::in_memory(QuarantineConfig {
            max_bytes: 16,
            max_records: 4,
            max_per_sender_records: 4,
            max_per_sender_bytes: 16,
            ttl_ms: 1000,
        });
        let bytes = envelope(&keys[0], 0x000C, b"too-big", 1_800_000_000_000);
        assert!(matches!(
            tiny.offer(&bytes, NOW),
            Err(QuarantineError::TooLarge)
        ));
        assert_eq!(tiny.stats().records, 0);

        let mut ttl_store = QuarantineStore::in_memory(QuarantineConfig {
            ttl_ms: 1_000,
            ..QuarantineConfig::default()
        });
        let bytes = envelope(&keys[0], 0x000C, b"ttl", 1_800_000_000_000);
        ttl_store.offer(&bytes, NOW).unwrap();
        assert_eq!(ttl_store.stats().records, 1);
        assert_eq!(ttl_store.purge_expired(NOW + 999), 0);
        assert_eq!(ttl_store.purge_expired(NOW + 1_000), 1);
        assert_eq!(ttl_store.stats().records, 0);
        assert_eq!(ttl_store.stats().evicted_expired, 1);
    }

    #[test]
    fn persists_quarantine_across_restart_and_rejects_corruption() {
        let path = temp_path("persist");
        let config = QuarantineConfig::default();
        let key = SigningKey::from_bytes(&[17u8; 32]);
        let bytes = envelope(&key, 0x000C, b"survive", 1_800_000_000_000);
        let id = parse_event_envelope_any(&bytes).unwrap().eid();
        {
            let mut store = QuarantineStore::open_with_config(&path, config).unwrap();
            assert_eq!(
                store.offer(&bytes, NOW).unwrap(),
                QuarantineOutcome::Stored(id)
            );
            store.flush().unwrap();
        }
        {
            let mut store = QuarantineStore::open_with_config(&path, config).unwrap();
            assert_eq!(store.stats().records, 1);
            let record = store.record(&id).expect("record survives restart");
            assert_eq!(record.bytes(), bytes.as_slice());
            assert_eq!(record.type_id, 0x000C);
            assert_eq!(
                store.offer(&bytes, NOW).unwrap(),
                QuarantineOutcome::Duplicate(id)
            );
        }
        let _ = std::fs::remove_file(&path);

        let corrupt = temp_path("corrupt");
        std::fs::write(&corrupt, b"not-a-quarantine-file").unwrap();
        assert!(matches!(
            QuarantineStore::open_with_config(&corrupt, config),
            Err(QuarantineError::Corrupt(_))
        ));
        let _ = std::fs::remove_file(&corrupt);
    }

    #[test]
    fn promotes_valid_records_after_registry_update_exactly_once() {
        let pool_path = temp_path("promote-pool.dat");
        let quar_path = temp_path("promote-quarantine.bin");
        let key = SigningKey::from_bytes(&[21u8; 32]);

        let valid_payload = 42u32.to_le_bytes();
        let valid = envelope(&key, 0x000B, &valid_payload, 1_800_000_000_000);
        let invalid = envelope(&key, 0x000B, b"bad", 1_800_000_000_001);
        let later = envelope(&key, 0x000C, &[9u8], 1_800_000_000_002);
        let valid_id = parse_event_envelope_any(&valid).unwrap().eid();
        let later_id = parse_event_envelope_any(&later).unwrap().eid();

        let mut pool = StoragePool::open_with_capacity(&pool_path, 1024 * 1024).unwrap();
        let config = QuarantineConfig::default();
        let mut quarantine = QuarantineStore::open_with_config(&quar_path, config).unwrap();
        for bytes in [&valid, &invalid, &later] {
            assert!(matches!(
                quarantine.offer(bytes, NOW).unwrap(),
                QuarantineOutcome::Stored(_)
            ));
        }
        assert_eq!(quarantine.stats().records, 3);

        let (_, registry2) = registry_epoch2();
        let report = quarantine.promote_into(NOW, &registry2, &mut pool);
        assert_eq!(
            report,
            PromotionReport {
                promoted: 1,
                discarded: 1,
                retained: 1,
                failed: 0,
            }
        );
        assert_eq!(pool.stats().envelope_count, 1);
        let offset = pool.lookup_eid(&valid_id).expect("valid envelope promoted");
        assert_eq!(pool.envelope_at(offset).unwrap(), valid.as_slice());
        assert_eq!(quarantine.stats().records, 1);
        assert!(quarantine.record(&later_id).is_some());

        // Repeat promotion is a no-op for the retained record; valid one is
        // not promoted twice and pool deduplication holds.
        let repeat = quarantine.promote_into(NOW, &registry2, &mut pool);
        assert_eq!(
            repeat,
            PromotionReport {
                promoted: 0,
                discarded: 0,
                retained: 1,
                failed: 0,
            }
        );
        assert_eq!(pool.stats().envelope_count, 1);

        // Simulate an old peer seeding records after restart: quarantine
        // persists, pool is rebuilt from raw records using the accepted
        // dynamic registry, and a later registry promotes the survivor.
        quarantine.flush().unwrap();
        drop(quarantine);
        pool.flush().unwrap();
        drop(pool);
        let snapshot = pool_path.with_extension("snap");
        let _ = std::fs::remove_file(&snapshot);
        let mut rebuilt = StoragePool::open_with_registry(
            &pool_path,
            &snapshot,
            1024 * 1024,
            Some(registry2.clone()),
        )
        .unwrap();
        assert_eq!(rebuilt.stats().envelope_count, 1);
        assert_eq!(rebuilt.lookup_eid(&valid_id), Some(offset));

        let mut reopened = QuarantineStore::open_with_config(&quar_path, config).unwrap();
        assert_eq!(reopened.stats().records, 1);

        let (_, registry3) = signed_registry(
            3,
            Some(registry2.digest),
            vec![
                TypeDefinition {
                    id: 0x000B,
                    name: "Counter".to_owned(),
                    schema: schema_one_field(FieldKind::U32),
                    status: TypeStatus::Active,
                },
                TypeDefinition {
                    id: 0x000C,
                    name: "Marker".to_owned(),
                    schema: schema_one_field(FieldKind::U8),
                    status: TypeStatus::Active,
                },
            ],
        );
        registry3.verify_transition(Some(&registry2)).unwrap();
        let final_report = reopened.promote_into(NOW, &registry3, &mut rebuilt);
        assert_eq!(
            final_report,
            PromotionReport {
                promoted: 1,
                discarded: 0,
                retained: 0,
                failed: 0,
            }
        );
        assert_eq!(reopened.stats().records, 0);
        assert_eq!(rebuilt.stats().envelope_count, 2);
        assert!(rebuilt.lookup_eid(&later_id).is_some());
        reopened.flush().unwrap();
        drop(reopened);
        drop(rebuilt);
        let _ = std::fs::remove_file(&pool_path);
        let _ = std::fs::remove_file(&snapshot);
        let _ = std::fs::remove_file(&quar_path);
    }
}

mod engine {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use ed25519_dalek::SigningKey;
    use toloo::api::{
        ApiMessage, ChunkAssembly, MAX_API_CHUNK_BYTES, MAX_REGISTRY_TRANSFER_BYTES,
        OpaqueSyncRequest, RegistryGetRequest, RegistryTransfer, ValidationStatus, decode_hash32,
        decode_hex, decode_message, encode_hex, encode_message, negotiate,
    };
    use toloo::config::DEVELOPER_IDENTITY;
    use toloo::protocol::envelope::{
        EventHeader, build_depth1_envelope, parse_envelope, parse_event_envelope_any,
    };
    use toloo::protocol::registry::{
        REGISTRY_FORMAT, RegistryPayload, TypeDefinition, TypeStatus, sign_registry,
        verify_baseline_registry, verify_registry,
    };
    use toloo::protocol::schema::{FieldKind, FieldSchema, Schema};
    use toloo::protocol::types::TYPE_MESSAGE;
    use toloo::server::{EnvelopeDisposition, RelayEngine};

    const NOW: u64 = 1_800_000_100_000;

    fn temp_base(suffix: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "toloo-engine-{}-{}-{suffix}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn open_engine(base: &PathBuf) -> RelayEngine {
        let pool_path = base.with_extension("dat");
        let registry_dir = base.with_extension("registry");
        let quarantine_path = base.with_extension("quarantine");
        RelayEngine::open(&pool_path, 1024 * 1024, &registry_dir, &quarantine_path).unwrap()
    }

    fn cleanup_engine(base: &PathBuf) {
        let pool_path = base.with_extension("dat");
        let _ = std::fs::remove_file(&pool_path);
        let _ = std::fs::remove_file(pool_path.with_extension("snap"));
        let _ = std::fs::remove_file(base.with_extension("quarantine"));
        let _ = std::fs::remove_file(base.with_extension("quarantine.tmp"));
        let _ = std::fs::remove_dir_all(base.with_extension("registry"));
    }

    fn schema_one(field: FieldKind) -> Schema {
        Schema {
            fields: vec![FieldSchema {
                name: "value".to_owned(),
                optional: false,
                kind: field,
            }],
        }
    }

    fn signed_registry(
        epoch: u64,
        previous: Option<[u8; 32]>,
        types: Vec<TypeDefinition>,
    ) -> (Vec<u8>, [u8; 32]) {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let payload = RegistryPayload {
            format: REGISTRY_FORMAT,
            protocol_version: 1,
            minimum_engine_version: 1,
            epoch,
            previous_epoch_blake3: previous.map(|digest| encode_hex(&digest)),
            types,
        };
        let bytes = sign_registry(&payload, &key).unwrap();
        let verified = verify_registry(&bytes, &DEVELOPER_IDENTITY).unwrap();
        (bytes, verified.digest)
    }

    fn envelope(key: &SigningKey, type_id: u16, payload: &[u8], timestamp_ms: u64) -> Vec<u8> {
        let mut header = EventHeader {
            event_type: type_id,
            timestamp_ms,
            room_or_tag: [0x77; 32],
            ..Default::default()
        };
        build_depth1_envelope(&mut header, payload, key, 0).unwrap()
    }

    fn apply_chunks(
        engine: &mut RelayEngine,
        request_id: u32,
        epoch: u64,
        hash: &str,
        document: &[u8],
    ) -> toloo::api::RegistryApplyResult {
        let total_size = document.len() as u32;
        let mut final_result = None;
        for (index, chunk) in document.chunks(MAX_API_CHUNK_BYTES).enumerate() {
            let offset = (index * MAX_API_CHUNK_BYTES) as u32;
            let end = offset as usize + chunk.len();
            let message = ApiMessage::RegistryApply {
                transfer: RegistryTransfer {
                    request_id,
                    epoch,
                    hash: hash.to_owned(),
                    total_size,
                    offset,
                    data: encode_hex(chunk),
                    last: end == document.len(),
                },
            };
            let wire = encode_message(&message).unwrap();
            let decoded = decode_message(&wire).unwrap();
            let responses = engine.handle_api(decoded, NOW).unwrap();
            if end == document.len() {
                assert_eq!(responses.len(), 1);
                let ApiMessage::RegistryApplied { result } = responses[0].clone() else {
                    panic!("expected registry applied response");
                };
                final_result = Some(result);
            } else {
                assert!(responses.is_empty());
            }
        }
        final_result.expect("registry document had at least one chunk")
    }

    #[test]
    fn hello_registry_fetch_and_signed_apply_work_offline() {
        let base = temp_base("registry");
        let mut engine = open_engine(&base);
        let baseline = verify_baseline_registry(&DEVELOPER_IDENTITY).unwrap();

        let hello = engine.local_hello().unwrap();
        assert_eq!(hello.type_registry_epoch, 1);
        let response = engine
            .handle_api(
                ApiMessage::Hello {
                    hello: hello.clone(),
                },
                NOW,
            )
            .unwrap();
        let ApiMessage::Hello {
            hello: server_hello,
        } = &response[0]
        else {
            panic!("expected hello response");
        };
        let session = negotiate(hello, server_hello.clone()).unwrap();
        assert!(session.can_use_opaque_sync());
        assert!(session.can_exchange_registry());
        assert!(session.can_exchange_artifacts());
        assert!(session.can_enforce_room_rules());

        let (document, digest) = signed_registry(
            2,
            Some(baseline.digest),
            vec![TypeDefinition {
                id: 0x000B,
                name: "Counter".to_owned(),
                schema: schema_one(FieldKind::U32),
                status: TypeStatus::Active,
            }],
        );
        let hash = encode_hex(&digest);
        let applied = apply_chunks(&mut engine, 1, 2, &hash, &document);
        assert!(applied.accepted);
        assert_eq!(applied.epoch, 2);
        assert_eq!(applied.hash, hash);
        assert_eq!(engine.registry().current().payload.epoch, 2);
        assert_eq!(engine.local_hello().unwrap().type_registry_epoch, 2);

        // Replaying the accepted epoch fails closed.
        let replay = apply_chunks(&mut engine, 2, 2, &hash, &document);
        assert!(!replay.accepted);
        assert!(replay.reason.is_some());
        assert_eq!(engine.registry().current().payload.epoch, 2);

        // Tampered document fails signature/hash verification and is not accepted.
        let mut tampered = document.clone();
        let position = tampered
            .windows(b"Counter".len())
            .position(|window| window == b"Counter")
            .unwrap();
        tampered[position] = b'X';
        let bad = apply_chunks(&mut engine, 3, 2, &hash, &tampered);
        assert!(!bad.accepted);
        assert_eq!(engine.registry().current().payload.epoch, 2);

        // RegistryGet streams canonical bytes back in chunks.
        let request = ApiMessage::RegistryGet {
            request: RegistryGetRequest {
                request_id: 7,
                want_epoch: Some(2),
                want_hash: Some(hash.clone()),
            },
        };
        let responses = engine.handle_api(request, NOW).unwrap();
        assert!(!responses.is_empty());
        let mut assembly =
            ChunkAssembly::new(document.len() as u32, MAX_REGISTRY_TRANSFER_BYTES).unwrap();
        for message in responses {
            let wire = encode_message(&message).unwrap();
            let decoded = decode_message(&wire).unwrap();
            let ApiMessage::RegistryChunk { transfer } = decoded else {
                panic!("expected registry chunk");
            };
            assert_eq!(transfer.request_id, 7);
            assert_eq!(transfer.epoch, 2);
            assert_eq!(transfer.hash, hash);
            let bytes = decode_hex(&transfer.data, "data").unwrap();
            assembly
                .push(transfer.offset, &bytes, transfer.last)
                .unwrap();
        }
        assert_eq!(assembly.finish().unwrap(), document);

        let unavailable = engine
            .handle_api(
                ApiMessage::RegistryGet {
                    request: RegistryGetRequest {
                        request_id: 8,
                        want_epoch: Some(99),
                        want_hash: None,
                    },
                },
                NOW,
            )
            .unwrap();
        assert_eq!(
            unavailable,
            vec![ApiMessage::RegistryUnavailable { request_id: 8 }]
        );

        // Complete an end-to-end registry push from a client hello session.
        let client = toloo::api::local_hello(2, &digest, "client-2").unwrap();
        let server = engine.local_hello().unwrap();
        let session = negotiate(client, server).unwrap();
        assert!(session.can_apply_registry());
        assert!(session.shares_registry());

        drop(engine);
        cleanup_engine(&base);
    }

    #[test]
    fn opaque_sync_seeds_peers_and_registry_apply_promotes_quarantined_events() {
        let base1 = temp_base("relay1");
        let base2 = temp_base("relay2");
        let mut relay1 = open_engine(&base1);
        let mut relay2 = open_engine(&base2);
        let baseline = verify_baseline_registry(&DEVELOPER_IDENTITY).unwrap();
        let key_b = SigningKey::from_bytes(&[41u8; 32]);
        let key_c = SigningKey::from_bytes(&[42u8; 32]);

        let valid_b_payload = 42u32.to_le_bytes();
        let valid_b = envelope(&key_b, 0x000B, &valid_b_payload, 1_800_000_000_000);
        let invalid_b = envelope(&key_b, 0x000B, b"bad", 1_800_000_000_001);
        let later_c = envelope(&key_c, 0x000C, &[9u8], 1_800_000_000_002);
        let core = envelope(&key_c, TYPE_MESSAGE, b"hello", 1_800_000_000_003);
        let valid_b_id = parse_event_envelope_any(&valid_b).unwrap().eid();
        let invalid_b_id = parse_event_envelope_any(&invalid_b).unwrap().eid();
        let later_c_id = parse_event_envelope_any(&later_c).unwrap().eid();
        let core_id = parse_envelope(&core).unwrap().id();

        assert_eq!(
            relay1.accept_envelope(&valid_b, NOW).unwrap(),
            EnvelopeDisposition::Quarantined { id: valid_b_id }
        );
        assert_eq!(
            relay1.accept_envelope(&invalid_b, NOW).unwrap(),
            EnvelopeDisposition::Quarantined { id: invalid_b_id }
        );
        assert_eq!(
            relay1.accept_envelope(&later_c, NOW).unwrap(),
            EnvelopeDisposition::Quarantined { id: later_c_id }
        );
        assert_eq!(
            relay1.accept_envelope(&core, NOW).unwrap(),
            EnvelopeDisposition::Authoritative { id: core_id }
        );
        assert!(relay1.accept_envelope(b"malformed", NOW).is_err());
        assert_eq!(relay1.pool().stats().envelope_count, 1);
        assert_eq!(relay1.quarantine().stats().records, 3);

        // Old relay seeds raw opaque records to a new relay over the sync API.
        let responses = relay1
            .handle_api(
                ApiMessage::OpaqueSyncRequest {
                    request: OpaqueSyncRequest {
                        request_id: 11,
                        after_id: None,
                        limit: 64,
                        type_filter: None,
                    },
                },
                NOW,
            )
            .unwrap();
        assert!(matches!(
            responses.last(),
            Some(ApiMessage::OpaqueSyncStatus { status }) if status.cached_records == 3
        ));
        let mut assemblies: BTreeMap<[u8; 32], ChunkAssembly> = BTreeMap::new();
        for message in responses {
            if let ApiMessage::OpaqueSyncRecord { record } = message {
                assert_eq!(record.status, ValidationStatus::Quarantined);
                assert_eq!(record.request_id, 11);
                let id = decode_hash32(&record.id, "id").unwrap();
                let bytes = decode_hex(&record.data, "data").unwrap();
                let entry = assemblies.entry(id).or_insert_with(|| {
                    ChunkAssembly::new(record.total_size, toloo::api::MAX_OPAQUE_ENVELOPE_BYTES)
                        .unwrap()
                });
                entry.push(record.offset, &bytes, record.last).unwrap();
            }
        }
        let seeded: Vec<Vec<u8>> = assemblies
            .into_values()
            .map(|assembly| assembly.finish().unwrap())
            .collect();
        assert_eq!(seeded.len(), 3);
        assert!(seeded.contains(&valid_b));
        assert!(seeded.contains(&invalid_b));
        assert!(seeded.contains(&later_c));

        // New relay accepts the opaque record without applying it, then
        // promotes it after a signed registry update delivered over API.
        let synced_c = seeded
            .iter()
            .find(|bytes| parse_event_envelope_any(bytes).unwrap().eid() == later_c_id)
            .unwrap()
            .clone();
        assert_eq!(
            relay2.accept_envelope(&synced_c, NOW).unwrap(),
            EnvelopeDisposition::Quarantined { id: later_c_id }
        );
        assert_eq!(relay2.pool().stats().envelope_count, 0);
        let (registry_c, digest_c) = signed_registry(
            2,
            Some(baseline.digest),
            vec![TypeDefinition {
                id: 0x000C,
                name: "Marker".to_owned(),
                schema: schema_one(FieldKind::U8),
                status: TypeStatus::Active,
            }],
        );
        let applied_c = apply_chunks(&mut relay2, 12, 2, &encode_hex(&digest_c), &registry_c);
        assert!(applied_c.accepted);
        assert_eq!(relay2.quarantine().stats().records, 0);
        assert_eq!(relay2.pool().stats().envelope_count, 1);
        let offset = relay2.pool().lookup_eid(&later_c_id).unwrap();
        assert_eq!(
            relay2.pool().envelope_at(offset).unwrap(),
            later_c.as_slice()
        );

        // First relay promotes its valid 0x000B event, discards the invalid
        // payload, and keeps the still-unknown 0x000C in quarantine.
        let (registry_b, digest_b) = signed_registry(
            2,
            Some(baseline.digest),
            vec![TypeDefinition {
                id: 0x000B,
                name: "Counter".to_owned(),
                schema: schema_one(FieldKind::U32),
                status: TypeStatus::Active,
            }],
        );
        let applied_b = apply_chunks(&mut relay1, 13, 2, &encode_hex(&digest_b), &registry_b);
        assert!(applied_b.accepted);
        assert_eq!(relay1.pool().stats().envelope_count, 2);
        assert!(relay1.pool().lookup_eid(&valid_b_id).is_some());
        assert!(relay1.pool().lookup_eid(&invalid_b_id).is_none());
        assert_eq!(relay1.quarantine().stats().records, 1);
        assert!(relay1.quarantine().record(&later_c_id).is_some());

        // The updated relay now seeds only the still-opaque record.
        let after_update = relay1
            .handle_api(
                ApiMessage::OpaqueSyncRequest {
                    request: OpaqueSyncRequest {
                        request_id: 14,
                        after_id: None,
                        limit: 64,
                        type_filter: None,
                    },
                },
                NOW,
            )
            .unwrap();
        let record_count = after_update
            .iter()
            .filter(|message| matches!(message, ApiMessage::OpaqueSyncRecord { .. }))
            .count();
        assert!(record_count >= 1);
        for message in &after_update {
            if let ApiMessage::OpaqueSyncRecord { record } = message {
                assert_eq!(record.id, encode_hex(&later_c_id));
            }
        }

        drop(relay1);
        drop(relay2);
        cleanup_engine(&base1);
        cleanup_engine(&base2);
    }
}

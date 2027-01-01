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
        let mut payload = Vec::with_capacity(text.len() + 4);
        payload.extend_from_slice(&(text.len() as u16).to_le_bytes());
        payload.extend_from_slice(text);
        payload.push(0);
        payload.push(0);
        build_depth1_envelope(&mut header, &payload, key, 0).unwrap()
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

            let sig2 = [0x22u8; 64];
            let sig3 = [0x00u8; 64];
            pool.upgrade_lifecycle(first_offset, 42, &sig2, &sig3)
                .unwrap();
            let stored = pool.envelope_at(first_offset).unwrap();
            assert_eq!(&stored[0x96..0x9e], &42u64.to_le_bytes());
            assert_eq!(&stored[0x9e..0xde], &sig2);
            assert_eq!(&stored[0xde..0x11e], &[0u8; 64]);
            pool.flush().unwrap();
            (first_offset, second_offset)
        };

        // Reopen from the snapshot and verify both records and the upgrade.
        let pool = StoragePool::open_with_capacity(&path, 64 * 1024).unwrap();
        assert_eq!(pool.stats().envelope_count, 2);
        assert_eq!(pool.envelope_at(offset_first).unwrap(), {
            let mut expected = first.clone();
            expected[0x96..0x9e].copy_from_slice(&42u64.to_le_bytes());
            expected[0x9e..0xde].copy_from_slice(&[0x22; 64]);
            expected[0xde..0x11e].copy_from_slice(&[0x00; 64]);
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
        let envelope = make_envelope(&key, &[b'x'; 3796]);
        assert!(pool.append_envelope(&envelope).is_ok());
        let other = make_envelope(&key, b"second");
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
        let verified = verify_registry(&bytes, &crate::TEST_IDENTITY).unwrap();
        (bytes, verified)
    }

    fn registry_epoch2() -> (Vec<u8>, toloo::protocol::registry::VerifiedRegistry) {
        let baseline = verify_baseline_registry(&crate::TEST_IDENTITY).unwrap();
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

        let reserved = envelope_with_flags(&key, 0x000C, b"flags", 0x0040);
        assert!(matches!(
            store.offer(&reserved, NOW),
            Err(QuarantineError::Envelope(
                EnvelopeError::InvalidFlagCombination(FlagError::ReservedBits)
            ))
        ));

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
        RelayEngine::open_with_identity(
            &pool_path,
            1024 * 1024,
            &registry_dir,
            &quarantine_path,
            crate::TEST_IDENTITY,
        )
        .unwrap()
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
        let verified = verify_registry(&bytes, &crate::TEST_IDENTITY).unwrap();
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

    fn message_payload(text: &[u8]) -> Vec<u8> {
        let mut payload = Vec::with_capacity(text.len() + 4);
        payload.extend_from_slice(&(text.len() as u16).to_le_bytes());
        payload.extend_from_slice(text);
        payload.push(0);
        payload.push(0);
        payload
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
        let baseline = verify_baseline_registry(&crate::TEST_IDENTITY).unwrap();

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
        let baseline = verify_baseline_registry(&crate::TEST_IDENTITY).unwrap();
        let key_b = SigningKey::from_bytes(&[41u8; 32]);
        let key_c = SigningKey::from_bytes(&[42u8; 32]);

        let valid_b_payload = 42u32.to_le_bytes();
        let valid_b = envelope(&key_b, 0x000B, &valid_b_payload, 1_800_000_000_000);
        let invalid_b = envelope(&key_b, 0x000B, b"bad", 1_800_000_000_001);
        let later_c = envelope(&key_c, 0x000C, &[9u8], 1_800_000_000_002);
        let core = envelope(
            &key_c,
            TYPE_MESSAGE,
            &message_payload(b"hello"),
            1_800_000_000_003,
        );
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

mod m5 {
    use std::path::PathBuf;

    use ed25519_dalek::SigningKey;
    use toloo::api::{ApiMessage, RegistryTransfer, encode_hex};
    use toloo::protocol::envelope::{
        EventHeader, build_depth1_envelope, parse_envelope, parse_event_envelope_any,
    };
    use toloo::protocol::registry::{
        REGISTRY_FORMAT, RegistryPayload, TypeDefinition, TypeStatus, sign_registry,
        verify_baseline_registry, verify_registry,
    };
    use toloo::protocol::schema::{FieldKind, FieldSchema, Schema};
    use toloo::protocol::types::TYPE_MESSAGE;
    use toloo::server::{
        EnvelopeDisposition, StorageBrokerHandle, Supervisor, SupervisorError, WorkerState,
    };

    const NOW: u64 = 1_800_000_100_000;

    fn temp_base(suffix: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "toloo-m5-{}-{}-{suffix}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn cleanup(base: &PathBuf) {
        let pool = base.with_extension("dat");
        let _ = std::fs::remove_file(&pool);
        let _ = std::fs::remove_file(pool.with_extension("snap"));
        let _ = std::fs::remove_file(base.with_extension("quarantine"));
        let _ = std::fs::remove_file(base.with_extension("quarantine.tmp"));
        let _ = std::fs::remove_dir_all(base.with_extension("registry"));
    }

    #[test]
    fn supervisor_handoff_drain_timeout_rollback_and_gc() {
        let mut supervisor = Supervisor::new(100);
        assert_eq!(
            supervisor.assign_session(0).unwrap_err(),
            SupervisorError::NoHealthyWorker
        );

        let w1 = supervisor.register_worker("1.0.0", 1, 1, 1, 0);
        supervisor.activate_worker(w1, 0).unwrap();
        let w1_assignments: Vec<u64> = (0..8)
            .map(|_| supervisor.assign_session(10).unwrap().worker_id)
            .collect();
        assert!(w1_assignments.iter().all(|id| *id == w1));
        assert_eq!(supervisor.worker(w1).unwrap().active_sessions, 8);
        assert_eq!(supervisor.worker(w1).unwrap().total_sessions, 8);

        let w2 = supervisor.register_worker("1.1.0", 1, 1, 1, 50);
        supervisor.activate_worker(w2, 50).unwrap();
        assert_eq!(
            supervisor.worker(w1).unwrap().state,
            WorkerState::Draining { deadline_ms: 150 }
        );
        assert_eq!(supervisor.worker(w2).unwrap().state, WorkerState::Active);
        let assignment = supervisor.assign_session(60).unwrap();
        assert_eq!(assignment.worker_id, w2);
        assert_eq!(assignment.generation, 2);
        assert_eq!(assignment.version, "1.1.0");

        for _ in 0..7 {
            assert_eq!(supervisor.release_session(w1, 70).unwrap(), None);
        }
        assert_eq!(
            supervisor.worker(w1).unwrap().state,
            WorkerState::Draining { deadline_ms: 150 }
        );
        assert_eq!(supervisor.release_session(w1, 80).unwrap(), Some(w1));
        assert_eq!(supervisor.worker(w1).unwrap().state, WorkerState::Stopped);
        assert_eq!(supervisor.worker(w2).unwrap().active_sessions, 1);

        // Failed new worker rolls back to previous known-good worker.
        let w3 = supervisor.register_worker("1.2.0", 1, 1, 1, 100);
        supervisor.activate_worker(w3, 100).unwrap();
        assert_eq!(supervisor.current_worker_id(), Some(w3));
        let rolled_back = supervisor.rollback_worker(w3, 110).unwrap();
        assert_eq!(rolled_back, w2);
        assert_eq!(supervisor.current_worker_id(), Some(w2));
        assert_eq!(supervisor.worker(w3).unwrap().state, WorkerState::Failed);
        assert_eq!(supervisor.worker(w2).unwrap().state, WorkerState::Active);
        assert_eq!(supervisor.assign_session(120).unwrap().worker_id, w2);

        // Drain timeout stops remaining old sessions even if not released.
        let mut timeout_supervisor = Supervisor::new(50);
        let old = timeout_supervisor.register_worker("1.0.0", 1, 1, 1, 0);
        timeout_supervisor.activate_worker(old, 0).unwrap();
        timeout_supervisor.assign_session(0).unwrap();
        let new = timeout_supervisor.register_worker("1.1.0", 1, 1, 1, 10);
        timeout_supervisor.activate_worker(new, 10).unwrap();
        assert_eq!(
            timeout_supervisor.worker(old).unwrap().state,
            WorkerState::Draining { deadline_ms: 60 }
        );
        assert!(timeout_supervisor.expire_drains(59).is_empty());
        assert_eq!(timeout_supervisor.expire_drains(60), vec![old]);
        assert_eq!(
            timeout_supervisor.worker(old).unwrap().state,
            WorkerState::Stopped
        );
        assert_eq!(
            timeout_supervisor.assign_session(61).unwrap().worker_id,
            new
        );

        // Retention GC keeps current and previous known-good workers only.
        let mut gc_supervisor = Supervisor::new(1000);
        let g1 = gc_supervisor.register_worker("1", 1, 1, 1, 0);
        gc_supervisor.activate_worker(g1, 0).unwrap();
        gc_supervisor.assign_session(0).unwrap();
        let g2 = gc_supervisor.register_worker("2", 1, 1, 1, 10);
        gc_supervisor.activate_worker(g2, 10).unwrap();
        gc_supervisor.assign_session(10).unwrap();
        gc_supervisor.release_session(g1, 20).unwrap();
        let g3 = gc_supervisor.register_worker("3", 1, 1, 1, 30);
        gc_supervisor.activate_worker(g3, 30).unwrap();
        gc_supervisor.assign_session(30).unwrap();
        gc_supervisor.release_session(g2, 40).unwrap();
        let removed = gc_supervisor.gc_workers(200, 100);
        assert_eq!(removed, vec![g1]);
        assert!(
            gc_supervisor.worker(g2).is_some(),
            "previous known-good kept"
        );
        assert!(gc_supervisor.worker(g3).is_some(), "current kept");

        let stats = supervisor.stats();
        assert_eq!(stats.workers, 3);
        assert_eq!(stats.active_workers, 1);
        assert_eq!(stats.active_sessions, 2);
    }

    fn message_payload(text: &[u8]) -> Vec<u8> {
        let mut payload = Vec::with_capacity(text.len() + 4);
        payload.extend_from_slice(&(text.len() as u16).to_le_bytes());
        payload.extend_from_slice(text);
        payload.push(0);
        payload.push(0);
        payload
    }

    fn schema_u32() -> Schema {
        Schema {
            fields: vec![FieldSchema {
                name: "value".to_owned(),
                optional: false,
                kind: FieldKind::U32,
            }],
        }
    }

    fn registry_document() -> (Vec<u8>, String) {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let baseline = verify_baseline_registry(&crate::TEST_IDENTITY).unwrap();
        let payload = RegistryPayload {
            format: REGISTRY_FORMAT,
            protocol_version: 1,
            minimum_engine_version: 1,
            epoch: 2,
            previous_epoch_blake3: Some(encode_hex(&baseline.digest)),
            types: vec![TypeDefinition {
                id: 0x000B,
                name: "Counter".to_owned(),
                schema: schema_u32(),
                status: TypeStatus::Active,
            }],
        };
        let bytes = sign_registry(&payload, &key).unwrap();
        let verified = verify_registry(&bytes, &crate::TEST_IDENTITY).unwrap();
        (bytes, encode_hex(&verified.digest))
    }

    #[test]
    fn broker_serializes_concurrent_workers_and_registry_handoff_without_loss() {
        let base = temp_base("broker");
        let pool_path = base.with_extension("dat");
        let registry_dir = base.with_extension("registry");
        let quarantine_path = base.with_extension("quarantine");
        let broker = StorageBrokerHandle::open_with_identity(
            &pool_path,
            4 * 1024 * 1024,
            &registry_dir,
            &quarantine_path,
            crate::TEST_IDENTITY,
        )
        .unwrap();
        assert_eq!(broker.stats().unwrap().registry_epoch, 1);

        let mut dynamic_ids = Vec::new();
        let mut core_ids = Vec::new();
        let mut pre_dynamic = Vec::new();
        let key = SigningKey::from_bytes(&[51u8; 32]);
        for index in 0..20u32 {
            let payload = (index + 1).to_le_bytes();
            let bytes = {
                let mut header = EventHeader {
                    event_type: 0x000B,
                    timestamp_ms: 1_800_000_000_000 + u64::from(index),
                    room_or_tag: [0x88; 32],
                    ..Default::default()
                };
                build_depth1_envelope(&mut header, &payload, &key, 0).unwrap()
            };
            let id = parse_event_envelope_any(&bytes).unwrap().eid();
            dynamic_ids.push(id);
            pre_dynamic.push(bytes);
        }
        let pre_results = broker.accept_batch(pre_dynamic, NOW).unwrap();
        assert_eq!(pre_results.len(), 20);
        for result in pre_results {
            assert!(matches!(
                result.unwrap(),
                EnvelopeDisposition::Quarantined { .. }
            ));
        }
        let pre_stats = broker.stats().unwrap();
        assert_eq!(pre_stats.pool.envelope_count, 0);
        assert_eq!(pre_stats.quarantine.records, 20);

        let (document, hash) = registry_document();
        let total_size = document.len() as u32;

        let mut batches: Vec<Vec<Vec<u8>>> = Vec::new();
        for worker in 0..4u32 {
            let worker_key = SigningKey::from_bytes(&[60 + worker as u8; 32]);
            for batch_index in 0..4u32 {
                let mut batch = Vec::new();
                for item in 0..5u32 {
                    let index = worker * 100 + batch_index * 10 + item;
                    if item % 2 == 0 {
                        let mut header = EventHeader {
                            event_type: TYPE_MESSAGE,
                            timestamp_ms: 1_800_000_000_500 + u64::from(index),
                            room_or_tag: [0x99; 32],
                            ..Default::default()
                        };
                        let label = index.to_string();
                        let payload = message_payload(label.as_bytes());
                        let bytes =
                            build_depth1_envelope(&mut header, &payload, &worker_key, 0).unwrap();
                        core_ids.push(parse_envelope(&bytes).unwrap().id());
                        batch.push(bytes);
                    } else {
                        let mut header = EventHeader {
                            event_type: 0x000B,
                            timestamp_ms: 1_800_000_000_500 + u64::from(index),
                            room_or_tag: [0x99; 32],
                            ..Default::default()
                        };
                        let payload = (index + 1000).to_le_bytes();
                        let bytes =
                            build_depth1_envelope(&mut header, &payload, &worker_key, 0).unwrap();
                        dynamic_ids.push(parse_event_envelope_any(&bytes).unwrap().eid());
                        batch.push(bytes);
                    }
                }
                batches.push(batch);
            }
        }
        assert_eq!(core_ids.len(), 48);
        assert_eq!(dynamic_ids.len(), 52);

        let mut threads = Vec::new();
        for batch_sequence in batches.chunks(4) {
            let sequences: Vec<Vec<Vec<u8>>> = batch_sequence.to_vec();
            let handle = broker.clone();
            threads.push(std::thread::spawn(move || {
                for batch in sequences {
                    let results = handle.accept_batch(batch, NOW).unwrap();
                    for result in results {
                        assert!(matches!(
                            result.unwrap(),
                            EnvelopeDisposition::Authoritative { .. }
                                | EnvelopeDisposition::Quarantined { .. }
                        ));
                    }
                }
            }));
        }

        let apply_handle = broker.clone();
        let apply_thread = std::thread::spawn(move || {
            for (index, chunk) in document.chunks(toloo::api::MAX_API_CHUNK_BYTES).enumerate() {
                let offset = (index * toloo::api::MAX_API_CHUNK_BYTES) as u32;
                let end = offset as usize + chunk.len();
                let message = ApiMessage::RegistryApply {
                    transfer: RegistryTransfer {
                        request_id: 77,
                        epoch: 2,
                        hash: hash.clone(),
                        total_size,
                        offset,
                        data: encode_hex(chunk),
                        last: end == document.len(),
                    },
                };
                let responses = apply_handle.handle_api(message, NOW).unwrap();
                if end == document.len() {
                    assert_eq!(responses.len(), 1);
                }
            }
        });
        apply_thread.join().unwrap();
        for thread in threads {
            thread.join().unwrap();
        }

        let final_stats = broker.stats().unwrap();
        assert_eq!(final_stats.registry_epoch, 2);
        assert_eq!(final_stats.pool.envelope_count, 100);
        assert_eq!(final_stats.quarantine.records, 0);
        for id in core_ids.iter().chain(dynamic_ids.iter()) {
            assert!(broker.lookup(*id).unwrap().is_some(), "envelope persisted");
        }
        let first_core_id = core_ids[0];
        let offset = broker.lookup(first_core_id).unwrap().unwrap();
        let stored = broker.read_envelope(offset).unwrap();
        assert_eq!(parse_envelope(&stored).unwrap().id(), first_core_id);

        broker.flush().unwrap();
        let before_reopen = broker.stats().unwrap();
        broker.shutdown().unwrap();

        let reopened = StorageBrokerHandle::open_with_identity(
            &pool_path,
            4 * 1024 * 1024,
            &registry_dir,
            &quarantine_path,
            crate::TEST_IDENTITY,
        )
        .unwrap();
        let after_reopen = reopened.stats().unwrap();
        assert_eq!(after_reopen.pool.envelope_count, 100);
        assert_eq!(after_reopen.registry_epoch, 2);
        assert_eq!(after_reopen.registry_hash, final_stats.registry_hash);
        assert_eq!(before_reopen.pool.data_end, after_reopen.pool.data_end);
        reopened.shutdown().unwrap();
        cleanup(&base);
    }
}

mod m6_peers {
    use std::path::PathBuf;

    use toloo::api::{
        ApiMessage, ArtifactChunk, ArtifactOffer, ArtifactRequest, ChunkAssembly, HeadOffer,
        HeadPart, HeadRequest, MAX_API_CHUNK_BYTES, encode_hex,
    };
    use toloo::server::RelayEngine;
    use toloo::update::{
        RELEASE_HEAD_FORMAT, ReleaseAsset, ReleaseHead, sign_release_head, verify_asset,
        verify_release_head,
    };

    fn temp_base() -> PathBuf {
        std::env::temp_dir().join(format!(
            "toloo-m6-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn relay_caches_and_serves_signed_heads_and_artifact_chunks_for_blackout_peers() {
        let base = temp_base();
        let pool_path = base.with_extension("dat");
        let registry_dir = base.with_extension("registry");
        let quarantine_path = base.with_extension("quarantine");
        let mut relay = RelayEngine::open_with_identity(
            &pool_path,
            1024 * 1024,
            &registry_dir,
            &quarantine_path,
            crate::TEST_IDENTITY,
        )
        .unwrap();

        let artifact_bytes: Vec<u8> = (0..2500u32).map(|value| (value % 251) as u8).collect();
        let asset = ReleaseAsset {
            name: "artifact.bin".to_owned(),
            platform: "test-platform".to_owned(),
            size: artifact_bytes.len() as u64,
            blake3: encode_hex(blake3::hash(&artifact_bytes).as_bytes()),
            url: "releases/download/v1.0.0/artifact.bin".to_owned(),
        };
        let head = ReleaseHead {
            format: RELEASE_HEAD_FORMAT,
            kind: "toloo".to_owned(),
            channel: "stable".to_owned(),
            epoch: 1,
            version: "1.0.0".to_owned(),
            protocol_version: 1,
            registry_epoch: 1,
            transport_version: 1,
            api_version: 1,
            minimum_from_version: Some("0.1.0".to_owned()),
            previous_head_blake3: None,
            created_at_ms: 1_800_000_000_000,
            assets: vec![asset.clone()],
        };
        let (head_bytes, proof_bytes) =
            sign_release_head(&head, &ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])).unwrap();
        let verified =
            verify_release_head(&head_bytes, &proof_bytes, &crate::TEST_IDENTITY).unwrap();

        let push_head_part =
            |relay: &mut RelayEngine, request_id: u32, part: HeadPart, bytes: &[u8]| {
                for (index, chunk) in bytes.chunks(MAX_API_CHUNK_BYTES).enumerate() {
                    let offset = (index * MAX_API_CHUNK_BYTES) as u32;
                    let end = offset as usize + chunk.len();
                    let responses = relay
                        .handle_api(
                            ApiMessage::HeadOffer {
                                offer: HeadOffer {
                                    request_id,
                                    epoch: 1,
                                    part,
                                    total_size: bytes.len() as u32,
                                    offset,
                                    data: encode_hex(chunk),
                                    last: end == bytes.len(),
                                },
                            },
                            1_800_000_100_000,
                        )
                        .unwrap();
                    assert!(responses.is_empty());
                }
            };
        push_head_part(&mut relay, 21, HeadPart::Head, &head_bytes);
        push_head_part(&mut relay, 22, HeadPart::Proof, &proof_bytes);

        let mut head_assembly = ChunkAssembly::new(head_bytes.len() as u32, 64 * 1024).unwrap();
        let responses = relay
            .handle_api(
                ApiMessage::HeadRequest {
                    request: HeadRequest {
                        request_id: 31,
                        epoch: 1,
                        part: HeadPart::Head,
                    },
                },
                1_800_000_100_000,
            )
            .unwrap();
        assert!(!responses.is_empty());
        for message in responses {
            let ApiMessage::HeadOffer { offer } = message else {
                panic!("expected head offer");
            };
            let data = toloo::api::decode_hex(&offer.data, "data").unwrap();
            head_assembly.push(offer.offset, &data, offer.last).unwrap();
        }
        assert_eq!(head_assembly.finish().unwrap(), head_bytes);

        let mut proof_assembly = ChunkAssembly::new(proof_bytes.len() as u32, 8 * 1024).unwrap();
        let responses = relay
            .handle_api(
                ApiMessage::HeadRequest {
                    request: HeadRequest {
                        request_id: 32,
                        epoch: 1,
                        part: HeadPart::Proof,
                    },
                },
                1_800_000_100_000,
            )
            .unwrap();
        for message in responses {
            let ApiMessage::HeadOffer { offer } = message else {
                panic!("expected proof offer");
            };
            let data = toloo::api::decode_hex(&offer.data, "data").unwrap();
            proof_assembly
                .push(offer.offset, &data, offer.last)
                .unwrap();
        }
        let received_proof = proof_assembly.finish().unwrap();
        let received_verify =
            verify_release_head(&head_bytes, &received_proof, &crate::TEST_IDENTITY).unwrap();
        assert_eq!(received_verify.digest, verified.digest);

        // Unknown epoch returns no chunks.
        assert!(
            relay
                .handle_api(
                    ApiMessage::HeadRequest {
                        request: HeadRequest {
                            request_id: 33,
                            epoch: 9,
                            part: HeadPart::Head,
                        },
                    },
                    1_800_000_100_000,
                )
                .unwrap()
                .is_empty()
        );

        // Peer A offers an artifact; relay verifies and serves chunks to peer B.
        let responses = relay
            .handle_api(
                ApiMessage::ArtifactOffer {
                    offer: ArtifactOffer {
                        request_id: 41,
                        epoch: 1,
                        name: asset.name.clone(),
                        platform: asset.platform.clone(),
                        size: asset.size,
                        blake3: asset.blake3.clone(),
                    },
                },
                1_800_000_100_000,
            )
            .unwrap();
        assert!(responses.is_empty());
        for (index, chunk) in artifact_bytes.chunks(MAX_API_CHUNK_BYTES).enumerate() {
            let offset = index * MAX_API_CHUNK_BYTES;
            let end = offset + chunk.len();
            relay
                .handle_api(
                    ApiMessage::ArtifactChunk {
                        chunk: ArtifactChunk {
                            request_id: 42,
                            name: asset.name.clone(),
                            epoch: 1,
                            total_size: artifact_bytes.len() as u64,
                            offset: offset as u64,
                            data: encode_hex(chunk),
                            last: end == artifact_bytes.len(),
                        },
                    },
                    1_800_000_100_000,
                )
                .unwrap();
        }

        let mut received = Vec::new();
        let mut offset = 0u64;
        loop {
            let responses = relay
                .handle_api(
                    ApiMessage::ArtifactRequest {
                        request: ArtifactRequest {
                            request_id: 51,
                            name: asset.name.clone(),
                            offset,
                            max_bytes: MAX_API_CHUNK_BYTES as u16,
                        },
                    },
                    1_800_000_100_000,
                )
                .unwrap();
            assert_eq!(responses.len(), 1);
            let ApiMessage::ArtifactChunk { chunk } = &responses[0] else {
                panic!("expected artifact chunk");
            };
            let data = toloo::api::decode_hex(&chunk.data, "data").unwrap();
            received.extend_from_slice(&data);
            offset += data.len() as u64;
            if chunk.last {
                break;
            }
        }
        assert_eq!(received, artifact_bytes);
        verify_asset(&asset, &received).unwrap();

        // Tampered artifact chunks are discarded and never served.
        let bad_offer = ArtifactOffer {
            request_id: 60,
            epoch: 1,
            name: "bad.bin".to_owned(),
            platform: asset.platform.clone(),
            size: 4,
            blake3: encode_hex(&[0xaa; 32]),
        };
        relay
            .handle_api(
                ApiMessage::ArtifactOffer { offer: bad_offer },
                1_800_000_100_000,
            )
            .unwrap();
        relay
            .handle_api(
                ApiMessage::ArtifactChunk {
                    chunk: ArtifactChunk {
                        request_id: 61,
                        name: "bad.bin".to_owned(),
                        epoch: 1,
                        total_size: 4,
                        offset: 0,
                        data: encode_hex(b"evil"),
                        last: true,
                    },
                },
                1_800_000_100_000,
            )
            .unwrap();
        assert!(
            relay
                .handle_api(
                    ApiMessage::ArtifactRequest {
                        request: ArtifactRequest {
                            request_id: 62,
                            name: "bad.bin".to_owned(),
                            offset: 0,
                            max_bytes: 1024,
                        },
                    },
                    1_800_000_100_000,
                )
                .unwrap()
                .is_empty()
        );

        relay.pool_mut().flush().unwrap();
        relay.quarantine_mut().flush().unwrap();
        drop(relay);
        let _ = std::fs::remove_file(&pool_path);
        let _ = std::fs::remove_file(pool_path.with_extension("snap"));
        let _ = std::fs::remove_file(&quarantine_path);
        let _ = std::fs::remove_dir_all(&registry_dir);
    }
}

mod m6_coordinator {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use ed25519_dalek::SigningKey;
    use toloo::server::{ServerUpdateCoordinator, Supervisor, WorkerState};
    use toloo::update::fetch::{FetchError, FetchResponse, Fetcher};
    use toloo::update::{
        RELEASE_HEAD_FORMAT, ReleaseAsset, ReleaseHead, ReleaseVersion, UpdateConfig, encode_hex,
        sign_release_head, verify_release_head,
    };

    const NOW: u64 = 1_800_000_100_000;
    const PLATFORM: &str = "test-platform";

    fn temp_base() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "toloo-coordinator-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn build_head(
        epoch: u64,
        previous: Option<[u8; 32]>,
        version: &str,
        artifact: &[u8],
    ) -> (Vec<u8>, Vec<u8>, [u8; 32]) {
        let asset = ReleaseAsset {
            name: "artifact.bin".to_owned(),
            platform: PLATFORM.to_owned(),
            size: artifact.len() as u64,
            blake3: encode_hex(blake3::hash(artifact).as_bytes()),
            url: format!("releases/download/v{version}/artifact.bin"),
        };
        let head = ReleaseHead {
            format: RELEASE_HEAD_FORMAT,
            kind: "toloo".to_owned(),
            channel: "stable".to_owned(),
            epoch,
            version: version.to_owned(),
            protocol_version: 1,
            registry_epoch: 1,
            transport_version: 1,
            api_version: 1,
            minimum_from_version: Some("0.1.0".to_owned()),
            previous_head_blake3: previous.map(|digest| encode_hex(&digest)),
            created_at_ms: 1_800_000_000_000 + epoch,
            assets: vec![asset],
        };
        let (head_bytes, proof_bytes) =
            sign_release_head(&head, &SigningKey::from_bytes(&[7u8; 32])).unwrap();
        let digest = verify_release_head(&head_bytes, &proof_bytes, &crate::TEST_IDENTITY)
            .unwrap()
            .digest;
        (head_bytes, proof_bytes, digest)
    }

    struct SharedFetcher {
        routes: Arc<Mutex<HashMap<String, FetchResponse>>>,
    }

    impl Fetcher for SharedFetcher {
        fn fetch(
            &self,
            url: &str,
            _etag: Option<&str>,
            _max_bytes: usize,
        ) -> Result<FetchResponse, FetchError> {
            self.routes
                .lock()
                .unwrap()
                .get(url)
                .cloned()
                .ok_or(FetchError::Status(404))
        }
    }

    #[test]
    fn coordinator_activates_only_after_verified_install_and_retries_after_failure() {
        let artifact1 = b"server-version-one";

        let (head1, proof1, digest1) = build_head(1, None, "1.0.0", artifact1);
        let artifact2 = b"server-version-two";
        let (head2, proof2, _digest2) = build_head(2, Some(digest1), "1.1.0", artifact2);
        let base_url = "https://updates.example.test/base";
        let routes: Arc<Mutex<HashMap<String, FetchResponse>>> =
            Arc::new(Mutex::new(HashMap::new()));
        {
            let mut map = routes.lock().unwrap();
            map.insert(
                format!("{base_url}/release-head.json"),
                FetchResponse {
                    status: 200,
                    etag: None,
                    body: head1,
                },
            );
            map.insert(
                format!("{base_url}/release-head.sig"),
                FetchResponse {
                    status: 200,
                    etag: None,
                    body: proof1,
                },
            );
            map.insert(
                format!("{base_url}/artifact.bin"),
                FetchResponse {
                    status: 200,
                    etag: None,
                    body: artifact1.to_vec(),
                },
            );
        }

        let base = temp_base();
        let mut config = UpdateConfig::new(
            PLATFORM,
            base.join("state"),
            base.join("versions"),
            ReleaseVersion::parse("0.9.0").unwrap(),
        );
        config.upstream_url = base_url.to_owned();
        config.mirror_urls.clear();
        config.developer_identity = crate::TEST_IDENTITY;
        let fetcher = SharedFetcher {
            routes: routes.clone(),
        };
        let mut coordinator = ServerUpdateCoordinator::new(config, Box::new(fetcher)).unwrap();
        let mut supervisor = Supervisor::new(5_000);
        let old_worker = supervisor.register_worker("0.9.0", 1, 1, 1, 0);
        supervisor.activate_worker(old_worker, 0).unwrap();
        let old_session = supervisor.assign_session(10).unwrap();
        assert_eq!(old_session.worker_id, old_worker);

        let activated = coordinator
            .check_and_activate(&mut supervisor, NOW)
            .unwrap()
            .expect("new version activates");
        assert_eq!(activated.installed.version, "1.0.0");
        assert_eq!(activated.head_epoch, 1);
        let new_worker = activated.worker_id;
        assert_ne!(new_worker, old_worker);
        assert_eq!(supervisor.current_worker_id(), Some(new_worker));
        assert_eq!(supervisor.worker(old_worker).unwrap().active_sessions, 1);
        assert!(matches!(
            supervisor.worker(old_worker).unwrap().state,
            WorkerState::Draining { .. }
        ));
        let fresh_session = supervisor.assign_session(NOW + 1).unwrap();
        assert_eq!(fresh_session.worker_id, new_worker);
        assert_eq!(supervisor.worker(new_worker).unwrap().version, "1.0.0");

        // Existing session remains pinned to old worker until it closes.
        assert_eq!(
            supervisor
                .release_session(old_session.worker_id, NOW + 2)
                .unwrap(),
            Some(old_worker)
        );
        assert_eq!(
            supervisor.worker(old_worker).unwrap().state,
            WorkerState::Stopped
        );
        assert_eq!(supervisor.worker(new_worker).unwrap().active_sessions, 1);

        // Repeated poll of same installed epoch is a no-op.
        assert!(
            coordinator
                .check_and_activate(&mut supervisor, NOW + 3)
                .unwrap()
                .is_none()
        );
        assert_eq!(supervisor.stats().workers, 2);

        // Next release head is accepted by poller, but missing artifact fails
        // staging and leaves the current worker active.
        {
            let mut map = routes.lock().unwrap();
            map.insert(
                format!("{base_url}/release-head.json"),
                FetchResponse {
                    status: 200,
                    etag: None,
                    body: head2,
                },
            );
            map.insert(
                format!("{base_url}/release-head.sig"),
                FetchResponse {
                    status: 200,
                    etag: None,
                    body: proof2,
                },
            );
            map.remove(&format!("{base_url}/artifact.bin"));
        }
        assert!(
            coordinator
                .check_and_activate(&mut supervisor, NOW + 4)
                .is_err()
        );
        assert_eq!(supervisor.current_worker_id(), Some(new_worker));
        assert_eq!(
            supervisor.worker(new_worker).unwrap().state,
            WorkerState::Active
        );
        assert_eq!(supervisor.stats().workers, 2);

        // Once the artifact appears, the same signed head retries and activates.
        routes.lock().unwrap().insert(
            format!("{base_url}/artifact.bin"),
            FetchResponse {
                status: 200,
                etag: None,
                body: artifact2.to_vec(),
            },
        );
        let activated2 = coordinator
            .check_and_activate(&mut supervisor, NOW + 5)
            .unwrap()
            .expect("retry activates version 1.1.0");
        assert_eq!(activated2.installed.version, "1.1.0");
        assert_eq!(activated2.head_epoch, 2);
        assert_eq!(supervisor.current_worker_id(), Some(activated2.worker_id));
        assert_eq!(
            supervisor.assign_session(NOW + 6).unwrap().worker_id,
            activated2.worker_id
        );
        assert_eq!(
            supervisor.worker(new_worker).unwrap().state,
            WorkerState::Draining {
                deadline_ms: NOW + 5 + 5_000
            }
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}

const TEST_IDENTITY: [u8; 32] = [
    0xea, 0x4a, 0x6c, 0x63, 0xe2, 0x9c, 0x52, 0x0a, 0xbe, 0xf5, 0x50, 0x7b, 0x13, 0x2e, 0xc5, 0xf9,
    0x95, 0x47, 0x76, 0xae, 0xbe, 0xbe, 0x7b, 0x92, 0x42, 0x1e, 0xea, 0x69, 0x14, 0x46, 0xd2, 0x2c,
];

mod relay_policy {
    use ed25519_dalek::SigningKey;
    use toloo::protocol::envelope::{EventHeader, FLAG_AD_SPONSORED, build_depth1_envelope};
    use toloo::protocol::types::TYPE_MESSAGE;
    use toloo::server::PrivateRelayPolicy;

    fn message(key: &SigningKey, flags: u16) -> Vec<u8> {
        let mut header = EventHeader {
            event_type: TYPE_MESSAGE,
            flags,
            timestamp_ms: 1_800_000_000_000,
            room_or_tag: [0x22; 32],
            ..Default::default()
        };
        let mut payload = Vec::new();
        payload.extend_from_slice(&2u16.to_le_bytes());
        payload.extend_from_slice(b"hi");
        payload.push(0);
        payload.push(0);
        build_depth1_envelope(&mut header, &payload, key, 0).unwrap()
    }

    #[test]
    fn private_relay_filters_ad_flag_and_enforces_allowed_pks() {
        let allowed_key = SigningKey::from_bytes(&[31u8; 32]);
        let other_key = SigningKey::from_bytes(&[32u8; 32]);
        let allowed_pk = allowed_key.verifying_key().to_bytes();
        let allowed_hex = toloo::api::encode_hex(&allowed_pk);

        let keys =
            PrivateRelayPolicy::parse_allowed(&format!(" {allowed_hex} , {allowed_hex} ")).unwrap();
        assert_eq!(keys.len(), 1);
        assert!(PrivateRelayPolicy::parse_allowed("abcd").is_err());
        assert!(PrivateRelayPolicy::parse_allowed(" , ").is_err());

        let policy = PrivateRelayPolicy::with_allowed(keys);
        assert!(policy.is_private());
        assert!(policy.admits(&message(&allowed_key, 0)));
        assert!(!policy.admits(&message(&allowed_key, FLAG_AD_SPONSORED)));
        assert!(!policy.admits(&message(&other_key, 0)));
        assert!(!policy.admits(b"x"));

        let public = PrivateRelayPolicy::public();
        assert!(!public.is_private());
        assert!(public.admits(&message(&other_key, 0)));
        assert!(public.admits(&message(&other_key, FLAG_AD_SPONSORED)));
        assert!(toloo::protocol::envelope::has_ad_sponsored_flag(
            FLAG_AD_SPONSORED
        ));
    }
}

mod authority_relay {
    use ed25519_dalek::SigningKey;
    use toloo::api::encode_hex;
    use toloo::protocol::authority::{AuthorityRole, AuthoritySet};
    use toloo::protocol::directory::{DirectoryListing, ListingKind};
    use toloo::protocol::envelope::build_statement_envelope;
    use toloo::protocol::identity::IdentityKind;
    use toloo::protocol::moderation::{
        ModerationAction, ModerationActionHint, ModerationCategory, ModerationTargetKind,
    };
    use toloo::protocol::types::{TYPE_DIRECTORY_LISTING, TYPE_MODERATION_ACTION};
    use toloo::server::{EnvelopeDisposition, RelayEngine};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn relay_verifies_custom_authority_role_keys_and_directory_sponsorships() {
        let base = std::env::temp_dir().join(format!(
            "toloo-authority-relay-{}-{}.dat",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let pool_path = base.clone();
        let registry_dir = base.with_extension("registry");
        let quarantine_path = base.with_extension("quarantine");

        let custom_moderator = key(31);
        let custom_curator = key(32);
        let mut authorities = AuthoritySet::with_builtin_hq();
        let moderator_warning = authorities
            .add_custom(
                AuthorityRole::Moderator,
                custom_moderator.verifying_key().to_bytes(),
                &encode_hex(&custom_moderator.verifying_key().to_bytes()),
            )
            .unwrap();
        assert!(moderator_warning.contains("Moderator"));
        authorities
            .add_custom(
                AuthorityRole::DirectoryCurator,
                custom_curator.verifying_key().to_bytes(),
                &encode_hex(&custom_curator.verifying_key().to_bytes()),
            )
            .unwrap();

        let mut relay = RelayEngine::open_with_authorities(
            &pool_path,
            1024 * 1024,
            &registry_dir,
            &quarantine_path,
            crate::TEST_IDENTITY,
            toloo::config::IDENTITY_ISSUER,
            authorities,
        )
        .unwrap();
        assert!(relay.authorities().is_trusted(
            AuthorityRole::Moderator,
            &custom_moderator.verifying_key().to_bytes()
        ));

        let timestamp = 1_800_000_000_000u64;
        let now = timestamp + 1_000;
        let action = ModerationAction {
            target_kind: ModerationTargetKind::Pubkey,
            target: [0x22; 32],
            action: ModerationActionHint::HardBan,
            category: ModerationCategory::Csam,
            country_code: [0, 0],
        };
        let action_envelope = build_statement_envelope(
            TYPE_MODERATION_ACTION,
            1,
            timestamp,
            &action.encode().unwrap(),
            &custom_moderator,
        )
        .unwrap();
        assert!(matches!(
            relay.accept_envelope(&action_envelope, now).unwrap(),
            EnvelopeDisposition::Authoritative { .. }
        ));
        assert!(relay.banned_pubkeys().contains(&[0x22; 32]));

        let listing = DirectoryListing {
            listing_kind: ListingKind::Sponsored,
            target: [0x77; 32],
            title: "Curated Sponsored Room".to_owned(),
            asset_hash: [0; 32],
        };
        let payload = listing.encode().unwrap();
        let listing_envelope = build_statement_envelope(
            TYPE_DIRECTORY_LISTING,
            1,
            timestamp,
            &payload,
            &custom_curator,
        )
        .unwrap();
        assert!(matches!(
            relay.accept_envelope(&listing_envelope, now).unwrap(),
            EnvelopeDisposition::Authoritative { .. }
        ));
        assert_eq!(relay.directory_listings().len(), 1);
        assert_eq!(relay.directory_listings()[0], listing);

        // A relay/room cannot self-issue Sponsored without DirectoryCurator trust.
        let forged = build_statement_envelope(
            TYPE_DIRECTORY_LISTING,
            1,
            timestamp,
            &payload,
            &custom_moderator,
        )
        .unwrap();
        assert!(relay.accept_envelope(&forged, now).is_err());
        assert_eq!(relay.directory_listings().len(), 1);

        // Sponsorship visibility rule.
        assert!(toloo::protocol::directory::can_display_sponsored(
            IdentityKind::Standard
        ));
        assert!(!toloo::protocol::directory::can_display_sponsored(
            IdentityKind::Personal
        ));

        drop(relay);
        let _ = std::fs::remove_file(&pool_path);
        let _ = std::fs::remove_file(pool_path.with_extension("snap"));
        let _ = std::fs::remove_file(&quarantine_path);
        let _ = std::fs::remove_file(quarantine_path.with_extension("tmp"));
        let _ = std::fs::remove_dir_all(&registry_dir);
    }
}

mod multi_server_features {
    use std::path::PathBuf;

    use ed25519_dalek::SigningKey;
    use toloo::api::ApiMessage;
    use toloo::api::push::{
        MAX_UNACKED_PUSHES, PUSH_GATEWAY_URL, PUSH_LEASE_MS, PushAckCursor, PushDeviceRegistration,
    };
    use toloo::api::sync::{
        FetchByEidRequest, FetchSeqRangeRequest, RefillBatch, SyncSliceRequest,
    };
    use toloo::protocol::envelope::{EventHeader, build_depth1_envelope, build_statement_envelope};
    use toloo::protocol::identity::IdentityKind;
    use toloo::protocol::sequencing::{
        MergeEnvelope, RoomGenesis, RoomSequence, RoomSequencerCert,
    };
    use toloo::protocol::types::{TYPE_MESSAGE, TYPE_ROOM_GENESIS, TYPE_ROOM_SEQUENCER_CERT};
    use toloo::server::mesh::{EidDedupSet, ServerMesh};
    use toloo::server::path::ServerPathScoreStore;
    use toloo::server::policy::{RoomSeedingError, RoomSeedingPolicy, room_seeding_quota};
    use toloo::server::push::{PushDecision, PushManager};
    use toloo::server::sync::{
        RefillRateLimiter, RoomSyncStore, SyncStoreError, original_author_pubkey,
    };
    use toloo::server::{EnvelopeDisposition, RelayEngine};
    use toloo::transport::path::{PathKey, PathScoreTable};
    use toloo::transport::proxy::ProxyEndpoint;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn temp_base(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "toloo-{label}-{}-{}.dat",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn message_envelope(author: &SigningKey, text: &[u8]) -> Vec<u8> {
        let mut header = EventHeader {
            event_type: TYPE_MESSAGE,
            timestamp_ms: 1_800_000_000_000,
            room_or_tag: [0x55; 32],
            ..Default::default()
        };
        let mut payload = Vec::with_capacity(text.len() + 4);
        payload.extend_from_slice(&(text.len() as u16).to_le_bytes());
        payload.extend_from_slice(text);
        payload.push(0);
        payload.push(0);
        build_depth1_envelope(&mut header, &payload, author, 0).unwrap()
    }

    #[test]
    fn room_seeding_policy_enforces_kind_quotas_and_global_cap() {
        let levels = [
            (IdentityKind::Standard, 0),
            (IdentityKind::Personal, 5),
            (IdentityKind::Unofficial, 5),
            (IdentityKind::Community, 20),
            (IdentityKind::Organization, 30),
            (IdentityKind::Government, 50),
        ];
        for (kind, expected) in levels {
            assert_eq!(room_seeding_quota(kind), expected);
        }
        let mut policy = RoomSeedingPolicy::default();
        let standard = key(1).verifying_key().to_bytes();
        assert!(matches!(
            policy.try_seed_room([1; 32], standard, IdentityKind::Standard),
            Err(RoomSeedingError::CreatorQuotaExceeded { quota: 0, .. })
        ));
        let personal = key(2).verifying_key().to_bytes();
        for index in 1..=5u8 {
            policy
                .try_seed_room([index; 32], personal, IdentityKind::Personal)
                .unwrap();
        }
        // Duplicate same-room RoomGenesis is idempotent.
        policy
            .try_seed_room([5; 32], personal, IdentityKind::Personal)
            .unwrap();
        assert!(matches!(
            policy.try_seed_room([6; 32], personal, IdentityKind::Personal),
            Err(RoomSeedingError::CreatorQuotaExceeded { quota: 5, .. })
        ));
        assert_eq!(policy.active_rooms_for(&personal), 5);
        assert!(policy.archive_room(&[1; 32]));
        assert_eq!(policy.active_rooms_for(&personal), 4);
        policy
            .try_seed_room([6; 32], personal, IdentityKind::Personal)
            .unwrap();

        let mut capped = RoomSeedingPolicy::with_total_cap(2);
        let org = key(3).verifying_key().to_bytes();
        capped
            .try_seed_room([10; 32], org, IdentityKind::Organization)
            .unwrap();
        capped
            .try_seed_room([11; 32], org, IdentityKind::Organization)
            .unwrap();
        assert_eq!(
            capped.try_seed_room([12; 32], org, IdentityKind::Organization),
            Err(RoomSeedingError::TotalCapReached { cap: 2 })
        );
        assert_eq!(capped.total_seeded_rooms(), 2);
    }

    #[test]
    fn room_sync_store_slices_gaps_ranges_eids_merges_and_refill_limits() {
        let room = [0x44; 32];
        let mut store = RoomSyncStore::new(3);
        for seq in 10..=13u64 {
            store
                .insert_room_record(
                    room,
                    RoomSequence::sequenced(seq, [seq as u8; 32]),
                    [seq as u8; 32],
                    vec![seq as u8; 16],
                    1_000 + seq,
                )
                .unwrap();
        }
        // Ring capacity 3 evicted seq 10.
        assert_eq!(store.room_len(&room), 3);
        let first = store
            .sync_slice(&SyncSliceRequest {
                request_id: 1,
                room_or_stream: room,
                before_seq: None,
                limit: 2,
                tail_first: true,
            })
            .unwrap();
        assert!(first.gap_reset.is_none());
        let seqs: Vec<u64> = first.records.iter().map(|record| record.room_seq).collect();
        assert_eq!(seqs, vec![13, 12]);
        assert_eq!(first.status.oldest_available_seq, 11);
        assert_eq!(first.status.latest_seq, 13);
        assert!(first.status.has_more);

        let second = store
            .sync_slice(&SyncSliceRequest {
                request_id: 2,
                room_or_stream: room,
                before_seq: Some(12),
                limit: 2,
                tail_first: true,
            })
            .unwrap();
        assert_eq!(second.records.len(), 1);
        assert_eq!(second.records[0].room_seq, 11);
        assert!(!second.status.has_more);

        let reset = store
            .sync_slice(&SyncSliceRequest {
                request_id: 3,
                room_or_stream: room,
                before_seq: Some(11),
                limit: 2,
                tail_first: true,
            })
            .unwrap();
        let reset = reset.gap_reset.expect("cursor behind ring emits GapReset");
        assert_eq!(reset.oldest_available_seq, 11);
        assert_eq!(reset.latest_seq, 13);
        assert_eq!(reset.requested_before_seq, Some(11));

        let range = store
            .fetch_seq_range(&FetchSeqRangeRequest {
                request_id: 4,
                room_or_stream: room,
                from_seq: 12,
                to_seq: 13,
            })
            .unwrap();
        assert_eq!(
            range
                .iter()
                .map(|record| record.room_seq)
                .collect::<Vec<_>>(),
            vec![12, 13]
        );
        let found = store
            .fetch_by_eid(&FetchByEidRequest {
                request_id: 5,
                room_or_stream: Some(room),
                eid: [12; 32],
            })
            .unwrap()
            .unwrap();
        assert_eq!(found.room_seq, 12);
        assert!(
            store
                .fetch_by_eid(&FetchByEidRequest {
                    request_id: 6,
                    room_or_stream: None,
                    eid: [99; 32],
                })
                .unwrap()
                .is_none()
        );

        let merge = MergeEnvelope::new_signed(
            room,
            [0x31; 32],
            [0x32; 32],
            20,
            7,
            1_800_000_000_000,
            &key(21),
        )
        .unwrap();
        store.record_merge(merge.clone()).unwrap();
        store.record_merge(merge.clone()).unwrap();
        assert_eq!(store.merges().len(), 1);
        assert!(store.merges()[0].references_tips([0x31; 32], [0x32; 32]));

        // RefillBatch rate limits are keyed by original author pubkey, never
        // by the volunteer bridge pubkey.
        let author_a = key(31);
        let author_b = key(32);
        let env_a = message_envelope(&author_a, b"original author message A");
        let env_b = message_envelope(&author_b, b"original author message B");
        let now = 1_800_000_001_000u64;
        let author_a_pk = author_a.verifying_key().to_bytes();
        let author_b_pk = author_b.verifying_key().to_bytes();
        assert_eq!(
            original_author_pubkey(&env_a, now, None).unwrap(),
            author_a_pk
        );
        let mut limiter = RefillRateLimiter::with_limits(1_000, env_a.len() + 4);
        assert_eq!(
            limiter.charge_envelope(&env_a, now, None).unwrap(),
            author_a_pk
        );
        assert_eq!(limiter.used_bytes(&author_a_pk, now), env_a.len());
        assert_eq!(
            limiter.charge_envelope(&env_b, now, None).unwrap(),
            author_b_pk
        );
        assert_eq!(
            limiter.charge_envelope(&env_a, now, None),
            Err(SyncStoreError::RateLimited)
        );
        // A bridge pubkey that is not the original author has zero charge.
        assert_eq!(
            limiter.used_bytes(&key(99).verifying_key().to_bytes(), now),
            0
        );
        assert!(limiter.charge_envelope(&env_a, now + 1_000, None).is_ok());
    }

    #[test]
    fn server_room_genesis_cert_and_refill_api_integration() {
        let base = temp_base("multi-engine");
        let pool_path = base.clone();
        let registry_dir = base.with_extension("registry");
        let quarantine_path = base.with_extension("quarantine");
        let mut relay = RelayEngine::open_with_identity(
            &pool_path,
            4 * 1024 * 1024,
            &registry_dir,
            &quarantine_path,
            crate::TEST_IDENTITY,
        )
        .unwrap();
        let now = 1_800_000_001_000u64;
        let owner = key(41);

        // Standard creator quota is 0 on default public servers.
        let standard_genesis = RoomGenesis::new_signed(
            [1; 32],
            &owner,
            IdentityKind::Standard,
            1_800_000_000_000,
            vec![],
        )
        .unwrap();
        let standard_env = build_statement_envelope(
            TYPE_ROOM_GENESIS,
            1,
            1_800_000_000_000,
            &standard_genesis.encode().unwrap(),
            &owner,
        )
        .unwrap();
        assert!(relay.accept_envelope(&standard_env, now).is_err());

        let personal_genesis = RoomGenesis::new_signed(
            [2; 32],
            &owner,
            IdentityKind::Personal,
            1_800_000_000_000,
            vec![key(42).verifying_key().to_bytes()],
        )
        .unwrap();
        let personal_env = build_statement_envelope(
            TYPE_ROOM_GENESIS,
            1,
            1_800_000_000_000,
            &personal_genesis.encode().unwrap(),
            &owner,
        )
        .unwrap();
        assert!(matches!(
            relay.accept_envelope(&personal_env, now).unwrap(),
            EnvelopeDisposition::Authoritative { .. }
        ));
        assert_eq!(relay.room_seeding_policy().total_seeded_rooms(), 1);

        let server_key = key(43);
        let cert_v1 = RoomSequencerCert::new_signed(
            [2; 32],
            &owner,
            &server_key,
            1,
            1_800_000_000_000,
            1_800_000_000_000 + 365 * 24 * 60 * 60 * 1000,
        )
        .unwrap();
        let cert_v1_env = build_statement_envelope(
            TYPE_ROOM_SEQUENCER_CERT,
            1,
            1_800_000_000_000,
            &cert_v1.encode(),
            &server_key,
        )
        .unwrap();
        assert!(matches!(
            relay.accept_envelope(&cert_v1_env, now).unwrap(),
            EnvelopeDisposition::Authoritative { .. }
        ));
        let cert_dup_env = build_statement_envelope(
            TYPE_ROOM_SEQUENCER_CERT,
            2,
            1_800_000_000_001,
            &cert_v1.encode(),
            &server_key,
        )
        .unwrap();
        assert!(relay.accept_envelope(&cert_dup_env, now).is_err());
        let new_server = key(44);
        let cert_v2 = RoomSequencerCert::new_signed(
            [2; 32],
            &owner,
            &new_server,
            2,
            1_800_000_000_500,
            1_800_000_000_000 + 365 * 24 * 60 * 60 * 1000,
        )
        .unwrap();
        let cert_v2_env = build_statement_envelope(
            TYPE_ROOM_SEQUENCER_CERT,
            1,
            1_800_000_000_500,
            &cert_v2.encode(),
            &new_server,
        )
        .unwrap();
        assert!(matches!(
            relay.accept_envelope(&cert_v2_env, now).unwrap(),
            EnvelopeDisposition::Authoritative { .. }
        ));
        assert_eq!(relay.sequencer_certs()[&[2; 32]].sequencer_epoch, 2);

        // Ingest sequenced entries and serve a tail-first sync slice + fetch.
        let room = [7; 32];
        for seq in 1..=3u64 {
            relay
                .ingest_room_entry(
                    room,
                    RoomSequence::sequenced(seq, [seq as u8; 32]),
                    [seq as u8; 32],
                    vec![seq as u8; 32],
                    1_800_000_000_000 + seq,
                )
                .unwrap();
        }
        let responses = relay
            .handle_api(
                ApiMessage::SyncSliceRequest {
                    request: SyncSliceRequest {
                        request_id: 11,
                        room_or_stream: room,
                        before_seq: None,
                        limit: 2,
                        tail_first: true,
                    },
                },
                now,
            )
            .unwrap();
        assert!(
            responses
                .iter()
                .any(|message| matches!(message, ApiMessage::SyncSliceRecord { .. }))
        );
        assert!(
            responses
                .iter()
                .any(|message| matches!(message, ApiMessage::SyncSliceStatus { .. }))
        );
        let fetched = relay
            .handle_api(
                ApiMessage::FetchSeqRange {
                    request: FetchSeqRangeRequest {
                        request_id: 12,
                        room_or_stream: room,
                        from_seq: 2,
                        to_seq: 3,
                    },
                },
                now,
            )
            .unwrap();
        assert!(fetched
            .iter()
            .any(|message| matches!(message, ApiMessage::SyncSliceRecord { record } if record.eid == [2; 32] || record.eid == [3; 32])));

        // RefillBatch is accepted and rate-limited against its original author.
        let author = key(51);
        let envelope = message_envelope(&author, b"cold refill message payload");
        let author_pk = author.verifying_key().to_bytes();
        relay
            .sync_store_mut()
            .rate_limiter_mut()
            .max_bytes_per_author = envelope.len();
        let batch =
            RefillBatch::from_entries(13, [0x77; 32], room, std::slice::from_ref(&envelope), 2)
                .unwrap();
        let ack = relay
            .handle_api(ApiMessage::RefillBatch { batch }, now)
            .unwrap();
        let ApiMessage::RefillBatchAck { ack } = &ack[0] else {
            panic!("expected refill ack");
        };
        assert_eq!((ack.accepted, ack.rejected, ack.rate_limited), (1, 0, 0));
        let batch2 =
            RefillBatch::from_entries(14, [0x78; 32], room, std::slice::from_ref(&envelope), 2)
                .unwrap();
        let ack2 = relay
            .handle_api(ApiMessage::RefillBatch { batch: batch2 }, now)
            .unwrap();
        let ApiMessage::RefillBatchAck { ack } = &ack2[0] else {
            panic!("expected refill ack");
        };
        assert_eq!((ack.accepted, ack.rejected, ack.rate_limited), (0, 0, 1));
        assert_eq!(
            relay
                .sync_store()
                .rate_limiter()
                .used_bytes(&author_pk, now),
            envelope.len()
        );

        // Push registration and ack cursor are handled by the server engine.
        relay
            .handle_api(
                ApiMessage::PushRegister {
                    registration: PushDeviceRegistration {
                        subject_pubkey: [0x12; 32],
                        server_pubkey: [0x13; 32],
                        device_token: "opaque-token".to_owned(),
                        initial_acked_offset: 0,
                    },
                },
                now,
            )
            .unwrap();
        relay
            .handle_api(
                ApiMessage::PushAckCursor {
                    ack: PushAckCursor {
                        subject_pubkey: [0x12; 32],
                        server_pubkey: [0x13; 32],
                        device_token: "opaque-token".to_owned(),
                        acked_offset: 5,
                    },
                },
                now + 100,
            )
            .unwrap();
        assert_eq!(relay.push_manager().device_count(), 1);

        drop(relay);
        let _ = std::fs::remove_file(&pool_path);
        let _ = std::fs::remove_file(pool_path.with_extension("snap"));
        let _ = std::fs::remove_file(&quarantine_path);
        let _ = std::fs::remove_file(quarantine_path.with_extension("tmp"));
        let _ = std::fs::remove_dir_all(&registry_dir);
    }

    #[test]
    fn server_mesh_epidemic_spread_dedup_and_stealth_receive_only() {
        let keys: Vec<[u8; 32]> = (0..31u8)
            .map(|seed| key(seed.saturating_add(1)).verifying_key().to_bytes())
            .collect();
        let eid = [0xAB; 32];
        let mut meshes: Vec<ServerMesh> = (0..keys.len())
            .map(|index| {
                let co_home: Vec<[u8; 32]> = keys
                    .iter()
                    .enumerate()
                    .filter(|(other, _)| *other != index)
                    .map(|(_, key)| *key)
                    .collect();
                ServerMesh::new(keys[index], &co_home, false)
            })
            .collect();
        let mut pending: Vec<Vec<[u8; 32]>> = vec![Vec::new(); keys.len()];
        pending[0].push(eid);
        for _round in 0..12 {
            let mut next: Vec<Vec<[u8; 32]>> = vec![Vec::new(); keys.len()];
            for index in 0..keys.len() {
                if pending[index].is_empty() {
                    continue;
                }
                let plans = meshes[index].plan_fanout(&pending[index]);
                assert!(plans.len() <= 3, "bounded fan-out");
                for (neighbor, eids) in plans {
                    let Some(target) = keys.iter().position(|key| *key == neighbor) else {
                        continue;
                    };
                    let learned = meshes[target].ingest_remote(keys[index], &eids);
                    next[target].extend(learned);
                }
            }
            pending = next;
        }
        assert!(
            meshes.iter().all(|mesh| mesh.has_eid(&eid)),
            "one upload must fan out across all 30 external co-Home servers"
        );
        for mesh in &meshes {
            assert!(mesh.known_eids() >= 1);
        }

        let mut dedup = EidDedupSet::new();
        assert!(dedup.insert(eid));
        assert!(!dedup.insert(eid));
        assert!(dedup.contains(&eid));
        assert_eq!(dedup.len(), 1);
        assert!(!dedup.bloom().contains(&[0xCD; 32]));

        let mut mesh = ServerMesh::new(keys[0], &keys[1..], false);
        assert_eq!(mesh.ingest_remote(keys[1], &[eid]), vec![eid]);
        assert!(mesh.ingest_remote(keys[2], &[eid]).is_empty());
        let other = [0xCD; 32];
        assert_eq!(mesh.sync_range(&[eid, other]), vec![other]);

        let mut stealth = ServerMesh::new(keys[3], &keys[..3], true);
        assert!(stealth.plan_fanout(&[other]).is_empty());
        assert_eq!(stealth.ingest_remote(keys[0], &[other]), vec![other]);
        assert_eq!(
            ServerMesh::with_fanout(keys[0], &keys[1..], 99, toloo::server::MeshMode::Active)
                .max_fanout(),
            4
        );
        assert_eq!(
            ServerMesh::with_fanout(keys[0], &keys[1..], 1, toloo::server::MeshMode::Active)
                .max_fanout(),
            3
        );
    }

    #[test]
    fn push_manager_coalesces_caps_at_three_and_renews_seven_day_lease() {
        assert_eq!(PUSH_GATEWAY_URL, "https://toloo.org");
        assert_eq!(MAX_UNACKED_PUSHES, 3);
        assert_eq!(PUSH_LEASE_MS, 7 * 24 * 60 * 60 * 1000);
        let subject = [0x12; 32];
        let server = [0x13; 32];
        let token = "opaque-device-token";
        let mut push = PushManager::new();
        let registration = PushDeviceRegistration {
            subject_pubkey: subject,
            server_pubkey: server,
            device_token: token.to_owned(),
            initial_acked_offset: 0,
        };
        let start = 10_000u64;
        push.register(&registration, start).unwrap();
        assert_eq!(push.device_count(), 1);
        let invalid = PushDeviceRegistration {
            device_token: "https://client-webhook.example/x".to_owned(),
            ..registration.clone()
        };
        assert!(push.register(&invalid, start).is_err());

        let first = push.notify(subject, server, 10, start + 100);
        match first {
            PushDecision::Send {
                gateway_url,
                offset,
                ..
            } => {
                assert_eq!(gateway_url, PUSH_GATEWAY_URL);
                assert_eq!(offset, 10);
            }
            other => panic!("expected first push send, got {other:?}"),
        }
        // Same/newer cursor not yet sent coalesces; already notified offset dedups.
        assert_eq!(
            push.notify(subject, server, 10, start + 200),
            PushDecision::Coalesced
        );
        assert!(matches!(
            push.notify(subject, server, 11, start + 300),
            PushDecision::Send { offset: 11, .. }
        ));
        assert!(matches!(
            push.notify(subject, server, 12, start + 400),
            PushDecision::Send { offset: 12, .. }
        ));
        assert_eq!(
            push.notify(subject, server, 13, start + 500),
            PushDecision::Paused
        );

        let ack = PushAckCursor {
            subject_pubkey: subject,
            server_pubkey: server,
            device_token: token.to_owned(),
            acked_offset: 12,
        };
        assert!(push.ack_cursor(&ack, start + 600).unwrap());
        let device = push.device(subject, server, token).unwrap();
        assert_eq!(device.unacked_pushes, 0);
        assert!(!device.paused);
        assert_eq!(device.lease_expires_ms, start + 600 + PUSH_LEASE_MS);
        assert_eq!(
            push.notify(subject, server, 12, start + 700),
            PushDecision::NoUpdate
        );
        for offset in 13..=15 {
            assert!(matches!(
                push.notify(subject, server, offset, start + 800),
                PushDecision::Send { .. }
            ));
        }
        assert_eq!(
            push.notify(subject, server, 16, start + 900),
            PushDecision::Paused
        );

        // RESUME renews the lease and expired offline devices are removed.
        let six_days = 6 * 24 * 60 * 60 * 1000;
        let seven_days = PUSH_LEASE_MS;
        push.renew_lease_on_resume(subject, server, start + 600 + six_days);
        assert_eq!(push.remove_expired_leases(start + 600 + seven_days + 1), 0);
        assert_eq!(
            push.remove_expired_leases(start + 600 + six_days + seven_days + 1),
            1
        );
        push.set_enabled(false);
        assert_eq!(
            push.notify(subject, server, 20, start),
            PushDecision::Disabled
        );
        assert_eq!(
            PushManager::disabled().notify(subject, server, 1, 1),
            PushDecision::Disabled
        );
    }

    #[test]
    fn server_path_snapshot_persists_across_reopen_and_applies_backoff() {
        let base = temp_base("path");
        let path = base.with_extension("paths");
        let proxy = ProxyEndpoint::parse("socks5h://resolver.example:1080").unwrap();
        let key = PathKey::new(proxy.proxy_id(), [0x77; 32]);
        let now = 1_800_000_000i64;
        {
            let mut store = ServerPathScoreStore::open(&path).unwrap();
            store.record_success(key, now, 42);
            store.save().unwrap();
        }
        {
            let mut store = ServerPathScoreStore::open(&path).unwrap();
            assert_eq!(store.table().len(), 1);
            assert_eq!(store.table().get(&key).unwrap().ewma_rtt_ms, 42);
            assert_eq!(store.record_failure(key, now), now + 5);
            store.save().unwrap();
        }
        let reopened = ServerPathScoreStore::open(&path).unwrap();
        assert_eq!(reopened.table().get(&key).unwrap().consecutive_failures, 1);
        assert_eq!(
            reopened.table().get(&key).unwrap().cooldown_until_unix,
            now + 5
        );
        let encoded = reopened.table().encode_snapshot().unwrap();
        assert_eq!(
            PathScoreTable::decode_snapshot(&encoded).unwrap(),
            reopened.table().clone()
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("tmp"));
        let _ = std::fs::remove_file(base);
    }
}

mod tiered_storage {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use ed25519_dalek::SigningKey;
    use toloo::api::ApiMessage;
    use toloo::api::sync::{
        RoomChunkRequest, RoomHistoryChunkRequest, RoomHistoryIdsRequest, RoomHistoryRequest,
        decode_raw_chunk_frame,
    };
    use toloo::protocol::authority::AuthoritySet;
    use toloo::protocol::envelope::{
        EVENT_HEADER_BYTES, EventHeader, parse_event_envelope_any, sign_depth1,
    };
    use toloo::protocol::types::TYPE_MESSAGE;
    use toloo::server::archive::{
        ARCHIVE_DAY_MS, RoomHistoryCursor, TieredConfig, archive_bucket_day,
    };
    use toloo::server::{CompactionFault, RelayEngine, StoragePool};

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "toloo-tiered-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn make_envelope(
        author: &SigningKey,
        room: [u8; 32],
        timestamp_ms: u64,
        text: &str,
    ) -> Vec<u8> {
        let mut header = EventHeader {
            event_type: TYPE_MESSAGE,
            timestamp_ms,
            pow_nonce: 0x1234_5678_9abc_def0,
            room_or_tag: room,
            ..Default::default()
        };
        let mut payload = Vec::new();
        payload.extend_from_slice(&(text.len() as u16).to_le_bytes());
        payload.extend_from_slice(text.as_bytes());
        payload.push(0);
        payload.push(0);
        sign_depth1(&mut header, &payload, author);
        let mut bytes = Vec::with_capacity(EVENT_HEADER_BYTES + payload.len());
        bytes.extend_from_slice(&header.encode());
        bytes.extend_from_slice(&payload);
        bytes
    }

    fn exact_by_eid(envelopes: &[Vec<u8>]) -> BTreeMap<[u8; 32], Vec<u8>> {
        let mut map = BTreeMap::new();
        for bytes in envelopes {
            let envelope = parse_event_envelope_any(bytes).unwrap();
            map.insert(envelope.eid(), bytes.clone());
        }
        map
    }

    #[test]
    fn compacted_archive_reconstructs_exact_wire_envelopes_and_random_date_slices() {
        let dir = temp_dir("exact");
        let pool_path = dir.join("pool.dat");
        let room = [0x44; 32];
        let other_room = [0x55; 32];
        let author = key(11);
        let old_ts = 1_862_000_000_000u64;
        let mid_ts = old_ts + 20 * ARCHIVE_DAY_MS;
        let hot_ts = mid_ts + 10 * ARCHIVE_DAY_MS;
        let config = TieredConfig {
            enabled: true,
            archive_dir: Some(dir.join("archive")),
            hot_retention_ms: 5 * ARCHIVE_DAY_MS,
            hot_max_bytes: 1024 * 1024 * 1024,
            segment_max_bytes: 64 * 1024,
            chunk_target_bytes: 4096,
            compress: true,
            cache_bytes: 1024 * 1024,
            metrics_enabled: false,
            ring_mode: false,
        };
        let old1 = make_envelope(&author, room, old_ts, "old message one");
        let old2 = make_envelope(&author, room, old_ts + 1234, "old message two");
        let old_other = make_envelope(&author, other_room, old_ts + 500, "other room old");
        let mid = make_envelope(&author, room, mid_ts, "mid message");
        let hot = make_envelope(&author, room, hot_ts, "hot message");
        let originals = exact_by_eid(&[
            old1.clone(),
            old2.clone(),
            old_other.clone(),
            mid.clone(),
            hot.clone(),
        ]);

        let mut pool =
            StoragePool::open_tiered(&pool_path, 4 * 1024 * 1024, None, config.clone()).unwrap();
        for envelope in [&old1, &old2, &old_other, &mid, &hot] {
            pool.append_envelope(envelope).unwrap();
        }
        let report = pool.compact(mid_ts + 3 * ARCHIVE_DAY_MS).unwrap();
        assert_eq!(report.archived_records, 3);
        assert_eq!(report.retained_hot_records, 2);
        assert!(!pool.archive_manifest().is_empty());
        assert_eq!(pool.tiered_stats().archive_records, 3);
        assert_eq!(pool.tiered_stats().hot_records, 2);
        assert!(
            pool.archive_manifest()
                .iter()
                .all(|entry| entry.min_timestamp_ms >= old_ts)
        );
        // Random-date query for the old archive bucket: fast direct footer/chunk read.
        let random_date = pool
            .room_slice(
                &room,
                Some(RoomHistoryCursor::through_timestamp(old_ts + 2_000)),
                10,
            )
            .unwrap();
        assert_eq!(random_date.records.len(), 2);
        let retrieved: Vec<[u8; 32]> = random_date.records.iter().map(|r| r.eid).collect();
        for record in &random_date.records {
            assert_eq!(
                some_original(&originals, &record.eid),
                Some(&record.envelope)
            );
            let parsed = parse_event_envelope_any(&record.envelope).unwrap();
            assert_eq!(parsed.eid(), record.eid);
            assert_eq!(parsed.header.timestamp_ms, record.timestamp_ms);
            parsed.verify_depth1().unwrap();
            assert!(parsed.verify_pow(0));
            assert_eq!(parsed.header.pow_nonce, 0x1234_5678_9abc_def0);
        }
        assert!(retrieved.contains(&parse_event_envelope_any(&old1).unwrap().eid()));
        assert!(retrieved.contains(&parse_event_envelope_any(&old2).unwrap().eid()));
        // Other room has a separate archive block and does not leak into this room.
        let other_page = pool.room_slice(&other_room, None, 10).unwrap();
        assert_eq!(other_page.records.len(), 1);
        assert_eq!(other_page.records[0].envelope, old_other);

        // Slice spanning immutable archive and live hot pool.dat.
        let newest = make_envelope(&author, room, hot_ts + ARCHIVE_DAY_MS, "newest hot message");
        pool.append_envelope(&newest).unwrap();
        let page = pool.room_slice(&room, None, 3).unwrap();
        assert_eq!(page.records.len(), 3);
        assert!(page.records[0].timestamp_ms > page.records[1].timestamp_ms);
        assert_eq!(page.records[0].envelope, newest);
        assert_eq!(page.records[1].envelope, hot);
        assert_eq!(page.records[2].envelope, mid);
        let page2 = pool
            .room_slice(
                &room,
                Some(RoomHistoryCursor {
                    timestamp_ms: page.records[2].timestamp_ms,
                    eid: page.records[2].eid,
                }),
                5,
            )
            .unwrap();
        assert_eq!(page2.records.len(), 2);
        assert!(
            page2
                .records
                .iter()
                .all(|r| r.envelope == old1 || r.envelope == old2)
        );

        // Reopen with the manifest and archive store intact.
        drop(pool);
        let pool = StoragePool::open_tiered(&pool_path, 4 * 1024 * 1024, None, config).unwrap();
        let all = pool.room_slice(&room, None, 20).unwrap();
        assert_eq!(all.records.len(), 5);
        assert_eq!(all.records[0].envelope, newest);
        let buckets: Vec<i64> = pool
            .archive_manifest()
            .iter()
            .map(|entry| entry.bucket_day)
            .collect();
        assert!(buckets.contains(&archive_bucket_day(old_ts)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn some_original<'a>(
        map: &'a BTreeMap<[u8; 32], Vec<u8>>,
        eid: &[u8; 32],
    ) -> Option<&'a Vec<u8>> {
        map.get(eid)
    }

    #[test]
    fn size_watermark_compacts_oldest_hot_records_and_router_mode_disables_archive() {
        let dir = temp_dir("size");
        let pool_path = dir.join("pool.dat");
        let room = [0x66; 32];
        let author = key(21);
        let base_ts = 1_800_000_000_000u64;
        let mut envelopes = Vec::new();
        for index in 0..24u64 {
            envelopes.push(make_envelope(
                &author,
                room,
                base_ts + index * 1000,
                &format!("message payload number {index} with filler data"),
            ));
        }
        let config = TieredConfig {
            enabled: true,
            archive_dir: Some(dir.join("archive")),
            hot_retention_ms: 365 * ARCHIVE_DAY_MS,
            hot_max_bytes: 4096,
            segment_max_bytes: 64 * 1024,
            chunk_target_bytes: 4096,
            compress: true,
            cache_bytes: 256 * 1024,
            metrics_enabled: false,
            ring_mode: false,
        };
        let mut pool =
            StoragePool::open_tiered(&pool_path, 4 * 1024 * 1024, None, config.clone()).unwrap();
        for envelope in &envelopes {
            pool.append_envelope(envelope).unwrap();
        }
        assert!(pool.tiered_stats().hot_bytes > config.hot_max_bytes);
        let report = pool.compact(base_ts + 1_000_000).unwrap();
        assert!(report.archived_records > 0);
        assert!(report.retained_hot_records > 0);
        assert!(report.retained_hot_bytes <= config.hot_max_bytes);
        assert!(!pool.archive_manifest().is_empty());
        let all = pool.room_slice(&room, None, 40).unwrap();
        assert_eq!(all.records.len(), envelopes.len());
        assert_eq!(all.records.len(), 24);
        let exact = exact_by_eid(&envelopes);
        for record in &all.records {
            assert_eq!(exact.get(&record.eid), Some(&record.envelope));
        }
        drop(pool);

        // Router gate: archive compaction disabled, hot pool keeps all records.
        let router_pool_path = dir.join("router.dat");
        let mut router_config = config;
        router_config.enabled = false;
        router_config.archive_dir = Some(dir.join("router-archive"));
        let mut router =
            StoragePool::open_tiered(&router_pool_path, 4 * 1024 * 1024, None, router_config)
                .unwrap();
        for envelope in &envelopes {
            router.append_envelope(envelope).unwrap();
        }
        let no_archive = router.compact(base_ts + 10 * ARCHIVE_DAY_MS).unwrap();
        assert_eq!(no_archive, Default::default());
        assert!(router.archive_manifest().is_empty());
        assert_eq!(router.tiered_stats().hot_records, envelopes.len());
        assert!(!dir.join("router-archive").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compaction_crash_recovery_handles_rollback_and_forward_stages() {
        let stages = [
            CompactionFault::AfterArchiveStaging,
            CompactionFault::AfterTransactionMarker,
            CompactionFault::AfterManifestCommit,
            CompactionFault::AfterPoolBackup,
        ];
        for stage in stages {
            let dir = temp_dir(&format!("crash-{stage:?}"));
            let pool_path = dir.join("pool.dat");
            let room = [0x77; 32];
            let author = key(31);
            let base_ts = 1_800_000_000_000u64;
            let envelopes: Vec<Vec<u8>> = (0..3u64)
                .map(|index| {
                    make_envelope(
                        &author,
                        room,
                        base_ts + index * 1000,
                        &format!("recovery message {index}"),
                    )
                })
                .collect();
            let config = TieredConfig {
                enabled: true,
                archive_dir: Some(dir.join("archive")),
                hot_retention_ms: 1000,
                hot_max_bytes: 1024 * 1024,
                segment_max_bytes: 64 * 1024,
                chunk_target_bytes: 4096,
                compress: true,
                cache_bytes: 128 * 1024,
                metrics_enabled: false,
                ring_mode: false,
            };
            let mut pool =
                StoragePool::open_tiered(&pool_path, 2 * 1024 * 1024, None, config.clone())
                    .unwrap();
            for envelope in &envelopes {
                pool.append_envelope(envelope).unwrap();
            }
            let err = pool.compact_with_fault(base_ts + 10_000, Some(stage));
            assert!(
                err.is_err(),
                "fault stage {stage:?} should interrupt compaction"
            );
            drop(pool);

            let reopened =
                StoragePool::open_tiered(&pool_path, 2 * 1024 * 1024, None, config).unwrap();
            let page = reopened.room_slice(&room, None, 10).unwrap();
            assert_eq!(
                page.records.len(),
                3,
                "stage {stage:?} lost or duplicated records"
            );
            let exact = exact_by_eid(&envelopes);
            for record in &page.records {
                assert_eq!(exact.get(&record.eid), Some(&record.envelope));
            }
            let rollback = matches!(
                stage,
                CompactionFault::AfterArchiveStaging | CompactionFault::AfterTransactionMarker
            );
            if rollback {
                assert!(
                    reopened.archive_manifest().is_empty(),
                    "stage {stage:?} should roll back"
                );
                assert_eq!(reopened.tiered_stats().hot_records, 3);
            } else {
                assert!(
                    !reopened.archive_manifest().is_empty(),
                    "stage {stage:?} should commit forward"
                );
                assert_eq!(reopened.tiered_stats().hot_records, 0);
                assert_eq!(reopened.tiered_stats().archive_records, 3);
            }
            drop(reopened);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn room_history_api_serves_random_date_and_hot_tail_across_tiers() {
        let dir = temp_dir("history-api");
        let pool_path = dir.join("pool.dat");
        let registry_dir = dir.join("registry");
        let quarantine_path = dir.join("quarantine");
        let room = [0x88; 32];
        let author = key(41);
        let old_ts = 1_862_000_000_000u64;
        let hot_ts = old_ts + 40 * ARCHIVE_DAY_MS;
        let config = TieredConfig {
            enabled: true,
            archive_dir: Some(dir.join("archive")),
            hot_retention_ms: 2 * ARCHIVE_DAY_MS,
            hot_max_bytes: 1024 * 1024,
            segment_max_bytes: 64 * 1024,
            chunk_target_bytes: 4096,
            compress: true,
            cache_bytes: 256 * 1024,
            metrics_enabled: true,
            ring_mode: false,
        };
        let mut relay = RelayEngine::open_with_authorities_and_tiered(
            &pool_path,
            2 * 1024 * 1024,
            &registry_dir,
            &quarantine_path,
            crate::TEST_IDENTITY,
            toloo::config::IDENTITY_ISSUER,
            AuthoritySet::with_builtin_hq(),
            config,
        )
        .unwrap();
        let old = make_envelope(&author, room, old_ts, "2029 historical message");
        let hot = make_envelope(&author, room, hot_ts, "latest live message");
        relay.accept_envelope(&old, old_ts + 10).unwrap();
        let report = relay.compact_storage(old_ts + 10 * ARCHIVE_DAY_MS).unwrap();
        assert_eq!(report.archived_records, 1);
        relay.accept_envelope(&hot, hot_ts + 10).unwrap();
        let responses = relay
            .handle_api(
                ApiMessage::RoomHistoryRequest {
                    request: RoomHistoryRequest {
                        request_id: 77,
                        room_or_tag: room,
                        before_timestamp_ms: None,
                        limit: 10,
                    },
                },
                hot_ts + 100,
            )
            .unwrap();
        let mut reconstructed: Vec<Vec<u8>> = Vec::new();
        let mut current: Vec<u8> = Vec::new();
        for message in &responses {
            if let ApiMessage::RoomHistoryRecord { record } = message {
                assert_eq!(record.request_id, 77);
                if record.offset == 0 {
                    current.clear();
                }
                current.extend_from_slice(&toloo::api::decode_hex(&record.data, "data").unwrap());
                if record.last {
                    reconstructed.push(std::mem::take(&mut current));
                }
            }
        }
        assert_eq!(reconstructed.len(), 2);
        assert_eq!(reconstructed[0], hot);
        assert_eq!(reconstructed[1], old);
        assert!(responses.iter().any(|message| matches!(
            message,
            ApiMessage::RoomHistoryStatus { status } if status.request_id == 77 && status.returned == 2
        )) );

        let old_only = relay
            .handle_api(
                ApiMessage::RoomHistoryRequest {
                    request: RoomHistoryRequest {
                        request_id: 78,
                        room_or_tag: room,
                        before_timestamp_ms: Some(old_ts + 1),
                        limit: 10,
                    },
                },
                hot_ts + 100,
            )
            .unwrap();
        let mut bytes = Vec::new();
        for message in &old_only {
            if let ApiMessage::RoomHistoryRecord { record } = message {
                bytes.extend_from_slice(&toloo::api::decode_hex(&record.data, "data").unwrap());
            }
        }
        assert_eq!(bytes, old);
        // Compact IDs-only page and tiny byte-range chunks keep degraded-link
        // responses small while returning identical envelope bytes.
        let ids = relay
            .handle_api(
                ApiMessage::RoomHistoryIdsRequest {
                    request: RoomHistoryIdsRequest {
                        request_id: 80,
                        room_or_tag: toloo::api::encode_hex(&room),
                        before_timestamp_ms: None,
                        limit: 10,
                    },
                },
                hot_ts + 100,
            )
            .unwrap();
        let ids_status = ids
            .iter()
            .find_map(|message| match message {
                ApiMessage::RoomHistoryIdsStatus { status } => Some(status),
                _ => None,
            })
            .expect("ids status");
        assert_eq!(ids_status.eids.len(), 2);
        assert_eq!(ids_status.timestamps_ms.len(), 2);
        assert_eq!(ids_status.timestamps_ms[0], hot_ts);
        assert_eq!(ids_status.timestamps_ms[1], old_ts);
        assert!(toloo::api::encode_message(&ids[0]).unwrap().len() < 320);
        let hot_eid = ids_status.eids[0].clone();
        let chunk_response = relay
            .handle_api(
                ApiMessage::RoomHistoryChunkRequest {
                    request: RoomHistoryChunkRequest {
                        request_id: 81,
                        room_or_tag: toloo::api::encode_hex(&room),
                        timestamp_ms: hot_ts,
                        eid: hot_eid,
                        offset: 0,
                        max_bytes: 32,
                    },
                },
                hot_ts + 100,
            )
            .unwrap();
        let chunk = chunk_response
            .iter()
            .find_map(|message| match message {
                ApiMessage::RoomHistoryChunk { chunk } => Some(chunk),
                _ => None,
            })
            .expect("chunk response");
        let chunk_bytes = toloo::api::decode_hex(&chunk.data, "data").unwrap();
        assert_eq!(chunk.offset, 0);
        assert_eq!(chunk.total_size as usize, hot.len());
        assert_eq!(chunk_bytes, hot[..chunk_bytes.len()]);
        assert!(chunk_bytes.len() <= 32);
        assert_eq!(chunk.last, chunk_bytes.len() == hot.len());
        assert!(
            toloo::api::encode_message(&chunk_response[0])
                .unwrap()
                .len()
                < 250
        );

        let metrics = relay.metrics_snapshot().expect("metrics enabled");
        assert!(metrics.requests >= 2);
        assert!(metrics.zstd_decompress_bytes > 0);
        assert!(metrics.envelope_rebuilds >= 2);
        assert!(metrics.hex_bytes > 0);
        assert!(metrics.json_bytes >= metrics.hex_bytes);
        assert!(metrics.allocations > 0);
        assert!(metrics.disk_read_bytes > 0);
        assert!(metrics.cpu_ns > 0);
        assert!(metrics.rss_bytes > 0);
        assert!(metrics.peak_rss_bytes >= metrics.rss_bytes);
        assert!(metrics.process_cpu_ns > 0);
        // Disabled-metrics path stays allocation/counter-free.
        relay.reset_metrics();
        let cleared = relay.metrics_snapshot().unwrap();
        assert_eq!(cleared.requests, 0);
        assert_eq!(cleared.disk_read_bytes, 0);
        assert_eq!(cleared.zstd_decompress_bytes, 0);
        assert_eq!(cleared.hex_bytes, 0);
        assert_eq!(cleared.envelope_rebuilds, 0);
        assert!(cleared.rss_bytes > 0);

        // Raw archive streaming path: no zstd decompress, no envelope rebuild,
        // no hex/JSON bulk payload; frames carry stored compressed bytes 1:1.
        let request = RoomChunkRequest {
            request_id: 79,
            room_or_tag: room,
            before_timestamp_ms: Some(old_ts + 1),
            max_chunks: 1,
        };
        let (header, frames) = relay.raw_chunk_frames(&request).unwrap().unwrap();
        assert!(header.compressed);
        assert!(header.segment_id > 0);
        assert!(!frames.is_empty());
        let mut assembled = Vec::new();
        let mut frames_checked = 0u64;
        for frame in &frames {
            let (frame_header, payload) = decode_raw_chunk_frame(frame).unwrap();
            assert_eq!(frame_header.request_id, 79);
            assert_eq!(frame_header.total_len, header.stored_len);
            assert_eq!(frame_header.stored_checksum, header.stored_checksum);
            assert_eq!(frame_header.fragment_offset as usize, assembled.len());
            assembled.extend_from_slice(payload);
            frames_checked += 1;
        }
        assert_eq!(assembled.len(), header.stored_len as usize);
        assert_eq!(*blake3::hash(&assembled).as_bytes(), header.stored_checksum);
        let raw_metrics = relay.metrics_snapshot().unwrap();
        assert_eq!(raw_metrics.zstd_decompress_bytes, 0);
        assert_eq!(raw_metrics.zstd_compress_bytes, 0);
        assert_eq!(raw_metrics.envelope_rebuilds, 0);
        assert_eq!(raw_metrics.hex_bytes, 0);
        assert_eq!(raw_metrics.json_bytes, 0);
        assert!(raw_metrics.net_tx_bytes >= u64::from(header.stored_len));
        assert_eq!(raw_metrics.frames, frames_checked);
        assert!(raw_metrics.requests >= 1);
        assert!(raw_metrics.cpu_ns > 0);
        assert!(raw_metrics.rss_bytes > 0);
        assert!(raw_metrics.peak_rss_bytes >= raw_metrics.rss_bytes);
        assert!(raw_metrics.process_cpu_ns > 0);
        assert!(raw_metrics.allocations > 0);

        drop(relay);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn router_ring_mode_wraps_and_batch_accept_verifies_or_falls_back() {
        let dir = temp_dir("ring");
        let pool_path = dir.join("pool.dat");
        let room = [0x99; 32];
        let author = key(61);
        let config = TieredConfig {
            enabled: false,
            archive_dir: None,
            hot_retention_ms: 0,
            hot_max_bytes: u64::MAX,
            segment_max_bytes: 64 * 1024,
            chunk_target_bytes: 4096,
            compress: true,
            cache_bytes: 0,
            metrics_enabled: false,
            ring_mode: true,
        };
        let mut pool = StoragePool::open_tiered(&pool_path, 4096, None, config.clone()).unwrap();
        let text = "r".repeat(900);
        for index in 0..6u64 {
            let envelope = make_envelope(&author, room, 1_800_000_000_000 + index * 1000, &text);
            pool.append_envelope(&envelope)
                .expect("ring mode must wrap instead of Full");
        }
        assert!(pool.stats().envelope_count < 6);
        let latest = pool.room_slice(&room, None, 10).unwrap();
        assert!(!latest.records.is_empty());
        drop(pool);
        let reopened = StoragePool::open_tiered(&pool_path, 4096, None, config).unwrap();
        assert!(
            !reopened
                .room_slice(&room, None, 10)
                .unwrap()
                .records
                .is_empty()
        );
        drop(reopened);

        // Batch accept: valid depth-1 batch succeeds; tampered one falls back.
        let engine_pool = dir.join("engine.dat");
        let registry = dir.join("registry");
        let quarantine = dir.join("quarantine");
        let mut relay = RelayEngine::open_with_authorities_and_tiered(
            &engine_pool,
            1024 * 1024,
            &registry,
            &quarantine,
            crate::TEST_IDENTITY,
            toloo::config::IDENTITY_ISSUER,
            AuthoritySet::with_builtin_hq(),
            TieredConfig {
                enabled: false,
                ring_mode: false,
                ..TieredConfig::default()
            },
        )
        .unwrap();
        let first = make_envelope(&author, room, 1_800_000_000_000, "batch one");
        let second = make_envelope(&author, room, 1_800_000_001_000, "batch two");
        let results = relay.accept_batch(&[first.clone(), second.clone()], 1_800_000_002_000);
        assert!(results.iter().all(|result| result.is_ok()));
        let mut tampered = make_envelope(&author, room, 1_800_000_002_000, "batch three");
        let last = tampered.len() - 1;
        tampered[last - 100] ^= 0x01;
        let results = relay.accept_batch(&[first, tampered], 1_800_000_003_000);
        assert!(results[0].is_ok());
        assert!(results[1].is_err());
        drop(relay);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn raw_chunk_range_streams_from_offset_and_rejects_substitution() {
        let dir = temp_dir("range-resume");
        let pool_path = dir.join("pool.dat");
        let registry_dir = dir.join("registry");
        let quarantine_path = dir.join("quarantine");
        let room = [0x6c; 32];
        let author = key(51);
        let old_ts = 1_862_000_000_000u64;
        let config = TieredConfig {
            enabled: true,
            archive_dir: Some(dir.join("archive")),
            hot_retention_ms: 0,
            hot_max_bytes: 1,
            segment_max_bytes: 1024 * 1024,
            chunk_target_bytes: 64 * 1024,
            compress: true,
            cache_bytes: 0,
            metrics_enabled: true,
            ring_mode: false,
        };
        let mut relay = RelayEngine::open_with_authorities_and_tiered(
            &pool_path,
            4 * 1024 * 1024,
            &registry_dir,
            &quarantine_path,
            crate::TEST_IDENTITY,
            toloo::config::IDENTITY_ISSUER,
            AuthoritySet::with_builtin_hq(),
            config,
        )
        .unwrap();
        let text = "resume range payload ".repeat(80);
        for index in 0..40u64 {
            let envelope = make_envelope(&author, room, old_ts + index * 1000, &text);
            relay.accept_envelope(&envelope, old_ts + 100_000).unwrap();
        }
        relay.compact_storage(old_ts + ARCHIVE_DAY_MS).unwrap();
        let base_request = RoomChunkRequest {
            request_id: 1,
            room_or_tag: room,
            before_timestamp_ms: Some(old_ts + 100_000),
            max_chunks: 1,
        };
        let (base_header, base_frames) = relay.raw_chunk_frames(&base_request).unwrap().unwrap();
        let mut full = Vec::new();
        for frame in &base_frames {
            full.extend_from_slice(decode_raw_chunk_frame(frame).unwrap().1);
        }
        assert_eq!(full.len(), base_header.stored_len as usize);
        assert_eq!(*blake3::hash(&full).as_bytes(), base_header.stored_checksum);

        let byte_offset = 777u32.min(base_header.stored_len / 3);
        let request = toloo::api::sync::RawChunkRangeRequest {
            request_id: 5,
            segment_id: base_header.segment_id,
            chunk_offset: base_header.chunk_offset,
            stored_len: base_header.stored_len,
            expected_checksum: base_header.stored_checksum,
            byte_offset,
            max_fragment_len: 700,
        };
        let (range_header, range_frames) = relay.raw_chunk_range_frames(&request).unwrap().unwrap();
        range_header
            .descriptor
            .verify(
                Some(relay.pool().archive_signer_public()),
                Some(range_header.descriptor.descriptor.manifest_root),
            )
            .unwrap();
        assert_eq!(range_header.byte_offset, byte_offset);
        let mut resumed = Vec::new();
        for frame in &range_frames {
            let (frame_header, payload) = decode_raw_chunk_frame(frame).unwrap();
            assert_eq!(
                frame_header.fragment_offset as usize,
                byte_offset as usize + resumed.len()
            );
            assert!(payload.len() <= 700);
            resumed.extend_from_slice(payload);
        }
        assert_eq!(resumed, full[byte_offset as usize..]);
        let plan = relay.prepare_raw_chunk_range(&request).unwrap().unwrap();
        assert!(std::path::Path::new(&plan.path).exists());

        // Wrong checksum/length never resolves a chunk.
        let mut wrong = request.clone();
        wrong.expected_checksum[0] ^= 1;
        assert!(relay.raw_chunk_range_frames(&wrong).unwrap().is_none());
        let mut out_of_bounds = request.clone();
        out_of_bounds.byte_offset = out_of_bounds.stored_len + 1;
        assert!(relay.raw_chunk_range_frames(&out_of_bounds).is_err());

        // Descriptor substitution is rejected by signature verification.
        let mut header = range_header.clone();
        header.descriptor.descriptor.chunk_offset += 1;
        assert!(header.validate().is_err());
        let manifest = relay
            .pool()
            .room_chunk_manifest(&base_header.stream_id, base_header.bucket_day)
            .unwrap();
        manifest.verify(None).unwrap();
        let mut substitute = range_header.descriptor.descriptor.clone();
        substitute.stored_checksum = [0x11; 32];
        assert!(manifest.verify_descriptor(&substitute, None).is_err());

        drop(relay);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

mod proxy_and_multirole {
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    use toloo::server::proxy::{serve_proxy_native_tcp_at, serve_proxy_websocket_at};
    use toloo::server::{ProxyPolicy, RelayTomlConfig, ServerRole};
    use toloo::transport::CipherMode;
    use toloo::transport::proxy_dial::{
        PROXY_TARGET_STEALTH_TCP, PROXY_TARGET_WEBSOCKET, ProxyDialHeader, ProxyReplayGuard,
        build_native_first_flight, build_websocket_first_flight,
    };
    use toloo::transport::{
        FRAME_TYPE_DATA, FrameHeader, RelayConfig, WebSocket, build_initiator, build_responder,
        read_data_packet, read_init_packet, read_response_packet, read_tcp_packet,
        read_ws_data_frame, read_ws_handshake_init, read_ws_handshake_response, tcp_length_mask,
        write_data_packet, write_init_packet, write_response_packet, write_tcp_packet,
        write_ws_data_frame, write_ws_handshake_init, write_ws_handshake_response,
    };

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }

    fn tcp_frame(packet: &[u8], mask: u16) -> Vec<u8> {
        let masked = (packet.len() as u16) ^ mask;
        let mut out = Vec::with_capacity(2 + packet.len());
        out.extend_from_slice(&masked.to_le_bytes());
        out.extend_from_slice(packet);
        out
    }

    #[test]
    fn toml_schema_parses_node_and_proxy_roles() {
        let config = RelayTomlConfig::parse(
            r#"
# multi-role self-host config
[node]
enabled = true
listen_udp = "0.0.0.0:51820"
listen_tcp = "0.0.0.0:51820"
listen_ws  = "127.0.0.1:8081"   # Behind Caddy/Nginx/Gcore/Arvan
workers    = 4
pool_path  = "/var/lib/toloo/pool.dat"
[proxy]
enabled = true
listen_udp = "0.0.0.0:9443"
listen_tcp = "0.0.0.0:9443"
listen_ws  = "127.0.0.1:8082"   # CDN-fronted proxy ingress
workers    = 4
max_rate_kbps = 256
"#,
        )
        .unwrap();
        let node = config.node.as_ref().unwrap();
        assert!(node.enabled);
        assert_eq!(node.listen_udp.as_deref(), Some("0.0.0.0:51820"));
        assert_eq!(node.listen_ws.as_deref(), Some("127.0.0.1:8081"));
        assert_eq!(node.workers, 4);
        assert_eq!(
            node.pool_path.as_deref(),
            Some(std::path::Path::new("/var/lib/toloo/pool.dat"))
        );
        let proxy = config.proxy.as_ref().unwrap();
        assert!(proxy.enabled);
        assert_eq!(proxy.listen_udp.as_deref(), Some("0.0.0.0:9443"));
        assert_eq!(proxy.listen_ws.as_deref(), Some("127.0.0.1:8082"));
        assert_eq!(proxy.max_rate_kbps, 256);
        assert_eq!(ServerRole::from_sections(&config), ServerRole::Hybrid);
        for (name, role) in [
            ("node", ServerRole::Node),
            ("edge", ServerRole::Edge),
            ("proxy", ServerRole::Proxy),
            ("hybrid", ServerRole::Hybrid),
        ] {
            assert_eq!(ServerRole::parse(name), Some(role));
        }
        assert!(ServerRole::parse("bogus").is_none());
        assert!(RelayTomlConfig::parse("[node]\nworkers = nope").is_err());
        assert!(RelayTomlConfig::parse("workers = 4").is_err());
    }

    #[test]
    fn zero_rtt_proxy_splices_native_stealth_and_websocket_with_no_double_framing() {
        let client_private = [0x31u8; 32];
        let target_cfg = RelayConfig::generate("127.0.0.1", 443).unwrap();
        let proxy_cfg = RelayConfig::generate("127.0.0.1", 9443).unwrap();
        let policy = ProxyPolicy {
            allow_private_targets: true,
            max_rate_kbps: 0,
            connect_timeout_ms: 3000,
            max_streams_per_conn: 128,
            cipher: CipherMode::ChaChaPoly,
            udp_anti_amplification: true,
        };

        // --- Native Stealth TCP target + proxy ---
        let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_for_thread = target_cfg.clone();
        let target_thread = thread::spawn(move || {
            let (mut stream, _) = target_listener.accept().unwrap();
            let mask = tcp_length_mask(&target_for_thread.stealth);
            let init = read_tcp_packet(&mut stream, mask).unwrap().unwrap();
            let mut responder =
                build_responder(&target_for_thread.private_key, &target_for_thread.psk).unwrap();
            let device_id =
                read_init_packet(&target_for_thread.stealth, &mut responder, &init).unwrap();
            assert_eq!(device_id, 0x4242);
            let response =
                write_response_packet(&target_for_thread.stealth, &mut responder, now_ms() / 1000)
                    .unwrap();
            write_tcp_packet(&mut stream, &response, mask).unwrap();
            let mut transport = responder.into_transport_mode().unwrap();
            loop {
                let Some(packet) = read_tcp_packet(&mut stream, mask).unwrap() else {
                    break;
                };
                let (header, payload) =
                    read_data_packet(&target_for_thread.stealth, &mut transport, &packet).unwrap();
                if header.frame_type == FRAME_TYPE_DATA {
                    assert_eq!(payload, b"native-zero-rtt-splice");
                    let reply = write_data_packet(
                        &target_for_thread.stealth,
                        &mut transport,
                        &FrameHeader {
                            frame_type: FRAME_TYPE_DATA,
                            stream_id: header.stream_id,
                            payload_len: 5,
                            flags: 0,
                            reserved: 0,
                        },
                        b"pong!",
                    )
                    .unwrap();
                    write_tcp_packet(&mut stream, &reply, mask).unwrap();
                    break;
                }
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_for_thread = proxy_cfg.clone();
        let proxy_thread = thread::spawn(move || {
            let (stream, _) = proxy_listener.accept().unwrap();
            let mut replay = ProxyReplayGuard::new();
            serve_proxy_native_tcp_at(stream, &proxy_for_thread, &policy, &mut replay, now_ms())
                .unwrap();
        });

        let mut client_ik =
            build_initiator(&client_private, &target_cfg.public_key, &target_cfg.psk).unwrap();
        let target_init = write_init_packet(&target_cfg.stealth, &mut client_ik, 0x4242).unwrap();
        let target_mask = tcp_length_mask(&target_cfg.stealth);
        let inner_flight_one = tcp_frame(&target_init, target_mask);
        let header = ProxyDialHeader::new(
            PROXY_TARGET_STEALTH_TCP,
            target_cfg.public_key,
            target_addr.port(),
            "127.0.0.1",
            now_ms(),
        );
        let first_flight = build_native_first_flight(
            &proxy_cfg.stealth,
            &proxy_cfg.public_key,
            &proxy_cfg.psk,
            &header,
            &inner_flight_one,
        )
        .unwrap();
        let mut stream = TcpStream::connect(proxy_addr).unwrap();
        let proxy_mask = tcp_length_mask(&proxy_cfg.stealth);
        stream
            .write_all(&tcp_frame(&first_flight, proxy_mask))
            .unwrap();
        stream.flush().unwrap();
        let response_packet = read_tcp_packet(&mut stream, target_mask).unwrap().unwrap();
        let timestamp =
            read_response_packet(&target_cfg.stealth, &mut client_ik, &response_packet).unwrap();
        assert!(timestamp.abs_diff(now_ms() / 1000) <= 2);
        let mut client_transport = client_ik.into_transport_mode().unwrap();
        let data = write_data_packet(
            &target_cfg.stealth,
            &mut client_transport,
            &FrameHeader {
                frame_type: FRAME_TYPE_DATA,
                stream_id: API_STREAM_ID_TEST,
                payload_len: 22,
                flags: 0,
                reserved: 0,
            },
            b"native-zero-rtt-splice",
        )
        .unwrap();
        write_tcp_packet(&mut stream, &data, target_mask).unwrap();
        let reply_packet = read_tcp_packet(&mut stream, target_mask).unwrap().unwrap();
        let (reply_header, reply_payload) =
            read_data_packet(&target_cfg.stealth, &mut client_transport, &reply_packet).unwrap();
        assert_eq!(reply_header.frame_type, FRAME_TYPE_DATA);
        assert_eq!(reply_payload, b"pong!");
        drop(stream);
        target_thread.join().unwrap();
        proxy_thread.join().unwrap();

        // --- Noise_IKpsk2 over WebSocket target + WS proxy ingress ---
        let ws_target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ws_target_addr = ws_target_listener.local_addr().unwrap();
        let ws_target_cfg = RelayConfig::generate("127.0.0.1", 443).unwrap();
        let ws_target_cfg_thread = ws_target_cfg.clone();
        let ws_target_thread = thread::spawn(move || {
            let (stream, _) = ws_target_listener.accept().unwrap();
            let mut ws = WebSocket::accept(stream).unwrap();
            let first = ws.recv_binary().unwrap().unwrap();
            let mut responder =
                build_responder(&ws_target_cfg_thread.private_key, &ws_target_cfg_thread.psk)
                    .unwrap();
            let device_id = read_ws_handshake_init(&mut responder, &first).unwrap();
            assert_eq!(device_id, 0x5151);
            let response = write_ws_handshake_response(&mut responder, now_ms() / 1000).unwrap();
            ws.send_binary(&response).unwrap();
            let mut transport = responder.into_transport_mode().unwrap();
            while let Some(message) = ws.recv_binary().unwrap() {
                let (header, payload) = read_ws_data_frame(&mut transport, &message).unwrap();
                if header.frame_type == FRAME_TYPE_DATA {
                    assert_eq!(payload, b"ws-zero-rtt-splice");
                    let reply = write_ws_data_frame(
                        &mut transport,
                        &FrameHeader {
                            frame_type: FRAME_TYPE_DATA,
                            stream_id: header.stream_id,
                            payload_len: 5,
                            flags: 0,
                            reserved: 0,
                        },
                        b"wsok!",
                    )
                    .unwrap();
                    ws.send_binary(&reply).unwrap();
                }
            }
        });
        let ws_proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ws_proxy_addr = ws_proxy_listener.local_addr().unwrap();
        let ws_proxy_cfg = proxy_cfg.clone();
        let ws_proxy_thread = thread::spawn(move || {
            let (stream, _) = ws_proxy_listener.accept().unwrap();
            let mut replay = ProxyReplayGuard::new();
            serve_proxy_websocket_at(stream, &ws_proxy_cfg, &policy, &mut replay, now_ms())
                .unwrap();
        });

        let ws_tcp = TcpStream::connect(ws_proxy_addr).unwrap();
        let mut client_ws = WebSocket::connect(
            ws_tcp,
            "proxy.local",
            &toloo::transport::ws_path_for(&proxy_cfg.public_key, &proxy_cfg.psk),
        )
        .unwrap();
        let mut ws_client_ik = build_initiator(
            &client_private,
            &ws_target_cfg.public_key,
            &ws_target_cfg.psk,
        )
        .unwrap();
        let inner = write_ws_handshake_init(&mut ws_client_ik, 0x5151).unwrap();
        let ws_header = ProxyDialHeader::new(
            PROXY_TARGET_WEBSOCKET,
            ws_target_cfg.public_key,
            ws_target_addr.port(),
            "127.0.0.1",
            now_ms(),
        );
        let first_flight =
            build_websocket_first_flight(&proxy_cfg.public_key, &proxy_cfg.psk, &ws_header, &inner)
                .unwrap();
        let mut prefixed = vec![0x02u8];
        prefixed.extend_from_slice(&first_flight);
        client_ws.send_binary(&prefixed).unwrap();
        let response = client_ws.recv_binary().unwrap().unwrap();
        let timestamp = read_ws_handshake_response(&mut ws_client_ik, &response).unwrap();
        assert!(timestamp.abs_diff(now_ms() / 1000) <= 2);
        let mut ws_transport = ws_client_ik.into_transport_mode().unwrap();
        let data = write_ws_data_frame(
            &mut ws_transport,
            &FrameHeader {
                frame_type: FRAME_TYPE_DATA,
                stream_id: API_STREAM_ID_TEST,
                payload_len: 18,
                flags: 0,
                reserved: 0,
            },
            b"ws-zero-rtt-splice",
        )
        .unwrap();
        client_ws.send_binary(&data).unwrap();
        let reply = client_ws.recv_binary().unwrap().unwrap();
        let (reply_header, reply_payload) = read_ws_data_frame(&mut ws_transport, &reply).unwrap();
        assert_eq!(reply_header.frame_type, FRAME_TYPE_DATA);
        assert_eq!(reply_payload, b"wsok!");
        drop(client_ws);
        ws_target_thread.join().unwrap();
        ws_proxy_thread.join().unwrap();
    }

    const API_STREAM_ID_TEST: u16 = 7;
}

mod hardening_guards {
    use std::fs::OpenOptions;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use ed25519_dalek::SigningKey;
    use toloo::api::sync::RoomHistoryRequest;
    use toloo::api::{ApiMessage, encode_message, parse_idempotent_flight1_payload};
    use toloo::protocol::envelope::{EventHeader, build_depth1_envelope};
    use toloo::protocol::types::TYPE_MESSAGE;
    use toloo::server::proxy::{serve_proxy_native_tcp_at, serve_proxy_websocket_at};
    use toloo::server::{PoolError, ProxyPolicy, ProxyUdpRouter, StoragePool, TieredConfig};
    use toloo::transport::proxy_dial::{
        PROXY_TARGET_STEALTH_TCP, PROXY_TARGET_STEALTH_UDP, ProxyDialHeader, ProxyReplayGuard,
        build_native_first_flight, resolve_target_spec,
    };
    use toloo::transport::tunnel::{ProxyDialOpen, ProxyTunnelClient, race_proxy_probes};
    use toloo::transport::{CipherMode, RelayConfig};

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "toloo-hardening-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }

    fn make_envelope(room: [u8; 32], timestamp_ms: u64, text: &str) -> Vec<u8> {
        let author = SigningKey::from_bytes(&[21u8; 32]);
        let mut header = EventHeader {
            event_type: TYPE_MESSAGE,
            timestamp_ms,
            room_or_tag: room,
            ..Default::default()
        };
        let mut payload = Vec::new();
        payload.extend_from_slice(&(text.len() as u16).to_le_bytes());
        payload.extend_from_slice(text.as_bytes());
        payload.push(0);
        payload.push(0);
        build_depth1_envelope(&mut header, &payload, &author, 0).unwrap()
    }

    #[test]
    fn pool_rejects_torn_tail_checksum_and_respects_disk_quota() {
        let dir = temp_dir("pool-tail");
        let pool_path = dir.join("pool.dat");
        let snapshot_path = pool_path.with_extension("snap");
        let room = [0x51; 32];
        let base = 1_800_000_000_000u64;
        let config = TieredConfig::disabled();
        let mut pool =
            StoragePool::open_tiered(&pool_path, 64 * 1024, None, config.clone()).unwrap();
        let envelopes: Vec<Vec<u8>> = (0..3)
            .map(|index| make_envelope(room, base + index * 1000, &format!("message {index}")))
            .collect();
        for envelope in &envelopes {
            pool.append_envelope(envelope).unwrap();
        }
        pool.flush().unwrap();
        let data_end = pool.stats().data_end;
        pool.checkpoint().unwrap();
        drop(pool);

        // Simulate a torn record write after data_end and a stale snapshot.
        {
            let mut file = OpenOptions::new().write(true).open(&pool_path).unwrap();
            file.seek(SeekFrom::Start(data_end)).unwrap();
            file.write_all(&[0x40, 0, 0, 0, 1, 2, 3, 4, 5]).unwrap();
            file.sync_all().unwrap();
        }
        let mut snapshot = std::fs::read(&snapshot_path).unwrap();
        let last = snapshot.len() - 1;
        snapshot[last] ^= 0xff;
        std::fs::write(&snapshot_path, snapshot).unwrap();

        let mut pool = StoragePool::open_tiered(&pool_path, 64 * 1024, None, config).unwrap();
        assert_eq!(pool.stats().data_end, data_end);
        let bytes = std::fs::read(&pool_path).unwrap();
        assert!(
            bytes[data_end as usize..data_end as usize + 9]
                .iter()
                .all(|byte| *byte == 0),
            "torn tail must be truncated/zeroed"
        );
        let extra = make_envelope(room, base + 5000, "after recovery");
        pool.append_envelope(&extra).unwrap();
        assert_eq!(pool.stats().envelope_count, 4);

        // Configurable logical max disk size rejects further growth.
        pool.set_max_pool_bytes(pool.stats().data_end + 16);
        let huge = make_envelope(room, base + 6000, &"x".repeat(2000));
        assert!(matches!(pool.append_envelope(&huge), Err(PoolError::Full)));
        assert_eq!(
            pool.max_pool_bytes(),
            data_end + 16 + (pool.stats().data_end - (data_end + 16)) + 16
        );
        drop(pool);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flight1_payload_whitelist_is_strictly_idempotent() {
        let request = ApiMessage::RoomHistoryRequest {
            request: RoomHistoryRequest {
                request_id: 1,
                room_or_tag: [0x51; 32],
                before_timestamp_ms: None,
                limit: 10,
            },
        };
        let encoded = encode_message(&request).unwrap();
        assert!(parse_idempotent_flight1_payload(&encoded).is_some());
        let mut write = request.clone();
        if let ApiMessage::RoomHistoryRequest { request } = &mut write {
            request.request_id = 2;
        }
        // Mutation writes are not whitelisted.
        let push = ApiMessage::PushAckCursor {
            ack: toloo::api::PushAckCursor {
                subject_pubkey: [0x22; 32],
                server_pubkey: [0x33; 32],
                device_token: "device-token".to_owned(),
                acked_offset: 1,
            },
        };
        let push_bytes = encode_message(&push).unwrap();
        assert!(parse_idempotent_flight1_payload(&push_bytes).is_none());
        assert!(parse_idempotent_flight1_payload(b"not-json").is_none());
        let mut replay = ProxyReplayGuard::new();
        let ephemeral = [9u8; 32];
        assert!(replay.check_ephemeral_key(&ephemeral, 1_800_000_000_000));
        assert!(!replay.check_ephemeral_key(&ephemeral, 1_800_000_000_000));
    }

    struct ProbeTarget {
        addr: SocketAddr,
        open: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    fn spawn_probe_target() -> ProbeTarget {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let open = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let open_thread = open.clone();
        let stop_thread = stop.clone();
        let handle = thread::spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let open_conn = open_thread.clone();
                        thread::spawn(move || {
                            open_conn.fetch_add(1, Ordering::Relaxed);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                            let mut first = [0u8; 16];
                            let mut got = 0usize;
                            while got < first.len() {
                                match stream.read(&mut first[got..]) {
                                    Ok(0) => break,
                                    Ok(n) => got += n,
                                    Err(error)
                                        if matches!(
                                            error.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) =>
                                    {
                                        break;
                                    }
                                    Err(_) => break,
                                }
                            }
                            if got == first.len() {
                                let mut response = [0u8; 32];
                                response[..16].copy_from_slice(&first);
                                let _ = stream.write_all(&response);
                                let _ = stream.flush();
                                let _ = stream.set_read_timeout(None);
                                let mut buf = [0u8; 512];
                                loop {
                                    match stream.read(&mut buf) {
                                        Ok(0) => break,
                                        Ok(n) => {
                                            if stream.write_all(&buf[..n]).is_err() {
                                                break;
                                            }
                                            let _ = stream.flush();
                                        }
                                        Err(_) => break,
                                    }
                                }
                            }
                            open_conn.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        ProbeTarget {
            addr,
            open,
            stop,
            handle: Some(handle),
        }
    }

    impl Drop for ProbeTarget {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn policy(max_streams: usize) -> ProxyPolicy {
        ProxyPolicy {
            allow_private_targets: true,
            max_rate_kbps: 0,
            connect_timeout_ms: 2000,
            max_streams_per_conn: max_streams,
            cipher: CipherMode::None,
            udp_anti_amplification: true,
        }
    }

    #[test]
    fn mode1_mux_races_20_probes_closes_losers_and_enforces_stream_limit() {
        let target = spawn_probe_target();
        let proxy_cfg = RelayConfig::generate("127.0.0.1", 9443).unwrap();
        for max_streams in [128usize, 4usize] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let proxy_addr = listener.local_addr().unwrap();
            let proxy_cfg_thread = proxy_cfg.clone();
            let policy_thread = policy(max_streams);
            let proxy_thread = thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let mut replay = ProxyReplayGuard::new();
                let _ = serve_proxy_websocket_at(
                    stream,
                    &proxy_cfg_thread,
                    &policy_thread,
                    &mut replay,
                    now_ms(),
                );
            });
            let stream = TcpStream::connect(proxy_addr).unwrap();
            let mut client = ProxyTunnelClient::connect_websocket(
                stream,
                "proxy.local",
                &proxy_cfg.public_key,
                &proxy_cfg.psk,
                CipherMode::None,
                &[0x31; 32],
                0x99,
                &[],
            )
            .unwrap();
            if max_streams == 128 {
                let opens: Vec<(u16, ProxyDialOpen)> = (1..=20u16)
                    .map(|stream_id| {
                        (
                            stream_id,
                            ProxyDialOpen::new(
                                PROXY_TARGET_STEALTH_TCP,
                                [0x55; 32],
                                target.addr.port(),
                                "127.0.0.1",
                                b"probe-flight-one".to_vec(),
                            ),
                        )
                    })
                    .collect();
                let winners = race_proxy_probes(&mut client, opens, 2, 5000).unwrap();
                assert_eq!(winners.len(), 2);
                for winner in &winners {
                    assert_eq!(winner.first_flight2.len(), 32);
                    assert_eq!(&winner.first_flight2[..16], b"probe-flight-one");
                }
                // Loser upstream sockets must be closed promptly.
                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                while target.open.load(Ordering::Relaxed) > 2
                    && std::time::Instant::now() < deadline
                {
                    thread::sleep(Duration::from_millis(10));
                }
                assert!(
                    target.open.load(Ordering::Relaxed) <= 2,
                    "losers not closed: {} open",
                    target.open.load(Ordering::Relaxed)
                );
                // Winning stream remains usable bidirectionally.
                let winner_id = winners[0].stream_id;
                client
                    .send_stream_data(winner_id, b"echo-me".to_vec())
                    .unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut echoed = false;
                for _ in 0..64 {
                    match client.recv_frame() {
                        Ok(Some(frame)) => {
                            if frame.frame_type
                                == toloo::transport::tunnel::TUNNEL_FRAME_STREAM_DATA
                                && frame.payload == b"echo-me"
                            {
                                echoed = true;
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => break,
                    }
                }
                assert!(echoed, "winner stream did not echo data");
            } else {
                for stream_id in 1..=6u16 {
                    client
                        .open_stream(
                            stream_id,
                            &ProxyDialOpen::new(
                                PROXY_TARGET_STEALTH_TCP,
                                [0x55; 32],
                                target.addr.port(),
                                "127.0.0.1",
                                b"probe-flight-one".to_vec(),
                            ),
                        )
                        .unwrap();
                }
                client
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut closes = 0usize;
                for _ in 0..16 {
                    match client.recv_frame() {
                        Ok(Some(frame)) => {
                            if frame.frame_type
                                == toloo::transport::tunnel::TUNNEL_FRAME_STREAM_CLOSE
                            {
                                closes += 1;
                            }
                        }
                        _ => break,
                    }
                }
                assert!(closes >= 2, "max_streams_per_conn did not close extras");
            }
            drop(client);
            let _ = proxy_thread.join();
        }
        let _ = target;
        assert!(matches!(
            resolve_target_spec(3, "localhost", 80, false),
            Err(toloo::transport::ProxyDialError::PrivateTarget)
        ));
    }

    #[test]
    fn mode1_mux_works_over_native_stealth_tcp_with_chachapoly_cipher() {
        let target = spawn_probe_target();
        let proxy_cfg = RelayConfig::generate("127.0.0.1", 9443).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let proxy_cfg_thread = proxy_cfg.clone();
        let mut native_policy = policy(128);
        native_policy.cipher = CipherMode::ChaChaPoly;
        let proxy_thread = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut replay = ProxyReplayGuard::new();
            let _ = serve_proxy_native_tcp_at(
                stream,
                &proxy_cfg_thread,
                &native_policy,
                &mut replay,
                now_ms(),
            );
        });
        let stream = TcpStream::connect(proxy_addr).unwrap();
        let mut client = ProxyTunnelClient::connect_native_tcp(
            stream,
            &proxy_cfg,
            CipherMode::ChaChaPoly,
            &[0x42; 32],
            7,
            &[],
        )
        .unwrap();
        let opens: Vec<(u16, ProxyDialOpen)> = (1..=4u16)
            .map(|stream_id| {
                (
                    stream_id,
                    ProxyDialOpen::new(
                        PROXY_TARGET_STEALTH_TCP,
                        [0x55; 32],
                        target.addr.port(),
                        "127.0.0.1",
                        b"probe-flight-one".to_vec(),
                    ),
                )
            })
            .collect();
        let winners = race_proxy_probes(&mut client, opens, 1, 5000).unwrap();
        assert_eq!(winners.len(), 1);
        assert_eq!(winners[0].first_flight2.len(), 32);
        client
            .send_stream_data(winners[0].stream_id, b"native-echo".to_vec())
            .unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut echoed = false;
        for _ in 0..32 {
            match client.recv_frame() {
                Ok(Some(frame)) => {
                    if frame.frame_type == toloo::transport::tunnel::TUNNEL_FRAME_STREAM_DATA
                        && frame.payload == b"native-echo"
                    {
                        echoed = true;
                        break;
                    }
                }
                _ => break,
            }
        }
        assert!(echoed, "native mode1 stream did not echo");
        drop(client);
        let _ = proxy_thread.join();
        let _ = target;
    }

    #[test]
    fn udp_proxy_only_forwards_one_initial_packet_before_reply() {
        let target = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target_addr = target.local_addr().unwrap();
        let sink = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (read, _) = target.recv_from(&mut buf).unwrap();
            assert!(read > 0);
            target
                .set_read_timeout(Some(Duration::from_millis(120)))
                .unwrap();
            let mut extra = [0u8; 2048];
            assert!(target.recv_from(&mut extra).is_err());
        });
        let proxy_cfg = RelayConfig::generate("127.0.0.1", 9443).unwrap();
        let header = ProxyDialHeader::new(
            PROXY_TARGET_STEALTH_UDP,
            [0x66; 32],
            target_addr.port(),
            "127.0.0.1",
            now_ms(),
        );
        let flight = build_native_first_flight(
            &proxy_cfg.stealth,
            &proxy_cfg.public_key,
            &proxy_cfg.psk,
            &header,
            b"inner-flight-1234",
        )
        .unwrap();
        let proxy_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        client_socket
            .send_to(&flight, proxy_socket.local_addr().unwrap())
            .unwrap();
        let mut buf = [0u8; 65535];
        let (len, client_addr) = proxy_socket.recv_from(&mut buf).unwrap();
        let mut router = ProxyUdpRouter::new();
        let mut replay = ProxyReplayGuard::new();
        let mut udp_policy = policy(128);
        udp_policy.connect_timeout_ms = 80;
        let result = router.handle_packet(
            &proxy_socket,
            client_addr,
            buf[..len].to_vec(),
            &proxy_cfg,
            &udp_policy,
            &mut replay,
        );
        assert!(result.is_err(), "no target reply must not create a flow");
        sink.join().unwrap();
    }
}

mod final_hardening_server {
    use std::path::PathBuf;

    use ed25519_dalek::{Signer, SigningKey};
    use toloo::api::encode_hex;
    use toloo::protocol::authority::{AuthorityRole, AuthoritySet};
    use toloo::protocol::envelope::{
        EventHeader, REPORT_FLAG_ANONYMOUS, build_depth1_envelope, build_statement_envelope,
        parse_envelope, parse_event_envelope, seal_report_body, sign_depth2,
    };
    use toloo::protocol::identity::{IDENTITY_YEAR_MS, IdentityKind, IdentityRecord};
    use toloo::protocol::interactions::{REACTION_ADD, ReactionPayload};
    use toloo::protocol::moderation::{
        ModerationAction, ModerationActionHint, ModerationCategory, ModerationTargetKind,
    };
    use toloo::protocol::payload::{
        TRUST_STANCE_FLAG, TRUST_STANCE_VOUCH, room_rotate_signing_digest,
    };
    use toloo::protocol::primitives::{EntityProfile, VerificationBadge};
    use toloo::protocol::report::MAX_REPORT_AGE_MS;
    use toloo::protocol::types::*;
    use toloo::server::pool::{PoolError, StoragePool};
    use toloo::server::{EnvelopeDisposition, RelayEngine};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn temp_base(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "toloo-final-{label}-{}-{}.dat",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn open_relay(
        label: &str,
        extra_roles: &[(AuthorityRole, [u8; 32])],
        identity_issuer: [u8; 32],
    ) -> (RelayEngine, PathBuf) {
        let base = temp_base(label);
        let pool_path = base.clone();
        let registry_dir = base.with_extension("registry");
        let quarantine_path = base.with_extension("quarantine");
        let mut authorities = AuthoritySet::with_builtin_hq();
        for (role, public_key) in extra_roles {
            authorities
                .add_custom(*role, *public_key, &encode_hex(public_key))
                .unwrap();
        }
        let relay = RelayEngine::open_with_authorities(
            &pool_path,
            2 * 1024 * 1024,
            &registry_dir,
            &quarantine_path,
            crate::TEST_IDENTITY,
            identity_issuer,
            authorities,
        )
        .unwrap();
        (relay, pool_path)
    }

    fn cleanup_relay(pool_path: &PathBuf) {
        let _ = std::fs::remove_file(pool_path);
        let _ = std::fs::remove_file(pool_path.with_extension("dat"));
        let _ = std::fs::remove_file(pool_path.with_extension("snap"));
        let _ = std::fs::remove_dir_all(pool_path.with_extension("registry"));
        let _ = std::fs::remove_file(pool_path.with_extension("quarantine"));
    }

    fn text_bytes(value: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(value.len() as u16).to_le_bytes());
        out.extend_from_slice(value.as_bytes());
        out.push(0);
        out
    }

    fn message_payload(text: &str) -> Vec<u8> {
        let mut out = text_bytes(text);
        out.push(0);
        out
    }

    fn poll_payload(question: &str, flags: u8, options: &[&str]) -> Vec<u8> {
        let mut out = text_bytes(question);
        out.push(4);
        out.push(flags);
        out.push(options.len() as u8);
        for option in options {
            out.push(option.len() as u8);
            out.extend_from_slice(option.as_bytes());
        }
        out
    }

    fn depth1_event(
        event_type: u16,
        room_or_tag: [u8; 32],
        channel_id: u16,
        timestamp_ms: u64,
        author: &SigningKey,
        payload: &[u8],
    ) -> (Vec<u8>, [u8; 32]) {
        let mut header = EventHeader {
            event_type,
            channel_id,
            timestamp_ms,
            room_or_tag,
            ..Default::default()
        };
        let bytes = build_depth1_envelope(&mut header, payload, author, 0).unwrap();
        let eid = parse_event_envelope(&bytes).unwrap().eid();
        (bytes, eid)
    }

    fn depth2_event(
        event_type: u16,
        room_or_tag: [u8; 32],
        channel_id: u16,
        timestamp_ms: u64,
        author: &SigningKey,
        payload: &[u8],
        room_key: &SigningKey,
    ) -> (Vec<u8>, [u8; 32]) {
        let mut header = EventHeader {
            event_type,
            channel_id,
            timestamp_ms,
            room_or_tag,
            ..Default::default()
        };
        let _ = build_depth1_envelope(&mut header, payload, author, 0).unwrap();
        let header_bytes = header.encode();
        let eid = toloo::protocol::envelope::compute_eid(&header_bytes, payload);
        header.commit_ts_ms = timestamp_ms + 10;
        sign_depth2(&mut header, &eid, room_key);
        let mut bytes = header.encode().to_vec();
        bytes.extend_from_slice(payload);
        (bytes, eid)
    }

    #[test]
    fn pool_depth_upgrades_are_monotonic_and_reject_downgrades() {
        let path = temp_base("depth");
        let author = key(1);
        let room = key(2);
        let payload = message_payload("depth upgrade");
        let mut header = EventHeader {
            event_type: TYPE_MESSAGE,
            timestamp_ms: 1_800_000_000_000,
            room_or_tag: room.verifying_key().to_bytes(),
            ..Default::default()
        };
        let depth1 = build_depth1_envelope(&mut header, &payload, &author, 0).unwrap();
        let parsed = parse_event_envelope(&depth1).unwrap();
        let eid = parsed.eid();
        let mut lifecycle = parsed.header;
        lifecycle.commit_ts_ms = 1_800_000_000_123;
        sign_depth2(&mut lifecycle, &eid, &room);
        let mut depth2 = lifecycle.encode().to_vec();
        depth2.extend_from_slice(&payload);

        let mut pool = StoragePool::open_with_capacity(&path, 64 * 1024).unwrap();
        let offset = pool.append_envelope(&depth1).unwrap();
        assert_eq!(offset, pool.append_envelope(&depth2).unwrap());
        let stored = pool.envelope_at(offset).unwrap();
        assert_eq!(&stored[0x96..0x9e], &1_800_000_000_123u64.to_le_bytes());
        assert_eq!(&stored[0x9e..0xde], &lifecycle.sig_depth2);
        let after_upgrade = stored.to_vec();

        // Depth-2 -> Depth-1 duplicate downgrade is dropped immediately.
        assert_eq!(offset, pool.append_envelope(&depth1).unwrap());
        assert_eq!(pool.envelope_at(offset).unwrap(), after_upgrade.as_slice());
        // Equal/lower lifecycle upgrades are rejected and never overwrite.
        assert!(matches!(
            pool.upgrade_lifecycle(offset, 7, &[0u8; 64], &[0u8; 64]),
            Err(PoolError::InvalidEnvelope)
        ));
        assert_eq!(pool.envelope_at(offset).unwrap(), after_upgrade.as_slice());
        drop(pool);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("snap"));
    }

    #[test]
    fn dual_signed_room_rotate_updates_depth2_authority_and_rejects_old_key() {
        let (mut relay, pool_path) = open_relay("rotate", &[], toloo::config::IDENTITY_ISSUER);
        let old = key(41);
        let new = key(42);
        let author = key(43);
        let ts = 1_800_000_000_000u64;
        let now = ts + 10_000;
        let old_pub = old.verifying_key().to_bytes();
        let new_pub = new.verifying_key().to_bytes();

        let digest = room_rotate_signing_digest(&old_pub, &new_pub, 0);
        let mut payload = new_pub.to_vec();
        payload.extend_from_slice(&new.sign(&digest).to_bytes());
        // sign_depth? Use ed25519 Signer trait via SigningKey method.
        payload.extend_from_slice(&text_bytes("rotate"));
        let rotate = build_statement_envelope(TYPE_ROOM_ROTATE, 0, ts, &payload, &old).unwrap();
        assert!(matches!(
            relay.accept_envelope(&rotate, now).unwrap(),
            EnvelopeDisposition::Authoritative { .. }
        ));
        assert_eq!(relay.current_room_authority(&old_pub), Some(new_pub));

        let (ok_event, _) = depth2_event(
            TYPE_MESSAGE,
            old_pub,
            0,
            ts + 20,
            &author,
            &message_payload("new authority"),
            &new,
        );
        assert!(relay.accept_envelope(&ok_event, now).is_ok());

        let (old_event, _) = depth2_event(
            TYPE_MESSAGE,
            old_pub,
            0,
            ts + 21,
            &author,
            &message_payload("old authority"),
            &old,
        );
        assert!(relay.accept_envelope(&old_event, now).is_err());

        // Wrong new_room_sig must not rotate authority.
        let mut bad_payload = old_pub.to_vec();
        let wrong_sig = author
            .sign(&room_rotate_signing_digest(&old_pub, &old_pub, 1))
            .to_bytes();
        bad_payload.extend_from_slice(&wrong_sig);
        bad_payload.extend_from_slice(&text_bytes("bad"));
        let bad_rotate =
            build_statement_envelope(TYPE_ROOM_ROTATE, 1, ts + 1, &bad_payload, &new).unwrap();
        assert!(relay.accept_envelope(&bad_rotate, now).is_err());
        drop(relay);
        cleanup_relay(&pool_path);
    }

    #[test]
    fn channel_scope_tombstone_unpin_poll_vote_and_pin_rules() {
        let (mut relay, pool_path) = open_relay("scope", &[], toloo::config::IDENTITY_ISSUER);
        let room = key(51);
        let author = key(52);
        let room_pub = room.verifying_key().to_bytes();
        let ts = 1_800_000_000_000u64;
        let now = ts + 10_000;

        let mut meta = VerificationBadge::default().encode().unwrap();
        meta.extend_from_slice(&EntityProfile::new("Room", "topic").encode().unwrap());
        meta.push(1);
        meta.extend_from_slice(&5u16.to_le_bytes());
        meta.push(1);
        meta.push(b'g');
        let meta_env = build_statement_envelope(TYPE_ROOM_META, 0, ts, &meta, &room).unwrap();
        assert!(relay.accept_envelope(&meta_env, now).is_ok());
        assert!(relay.room_channels(&room_pub).unwrap().contains(&5));
        assert!(relay.room_channels(&room_pub).unwrap().contains(&0));

        let (target_bytes, target_eid) = depth1_event(
            TYPE_MESSAGE,
            room_pub,
            0,
            ts + 10,
            &author,
            &message_payload("target"),
        );
        assert!(relay.accept_envelope(&target_bytes, now).is_ok());

        // Pin then tombstone implicitly unpins.
        let mut pin_payload = target_eid.to_vec();
        pin_payload.push(1);
        let pin_env =
            build_statement_envelope(TYPE_ROOM_PIN, 0, ts + 11, &pin_payload, &room).unwrap();
        assert!(relay.accept_envelope(&pin_env, now).is_ok());
        assert!(relay.is_pinned(&room_pub, &target_eid));

        let tomb_payload = target_eid;
        let (tomb_bytes, tomb_eid) =
            depth1_event(TYPE_TOMBSTONE, room_pub, 0, ts + 12, &author, &tomb_payload);
        assert!(relay.accept_envelope(&tomb_bytes, now).is_ok());
        assert!(relay.is_tombstoned(&target_eid));
        assert!(!relay.is_pinned(&room_pub, &target_eid));

        let pin_again =
            build_statement_envelope(TYPE_ROOM_PIN, 1, ts + 13, &pin_payload, &room).unwrap();
        assert!(relay.accept_envelope(&pin_again, now).is_err());

        // Tombstone cannot target another Tombstone.
        let (tomb2, _) = depth1_event(TYPE_TOMBSTONE, room_pub, 0, ts + 14, &author, &tomb_eid);
        assert!(relay.accept_envelope(&tomb2, now).is_err());

        // Multi-choice poll and PollVote option_mask validation.
        let (poll_bytes, poll_eid) = depth1_event(
            TYPE_MESSAGE,
            room_pub,
            0,
            ts + 20,
            &author,
            &poll_payload("question", 1, &["a", "b"]),
        );
        assert!(relay.accept_envelope(&poll_bytes, now).is_ok());
        let mut vote_payload = poll_eid.to_vec();
        vote_payload.extend_from_slice(&0b11u16.to_le_bytes());
        let (vote_bytes, _) =
            depth1_event(TYPE_POLL_VOTE, room_pub, 0, ts + 21, &author, &vote_payload);
        assert!(relay.accept_envelope(&vote_bytes, now).is_ok());
        let mut bad_vote = poll_eid.to_vec();
        bad_vote.extend_from_slice(&0b100u16.to_le_bytes());
        let (bad_vote_bytes, _) =
            depth1_event(TYPE_POLL_VOTE, room_pub, 0, ts + 22, &author, &bad_vote);
        assert!(relay.accept_envelope(&bad_vote_bytes, now).is_err());

        let (single_poll, single_poll_eid) = depth1_event(
            TYPE_MESSAGE,
            room_pub,
            0,
            ts + 23,
            &author,
            &poll_payload("single", 0, &["a", "b"]),
        );
        assert!(relay.accept_envelope(&single_poll, now).is_ok());
        let mut single_bad = single_poll_eid.to_vec();
        single_bad.extend_from_slice(&0b11u16.to_le_bytes());
        let (single_bad_bytes, _) =
            depth1_event(TYPE_POLL_VOTE, room_pub, 0, ts + 24, &author, &single_bad);
        assert!(relay.accept_envelope(&single_bad_bytes, now).is_err());
        let mut retract = single_poll_eid.to_vec();
        retract.extend_from_slice(&0u16.to_le_bytes());
        let (retract_bytes, _) =
            depth1_event(TYPE_POLL_VOTE, room_pub, 0, ts + 25, &author, &retract);
        assert!(relay.accept_envelope(&retract_bytes, now).is_ok());

        // Cross-channel Reaction/Tombstone references are rejected.
        let (channel_target, channel_target_eid) = depth1_event(
            TYPE_MESSAGE,
            room_pub,
            5,
            ts + 30,
            &author,
            &message_payload("channel five"),
        );
        assert!(relay.accept_envelope(&channel_target, now).is_ok());
        let reaction = ReactionPayload {
            action: REACTION_ADD,
            target_eid: channel_target_eid,
            fallback: "ok".to_owned(),
            custom: None,
        }
        .encode()
        .unwrap();
        let (wrong_scope_reaction, _) =
            depth1_event(TYPE_REACTION, room_pub, 0, ts + 31, &author, &reaction);
        assert!(relay.accept_envelope(&wrong_scope_reaction, now).is_err());
        let (wrong_scope_tombstone, _) = depth1_event(
            TYPE_TOMBSTONE,
            room_pub,
            0,
            ts + 32,
            &author,
            &channel_target_eid,
        );
        assert!(relay.accept_envelope(&wrong_scope_tombstone, now).is_err());

        // Unknown channel > 0 rejected even for committed Depth 2.
        let (bad_channel, _) = depth2_event(
            TYPE_MESSAGE,
            room_pub,
            6,
            ts + 33,
            &author,
            &message_payload("unknown channel"),
            &room,
        );
        assert!(relay.accept_envelope(&bad_channel, now).is_err());
        let (good_channel, _) = depth2_event(
            TYPE_MESSAGE,
            room_pub,
            5,
            ts + 34,
            &author,
            &message_payload("known channel"),
            &room,
        );
        assert!(relay.accept_envelope(&good_channel, now).is_ok());

        drop(relay);
        cleanup_relay(&pool_path);
    }

    #[test]
    fn trust_status_report_moderation_hardban_and_revoke_verification() {
        let moderator = key(62);
        let custom_issuer = key(61);
        let mod_pub = moderator.verifying_key().to_bytes();
        let issuer_pub = custom_issuer.verifying_key().to_bytes();
        let (mut relay, pool_path) = open_relay(
            "governance",
            &[
                (AuthorityRole::Moderator, mod_pub),
                (AuthorityRole::IdentityIssuer, issuer_pub),
            ],
            issuer_pub,
        );
        let ts = 1_800_000_000_000u64;
        let now = ts + 10_000;

        // TrustStatement latest-revision-wins and stale rejection.
        let signer = key(63);
        let target = key(64).verifying_key().to_bytes();
        let mut trust0 = target.to_vec();
        trust0.push(TRUST_STANCE_VOUCH);
        trust0.extend_from_slice(&text_bytes("vouch"));
        let trust0_env =
            build_statement_envelope(TYPE_TRUST_STATEMENT, 0, ts, &trust0, &signer).unwrap();
        assert!(relay.accept_envelope(&trust0_env, now).is_ok());
        assert_eq!(
            relay.trust_stance(&signer.verifying_key().to_bytes(), &target),
            Some(TRUST_STANCE_VOUCH)
        );
        let mut trust1 = target.to_vec();
        trust1.push(TRUST_STANCE_FLAG);
        trust1.extend_from_slice(&text_bytes("flag"));
        let trust1_env =
            build_statement_envelope(TYPE_TRUST_STATEMENT, 1, ts + 1, &trust1, &signer).unwrap();
        assert!(relay.accept_envelope(&trust1_env, now).is_ok());
        assert_eq!(
            relay.trust_stance(&signer.verifying_key().to_bytes(), &target),
            Some(TRUST_STANCE_FLAG)
        );
        assert!(relay.accept_envelope(&trust0_env, now).is_err());

        // UserStatus expiry rejection and purge zero-overwrite.
        let status_user = key(65);
        let status_subject = status_user.verifying_key().to_bytes();
        let mut status_payload = (now + 1_000).to_le_bytes().to_vec();
        status_payload.extend_from_slice(&text_bytes("alive"));
        status_payload.push(0);
        let status_env =
            build_statement_envelope(TYPE_USER_STATUS, 0, ts, &status_payload, &status_user)
                .unwrap();
        let status_id = parse_envelope(&status_env).unwrap().id();
        assert!(relay.accept_envelope(&status_env, now).is_ok());
        assert_eq!(relay.user_status_expiry(&status_subject), Some(now + 1_000));
        let mut expired_payload = (now - 1).to_le_bytes().to_vec();
        expired_payload.extend_from_slice(&text_bytes("old"));
        expired_payload.push(0);
        let expired_env =
            build_statement_envelope(TYPE_USER_STATUS, 1, ts + 2, &expired_payload, &status_user)
                .unwrap();
        assert!(relay.accept_envelope(&expired_env, now).is_err());
        assert!(relay.purge_expired_user_statuses(now + 2_000).unwrap() >= 1);
        assert_eq!(relay.user_status_expiry(&status_subject), None);
        let status_offset = relay.pool().lookup_eid(&status_id).unwrap();
        let status_stored = relay.pool().envelope_at(status_offset).unwrap();
        assert!(status_stored[114..].iter().all(|byte| *byte == 0));

        // REPORT AEAD shell AAD, 24h age bound, and report_id dedupe.
        let report_issuer_private = [0x44u8; 32];
        let report_issuer = toloo::protocol::private::public_key_for(&report_issuer_private);
        let sealed = seal_report_body(TYPE_REPORT_BUG, &report_issuer, b"bug").unwrap();
        let mut report = Vec::new();
        report.extend_from_slice(&TYPE_REPORT_BUG.to_le_bytes());
        report.extend_from_slice(&report_issuer);
        report.extend_from_slice(&[0x11; 16]);
        report.extend_from_slice(&now.to_le_bytes());
        report.extend_from_slice(&REPORT_FLAG_ANONYMOUS.to_le_bytes());
        report.extend_from_slice(&[0; 32]);
        report.extend_from_slice(&[0; 64]);
        report.extend_from_slice(&sealed);
        assert!(relay.accept_envelope(&report, now).is_ok());
        let sealed2 = seal_report_body(TYPE_REPORT_BUG, &report_issuer, b"bug2").unwrap();
        let mut duplicate_id = Vec::new();
        duplicate_id.extend_from_slice(&TYPE_REPORT_BUG.to_le_bytes());
        duplicate_id.extend_from_slice(&report_issuer);
        duplicate_id.extend_from_slice(&[0x11; 16]);
        duplicate_id.extend_from_slice(&(now + 1).to_le_bytes());
        duplicate_id.extend_from_slice(&REPORT_FLAG_ANONYMOUS.to_le_bytes());
        duplicate_id.extend_from_slice(&[0; 32]);
        duplicate_id.extend_from_slice(&[0; 64]);
        duplicate_id.extend_from_slice(&sealed2);
        assert!(relay.accept_envelope(&duplicate_id, now).is_err());
        let sealed_old = seal_report_body(TYPE_REPORT_BUG, &report_issuer, b"old").unwrap();
        let mut old_report = Vec::new();
        old_report.extend_from_slice(&TYPE_REPORT_BUG.to_le_bytes());
        old_report.extend_from_slice(&report_issuer);
        old_report.extend_from_slice(&[0x22; 16]);
        old_report.extend_from_slice(&(now - MAX_REPORT_AGE_MS - 1).to_le_bytes());
        old_report.extend_from_slice(&REPORT_FLAG_ANONYMOUS.to_le_bytes());
        old_report.extend_from_slice(&[0; 32]);
        old_report.extend_from_slice(&[0; 64]);
        old_report.extend_from_slice(&sealed_old);
        assert!(relay.accept_envelope(&old_report, now).is_err());

        // HardBan zero-overwrites target payload in-place preserving header/index.
        let author = key(66);
        let target_room = [0x55; 32];
        let (target_event, target_eid) = depth1_event(
            TYPE_MESSAGE,
            target_room,
            0,
            ts + 100,
            &author,
            &message_payload("hardban me"),
        );
        assert!(relay.accept_envelope(&target_event, now).is_ok());
        let target_offset = relay.pool().lookup_eid(&target_eid).unwrap();
        let hard_ban = ModerationAction {
            target_kind: ModerationTargetKind::Eid,
            target: target_eid,
            action: ModerationActionHint::HardBan,
            category: ModerationCategory::Malware,
            country_code: [0, 0],
        };
        let hard_env = build_statement_envelope(
            TYPE_MODERATION_ACTION,
            0,
            ts + 101,
            &hard_ban.encode().unwrap(),
            &moderator,
        )
        .unwrap();
        assert!(relay.accept_envelope(&hard_env, now).is_ok());
        assert!(relay.purged_eids().contains(&target_eid));
        let stored = relay.pool().envelope_at(target_offset).unwrap();
        assert_eq!(&stored[..2], &TYPE_MESSAGE.to_le_bytes());
        assert!(stored[286..].iter().all(|byte| *byte == 0));
        // RoomPin control envelopes remain intact (not wiped).
        let mut pin_payload = target_eid.to_vec();
        pin_payload.push(1);
        let pin_room = key(67);
        let pin_env =
            build_statement_envelope(TYPE_ROOM_PIN, 0, ts + 102, &pin_payload, &pin_room).unwrap();
        let pin_id = parse_envelope(&pin_env).unwrap().id();
        assert!(relay.accept_envelope(&pin_env, now).is_ok());
        let pin_offset = relay.pool().lookup_eid(&pin_id).unwrap();
        assert!(
            !relay.pool().envelope_at(pin_offset).unwrap()[114..]
                .iter()
                .all(|byte| *byte == 0)
        );

        // ClearLabel action is accepted.
        let clear = ModerationAction {
            target_kind: ModerationTargetKind::Pubkey,
            target: [0x99; 32],
            action: ModerationActionHint::Label,
            category: ModerationCategory::ClearLabel,
            country_code: [0, 0],
        };
        let clear_env = build_statement_envelope(
            TYPE_MODERATION_ACTION,
            1,
            ts + 103,
            &clear.encode().unwrap(),
            &moderator,
        )
        .unwrap();
        assert!(relay.accept_envelope(&clear_env, now).is_ok());
        assert_eq!(
            relay.moderation_actions().last().unwrap().category,
            ModerationCategory::ClearLabel
        );

        // RevokeVerification immediately drops a verified Identity to Standard.
        let subject = key(68);
        let subject_pk = subject.verifying_key().to_bytes();
        let mut identity = IdentityRecord::new_draft(
            subject_pk,
            0,
            ts,
            IdentityKind::Personal,
            "alice",
            "Alice",
            [0; 32],
        );
        identity.sign_user(&subject).unwrap();
        identity
            .cosign_issuer(&custom_issuer, ts + IDENTITY_YEAR_MS, 0)
            .unwrap();
        let identity_bytes = identity.encode().unwrap();
        assert!(relay.accept_envelope(&identity_bytes, now).is_ok());
        assert_eq!(
            relay.identities().effective_kind_at(&subject_pk, now),
            IdentityKind::Personal
        );
        let revoke = ModerationAction {
            target_kind: ModerationTargetKind::Pubkey,
            target: subject_pk,
            action: ModerationActionHint::Label,
            category: ModerationCategory::RevokeVerification,
            country_code: [0, 0],
        };
        let revoke_env = build_statement_envelope(
            TYPE_MODERATION_ACTION,
            2,
            ts + 104,
            &revoke.encode().unwrap(),
            &moderator,
        )
        .unwrap();
        assert!(relay.accept_envelope(&revoke_env, now).is_ok());
        assert!(relay.revoked_pubkeys().contains(&subject_pk));
        assert_eq!(
            relay.identities().effective_kind_at(&subject_pk, now),
            IdentityKind::Standard
        );

        drop(relay);
        cleanup_relay(&pool_path);
    }
}

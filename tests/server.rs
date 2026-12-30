mod pool {
    use std::path::PathBuf;

    use ed25519_dalek::SigningKey;
    use toloo::protocol::envelope::{EnvelopeHeader, build_depth1_envelope, parse_envelope};
    use toloo::protocol::events::EVENT_TYPE_MESSAGE;
    use toloo::server::pool::*;
    use zerocopy::byteorder::little_endian::{U16, U64};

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
        let mut header = EnvelopeHeader {
            event_type: U16::new(EVENT_TYPE_MESSAGE),
            timestamp_ms: U64::new(1_800_000_000_000),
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
        let eid_first = parse_envelope(&first).unwrap().eid();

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
            assert_eq!(&stored[0xa0..0xa8], &42u64.to_le_bytes());
            assert_eq!(&stored[0xa8..0xe8], &sig2);
            assert_eq!(&stored[0xe8..0x128], &sig3);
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
            expected[0xa0..0xa8].copy_from_slice(&42u64.to_le_bytes());
            expected[0xa8..0xe8].copy_from_slice(&[0x22; 64]);
            expected[0xe8..0x128].copy_from_slice(&[0x33; 64]);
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
        let eid = parse_envelope(&envelope).unwrap().eid();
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
        let mut other_header = EnvelopeHeader::default();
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

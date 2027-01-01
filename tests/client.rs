mod bidi {
    use toloo::client::bidi::*;

    #[test]
    fn detects_first_strong_direction() {
        assert_eq!(first_strong_direction("Hello world"), Direction::Ltr);
        assert_eq!(first_strong_direction("سلام دنیا"), Direction::Rtl);
        assert_eq!(first_strong_direction("שלום לכולם"), Direction::Rtl);
        assert_eq!(first_strong_direction("中文消息"), Direction::Ltr);
        assert_eq!(first_strong_direction("日本語のテキスト"), Direction::Ltr);
    }

    #[test]
    fn skips_neutral_prefixes_and_emoji() {
        assert_eq!(first_strong_direction("123 - سلام"), Direction::Rtl);
        assert_eq!(first_strong_direction("🚀 سلام"), Direction::Rtl);
        assert_eq!(first_strong_direction("123 hello"), Direction::Ltr);
        assert_eq!(first_strong_direction("🚀🔥"), Direction::Ltr);
        assert_eq!(first_strong_direction(""), Direction::Ltr);
    }

    #[test]
    fn uses_first_strong_character_for_mixed_text() {
        assert_eq!(first_strong_direction("Toloo سلام دنیا"), Direction::Ltr);
        assert_eq!(first_strong_direction("سلام Toloo"), Direction::Rtl);
        assert_eq!(
            first_strong_direction("نسخهٔ Toloo 2.0 روی macOS"),
            Direction::Rtl
        );
    }

    #[test]
    fn detects_mixed_direction_text() {
        assert!(is_mixed_direction("نسخهٔ Toloo 2.0 روی macOS"));
        assert!(is_mixed_direction("hello مرحبا"));
        assert!(!is_mixed_direction("hello world"));
        assert!(!is_mixed_direction("سلام دنیا"));
        assert!(!is_mixed_direction("123 سلام"));
    }

    #[test]
    fn classifies_single_and_inline_emoji() {
        assert!(is_single_emoji("🚀"));
        assert!(is_single_emoji(" ✅ "));
        assert!(!is_single_emoji("🚀🔥"));
        assert!(!is_single_emoji("🚀 launch"));
        assert!(has_inline_emoji("Launch day 🚀"));
        assert!(has_inline_emoji("سلام دنیا 🌍"));
        assert!(!has_inline_emoji("🚀"));
        assert!(!has_inline_emoji("plain text"));
    }

    #[test]
    fn direction_labels_match_variants() {
        assert_eq!(Direction::Ltr.label(), "LTR");
        assert_eq!(Direction::Rtl.label(), "RTL");
        assert!(!Direction::Ltr.is_rtl());
        assert!(Direction::Rtl.is_rtl());
    }
}

mod theme {
    use toloo::client::theme::*;

    #[test]
    fn avatar_palette_wraps() {
        for index in 0..18 {
            let expected = avatar(index % 6);
            assert_eq!(avatar(index), expected);
        }
    }
}

mod data {
    use toloo::client::bidi::{
        Direction, contains_emoji, contains_ltr_letter, contains_rtl, first_strong_direction,
        has_inline_emoji, is_mixed_direction, is_single_emoji,
    };
    use toloo::client::data::*;

    #[test]
    fn corpus_has_expected_shape() {
        let rooms = generate_corpus();
        assert_eq!(rooms.len(), ROOM_COUNT);
        assert_eq!(rooms.len(), 150);
        assert_eq!(LANGUAGE_COUNT, 30);

        let mut codes: Vec<&str> = rooms.iter().map(|room| room.language_code).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), LANGUAGE_COUNT);

        for code in &codes {
            let per_language: Vec<&Room> =
                rooms.iter().filter(|r| r.language_code == *code).collect();
            assert_eq!(per_language.len(), ROOMS_PER_LANGUAGE, "language {code}");
            assert_eq!(
                per_language
                    .iter()
                    .filter(|r| r.kind == RoomKind::Native)
                    .count(),
                4,
                "language {code}"
            );
            assert_eq!(
                per_language
                    .iter()
                    .filter(|r| r.kind == RoomKind::Mixed)
                    .count(),
                1,
                "language {code}"
            );
        }

        for room in &rooms {
            assert!(
                (28..=40).contains(&room.messages.len()),
                "room {} has {} messages",
                room.title,
                room.messages.len()
            );
            assert_eq!(room.preview, room.messages.last().unwrap().text);
            assert_eq!(room.time, room.messages.last().unwrap().time);
        }
    }

    #[test]
    fn required_languages_and_directions_exist() {
        let rooms = generate_corpus();
        for code in ["en", "fr", "zh", "ar", "fa", "ur", "he"] {
            assert!(
                rooms.iter().any(|r| r.language_code == code),
                "missing {code}"
            );
        }
        for code in ["ar", "fa", "ur", "he"] {
            let room = rooms
                .iter()
                .find(|r| r.language_code == code && r.kind == RoomKind::Native)
                .unwrap();
            assert_eq!(room.direction, Direction::Rtl, "{code} should be RTL");
            assert!(
                room.messages.iter().any(|m| contains_rtl(&m.text)),
                "{code} should contain RTL text"
            );
        }
        for code in ["en", "fr", "zh"] {
            let room = rooms
                .iter()
                .find(|r| r.language_code == code && r.kind == RoomKind::Native)
                .unwrap();
            assert_eq!(room.direction, Direction::Ltr, "{code} should be LTR");
        }
    }

    #[test]
    fn every_room_has_emoji_and_bidi_coverage() {
        let rooms = generate_corpus();
        for room in &rooms {
            let single = &room.messages[1];
            assert!(
                is_single_emoji(&single.text),
                "room {} message 1 should be a single emoji, got {:?}",
                room.title,
                single.text
            );

            let inline = &room.messages[3];
            assert!(
                has_inline_emoji(&inline.text),
                "room {} message 3 should have inline emoji, got {:?}",
                room.title,
                inline.text
            );

            if room.direction.is_rtl() || room.kind == RoomKind::Mixed {
                let mixed = &room.messages[4];
                assert!(
                    is_mixed_direction(&mixed.text),
                    "room {} message 4 should mix LTR and RTL, got {:?}",
                    room.title,
                    mixed.text
                );
            }

            if room.kind == RoomKind::Mixed {
                assert!(
                    room.messages.iter().any(|m| contains_rtl(&m.text)),
                    "mixed room {} should contain RTL",
                    room.title
                );
                assert!(
                    room.messages.iter().any(|m| contains_ltr_letter(&m.text)),
                    "mixed room {} should contain LTR letters",
                    room.title
                );
                assert!(
                    room.messages.iter().any(|m| contains_emoji(&m.text)),
                    "mixed room {} should contain emoji",
                    room.title
                );
            }

            assert!(
                room.messages
                    .iter()
                    .all(|m| m.direction == first_strong_direction(&m.text)),
                "stored direction should match text direction in {}",
                room.title
            );
        }
    }

    #[test]
    fn room_ids_titles_and_message_ids_are_unique() {
        let rooms = generate_corpus();
        let mut ids: Vec<usize> = rooms.iter().map(|r| r.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), rooms.len());

        let mut titles: Vec<&str> = rooms.iter().map(|r| r.title.as_ref()).collect();
        titles.sort_unstable();
        titles.dedup();
        assert_eq!(titles.len(), rooms.len());

        let mut message_ids: Vec<u64> = rooms
            .iter()
            .flat_map(|r| r.messages.iter().map(|m| m.id))
            .collect();
        message_ids.sort_unstable();
        message_ids.dedup();
        assert_eq!(
            message_ids.len(),
            rooms.iter().map(|r| r.messages.len()).sum::<usize>()
        );
    }

    #[test]
    fn generation_is_deterministic() {
        let first = generate_corpus();
        let second = generate_corpus();

        assert_eq!(first.len(), second.len());
        for (a, b) in first.iter().zip(&second) {
            assert_eq!(a.id, b.id);
            assert_eq!(a.title, b.title);
            assert_eq!(a.preview, b.preview);
            assert_eq!(a.time, b.time);
            assert_eq!(a.unread, b.unread);
            assert_eq!(a.members, b.members);
            assert_eq!(a.messages.len(), b.messages.len());
            for (ma, mb) in a.messages.iter().zip(&b.messages) {
                assert_eq!(ma.id, mb.id);
                assert_eq!(ma.author, mb.author);
                assert_eq!(ma.text, mb.text);
                assert_eq!(ma.time, mb.time);
                assert_eq!(ma.direction, mb.direction);
            }
        }
    }

    #[test]
    fn precomputed_display_fields_match_source_data() {
        let rooms = generate_corpus();
        assert_eq!(rooms[0].language_badge.as_ref(), "EN");
        for room in &rooms {
            assert_eq!(
                room.language_badge.as_ref(),
                room.language_code.to_uppercase().as_str()
            );
            assert_eq!(
                room.header_meta.as_ref(),
                format!(
                    "{} · {} members · {}",
                    room.language_name,
                    room.members,
                    room.kind.label()
                )
                .as_str()
            );
            assert_eq!(
                room.row_meta.as_ref(),
                format!("{} · {} members", room.language_name, room.members).as_str()
            );
            for message in &room.messages {
                let expected_initial = message.author.chars().next().unwrap().to_string();
                assert_eq!(message.sender_initial.as_ref(), expected_initial.as_str());
            }
        }
    }

    #[test]
    fn mixed_rooms_cycle_all_multilingual_lines() {
        let rooms = generate_corpus();
        for room in rooms.iter().filter(|r| r.kind == RoomKind::Mixed) {
            for line in &MIXED_LINES {
                assert!(
                    room.messages.iter().any(|m| m.text == *line),
                    "mixed room {} should include {:?}",
                    room.title,
                    line
                );
            }
        }
    }
}

mod store {
    use std::collections::BTreeSet;

    use toloo::client::bidi::Direction;
    use toloo::client::data::{ROOM_COUNT, RoomKind};
    use toloo::client::store::{ChatStore, LocalStore};

    #[test]
    fn seeded_store_has_full_corpus() {
        let store = ChatStore::seeded();
        assert_eq!(store.room_count(), ROOM_COUNT);
        assert_eq!(store.active_index(), 0);
        assert_eq!(store.active_room().id, 0);
        assert_eq!(store.rooms().len(), 150);
    }

    #[test]
    fn select_room_switches_and_clears_unread() {
        let mut store = ChatStore::seeded();
        let unread_room = store
            .rooms()
            .iter()
            .position(|room| room.unread > 0)
            .expect("corpus should include at least one unread room");

        assert!(store.select_room(unread_room));
        assert_eq!(store.active_index(), unread_room);
        assert_eq!(store.active_room().unread, 0);

        // Selecting the same room again is not a change, and invalid indices
        // leave state untouched.
        assert!(!store.select_room(unread_room));
        assert!(!store.select_room(usize::MAX));
        assert_eq!(store.active_index(), unread_room);
    }

    #[test]
    fn send_appends_message_and_updates_summary() {
        let mut store = ChatStore::seeded();
        let room_before = store.active_room().clone();
        let old_len = room_before.messages.len();
        let old_last_id = room_before.messages.last().unwrap().id;
        let you = room_before.you_label.clone();

        let sent = store
            .send_to_active("  Hello   world\n\tagain  ")
            .expect("non-empty message should send");

        assert_eq!(sent.text, "Hello world\nagain");
        assert!(sent.own);
        assert_eq!(sent.author, you);
        assert_eq!(sent.sender_initial, toloo::client::data::initial_of(&you));
        assert_eq!(sent.time, "now");
        assert_eq!(sent.direction, Direction::Ltr);
        assert!(!sent.single_emoji);
        assert!(sent.id > old_last_id);

        let room = store.active_room();
        assert_eq!(room.messages.len(), old_len + 1);
        assert_eq!(room.messages.last().unwrap().id, sent.id);
        assert_eq!(room.messages.last().unwrap().text, "Hello world\nagain");
        assert_eq!(room.preview, "Hello world\nagain");
        assert_eq!(room.time, "now");
        assert_eq!(room.unread, 0);
    }

    #[test]
    fn sending_rtl_and_single_emoji_sets_flags() {
        let mut store = ChatStore::seeded();
        let fa_index = store
            .rooms()
            .iter()
            .position(|room| room.language_code == "fa" && room.kind == RoomKind::Native)
            .unwrap();
        store.select_room(fa_index);

        let rtl = store.send_to_active("سلام   دنیا").unwrap();
        assert_eq!(rtl.text, "سلام دنیا");
        assert_eq!(rtl.direction, Direction::Rtl);
        assert_eq!(rtl.author, store.active_room().you_label);

        let emoji = store.send_to_active(" 🚀 ").unwrap();
        assert_eq!(emoji.text, "🚀");
        assert!(emoji.single_emoji);
        assert_eq!(emoji.direction, Direction::Ltr);
    }

    #[test]
    fn empty_and_whitespace_messages_are_rejected() {
        let mut store = ChatStore::seeded();
        let before_len = store.active_room().messages.len();
        let before_preview = store.active_room().preview.clone();
        let before_time = store.active_room().time.clone();

        assert!(store.send_to_active("").is_none());
        assert!(store.send_to_active("   \t\n  ").is_none());

        let room = store.active_room();
        assert_eq!(room.messages.len(), before_len);
        assert_eq!(room.preview, before_preview);
        assert_eq!(room.time, before_time);
    }

    #[test]
    fn sends_only_affect_the_active_room() {
        let mut store = ChatStore::seeded();
        let other_len = store.rooms()[1].messages.len();
        let other_preview = store.rooms()[1].preview.clone();
        store.select_room(2);

        let sent = store.send_to_active("Only in room two").unwrap();
        assert_eq!(store.active_room().messages.last().unwrap().id, sent.id);
        assert_eq!(store.rooms()[1].messages.len(), other_len);
        assert_eq!(store.rooms()[1].preview, other_preview);
        assert_eq!(
            store.rooms()[2].messages.last().unwrap().text,
            "Only in room two"
        );
    }

    #[test]
    fn deleting_messages_updates_preview_and_last_time() {
        let mut store = ChatStore::seeded();
        let room_before = store.active_room().clone();
        let len = room_before.messages.len();
        let ids: BTreeSet<u64> = room_before.messages[len - 2..]
            .iter()
            .map(|message| message.id)
            .collect();

        assert_eq!(store.delete_messages_in_active(&ids), 2);

        let room = store.active_room();
        assert_eq!(room.messages.len(), len - 2);
        assert!(
            room.messages
                .iter()
                .all(|message| !ids.contains(&message.id))
        );
        let last = room.messages.last().unwrap();
        assert_eq!(room.preview, last.text);
        assert_eq!(room.time, last.time);

        let unknown = BTreeSet::from([u64::MAX]);
        assert_eq!(store.delete_messages_in_active(&unknown), 0);
        let empty = BTreeSet::new();
        assert_eq!(store.delete_messages_in_active(&empty), 0);
    }

    #[test]
    fn sent_message_ids_stay_unique() {
        let mut store = ChatStore::seeded();
        let existing_last = store.active_room().messages.last().unwrap().id;

        let first = store.send_to_active("one").unwrap();
        let second = store.send_to_active("two").unwrap();

        assert!(first.id > existing_last);
        assert!(second.id > first.id);
        assert_ne!(first.id, second.id);
    }
    #[test]
    fn local_store_roundtrips_identity_messages_and_cursors() {
        let path = std::env::temp_dir().join(format!(
            "toloo-local-store-{}-{}.redb",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        {
            let store = LocalStore::open(&path).unwrap();
            store.put_identity("ed25519", &[7u8; 32]).unwrap();
            assert_eq!(store.get_identity("ed25519").unwrap(), Some(vec![7u8; 32]));
            let room = [9u8; 32];
            let pair = [3u8; 32];
            store.put_pair_key(&room, &pair).unwrap();
            assert_eq!(store.get_pair_key(&room).unwrap(), Some(pair));
            store.put_tofu_pin(&[1u8; 32], b"pin").unwrap();
            assert_eq!(
                store.get_tofu_pin(&[1u8; 32]).unwrap(),
                Some(b"pin".to_vec())
            );
            store.append_room_message(&room, 2, b"two").unwrap();
            store.append_room_message(&room, 1, b"one").unwrap();
            assert_eq!(
                store.room_messages(&room).unwrap(),
                vec![(1, b"one".to_vec()), (2, b"two".to_vec())]
            );
            store.set_sync_cursor(&room, 8192).unwrap();
            assert_eq!(store.get_sync_cursor(&room).unwrap(), Some(8192));
        }
        let _ = std::fs::remove_file(path);
    }
}

mod quarantine {
    use ed25519_dalek::SigningKey;
    use toloo::client::quarantine::*;
    use toloo::client::store::LocalStore;
    use toloo::protocol::envelope::{
        EventHeader, FLAG_EPHEMERAL_NO_STORE, build_depth1_envelope, parse_event_envelope_any,
    };
    use toloo::protocol::registry::{
        REGISTRY_FORMAT, RegistryPayload, TypeDefinition, TypeStatus, encode_hex, sign_registry,
        verify_baseline_registry, verify_registry,
    };
    use toloo::protocol::schema::{FieldKind, FieldSchema, Schema};
    use toloo::protocol::types::TYPE_MESSAGE;

    const NOW: u64 = 1_800_000_100_000;

    fn temp_db(suffix: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "toloo-client-quarantine-{}-{}-{}.redb",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            suffix
        ))
    }

    fn envelope(key: &SigningKey, type_id: u16, payload: &[u8]) -> Vec<u8> {
        let mut header = EventHeader {
            event_type: type_id,
            timestamp_ms: 1_800_000_000_000,
            room_or_tag: [0x66; 32],
            ..Default::default()
        };
        build_depth1_envelope(&mut header, payload, key, 0).unwrap()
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
    ) -> toloo::protocol::registry::VerifiedRegistry {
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
        verify_registry(&bytes, &crate::TEST_IDENTITY).unwrap()
    }

    #[test]
    fn client_quarantine_persists_bounds_and_promotes_after_registry_update() {
        let path = temp_db("main");
        let key = SigningKey::from_bytes(&[31u8; 32]);
        let valid_payload = 7u32.to_le_bytes();
        let valid = envelope(&key, 0x000B, &valid_payload);
        let invalid = envelope(&key, 0x000B, b"bad");
        let later = envelope(&key, 0x000C, &[3u8]);
        let valid_id = parse_event_envelope_any(&valid).unwrap().eid();
        let later_id = parse_event_envelope_any(&later).unwrap().eid();

        let config = ClientQuarantineConfig::default();
        {
            let store = LocalStore::open(&path).unwrap();
            let quarantine = ClientQuarantine::new(&store, config);

            let core = envelope(&key, TYPE_MESSAGE, b"core");
            assert!(matches!(
                quarantine.offer(&core, NOW),
                Err(ClientQuarantineError::NotUnknownType)
            ));
            assert!(matches!(
                quarantine.offer(b"short", NOW),
                Err(ClientQuarantineError::Envelope(_))
            ));
            let mut ephemeral = EventHeader {
                event_type: 0x000C,
                flags: FLAG_EPHEMERAL_NO_STORE,
                timestamp_ms: 1_800_000_000_000,
                room_or_tag: [0x66; 32],
                ..Default::default()
            };
            let ephemeral = build_depth1_envelope(&mut ephemeral, b"ephemeral", &key, 0).unwrap();
            assert!(matches!(
                quarantine.offer(&ephemeral, NOW),
                Err(ClientQuarantineError::Ephemeral)
            ));

            for bytes in [&valid, &invalid, &later] {
                assert!(matches!(
                    quarantine.offer(bytes, NOW).unwrap(),
                    ClientQuarantineOutcome::Stored(_)
                ));
            }
            assert_eq!(
                quarantine.offer(&valid, NOW).unwrap(),
                ClientQuarantineOutcome::Duplicate(valid_id)
            );
            assert_eq!(quarantine.stats().unwrap().records, 3);
        }

        let store = LocalStore::open(&path).unwrap();
        let quarantine = ClientQuarantine::new(&store, config);
        assert_eq!(quarantine.stats().unwrap().records, 3);
        let baseline = verify_baseline_registry(&crate::TEST_IDENTITY).unwrap();
        let registry2 = signed_registry(
            2,
            Some(baseline.digest),
            vec![TypeDefinition {
                id: 0x000B,
                name: "Counter".to_owned(),
                schema: schema_one(FieldKind::U32),
                status: TypeStatus::Active,
            }],
        );
        let report = quarantine.promote(NOW, &registry2).unwrap();
        assert_eq!(report.promoted.len(), 1);
        assert_eq!(report.promoted[0].id, valid_id);
        assert_eq!(report.promoted[0].bytes, valid);
        assert_eq!(report.discarded, 1);
        assert_eq!(report.retained, 1);
        assert_eq!(quarantine.stats().unwrap().records, 1);

        let repeat = quarantine.promote(NOW, &registry2).unwrap();
        assert!(repeat.promoted.is_empty());
        assert_eq!(repeat.retained, 1);

        let registry3 = signed_registry(
            3,
            Some(registry2.digest),
            vec![
                TypeDefinition {
                    id: 0x000B,
                    name: "Counter".to_owned(),
                    schema: schema_one(FieldKind::U32),
                    status: TypeStatus::Active,
                },
                TypeDefinition {
                    id: 0x000C,
                    name: "Marker".to_owned(),
                    schema: schema_one(FieldKind::U8),
                    status: TypeStatus::Active,
                },
            ],
        );
        registry3.verify_transition(Some(&registry2)).unwrap();
        let final_report = quarantine.promote(NOW, &registry3).unwrap();
        assert_eq!(final_report.promoted.len(), 1);
        assert_eq!(final_report.promoted[0].id, later_id);
        assert_eq!(final_report.discarded, 0);
        assert_eq!(final_report.retained, 0);
        assert_eq!(quarantine.stats().unwrap().records, 0);
        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn client_quarantine_bounds_spam_and_expires_ttl() {
        let path = temp_db("bounds");
        let store = LocalStore::open(&path).unwrap();
        let config = ClientQuarantineConfig {
            max_bytes: 5_000,
            max_records: 15,
            max_per_sender_records: 3,
            max_per_sender_bytes: 1_500,
            ttl_ms: 1_000,
        };
        let quarantine = ClientQuarantine::new(&store, config);
        let keys: Vec<SigningKey> = (1u8..=4)
            .map(|seed| SigningKey::from_bytes(&[seed; 32]))
            .collect();
        for round in 0..120u32 {
            let key = &keys[round as usize % keys.len()];
            let bytes = envelope(key, 0x000C, &round.to_le_bytes());
            quarantine.offer(&bytes, NOW + u64::from(round)).unwrap();
            let stats = quarantine.stats().unwrap();
            assert!(stats.records <= config.max_records);
            assert!(stats.bytes <= config.max_bytes);
            let records = store.quarantine_records().unwrap();
            for key in &keys {
                let sender = key.verifying_key().to_bytes();
                let matching: Vec<_> = records
                    .iter()
                    .filter(|(_, _, bytes)| {
                        parse_event_envelope_any(bytes).unwrap().header.sender_pk == sender
                    })
                    .collect();
                assert!(matching.len() <= config.max_per_sender_records);
                let sender_bytes: usize = matching.iter().map(|(_, _, bytes)| bytes.len()).sum();
                assert!(sender_bytes <= config.max_per_sender_bytes);
            }
        }
        assert!(quarantine.stats().unwrap().records > 0);
        let removed = quarantine.purge_expired(NOW + 100_000).unwrap();
        assert!(removed > 0);
        assert_eq!(quarantine.stats().unwrap().records, 0);
        drop(store);
        let _ = std::fs::remove_file(&path);
    }
}

mod cli_and_paths {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    use ed25519_dalek::SigningKey;
    use toloo::client::cli::{CliError, ClientCli, ClientCommand};
    use toloo::client::identity::{IdentityError, create_identity, ensure_identity, load_identity};
    use toloo::client::paths::{ClientPaths, DATABASE_FILE_NAME, PathError};
    use toloo::client::store::LocalStore;

    fn temp_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "toloo-client-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn cli_parser_supports_help_version_verbose_keygen_and_paths() {
        let run = ClientCli::parse(Vec::<String>::new()).unwrap();
        assert_eq!(run.command, ClientCommand::Run);
        assert!(!run.mock);
        assert_eq!(run.verbose, 0);
        assert_eq!(run.data_dir, None);

        let parsed = ClientCli::parse([
            "--mock".to_owned(),
            "-vv".to_owned(),
            "--verbose".to_owned(),
            "--data-dir".to_owned(),
            "/tmp/toloo-data".to_owned(),
        ])
        .unwrap();
        assert_eq!(parsed.command, ClientCommand::Run);
        assert!(parsed.mock);
        assert_eq!(parsed.verbose, 3);
        assert_eq!(parsed.data_dir, Some(PathBuf::from("/tmp/toloo-data")));

        let keygen = ClientCli::parse([
            "keygen".to_owned(),
            "--force".to_owned(),
            "--print-seed".to_owned(),
            "--data-dir=/tmp/key-profile".to_owned(),
        ])
        .unwrap();
        assert_eq!(
            keygen.command,
            ClientCommand::Keygen {
                force: true,
                print_seed: true,
            }
        );
        assert_eq!(keygen.data_dir, Some(PathBuf::from("/tmp/key-profile")));

        assert_eq!(
            ClientCli::parse(["identity".to_owned()]).unwrap().command,
            ClientCommand::Identity
        );
        assert_eq!(
            ClientCli::parse(["paths".to_owned()]).unwrap().command,
            ClientCommand::Paths
        );
        assert_eq!(
            ClientCli::parse(["--help".to_owned()]).unwrap().command,
            ClientCommand::Help
        );
        assert_eq!(
            ClientCli::parse(["keygen".to_owned(), "--help".to_owned()])
                .unwrap()
                .command,
            ClientCommand::Help
        );
        assert_eq!(
            ClientCli::parse(["-V".to_owned()]).unwrap().command,
            ClientCommand::Version
        );
        assert_eq!(
            ClientCli::parse(["--version".to_owned()]).unwrap().command,
            ClientCommand::Version
        );

        assert_eq!(
            ClientCli::parse(["--bogus".to_owned()]).unwrap_err(),
            CliError::UnknownArgument("--bogus".to_owned())
        );
        assert_eq!(
            ClientCli::parse(["extra".to_owned()]).unwrap_err(),
            CliError::UnexpectedArgument("extra".to_owned())
        );
        assert_eq!(
            ClientCli::parse(["--data-dir".to_owned()]).unwrap_err(),
            CliError::MissingValue("--data-dir")
        );
        assert_eq!(
            ClientCli::parse(["--data-dir=".to_owned()]).unwrap_err(),
            CliError::InvalidValue("--data-dir")
        );
        assert_eq!(
            ClientCli::parse(["--force".to_owned()]).unwrap_err(),
            CliError::UnknownArgument("--force".to_owned())
        );
        assert_eq!(
            ClientCli::parse(["keygen".to_owned(), "paths".to_owned()]).unwrap_err(),
            CliError::UnexpectedArgument("paths".to_owned())
        );
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn linux_paths_follow_xdg_and_ignore_relative_overrides() {
        let env = |key: &str| -> Option<OsString> {
            match key {
                "HOME" => Some(OsString::from("/home/alice")),
                _ => None,
            }
        };
        let paths = ClientPaths::discover_with(env).unwrap();
        assert_eq!(
            paths.data_dir,
            PathBuf::from("/home/alice/.local/share/toloo")
        );
        assert_eq!(paths.config_dir, PathBuf::from("/home/alice/.config/toloo"));
        assert_eq!(paths.cache_dir, PathBuf::from("/home/alice/.cache/toloo"));
        assert_eq!(
            paths.state_dir,
            PathBuf::from("/home/alice/.local/state/toloo")
        );
        assert_eq!(paths.runtime_dir, None);
        assert_eq!(
            paths.database_path(),
            PathBuf::from("/home/alice/.local/share/toloo").join(DATABASE_FILE_NAME)
        );

        let env = |key: &str| -> Option<OsString> {
            match key {
                "HOME" => Some(OsString::from("/home/alice")),
                "XDG_DATA_HOME" => Some(OsString::from("/tmp/xdg-data")),
                "XDG_CONFIG_HOME" => Some(OsString::from("/tmp/xdg-config")),
                "XDG_CACHE_HOME" => Some(OsString::from("/tmp/xdg-cache")),
                "XDG_STATE_HOME" => Some(OsString::from("/tmp/xdg-state")),
                "XDG_RUNTIME_DIR" => Some(OsString::from("/run/user/1000")),
                _ => None,
            }
        };
        let paths = ClientPaths::discover_with(env).unwrap();
        assert_eq!(paths.data_dir, PathBuf::from("/tmp/xdg-data/toloo"));
        assert_eq!(paths.config_dir, PathBuf::from("/tmp/xdg-config/toloo"));
        assert_eq!(paths.cache_dir, PathBuf::from("/tmp/xdg-cache/toloo"));
        assert_eq!(paths.state_dir, PathBuf::from("/tmp/xdg-state/toloo"));
        assert_eq!(
            paths.runtime_dir,
            Some(PathBuf::from("/run/user/1000/toloo"))
        );
        assert_eq!(
            paths.database_path(),
            PathBuf::from("/tmp/xdg-data/toloo/toloo.redb")
        );

        // Relative XDG values are invalid per spec and fall back to defaults.
        let env = |key: &str| -> Option<OsString> {
            match key {
                "HOME" => Some(OsString::from("/home/alice")),
                "XDG_DATA_HOME" => Some(OsString::from("relative/data")),
                _ => None,
            }
        };
        let paths = ClientPaths::discover_with(env).unwrap();
        assert_eq!(
            paths.data_dir,
            PathBuf::from("/home/alice/.local/share/toloo")
        );

        let no_home = |_key: &str| -> Option<OsString> { None };
        assert!(matches!(
            ClientPaths::discover_with(no_home),
            Err(PathError::MissingHome)
        ));

        let overridden = paths.with_data_dir("/tmp/alt-profile");
        assert_eq!(overridden.data_dir, PathBuf::from("/tmp/alt-profile"));
        assert_eq!(
            overridden.database_path(),
            PathBuf::from("/tmp/alt-profile/toloo.redb")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_paths_use_application_support_and_caches() {
        let env = |key: &str| -> Option<OsString> {
            match key {
                "HOME" => Some(OsString::from("/Users/alice")),
                _ => None,
            }
        };
        let paths = ClientPaths::discover_with(env).unwrap();
        assert_eq!(
            paths.data_dir,
            PathBuf::from("/Users/alice/Library/Application Support/toloo")
        );
        assert_eq!(
            paths.cache_dir,
            PathBuf::from("/Users/alice/Library/Caches/toloo")
        );
        assert_eq!(paths.config_dir, paths.data_dir.join("config"));
        assert_eq!(paths.state_dir, paths.data_dir);
        assert_eq!(paths.runtime_dir, None);
    }

    #[test]
    fn ensure_directories_creates_private_directories() {
        let base = temp_path("dirs");
        let paths = ClientPaths {
            data_dir: base.join("data").join("toloo"),
            config_dir: base.join("config").join("toloo"),
            cache_dir: base.join("cache").join("toloo"),
            state_dir: base.join("state").join("toloo"),
            runtime_dir: None,
        };
        paths.ensure_directories().unwrap();
        for directory in [
            &paths.data_dir,
            &paths.config_dir,
            &paths.cache_dir,
            &paths.state_dir,
        ] {
            assert!(directory.is_dir());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(directory).unwrap().permissions().mode();
                assert_eq!(mode & 0o077, 0, "directory should be private");
            }
        }
        // A non-directory at the target path is rejected.
        let blocked = base.join("blocked");
        std::fs::write(&blocked, b"file").unwrap();
        let bad_paths = ClientPaths {
            data_dir: blocked,
            config_dir: base.join("unused-config"),
            cache_dir: base.join("unused-cache"),
            state_dir: base.join("unused-state"),
            runtime_dir: None,
        };
        assert!(matches!(
            bad_paths.ensure_directories(),
            Err(PathError::NotDirectory(_))
        ));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn identity_generation_load_replace_and_invalid_storage() {
        let db_path = temp_path("identity").with_extension("redb");
        let store = LocalStore::open(&db_path).unwrap();
        assert_eq!(load_identity(&store).unwrap(), None);

        let (identity, created) = ensure_identity(&store).unwrap();
        assert!(created);
        let signing = SigningKey::from_bytes(&identity.seed);
        assert_eq!(identity.public_key, signing.verifying_key().to_bytes());
        assert_eq!(
            identity.encryption_key,
            toloo::protocol::private::public_key_for(&identity.seed)
        );
        assert_eq!(identity.public_key_hex().len(), 64);
        assert_eq!(identity.seed_hex().len(), 64);
        assert_eq!(load_identity(&store).unwrap(), Some(identity));

        let (loaded, created) = ensure_identity(&store).unwrap();
        assert!(!created);
        assert_eq!(loaded, identity);
        assert!(matches!(
            create_identity(&store, false),
            Err(IdentityError::AlreadyExists)
        ));
        let (replacement, existed) = create_identity(&store, true).unwrap();
        assert!(existed);
        assert_eq!(load_identity(&store).unwrap(), Some(replacement));
        drop(store);
        let _ = std::fs::remove_file(&db_path);

        let invalid_path = temp_path("invalid-identity").with_extension("redb");
        let invalid_store = LocalStore::open(&invalid_path).unwrap();
        invalid_store
            .put_identity("ed25519", b"not-a-seed")
            .unwrap();
        assert!(matches!(
            load_identity(&invalid_store),
            Err(IdentityError::InvalidStoredIdentity)
        ));
        drop(invalid_store);
        let _ = std::fs::remove_file(&invalid_path);
    }

    fn run_client(exe: &str, args: &[&str], home: &Path) -> Output {
        let mut command = Command::new(exe);
        command
            .args(args)
            .env("HOME", home)
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_STATE_HOME")
            .env_remove("XDG_RUNTIME_DIR");
        command.output().unwrap()
    }

    fn value_after(output: &str, prefix: &str) -> String {
        output
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .unwrap_or_else(|| panic!("missing line prefix {prefix:?} in:\n{output}"))
            .trim()
            .to_owned()
    }

    #[test]
    fn client_binary_help_version_paths_keygen_and_identity_work_headlessly() {
        let exe = env!("CARGO_BIN_EXE_toloo");
        let base = temp_path("binary");
        let home = base.join("home");
        std::fs::create_dir_all(&home).unwrap();

        let help = run_client(exe, &["--help"], &home);
        assert!(help.status.success());
        let help_text = String::from_utf8_lossy(&help.stdout);
        assert!(help_text.contains("Usage:"));
        assert!(help_text.contains("--verbose"));
        assert!(help_text.contains("keygen"));
        assert!(help_text.contains("XDG_DATA_HOME"));

        let version = run_client(exe, &["--version"], &home);
        assert!(version.status.success());
        assert_eq!(
            String::from_utf8_lossy(&version.stdout).trim(),
            format!("toloo {}", env!("CARGO_PKG_VERSION"))
        );

        let paths_output = run_client(exe, &["paths"], &home);
        assert!(paths_output.status.success());
        let paths_text = String::from_utf8_lossy(&paths_output.stdout);
        assert!(paths_text.contains("data_dir:"));
        assert!(paths_text.contains("database:"));
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            assert!(paths_text.contains(&format!(
                "data_dir: {}",
                home.join(".local/share/toloo").display()
            )));
            assert!(paths_text.contains(&format!(
                "database: {}",
                home.join(".local/share/toloo/toloo.redb").display()
            )));
        }

        let profile_dir = base.join("profile");
        let profile = profile_dir.to_str().unwrap();
        let override_paths = run_client(exe, &["--data-dir", profile, "paths"], &home);
        assert!(override_paths.status.success());
        let override_text = String::from_utf8_lossy(&override_paths.stdout);
        assert!(override_text.contains(&format!("data_dir: {profile}")));
        assert!(override_text.contains(&format!("database: {profile}/toloo.redb")));

        let missing = run_client(exe, &["identity", "--data-dir", profile], &home);
        assert!(!missing.status.success());
        assert!(String::from_utf8_lossy(&missing.stderr).contains("no stored identity"));

        let keygen = run_client(
            exe,
            &["keygen", "--print-seed", "--data-dir", profile],
            &home,
        );
        assert!(
            keygen.status.success(),
            "keygen stderr: {}",
            String::from_utf8_lossy(&keygen.stderr)
        );
        let keygen_text = String::from_utf8_lossy(&keygen.stdout);
        assert!(keygen_text.contains("identity created"));
        let public_key = value_after(&keygen_text, "public_key:");
        let encryption_key = value_after(&keygen_text, "encryption_key:");
        let seed = value_after(&keygen_text, "seed:");
        assert_eq!(public_key.len(), 64);
        assert_eq!(encryption_key.len(), 64);
        assert_eq!(seed.len(), 64);
        assert!(profile_dir.join("toloo.redb").is_file());

        let identity = run_client(exe, &["identity", "--data-dir", profile], &home);
        assert!(identity.status.success());
        let identity_text = String::from_utf8_lossy(&identity.stdout);
        assert_eq!(value_after(&identity_text, "public_key:"), public_key);
        assert_eq!(
            value_after(&identity_text, "encryption_key:"),
            encryption_key
        );
        assert!(!identity_text.contains("seed:"));

        let duplicate = run_client(exe, &["keygen", "--data-dir", profile], &home);
        assert!(!duplicate.status.success());
        assert!(String::from_utf8_lossy(&duplicate.stderr).contains("already exists"));

        let replaced = run_client(exe, &["keygen", "--force", "--data-dir", profile], &home);
        assert!(replaced.status.success());
        assert!(String::from_utf8_lossy(&replaced.stdout).contains("identity replaced"));

        let verbose_help = run_client(exe, &["-vv", "--help"], &home);
        assert!(verbose_help.status.success());

        let unknown = run_client(exe, &["--definitely-unknown"], &home);
        assert_eq!(unknown.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&unknown.stderr).contains("unknown option"));

        let _ = std::fs::remove_dir_all(&base);
    }
}

const TEST_IDENTITY: [u8; 32] = [
    0xea, 0x4a, 0x6c, 0x63, 0xe2, 0x9c, 0x52, 0x0a, 0xbe, 0xf5, 0x50, 0x7b, 0x13, 0x2e, 0xc5, 0xf9,
    0x95, 0x47, 0x76, 0xae, 0xbe, 0xbe, 0x7b, 0x92, 0x42, 0x1e, 0xea, 0x69, 0x14, 0x46, 0xd2, 0x2c,
];

mod badges {
    use toloo::client::badges::{
        AD_SPONSORED_LABEL, AFFILIATE_MINI_BADGE_SVG, COMMUNITY_BADGE_SVG, GOVERNMENT_BADGE_SVG,
        ORGANIZATION_BADGE_SVG, PERSONAL_BADGE_SVG, UNOFFICIAL_BADGE_SVG, badge_color, badge_svg,
    };
    use toloo::protocol::identity::IdentityKind;

    #[test]
    fn embedded_badge_svgs_are_monochrome_and_mapped_by_kind() {
        for (kind, svg, color) in [
            (IdentityKind::Personal, PERSONAL_BADGE_SVG, 0x1D9BF0),
            (IdentityKind::Organization, ORGANIZATION_BADGE_SVG, 0xF59E0B),
            (IdentityKind::Community, COMMUNITY_BADGE_SVG, 0x10B981),
            (IdentityKind::Government, GOVERNMENT_BADGE_SVG, 0x64748B),
            (IdentityKind::Unofficial, UNOFFICIAL_BADGE_SVG, 0x71717A),
        ] {
            assert_eq!(badge_svg(kind), Some(svg));
            assert_eq!(badge_color(kind), Some(color));
            assert!(svg.contains("<svg"));
            assert!(svg.contains("viewBox=\"0 0 16 16\""));
            assert!(svg.contains("currentColor"));
        }
        assert_eq!(badge_svg(IdentityKind::Standard), None);
        assert_eq!(badge_color(IdentityKind::Standard), None);
        assert!(AFFILIATE_MINI_BADGE_SVG.contains("viewBox=\"0 0 12 12\""));
        assert_eq!(AD_SPONSORED_LABEL, "Ad / Sponsored");
    }
}

mod authority_config {
    use toloo::client::paths::ClientPaths;
    use toloo::config::{
        AuthorityConfigError, add_custom_authority, load_authorities, remove_authority,
    };
    use toloo::protocol::authority::{AuthorityError, AuthorityRole, AuthoritySet};

    #[test]
    fn persisted_authority_keys_keep_builtins_and_warn_on_custom_role_keys() {
        let dir = std::env::temp_dir().join(format!(
            "toloo-authorities-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("authorities.json");

        let seeded = load_authorities(&path).unwrap();
        assert_eq!(seeded, AuthoritySet::with_builtin_hq());
        for role in AuthorityRole::ALL {
            assert_eq!(seeded.keys_for(role).count(), 1);
            assert!(seeded.is_trusted(role, &role.builtin_key()));
        }

        let custom = [0x33u8; 32];
        let custom_hex = toloo::api::encode_hex(&custom);
        let warning =
            add_custom_authority(&path, AuthorityRole::DirectoryCurator, &custom_hex).unwrap();
        assert!(warning.contains("DirectoryCurator"));
        assert!(warning.contains(&custom_hex));
        assert!(warning.contains("built-in Toloo HQ authority"));

        let loaded = load_authorities(&path).unwrap();
        assert!(loaded.is_trusted(AuthorityRole::DirectoryCurator, &custom));
        assert!(!loaded.is_trusted(AuthorityRole::Moderator, &custom));
        assert_eq!(loaded.keys_for(AuthorityRole::DirectoryCurator).count(), 2);
        assert!(matches!(
            add_custom_authority(&path, AuthorityRole::DirectoryCurator, &custom_hex),
            Err(AuthorityConfigError::Authority(AuthorityError::Duplicate))
        ));
        assert!(matches!(
            add_custom_authority(&path, AuthorityRole::Moderator, "not-hex"),
            Err(AuthorityConfigError::InvalidKeyHex)
        ));
        assert!(matches!(
            remove_authority(
                &path,
                AuthorityRole::Moderator,
                &toloo::api::encode_hex(&AuthorityRole::Moderator.builtin_key())
            ),
            Err(AuthorityConfigError::Authority(
                AuthorityError::BuiltinCannotBeRemoved
            ))
        ));
        remove_authority(&path, AuthorityRole::DirectoryCurator, &custom_hex).unwrap();
        let reloaded = load_authorities(&path).unwrap();
        assert!(!reloaded.is_trusted(AuthorityRole::DirectoryCurator, &custom));
        assert_eq!(
            reloaded.keys_for(AuthorityRole::DirectoryCurator).count(),
            1
        );

        let home = dir.clone().into_os_string();
        let paths = ClientPaths::discover_with(|key| match key {
            "HOME" => Some(home.clone()),
            _ => None,
        })
        .unwrap();
        assert!(paths.authorities_path().ends_with("authorities.json"));
        assert!(paths.authorities_path().starts_with(&paths.config_dir));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

mod path_score_storage {
    use toloo::client::store::LocalStore;
    use toloo::transport::path::{PathKey, PathScoreEntry, PathScoreTable};
    use toloo::transport::proxy::ProxyEndpoint;

    #[test]
    fn path_scores_persist_across_toloo_redb_restart_with_hot_resume() {
        let path = std::env::temp_dir().join(format!(
            "toloo-path-scores-{}-{}.redb",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let proxy = ProxyEndpoint::parse("socks5h://p.example:1080").unwrap();
        let key = PathKey::new(proxy.proxy_id(), [0x77; 32]);
        let other_proxy = ProxyEndpoint::parse("direct").unwrap();
        let other_key = PathKey::new(other_proxy.proxy_id(), [0x77; 32]);
        let now = 1_800_000_000i64;
        let mut table = PathScoreTable::new();
        table.record_success(key, now, 85);
        table.record_success(other_key, now - 60, 20);
        table.record_failure(PathKey::new([9; 16], [0x88; 32]), now);

        {
            let store = LocalStore::open(&path).unwrap();
            store.save_path_score_table(&table).unwrap();
            assert_eq!(
                store.get_path_score(&key).unwrap(),
                table.get(&key).copied()
            );
            let loaded = store.path_score_table().unwrap();
            assert_eq!(loaded, table);
        }
        {
            let store = LocalStore::open(&path).unwrap();
            let loaded = store.path_score_table().unwrap();
            assert_eq!(loaded, table);
            let resumed = loaded.top_hot(now + 60, 2);
            assert_eq!(resumed.len(), 2);
            assert_eq!(resumed[0], other_key, "fastest hot path resumes first");
            assert!(resumed.contains(&key));
            let winner = loaded.top_for_server(&[0x77; 32], now + 60, 2, &[]);
            assert_eq!(winner.len(), 2);
            assert_eq!(winner[0], other_key);
            store
                .put_path_score(
                    &key,
                    &PathScoreEntry {
                        ewma_rtt_ms: 55,
                        ewma_loss_bps: 10,
                        consecutive_failures: 0,
                        last_success_unix: now + 100,
                        cooldown_until_unix: 0,
                    },
                )
                .unwrap();
        }
        {
            let store = LocalStore::open(&path).unwrap();
            let entry = store.get_path_score(&key).unwrap().unwrap();
            assert_eq!(entry.ewma_rtt_ms, 55);
            assert_eq!(entry.last_success_unix, now + 100);
        }
        let _ = std::fs::remove_file(&path);
    }
}

mod server_pool_and_bridge {
    use toloo::client::bridge::{BridgeCandidate, BridgeMode, BridgePriority};
    use toloo::client::server_pool::{
        ConnectionState, FailoverOutcome, SILENT_GRACE_MS, ServerPoolManager, ServerTier,
    };
    use toloo::client::store::LocalStore;
    use toloo::protocol::identity::IdentityKind;
    use toloo::protocol::types::{TYPE_MESSAGE, TYPE_MODERATION_ACTION, TYPE_PRIVATE};
    use toloo::transport::path::{PathKey, PathScoreEntry};
    use toloo::transport::proxy::ProxyEndpoint;
    use toloo::transport::stealth::{CipherMode, MimicTemplate, RelayUri, StealthConfig};

    fn server_uri(seed: u16) -> (String, [u8; 32]) {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"toloo-test-server-pubkey:");
        hasher.update(&seed.to_le_bytes());
        let public_key = *hasher.finalize().as_bytes();
        let uri = RelayUri {
            host: format!("s{seed}.example"),
            port: 443,
            public_key,
            psk: [0x5a; 32],
            stealth: StealthConfig {
                magic: [
                    1 + u32::from(seed),
                    2 + u32::from(seed),
                    3 + u32::from(seed),
                    4 + u32::from(seed),
                ],
                s1: 15,
                s2: 20,
                junk_count: 2,
                junk_min: 64,
                junk_max: 128,
                mimic: MimicTemplate::Quic,
            },
            cipher: CipherMode::ChaChaPoly,
        };
        (uri.invite_uri(), public_key)
    }

    #[test]
    fn server_pool_manages_active_warm_cold_tiers_and_lazy_lifecycle() {
        let uris: Vec<String> = (0..100u16).map(|seed| server_uri(seed).0).collect();
        let mut manager = ServerPoolManager::new(3);
        manager
            .import_uris(uris.iter().map(String::as_str))
            .unwrap();
        assert_eq!(manager.imported_count(), 100);
        let (active, warm, cold) = manager.tier_counts();
        assert_eq!(active, 3);
        assert_eq!(warm, 30);
        assert_eq!(cold, 67);
        assert_eq!(manager.active_socket_count(), 0);

        let warm_ids = manager.warm_servers();
        let warm_server = warm_ids[0];
        assert!(manager.open_warm_connection(warm_server, 1_000).unwrap());
        assert_eq!(manager.warm_open_count(), 1);
        assert!(manager.close_idle_warm(1_000 + 29_999).is_empty());
        assert_eq!(manager.close_idle_warm(1_000 + 30_000), vec![warm_server]);
        assert_eq!(manager.warm_open_count(), 0);

        assert!(manager.open_warm_connection(warm_server, 40_000).unwrap());
        let opened = manager.periodic_warm_cursor_check(40_000, &warm_ids);
        assert!(!opened.is_empty());
        assert!(
            manager
                .periodic_warm_cursor_check(40_001, &warm_ids)
                .is_empty()
        );
        assert!(!manager.touch_warm_connection(&[0u8; 32], 50_000));

        let cold = manager.cold_servers();
        let batch = manager.probe_cold_batch(60_000);
        assert_eq!(batch.len(), 5);
        assert!(batch.iter().all(|key| cold.contains(key)));
    }

    #[test]
    fn server_pool_silent_failover_grace_scanning_and_persistence() {
        let (_, single_pk) = server_uri(1);
        let uri = server_uri(1).0;
        let mut manager = ServerPoolManager::new(3);
        let proxy = [0x11u8; 16];
        let now = 1_800_000_000_000u64;
        manager.import_uri(&uri).unwrap();
        manager
            .report_handshake_success(single_pk, proxy, now, 45)
            .unwrap();
        assert_eq!(manager.connection_state(), ConnectionState::Connected);
        assert_eq!(manager.active_socket_count(), 1);
        assert!(manager.ui_status_label().is_none());

        // Dropping the only active session enters SilentGrace (no UI flash).
        assert_eq!(
            manager.report_disconnect(single_pk, now + 100),
            FailoverOutcome::SilentGrace
        );
        assert_eq!(manager.connection_state(), ConnectionState::SilentGrace);
        assert!(manager.ui_status_label().is_none());
        manager.tick(now + 100 + SILENT_GRACE_MS - 1);
        assert_eq!(manager.connection_state(), ConnectionState::SilentGrace);
        manager.tick(now + 100 + SILENT_GRACE_MS);
        assert_eq!(manager.connection_state(), ConnectionState::Scanning);
        let scanning = manager.ui_status_label().unwrap();
        assert!(scanning.starts_with("Scanning servers... (probed 0/1)"));
        let batch = manager.scan_batch(now + 100 + SILENT_GRACE_MS);
        assert_eq!(batch, vec![single_pk]);
        assert!(manager.ui_status_label().unwrap().contains("(probed 1/1)"));
        manager
            .report_handshake_success(single_pk, proxy, now + 9_000, 40)
            .unwrap();
        assert_eq!(manager.connection_state(), ConnectionState::Connected);
        assert!(manager.ui_status_label().is_none());

        // Multi-active failover promotes a backup while keeping Connected.
        let mut multi = ServerPoolManager::new(3);
        let mut keys = Vec::new();
        for seed in 10..20u16 {
            let (uri, pk) = server_uri(seed);
            multi.import_uri(&uri).unwrap();
            keys.push(pk);
        }
        for (index, pk) in keys.iter().take(3).enumerate() {
            multi
                .report_handshake_success(*pk, [index as u8; 16], now, 20 + index as u32)
                .unwrap();
        }
        assert_eq!(multi.active_socket_count(), 3);
        let dropped = multi.active_servers()[0];
        match multi.report_disconnect(dropped, now + 200) {
            FailoverOutcome::Promoted(backup) => assert_ne!(backup, dropped),
            FailoverOutcome::StillConnected => {}
            other => panic!("unexpected failover outcome: {other:?}"),
        }
        assert_eq!(multi.connection_state(), ConnectionState::Connected);
        assert_eq!(multi.active_socket_count(), 3);
        assert!(multi.ui_status_label().is_none());

        // Persist imported servers and hot path scores across redb restart.
        let path = std::env::temp_dir().join(format!(
            "toloo-server-pool-{}-{}.redb",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let now_unix = (now / 1000) as i64;
        let hot = PathKey::new(proxy, single_pk);
        multi.path_scores_mut().record_success(hot, now_unix, 33);
        {
            let store = LocalStore::open(&path).unwrap();
            multi.save(&store).unwrap();
        }
        {
            let store = LocalStore::open(&path).unwrap();
            let loaded = ServerPoolManager::load(&store, 3).unwrap();
            assert_eq!(loaded.imported_count(), multi.imported_count());
            let resumed = loaded.cold_start_resume(now_unix + 60);
            assert_eq!(resumed.len(), 2);
            assert_eq!(resumed, loaded.path_scores().top_hot(now_unix + 60, 2));
            assert!(
                loaded
                    .path_scores()
                    .get(&hot)
                    .unwrap()
                    .is_hot(now_unix + 60)
            );
            assert!(
                keys.iter()
                    .any(|key| loaded.tier_of(key) == Some(ServerTier::Active))
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn server_pool_races_top_proxies_and_resumes_top_two_hot_paths() {
        let mut manager = ServerPoolManager::new(3);
        let mut servers = Vec::new();
        for seed in 20..30u16 {
            let (uri, pk) = server_uri(seed);
            manager.import_uri(&uri).unwrap();
            servers.push(pk);
        }
        let server = servers[0];
        let now = 1_800_000_000i64;
        let direct = ProxyEndpoint::parse("direct").unwrap().proxy_id();
        let socks = ProxyEndpoint::parse("socks5h://p.example:1080")
            .unwrap()
            .proxy_id();
        let http = ProxyEndpoint::parse("http://q.example:8080")
            .unwrap()
            .proxy_id();
        manager
            .path_scores_mut()
            .record_success(PathKey::new(direct, server), now, 100);
        manager
            .path_scores_mut()
            .record_success(PathKey::new(socks, server), now, 20);
        manager
            .path_scores_mut()
            .record_success(PathKey::new(http, server), now, 60);
        let raced = manager.proxy_race_candidates(&server, now + 10, [0x77; 16]);
        assert_eq!(raced.len(), 3);
        assert_eq!(raced[0].proxy_id, socks);
        assert_eq!(raced[1].proxy_id, http);
        assert_eq!(raced[2].proxy_id, [0x77; 16]);
        let grace = manager.silent_grace_candidates(now + 10);
        assert!(grace.len() <= 5);
        assert!(grace.contains(&PathKey::new(direct, server)));
        let resume = manager.cold_start_resume(now + 10);
        assert_eq!(resume, manager.path_scores().top_hot(now + 10, 2));
        assert_eq!(resume.len(), 2);
        // Expire hot window boundary is handled by PathScoreTable.
        assert!(manager.cold_start_resume(now + 4 * 3600).is_empty());
        // Touch path score serialization helper type for compile coverage.
        let entry = PathScoreEntry {
            ewma_rtt_ms: 20,
            ewma_loss_bps: 0,
            consecutive_failures: 0,
            last_success_unix: now,
            cooldown_until_unix: 0,
        };
        assert_eq!(PathScoreEntry::decode(&entry.encode()).unwrap(), entry);
    }

    fn candidate(
        room: [u8; 32],
        eid: [u8; 32],
        envelope: Vec<u8>,
        type_id: u16,
        kind: IdentityKind,
        timestamp_ms: u64,
    ) -> BridgeCandidate {
        BridgeCandidate {
            room_or_stream: room,
            eid,
            envelope,
            type_id,
            identity_kind: kind,
            timestamp_ms,
        }
    }

    #[test]
    fn bridge_mode_prioritizes_critical_attested_and_newest_tail_within_budget() {
        let room = [0x42; 32];
        let dm = candidate(
            room,
            [1; 32],
            b"critical-private-dm-envelope-data".to_vec(),
            TYPE_PRIVATE,
            IdentityKind::Standard,
            10,
        );
        let moderator = candidate(
            room,
            [2; 32],
            b"moderator-update-envelope-data".to_vec(),
            TYPE_MODERATION_ACTION,
            IdentityKind::Standard,
            5,
        );
        let attested = candidate(
            room,
            [3; 32],
            b"attested-organization-message-data".to_vec(),
            TYPE_MESSAGE,
            IdentityKind::Organization,
            50,
        );
        let tail_old = candidate(
            room,
            [4; 32],
            b"standard-tail-old-message-data".to_vec(),
            TYPE_MESSAGE,
            IdentityKind::Standard,
            100,
        );
        let tail_new = candidate(
            room,
            [5; 32],
            b"standard-tail-new-message-data".to_vec(),
            TYPE_MESSAGE,
            IdentityKind::Standard,
            500,
        );
        let candidates = vec![
            tail_old.clone(),
            tail_new.clone(),
            attested.clone(),
            dm.clone(),
            moderator.clone(),
        ];
        let mut bridge = BridgeMode::new(10 * 1024 * 1024);
        let sorted = bridge.sorted_candidates(&candidates);
        let priorities: Vec<BridgePriority> = sorted
            .iter()
            .map(|candidate| candidate.priority())
            .collect();
        assert_eq!(priorities[0], BridgePriority::Critical);
        assert_eq!(priorities[1], BridgePriority::Critical);
        assert_eq!(priorities[2], BridgePriority::Attested);
        assert_eq!(priorities[3], BridgePriority::Tail);
        assert_eq!(sorted[3].eid, tail_new.eid, "newest tail first");
        assert_eq!(sorted[4].eid, tail_old.eid);
        assert!(sorted[0].timestamp_ms >= sorted[1].timestamp_ms);

        let plan = bridge.plan_refill([0x99; 32], &candidates).unwrap();
        assert_eq!(plan.selected_eids.len(), 5);
        assert!(plan.skipped_eids.is_empty());
        assert!(plan.bytes_used > 0);
        assert_eq!(bridge.bytes_used, plan.bytes_used);
        let fanout = plan.batches[0].1;
        assert!((2..=3).contains(&fanout));
        assert_eq!(plan.batches[0].0.decode_entries().unwrap().len(), 5);

        // Low-budget mode forces K=1 fan-out and honors the byte cap.
        let mut probe = BridgeMode::new(1024 * 1024);
        let single = probe
            .plan_refill([7; 32], std::slice::from_ref(&dm))
            .unwrap();
        let critical_cost = single.bytes_used;
        assert!(critical_cost > 0);
        let mut capped = BridgeMode::new(critical_cost);
        capped.set_low_budget_mode(true);
        let capped_plan = capped.plan_refill([8; 32], &candidates).unwrap();
        assert!(capped_plan.bytes_used <= critical_cost);
        assert_eq!(capped_plan.selected_eids[0], dm.eid);
        assert!(capped_plan.skipped_eids.contains(&attested.eid));
        assert!(capped_plan.skipped_eids.contains(&tail_new.eid));
        assert!(capped_plan.batches.iter().all(|(_, fanout)| *fanout == 1));
        assert_eq!(capped.remaining(), 0);
        assert!(
            BridgeMode::disabled()
                .plan_refill([9; 32], &candidates)
                .is_err()
        );
    }
}

#[test]
fn proxy_list_cli_flag_parses_and_validates_values() {
    let cli = toloo::client::cli::ClientCli::parse([
        "--proxy-list".to_owned(),
        "/tmp/toloo-proxies.txt".to_owned(),
    ])
    .unwrap();
    assert_eq!(
        cli.proxy_list.as_deref(),
        Some(std::path::Path::new("/tmp/toloo-proxies.txt"))
    );
    let inline =
        toloo::client::cli::ClientCli::parse(["--proxy-list=/tmp/p2.txt".to_owned()]).unwrap();
    assert_eq!(
        inline.proxy_list.as_deref(),
        Some(std::path::Path::new("/tmp/p2.txt"))
    );
    assert!(toloo::client::cli::ClientCli::parse(["--proxy-list".to_owned()]).is_err());
    assert!(toloo::client::cli::ClientCli::parse(["--proxy-list=".to_owned()]).is_err());
}

#[test]
fn transport_cli_flag_parses_and_validates_values() {
    use toloo::client::cli::{BootstrapTransport, ClientCli};
    assert_eq!(
        ClientCli::parse(Vec::<String>::new()).unwrap().transport,
        BootstrapTransport::Auto
    );
    let native = ClientCli::parse(["--transport".to_owned(), "native".to_owned()]).unwrap();
    assert_eq!(native.transport, BootstrapTransport::Native);
    let inline = ClientCli::parse(["--transport=wss".to_owned()]).unwrap();
    assert_eq!(inline.transport, BootstrapTransport::Wss);
    assert!(ClientCli::parse(["--transport".to_owned()]).is_err());
    assert!(ClientCli::parse(["--transport=bogus".to_owned()]).is_err());
}

mod chunk_resume {
    use toloo::api::sync::{RawChunkFrameHeader, decode_raw_chunk_frame, encode_raw_chunk_frame};
    use toloo::client::chunk::{ChunkPartWriter, ChunkResumeError, decode_verified_chunk};
    use toloo::client::store::LocalStore;
    use toloo::protocol::chunk::{ChunkAuthError, ChunkDescriptor};

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "toloo-chunk-resume-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn descriptor(bytes: &[u8], segment_id: u64) -> ChunkDescriptor {
        ChunkDescriptor {
            room_or_tag: [0x44; 32],
            room_epoch: 21_000,
            manifest_root: [0x66; 32],
            segment_id,
            bucket_day: 21_000,
            stream_id: [0x44; 32],
            min_timestamp_ms: 1_814_400_000_000,
            max_timestamp_ms: 1_814_400_001_000,
            chunk_offset: 4096,
            stored_len: bytes.len() as u32,
            raw_len: bytes.len() as u32,
            record_count: 1,
            compressed: false,
            stored_checksum: *blake3::hash(bytes).as_bytes(),
            merkle_root: [0x55; 32],
        }
    }

    fn frames_for(descriptor: &ChunkDescriptor, bytes: &[u8], fragment_len: usize) -> Vec<Vec<u8>> {
        bytes
            .chunks(fragment_len)
            .enumerate()
            .map(|(index, chunk)| {
                let offset = index * fragment_len;
                encode_raw_chunk_frame(
                    &RawChunkFrameHeader {
                        request_id: 1,
                        segment_id: descriptor.segment_id,
                        chunk_offset: descriptor.chunk_offset,
                        total_len: descriptor.stored_len,
                        fragment_offset: offset as u32,
                        fragment_len: chunk.len() as u32,
                        compressed: descriptor.compressed,
                        stored_checksum: descriptor.stored_checksum,
                    },
                    chunk,
                )
                .unwrap()
            })
            .collect()
    }

    #[test]
    fn partial_chunk_resumes_truncates_corrupt_tail_and_commits_atomically() {
        let dir = temp_dir("resume");
        let db_path = dir.join("client.redb");
        let part_path = dir.join("chunk.part");
        let final_path = dir.join("chunk.dat");
        let bytes: Vec<u8> = (0..10_000u32).map(|v| (v * 31) as u8).collect();
        let desc = descriptor(&bytes, 7);
        let frames = frames_for(&desc, &bytes, 4096);
        assert_eq!(frames.len(), 3);

        {
            let store = LocalStore::open(&db_path).unwrap();
            let mut writer =
                ChunkPartWriter::open_or_resume(&store, desc.clone(), &part_path, &final_path)
                    .unwrap();
            assert_eq!(writer.received_offset(), 0);
            for frame in &frames[..2] {
                let (header, payload) = decode_raw_chunk_frame(frame).unwrap();
                let commit = writer.apply_frame(&header, payload).unwrap();
                assert!(commit.is_none());
            }
            assert_eq!(writer.received_offset(), 8192);
            assert_eq!(
                store
                    .get_chunk_part(7, 4096)
                    .unwrap()
                    .unwrap()
                    .received_offset,
                8192
            );
            let request = writer.next_request(9, 1024).unwrap();
            assert_eq!(request.byte_offset, 8192);
            assert_eq!(request.max_fragment_len, 1024);
        }
        // Simulate an unclean disconnect that left an incomplete/corrupt tail.
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&part_path)
                .unwrap();
            file.write_all(b"corrupt-uncommitted-tail").unwrap();
        }
        {
            let store = LocalStore::open(&db_path).unwrap();
            let mut writer =
                ChunkPartWriter::open_or_resume(&store, desc.clone(), &part_path, &final_path)
                    .unwrap();
            assert_eq!(
                std::fs::metadata(&part_path).unwrap().len(),
                8192,
                "corrupt tail must be truncated back to last complete frame"
            );
            assert_eq!(writer.received_offset(), 8192);
            let (header, payload) = decode_raw_chunk_frame(&frames[2]).unwrap();
            let committed = writer.apply_frame(&header, payload).unwrap().unwrap();
            assert_eq!(committed, final_path);
            assert!(!part_path.exists());
            assert_eq!(std::fs::read(&final_path).unwrap(), bytes);
            assert!(store.get_chunk_part(7, 4096).unwrap().is_none());
        }

        // Persisted part state rejects a substituted descriptor/checksum.
        {
            let store = LocalStore::open(&db_path).unwrap();
            let other_part = dir.join("other.part");
            let mut writer = ChunkPartWriter::open_or_resume(
                &store,
                desc.clone(),
                &other_part,
                dir.join("other.dat"),
            )
            .unwrap();
            let (header, payload) = decode_raw_chunk_frame(&frames[0]).unwrap();
            writer.apply_frame(&header, payload).unwrap();
            drop(writer);
            let mut substituted = desc.clone();
            substituted.stored_checksum[0] ^= 1;
            let result = ChunkPartWriter::open_or_resume(
                &store,
                substituted,
                &other_part,
                dir.join("other.dat"),
            );
            assert!(matches!(result, Err(ChunkResumeError::DescriptorMismatch)));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn checksum_mismatch_rejects_commit_and_auth_errors_propagate() {
        let dir = temp_dir("checksum");
        let db_path = dir.join("client.redb");
        let part_path = dir.join("bad.part");
        let final_path = dir.join("bad.dat");
        let bytes = vec![7u8; 5000];
        let mut desc = descriptor(&bytes, 9);
        desc.stored_checksum = [0xab; 32];
        let frames = frames_for(&desc, &bytes, 4096);
        let store = LocalStore::open(&db_path).unwrap();
        let mut writer =
            ChunkPartWriter::open_or_resume(&store, desc.clone(), &part_path, &final_path).unwrap();
        let (header, payload) = decode_raw_chunk_frame(&frames[0]).unwrap();
        assert!(writer.apply_frame(&header, payload).unwrap().is_none());
        let (header, payload) = decode_raw_chunk_frame(&frames[1]).unwrap();
        assert!(matches!(
            writer.apply_frame(&header, payload),
            Err(ChunkResumeError::ChecksumMismatch)
        ));
        assert!(!final_path.exists());
        assert!(part_path.exists());

        let key = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
        let mut auth = desc.sign(&key);
        auth.verify(None, None).unwrap();
        auth.signature[0] ^= 1;
        assert!(matches!(
            auth.verify(None, None),
            Err(ChunkAuthError::InvalidSignature)
        ));

        assert_eq!(
            decode_verified_chunk(&descriptor(&bytes, 10), &bytes).unwrap(),
            bytes
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

mod thumbhash {
    use toloo::client::media::ThumbhashCache;
    use toloo::protocol::{decode_thumbhash_rgba, encode_thumbhash_rgba};

    #[test]
    fn client_thumbhash_cache_decodes_in_background_by_blake3_hash() {
        let thumb = encode_thumbhash_rgba(
            2,
            2,
            &[
                255, 0, 0, 255, 0, 255, 0, 128, 0, 0, 255, 64, 255, 255, 255, 0,
            ],
        )
        .unwrap();
        let hash = [0xAB; 32];
        let mut cache = ThumbhashCache::new();
        assert!(cache.request(hash, &thumb));
        assert!(!cache.request(hash, &thumb));
        let decoded = cache.wait_for(&hash).expect("background decode completed");
        assert_eq!(decoded.hash, hash);
        assert_eq!(decoded.width, 32);
        assert_eq!(decoded.height, 32);
        assert_eq!(
            decoded.rgba.as_slice(),
            decode_thumbhash_rgba(&thumb).unwrap().as_slice()
        );
        assert_eq!(decoded.render_image.size(0).width.0, 32);
        assert_eq!(decoded.render_image.size(0).height.0, 32);
        assert_eq!(decoded.render_image.frame_count(), 1);
        assert!(cache.image(&hash).is_some());
        assert_eq!(cache.cached_count(), 1);
    }
}

#[test]
fn bundle_cli_commands_and_pending_bubble_state_parse() {
    use toloo::client::cli::{ClientCli, ClientCommand};
    use toloo::client::store::ChatStore;

    let cli = ClientCli::parse([
        "bundle".to_owned(),
        "export".to_owned(),
        "--room".to_owned(),
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".to_owned(),
        "--out".to_owned(),
        "/tmp/room.fanak".to_owned(),
        "--limit".to_owned(),
        "50".to_owned(),
        "--uri".to_owned(),
    ])
    .unwrap();
    match cli.command {
        ClientCommand::BundleExport {
            limit, uri, out, ..
        } => {
            assert_eq!(limit, 50);
            assert!(uri);
            assert_eq!(out, std::path::PathBuf::from("/tmp/room.fanak"));
        }
        other => panic!("unexpected command: {other:?}"),
    }
    let inspect = ClientCli::parse([
        "bundle".to_owned(),
        "inspect".to_owned(),
        "fanak://b/AAAA".to_owned(),
    ])
    .unwrap();
    assert!(matches!(
        inspect.command,
        ClientCommand::BundleInspect { .. }
    ));
    let prefixed = ClientCli::parse([
        "--data-dir".to_owned(),
        "/tmp/bundle-profile".to_owned(),
        "bundle".to_owned(),
        "inspect".to_owned(),
        "fanak://b/AAAA".to_owned(),
    ])
    .unwrap();
    let slow = ClientCli::parse(["--slow".to_owned()]).unwrap();
    assert!(slow.slow);
    let ssh = ClientCli::parse(["--transport".to_owned(), "ssh".to_owned()]).unwrap();
    assert_eq!(ssh.transport, toloo::client::cli::BootstrapTransport::Ssh);
    assert_eq!(
        prefixed.data_dir.as_deref(),
        Some(std::path::Path::new("/tmp/bundle-profile"))
    );
    let optical = ClientCli::parse([
        "optical-export".to_owned(),
        "/tmp/room.fanak".to_owned(),
        "--preset".to_owned(),
        "tv".to_owned(),
        "--format".to_owned(),
        "svg".to_owned(),
        "--out".to_owned(),
        "/tmp/frames".to_owned(),
    ])
    .unwrap();
    assert!(matches!(
        optical.command,
        ClientCommand::OpticalExport { .. }
    ));
    assert!(
        ClientCli::parse([
            "optical-export".to_owned(),
            "/tmp/room.fanak".to_owned(),
            "--preset".to_owned(),
            "tv".to_owned(),
        ])
        .is_err()
    );

    let mut store = ChatStore::bootstrap_catalog();
    let pending = store.queue_pending_to_active("waiting for relay").unwrap();
    assert!(pending.pending);
    assert!(pending.own);
    assert!(!pending.failed);
    assert_eq!(store.active_room().preview, "waiting for relay");
    assert!(store.active_room().messages.last().unwrap().pending);
    assert!(store.mark_pending_failed(0));
    let failed = store.active_room().messages.last().unwrap();
    assert!(!failed.pending);
    assert!(failed.failed);
}

mod adaptive_path {
    use toloo::client::bootstrap_worker::PathTuner;

    #[test]
    fn starts_safe_and_ramps_probe_then_backs_off_without_manual_slow() {
        let mut tuner = PathTuner::new(false);
        assert_eq!(tuner.page_limit(), 1);
        assert_eq!(tuner.poll_interval().as_millis(), 600);
        assert_eq!(tuner.request_timeout().as_millis(), 300_000);

        for _ in 0..8 {
            tuner.on_success(120, 1_000);
        }
        assert_eq!(tuner.page_limit(), 2);
        for _ in 0..10 {
            tuner.on_success(130, 2_100);
        }
        assert_eq!(tuner.page_limit(), 4);
        for _ in 0..12 {
            tuner.on_success(140, 4_200);
        }
        assert_eq!(tuner.page_limit(), 8);
        assert_eq!(tuner.poll_interval().as_millis(), 600);

        // A timeout at page 4 remembers that size as a ceiling, drops back to
        // one-record requests, and slows cadence automatically.
        let mut tuner = PathTuner::new(false);
        for _ in 0..18 {
            tuner.on_success(100, 3_000);
        }
        assert_eq!(tuner.page_limit(), 4);
        assert_eq!(tuner.chunk_bytes(), 512);
        tuner.on_failure();
        assert_eq!(tuner.page_limit(), 1);
        assert_eq!(tuner.chunk_bytes(), 256);
        assert_eq!(tuner.poll_interval().as_millis(), 1_500);
        assert!(tuner.request_timeout().as_millis() >= 120_000);
        for _ in 0..4 {
            tuner.on_success(100, 1_000);
        }
        assert_eq!(
            tuner.page_limit(),
            1,
            "learned cap holds immediately after a failure"
        );
        assert_eq!(
            tuner.chunk_bytes(),
            256,
            "failed chunk size must not be probed again immediately"
        );
        for _ in 0..64 {
            tuner.on_success(100, 1_000);
        }
        assert_eq!(
            tuner.page_limit(),
            8,
            "sustained recovery must restore larger response sizing"
        );
        assert_eq!(tuner.chunk_bytes(), 1024);
        assert!(tuner.failure_count() == 0);
    }

    #[test]
    fn forced_slow_keeps_conservative_profile() {
        let mut tuner = PathTuner::new(true);
        for _ in 0..100 {
            tuner.on_success(50, 900);
        }
        assert_eq!(tuner.page_limit(), 1);
        assert_eq!(tuner.chunk_bytes(), 32);
        assert_eq!(tuner.poll_interval().as_millis(), 1_500);
        assert_eq!(tuner.request_timeout().as_millis(), 600_000);
    }
}

mod update_status {
    use toloo::client::update::UpdateStatus;

    #[test]
    fn badge_labels_and_progress_are_reactive_and_actionable() {
        let downloading = UpdateStatus::Downloading {
            version: "1.2.3".to_owned(),
            downloaded: 50,
            total: 100,
        };
        assert_eq!(downloading.percent(), 50);
        assert_eq!(downloading.pill_label().as_deref(), Some("Updating 50%"));
        assert!(downloading.is_visible());
        let paused = UpdateStatus::Paused {
            version: "1.2.3".to_owned(),
            downloaded: 25,
            total: 100,
        };
        assert_eq!(paused.pill_label().as_deref(), Some("Paused 25%"));
        assert!(!paused.detail().contains("BLAKE3"));
        let available = UpdateStatus::Available {
            version: "1.2.3".to_owned(),
            size: 5 * 1024 * 1024,
            blake3: "0123456789abcdef0123456789abcdef".to_owned(),
            url: "https://example.invalid".to_owned(),
            manual: false,
        };
        assert_eq!(available.pill_label().as_deref(), Some("Update v1.2.3"));
        assert!(available.detail().contains("BLAKE3 0123456789abcdef…"));
        let ready = UpdateStatus::Ready {
            version: "1.2.3".to_owned(),
            asset_path: std::path::PathBuf::from("/tmp/update"),
        };
        assert_eq!(ready.pill_label().as_deref(), Some("Install v1.2.3"));
        assert_eq!(UpdateStatus::Idle.pill_label(), None);
        assert_eq!(UpdateStatus::UpToDate.pill_label(), None);
        assert_eq!(
            UpdateStatus::Failed {
                message: "checksum mismatch".to_owned()
            }
            .pill_label()
            .as_deref(),
            Some("Retry update")
        );
    }
}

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

        assert_eq!(sent.text, "Hello world again");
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
        assert_eq!(room.messages.last().unwrap().text, "Hello world again");
        assert_eq!(room.preview, "Hello world again");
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
    use toloo::config::DEVELOPER_IDENTITY;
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
        verify_registry(&bytes, &DEVELOPER_IDENTITY).unwrap()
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
        let baseline = verify_baseline_registry(&DEVELOPER_IDENTITY).unwrap();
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

mod envelope {
    use ed25519_dalek::SigningKey;
    use toloo::proto::envelope::*;
    use zerocopy::byteorder::little_endian::{U16, U64};

    fn test_signing_key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32])
    }

    #[test]
    fn header_offsets_and_size_are_frozen() {
        assert_eq!(core::mem::size_of::<EnvelopeHeader>(), 296);
        assert_eq!(core::mem::offset_of!(EnvelopeHeader, version), 0x0000);
        assert_eq!(core::mem::offset_of!(EnvelopeHeader, flags), 0x0001);
        assert_eq!(core::mem::offset_of!(EnvelopeHeader, payload_len), 0x0002);
        assert_eq!(core::mem::offset_of!(EnvelopeHeader, event_type), 0x0004);
        assert_eq!(core::mem::offset_of!(EnvelopeHeader, ttl_or_sub), 0x0006);
        assert_eq!(core::mem::offset_of!(EnvelopeHeader, timestamp_ms), 0x0008);
        assert_eq!(core::mem::offset_of!(EnvelopeHeader, pow_nonce), 0x0010);
        assert_eq!(core::mem::offset_of!(EnvelopeHeader, room_or_tag), 0x0018);
        assert_eq!(core::mem::offset_of!(EnvelopeHeader, sender_pk), 0x0038);
        assert_eq!(core::mem::offset_of!(EnvelopeHeader, sig_depth1), 0x0058);
        assert_eq!(core::mem::offset_of!(EnvelopeHeader, reserved), 0x0098);
        assert_eq!(core::mem::offset_of!(EnvelopeHeader, commit_ts_ms), 0x00A0);
        assert_eq!(core::mem::offset_of!(EnvelopeHeader, sig_depth2), 0x00A8);
        assert_eq!(core::mem::offset_of!(EnvelopeHeader, sig_depth3), 0x00E8);
    }

    #[test]
    fn depth1_golden_vector_roundtrips_and_verifies() {
        let signing_key = test_signing_key(7);
        let payload = b"Hello Toloo \xf0\x9f\x91\x8b";
        let mut header = EnvelopeHeader {
            event_type: U16::new(EVENT_TYPE_TEXT),
            timestamp_ms: U64::new(1_800_000_000_000),
            room_or_tag: [0x22; 32],
            ttl_or_sub: U16::new(0),
            ..Default::default()
        };
        let bytes = build_depth1_envelope(&mut header, payload, &signing_key, 8).unwrap();
        assert_eq!(bytes.len(), HEADER_LEN + payload.len());

        let envelope = parse_envelope(&bytes).unwrap();
        assert_eq!(envelope.header.pow_nonce(), 233);
        assert_eq!(
            envelope.eid(),
            [
                0x00, 0x76, 0xeb, 0x0d, 0xb8, 0xd1, 0xbc, 0xd3, 0x6b, 0x1b, 0x33, 0x89, 0xfb, 0x17,
                0xf0, 0xe9, 0xc4, 0x5a, 0x2d, 0x23, 0x6a, 0x52, 0x61, 0x8e, 0xe5, 0xc6, 0x0a, 0xe0,
                0xcf, 0xe7, 0x34, 0x36,
            ]
        );
        assert_eq!(
            depth1_digest(envelope.header_bytes(), payload),
            [
                0xd8, 0x78, 0x38, 0xc9, 0x0d, 0x35, 0x12, 0x64, 0xf6, 0xc8, 0x87, 0x91, 0xfe, 0x08,
                0x1e, 0x7a, 0xe5, 0x7a, 0x19, 0x5d, 0xab, 0xa2, 0xcc, 0x7d, 0x8d, 0x6a, 0xd2, 0x2c,
                0x1b, 0x39, 0xdf, 0xe0,
            ]
        );
        assert_eq!(
            envelope.header.sig_depth1,
            [
                0x33, 0x7c, 0x30, 0xac, 0xc2, 0xa9, 0x45, 0x33, 0x07, 0x6a, 0x23, 0x9c, 0x60, 0x3a,
                0x99, 0xfc, 0x84, 0x5e, 0xb1, 0xf8, 0x26, 0x39, 0x67, 0x42, 0x9a, 0x48, 0xc9, 0x6f,
                0x03, 0xfa, 0xd9, 0xab, 0xef, 0xf9, 0xb0, 0xc7, 0x66, 0x26, 0x8f, 0x23, 0x44, 0xb2,
                0x56, 0xce, 0x71, 0x70, 0xf4, 0xc8, 0x5e, 0xd8, 0x43, 0xff, 0x9f, 0x09, 0x92, 0xdc,
                0xb1, 0x0f, 0x25, 0x9b, 0x9a, 0xd5, 0x50, 0x02,
            ]
        );
        envelope.validate(1_800_000_001_000).unwrap();
        assert_eq!(pow_leading_zero_bits(&envelope.eid()), 9);
        assert!(envelope.verify_pow(8));
        envelope.verify_depth1().unwrap();
        envelope.verify(1_800_000_001_000, 8).unwrap();
        assert!(envelope.verify(1_800_000_001_000, 10).is_err());
    }

    #[test]
    fn rejects_bad_lengths_version_and_future_timestamp() {
        let signing_key = test_signing_key(9);
        let mut header = EnvelopeHeader {
            timestamp_ms: U64::new(1_800_000_000_000),
            ..Default::default()
        };
        let bytes = build_depth1_envelope(&mut header, b"payload", &signing_key, 0).unwrap();
        let envelope = parse_envelope(&bytes).unwrap();
        assert!(envelope.verify(1_000, 0).is_err());
        assert!(envelope.verify(1_800_000_000_000, 0).is_ok());

        let mut wrong_version = bytes.clone();
        wrong_version[0] = 0x02;
        assert_eq!(
            parse_envelope(&wrong_version)
                .unwrap()
                .validate(1_800_000_000_000),
            Err(EnvelopeError::UnsupportedVersion)
        );

        let mut wrong_len = bytes;
        wrong_len[2..4].copy_from_slice(&5000u16.to_le_bytes());
        assert_eq!(
            parse_envelope(&wrong_len).unwrap_err(),
            EnvelopeError::PayloadTooLarge
        );
        assert_eq!(
            parse_envelope(&[0u8; 4]).unwrap_err(),
            EnvelopeError::TooShort
        );
    }

    #[test]
    fn batch_verification_accepts_multiple_envelopes() {
        let key = test_signing_key(11);
        let mut first = EnvelopeHeader::default();
        let first = build_depth1_envelope(&mut first, b"one", &key, 0).unwrap();
        let mut second = EnvelopeHeader::default();
        let second = build_depth1_envelope(&mut second, b"two", &key, 0).unwrap();
        let parsed = [
            parse_envelope(&first).unwrap(),
            parse_envelope(&second).unwrap(),
        ];
        verify_depth1_batch(&parsed).unwrap();
    }
}

mod dm {
    use toloo::proto::dm::*;

    const ALICE_PRIV: [u8; 32] = [0x11; 32];
    const BOB_PRIV: [u8; 32] = [0x22; 32];
    const SALT: [u8; 32] = [0x5a; 32];

    #[test]
    fn commutative_pair_key_matches_both_sides() {
        let alice_pub = public_key_for(&ALICE_PRIV);
        let bob_pub = public_key_for(&BOB_PRIV);
        assert_ne!(alice_pub, bob_pub);
        assert_eq!(
            derive_pair_key(&ALICE_PRIV, &bob_pub),
            derive_pair_key(&BOB_PRIV, &alice_pub)
        );
    }

    #[test]
    fn sender_and_recipient_cold_decrypt_the_same_payload() {
        let alice_pub = public_key_for(&ALICE_PRIV);
        let bob_pub = public_key_for(&BOB_PRIV);
        let plaintext = "سلام Toloo 👋".as_bytes();
        let payload = encrypt_dm(&ALICE_PRIV, &bob_pub, &SALT, plaintext).unwrap();
        assert_eq!(payload.len(), plaintext.len() + DM_OVERHEAD);

        let salt: &[u8; 32] = payload[..32].try_into().unwrap();
        let hint: &[u8; 32] = payload[32..64].try_into().unwrap();
        assert_eq!(
            recover_recipient_pub(&ALICE_PRIV, salt, hint),
            bob_pub,
            "sender can recover a one-off recipient public key from the hint"
        );

        assert_eq!(
            decrypt_dm(&BOB_PRIV, &alice_pub, &payload).unwrap(),
            plaintext
        );
        assert_eq!(
            decrypt_dm(&ALICE_PRIV, &bob_pub, &payload).unwrap(),
            plaintext
        );
    }

    #[test]
    fn rejects_tampered_ciphertext_and_oversized_plaintext() {
        let bob_pub = public_key_for(&BOB_PRIV);
        let mut payload = encrypt_dm(&ALICE_PRIV, &bob_pub, &SALT, b"secret").unwrap();
        *payload.last_mut().unwrap() ^= 0xff;
        assert_eq!(
            decrypt_dm(&BOB_PRIV, &public_key_for(&ALICE_PRIV), &payload),
            Err(DmError::DecryptionFailed)
        );

        let too_large = vec![b'a'; DM_MAX_PLAINTEXT_BYTES + 1];
        assert_eq!(
            encrypt_dm(&ALICE_PRIV, &bob_pub, &SALT, &too_large),
            Err(DmError::PlaintextTooLarge)
        );
    }

    #[test]
    fn deterministic_golden_vector_has_stable_layout() {
        let bob_pub = public_key_for(&BOB_PRIV);
        let payload = encrypt_dm(&ALICE_PRIV, &bob_pub, &SALT, b"hello").unwrap();
        assert_eq!(DM_MAX_PLAINTEXT_BYTES, 3720);
        assert_eq!(DM_OVERHEAD, 80);
        assert_eq!(payload.len(), 5 + DM_OVERHEAD);
        assert_eq!(&payload[..DM_SALT_LEN], &SALT);
        assert_eq!(
            &payload[DM_SALT_LEN..DM_SALT_LEN + DM_HINT_LEN],
            &recipient_hint(&ALICE_PRIV, &SALT, &bob_pub)
        );
    }
}

mod budget {
    use toloo::proto::budget::*;

    #[test]
    fn golden_public_budget_vectors() {
        let empty = measure_message_budget("", ChatMode::PublicRoom);
        assert_eq!(empty.text_bytes, 0);
        assert_eq!(empty.parts, 1);
        assert_eq!(empty.payload_bytes, 0);
        assert_eq!(empty.ratio, 0.0);

        let ascii = "a".repeat(PUBLIC_MAX_BYTES);
        let full = measure_message_budget(&ascii, ChatMode::PublicRoom);
        assert_eq!(full.text_bytes, 3800);
        assert_eq!(full.parts, 1);
        assert_eq!(full.payload_bytes, 3800);
        assert_eq!(full.ratio, 1.0);
        assert!(!full.exceeded);
        assert!(full.is_warning());
        assert!(full.is_exceeded());

        let over = format!("{ascii}b");
        let split = measure_message_budget(&over, ChatMode::PublicRoom);
        assert_eq!(split.parts, 2);
        assert_eq!(split.payload_bytes, 1);
        assert!(split.exceeded);
        assert_eq!(split.parts_label(), "2 messages");
    }

    #[test]
    fn utf8_emoji_counts_as_four_bytes() {
        let status = measure_message_budget("🚀", ChatMode::PublicRoom);
        assert_eq!(status.text_bytes, 4);
        assert_eq!(status.payload_bytes, 4);
    }

    #[test]
    fn golden_dm_budget_vectors_include_crypto_overhead() {
        let one = "a".repeat(100);
        let status = measure_message_budget(&one, ChatMode::PrivateDm);
        assert_eq!(status.text_bytes, 100);
        assert_eq!(status.payload_bytes, 180);
        assert_eq!(status.parts, 1);
        assert_eq!(status.max_plaintext_bytes, 3720);

        let full = "a".repeat(3720);
        let full = measure_message_budget(&full, ChatMode::PrivateDm);
        assert_eq!(full.parts, 1);
        assert_eq!(full.payload_bytes, 3800);
        assert_eq!(full.ratio, 1.0);

        let over = "a".repeat(3721);
        let over = measure_message_budget(&over, ChatMode::PrivateDm);
        assert_eq!(over.parts, 2);
        assert!(over.exceeded);
        assert_eq!(over.payload_bytes, 1 + 80);
    }

    #[test]
    fn warning_threshold_is_eighty_eight_percent() {
        let below = measure_message_budget(
            &"a".repeat((PUBLIC_MAX_BYTES as f32 * 0.87) as usize),
            ChatMode::PublicRoom,
        );
        assert!(!below.is_warning());
        let above = measure_message_budget(
            &"a".repeat((PUBLIC_MAX_BYTES as f32 * 0.89) as usize),
            ChatMode::PublicRoom,
        );
        assert!(above.is_warning());
    }
}

mod dictionary {
    use toloo::proto::{
        ZSTD_DICTIONARY, ZSTD_DICTIONARY_SIZE, compress_with_dictionary, decompress_with_dictionary,
    };

    #[test]
    fn static_zstd_dictionary_is_4k_and_roundtrips() {
        assert_eq!(ZSTD_DICTIONARY.len(), ZSTD_DICTIONARY_SIZE);
        assert_eq!(ZSTD_DICTIONARY_SIZE, 4096);
        let plaintext = b"hello world hello world toloo relay message delivered";
        let compressed = compress_with_dictionary(plaintext).unwrap();
        assert!(compressed.len() < plaintext.len());
        let decompressed = decompress_with_dictionary(&compressed, 1024).unwrap();
        assert_eq!(decompressed, plaintext);
    }
}

mod stealth {
    use toloo::net::stealth::*;

    #[test]
    fn generated_config_roundtrips_through_invite_uri_and_key_file() {
        let config = RelayConfig::generate("relay.example.org", 443).unwrap();
        let uri = config.invite_uri();
        assert!(uri.starts_with("toloo://relay/relay.example.org:443?pk="));
        let parsed = RelayUri::parse(&uri).unwrap();
        assert_eq!(parsed.host, "relay.example.org");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.public_key, config.public_key);
        assert_eq!(parsed.psk, config.psk);
        assert_eq!(parsed.stealth, config.stealth);

        let from_file = RelayConfig::from_key_file(&config.to_key_file()).unwrap();
        assert_eq!(from_file, config);
    }

    #[test]
    fn two_keygens_get_unique_magic_headers_and_psk() {
        let first = RelayConfig::generate("a.example", 443).unwrap();
        let second = RelayConfig::generate("b.example", 443).unwrap();
        assert_ne!(first.stealth.magic, second.stealth.magic);
        assert_ne!(first.psk, second.psk);
        assert_ne!(first.public_key, second.public_key);
    }

    #[test]
    fn base64url_handles_canonical_test_vectors() {
        assert_eq!(encode_b64url(b"hello"), "aGVsbG8");
        assert_eq!(decode_b64url("aGVsbG8").unwrap(), b"hello");
        let bytes = [0xab; 32];
        assert_eq!(decode_b64url_32(&encode_b64url(&bytes)).unwrap(), bytes);
    }

    #[test]
    fn frame_header_masks_length_on_tcp() {
        let header = FrameHeader {
            frame_type: FRAME_TYPE_DATA,
            stream_id: 0x1234,
            payload_len: 300,
            flags: 0,
            reserved: 0,
        };
        let raw = header.encode();
        assert_eq!(FrameHeader::decode(&raw).unwrap(), header);
        assert_eq!(&raw[3..5], &300u16.to_le_bytes());

        let masked = header.encode_tcp_masked();
        assert_ne!(&masked[3..5], &300u16.to_le_bytes());
        let decoded = FrameHeader::decode_tcp_masked(&masked).unwrap();
        assert_eq!(decoded, header);
    }

    #[test]
    fn resume_and_sync_slice_codecs_match_byte_layouts() {
        let resume = ResumeBody {
            session_id: 0x1122334455667788,
            last_acked_seq: 0x99aabbccddeeff00,
            mac: [0x77; 8],
        };
        let packet = resume.encode_packet(0xdeadbeef);
        assert_eq!(packet.len(), RESUME_PACKET_LEN);
        assert_eq!(&packet[..4], &0xdeadbeefu32.to_le_bytes());
        assert_eq!(
            ResumeBody::decode_packet(&packet, 0xdeadbeef).unwrap(),
            resume
        );
        assert_eq!(
            ResumeBody::decode_packet(&packet, 1).unwrap_err(),
            StealthError::InvalidMagic
        );

        let slice = SyncSlice {
            eid: [0x42; 32],
            byte_offset: 12345,
        };
        assert_eq!(SyncSlice::decode(&slice.encode()).unwrap(), slice);
    }

    #[test]
    fn junk_packets_start_with_benign_template_and_replay_filter_rejects_repeats() {
        let config = StealthConfig::generate().unwrap();
        let packets = config.pre_handshake_junk().unwrap();
        assert_eq!(packets.len(), config.junk_count as usize);
        for packet in &packets {
            assert!((config.junk_min as usize..=config.junk_max as usize).contains(&packet.len()));
            assert!(packet.starts_with(config.mimic.prefix()));
        }

        let mut filter = ReplayFilter::new();
        let key = [9u8; 32];
        assert!(filter.check_and_insert(&key, 100));
        assert!(!filter.check_and_insert(&key, 110));
        assert!(!filter.check_and_insert(&key, 131));
        assert!(filter.check_and_insert(&key, 161));
    }
}

mod noise {
    use toloo::net::noise::*;
    use toloo::net::stealth::{FRAME_TYPE_DATA, FrameHeader, RelayConfig};

    fn relay_config() -> RelayConfig {
        RelayConfig::generate("localhost", 443).unwrap()
    }

    #[test]
    fn noise_ikpsk2_handshake_and_mux_frame_roundtrip() {
        let relay = relay_config();
        let client_private = [0x33u8; 32];
        let client_public =
            x25519_dalek::x25519(client_private, x25519_dalek::X25519_BASEPOINT_BYTES);
        let mut wrong_psk = relay.psk;
        wrong_psk[0] ^= 0xff;

        let mut client = build_initiator(&client_private, &relay.public_key, &relay.psk).unwrap();
        let mut server = build_responder(&relay.private_key, &relay.psk).unwrap();

        let init_packet = write_init_packet(&relay.stealth, &mut client, 0x1234).unwrap();
        assert!(has_known_magic(&relay.stealth, &init_packet));
        assert!(handshake_ephemeral_key(&init_packet, relay.stealth.s1 as usize).is_some());
        let device_id = read_init_packet(&relay.stealth, &mut server, &init_packet).unwrap();
        assert_eq!(device_id, 0x1234);

        let response = write_response_packet(&relay.stealth, &mut server, 1_800_000_000).unwrap();
        let timestamp = read_response_packet(&relay.stealth, &mut client, &response).unwrap();
        assert_eq!(timestamp, 1_800_000_000);

        let mut client_transport = client.into_transport_mode().unwrap();
        let mut server_transport = server.into_transport_mode().unwrap();

        let header = FrameHeader {
            frame_type: FRAME_TYPE_DATA,
            stream_id: 7,
            payload_len: 5,
            flags: 0,
            reserved: 0,
        };
        let packet =
            write_data_packet(&relay.stealth, &mut client_transport, &header, b"hello").unwrap();
        let (decoded_header, payload) =
            read_data_packet(&relay.stealth, &mut server_transport, &packet).unwrap();
        assert_eq!(decoded_header, header);
        assert_eq!(payload, b"hello");

        let mut client2 = build_initiator(&client_private, &relay.public_key, &relay.psk).unwrap();
        let init2 = write_init_packet(&relay.stealth, &mut client2, 99).unwrap();
        let mut mismatch = build_responder(&relay.private_key, &wrong_psk).unwrap();
        read_init_packet(&relay.stealth, &mut mismatch, &init2).unwrap();
        if let Ok(bad_response) = write_response_packet(&relay.stealth, &mut mismatch, 1) {
            assert!(read_response_packet(&relay.stealth, &mut client2, &bad_response).is_err());
        }
        assert_eq!(client_public.len(), 32);
    }
}

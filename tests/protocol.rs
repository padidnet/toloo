mod envelope {
    use ed25519_dalek::{Signer, SigningKey};
    use toloo::protocol::envelope::*;
    use toloo::protocol::types::{
        EnvelopeClass, FlagError, TYPE_CALL_SIGNAL, TYPE_MESSAGE, TYPE_PRIVATE, TYPE_REACTION,
        TYPE_REPORT_BUG, TYPE_ROOM_RULES, TYPE_USER_STATUS,
    };

    fn test_signing_key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32])
    }

    fn message_header() -> EventHeader {
        EventHeader {
            event_type: TYPE_MESSAGE,
            timestamp_ms: 1_800_000_000_000,
            room_or_tag: [0x22; 32],
            ..Default::default()
        }
    }

    #[test]
    fn event_header_layout_is_frozen() {
        let header = EventHeader {
            event_type: TYPE_MESSAGE,
            flags: 0x1234,
            channel_id: 0x5678,
            timestamp_ms: 0x0102_0304_0506_0708,
            pow_nonce: 0x1112_1314_1516_1718,
            room_or_tag: [0x22; 32],
            sender_pk: [0x33; 32],
            sig_depth1: [0x44; 64],
            commit_ts_ms: 0x2122_2324_2526_2728,
            sig_depth2: [0x55; 64],
            sig_depth3: [0x66; 64],
        };
        let bytes = header.encode();
        assert_eq!(bytes.len(), EVENT_HEADER_BYTES);
        assert_eq!(&bytes[0..2], &TYPE_MESSAGE.to_le_bytes());
        assert_eq!(&bytes[2..4], &0x1234u16.to_le_bytes());
        assert_eq!(&bytes[4..6], &0x5678u16.to_le_bytes());
        assert_eq!(&bytes[6..14], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&bytes[14..22], &0x1112_1314_1516_1718u64.to_le_bytes());
        assert_eq!(&bytes[22..54], &[0x22; 32]);
        assert_eq!(&bytes[54..86], &[0x33; 32]);
        assert_eq!(&bytes[86..150], &[0x44; 64]);
        assert_eq!(&bytes[150..158], &0x2122_2324_2526_2728u64.to_le_bytes());
        assert_eq!(&bytes[158..222], &[0x55; 64]);
        assert_eq!(&bytes[222..286], &[0x66; 64]);
        assert_eq!(EventHeader::decode(&bytes).unwrap(), header);
    }

    #[test]
    fn depth1_golden_vector_roundtrips_and_verifies() {
        let signing_key = test_signing_key(7);
        let payload = b"Hello Toloo \xf0\x9f\x91\x8b";
        let mut header = message_header();
        let bytes = build_depth1_envelope(&mut header, payload, &signing_key, 8).unwrap();
        assert_eq!(bytes.len(), EVENT_HEADER_BYTES + payload.len());

        let envelope = parse_event_envelope(&bytes).unwrap();
        assert_eq!(envelope.header.pow_nonce(), 73);
        assert_eq!(
            envelope.eid(),
            [
                0x00, 0xa6, 0xfd, 0xea, 0xba, 0x35, 0x7b, 0xe4, 0x89, 0xa9, 0x21, 0x9b, 0x49, 0xd4,
                0x0d, 0x55, 0x5a, 0x53, 0x64, 0x0d, 0x21, 0x3e, 0xd4, 0xfd, 0x87, 0xf8, 0x0c, 0x2b,
                0x95, 0x02, 0x2d, 0x1e,
            ]
        );
        assert_eq!(
            depth1_digest(&envelope.eid()),
            [
                0xf2, 0x9c, 0x36, 0xa1, 0x9c, 0x9a, 0x28, 0x88, 0x1a, 0x4f, 0xfd, 0x2d, 0xf5, 0xbc,
                0x83, 0x8f, 0x31, 0xd4, 0x8b, 0xb3, 0xf2, 0x40, 0xe4, 0x0f, 0x6e, 0x9f, 0xeb, 0x27,
                0xa5, 0xcc, 0x94, 0xc5,
            ]
        );
        assert_eq!(
            envelope.header.sig_depth1,
            [
                0x4e, 0xe9, 0x39, 0x52, 0x99, 0x5a, 0x10, 0x95, 0x91, 0x9e, 0xec, 0x47, 0x04, 0xb6,
                0xdc, 0xec, 0xec, 0xaf, 0xb7, 0x48, 0xe5, 0x5e, 0x06, 0xca, 0xfb, 0x70, 0x20, 0x3c,
                0x42, 0x0f, 0xe0, 0x25, 0xce, 0xcb, 0x24, 0x11, 0x00, 0x85, 0x35, 0xf0, 0x28, 0x1d,
                0x4c, 0xd6, 0x48, 0x72, 0xc4, 0x82, 0x44, 0x67, 0xbc, 0xff, 0x4d, 0xcc, 0x53, 0xa3,
                0xd7, 0xdf, 0xf6, 0x8b, 0x06, 0xad, 0x7c, 0x02,
            ]
        );
        envelope.validate(1_800_000_001_000).unwrap();
        assert_eq!(pow_leading_zero_bits(&envelope.eid()), 8);
        assert!(envelope.verify_pow(8));
        assert!(!envelope.verify_pow(9));
        envelope.verify_depth1().unwrap();
        envelope.verify(1_800_000_001_000, 8).unwrap();
    }

    #[test]
    fn depth2_signatures_verify_and_public_depth3_is_rejected() {
        let author = test_signing_key(7);
        let room = test_signing_key(19);
        let payload = b"committed message";
        let mut header = EventHeader {
            event_type: TYPE_MESSAGE,
            timestamp_ms: 1_800_000_000_000,
            room_or_tag: room.verifying_key().to_bytes(),
            ..Default::default()
        };
        let bytes = build_depth1_envelope(&mut header, payload, &author, 0).unwrap();
        let parsed = parse_event_envelope(&bytes).unwrap();
        let eid = parsed.eid();
        assert_eq!(parsed.depth(), 1);
        let mut lifecycle_header = parsed.header;
        assert_eq!(
            parsed.verify_depth2(),
            Err(EnvelopeError::MissingDepth2Signature)
        );

        lifecycle_header.commit_ts_ms = 1_800_000_123_000;
        sign_depth2(&mut lifecycle_header, &eid, &room);
        let mut depth2 = lifecycle_header.encode().to_vec();
        depth2.extend_from_slice(payload);
        let parsed = parse_event_envelope(&depth2).unwrap();
        assert_eq!(parsed.depth(), 2);
        parsed.validate(1_800_000_200_000).unwrap();
        parsed.verify_depth2().unwrap();

        // Public room events are capped at Depth 2; Depth 3 is Private-only.
        sign_depth3(&mut lifecycle_header, &eid, &author);
        let mut depth3 = lifecycle_header.encode().to_vec();
        depth3.extend_from_slice(payload);
        let parsed = parse_event_envelope(&depth3).unwrap();
        assert_eq!(parsed.depth(), 3);
        assert_eq!(
            parsed.validate(1_800_000_200_000),
            Err(EnvelopeError::InvalidDepth)
        );
        assert_eq!(
            parsed.verify_depth3(&author.verifying_key().to_bytes()),
            Err(EnvelopeError::InvalidDepth)
        );
    }

    #[test]
    fn rejects_invalid_flags_types_channels_and_lifecycle() {
        let key = test_signing_key(9);
        let now = 1_800_000_001_000;
        let build = |mut header: EventHeader, payload: &[u8]| {
            let bytes = build_depth1_envelope(&mut header, payload, &key, 0).unwrap();
            (header, bytes)
        };

        let (_, bytes) = build(
            EventHeader {
                flags: 0x0040,
                timestamp_ms: 1_800_000_000_000,
                ..Default::default()
            },
            b"x",
        );
        assert_eq!(
            parse_event_envelope(&bytes).unwrap().validate(now),
            Err(EnvelopeError::InvalidFlagCombination(
                FlagError::ReservedBits
            ))
        );

        let (_, bytes) = build(
            EventHeader {
                flags: FLAG_BURN_AFTER_READ,
                timestamp_ms: 1_800_000_000_000,
                ..Default::default()
            },
            b"x",
        );
        assert_eq!(
            parse_event_envelope(&bytes).unwrap().validate(now),
            Err(EnvelopeError::InvalidFlagCombination(
                FlagError::BurnAfterReadOnOuterHeader
            ))
        );

        let (_, bytes) = build(
            EventHeader {
                event_type: 0x0000,
                timestamp_ms: 1_800_000_000_000,
                ..Default::default()
            },
            b"x",
        );
        assert_eq!(
            parse_event_envelope(&bytes).unwrap_err(),
            EnvelopeError::InvalidEventType
        );

        let (_, bytes) = build(
            EventHeader {
                event_type: 0x8000,
                timestamp_ms: 1_800_000_000_000,
                ..Default::default()
            },
            b"x",
        );
        assert_eq!(
            parse_event_envelope(&bytes).unwrap_err(),
            EnvelopeError::InvalidEventType
        );

        let (_, bytes) = build(
            EventHeader {
                event_type: TYPE_PRIVATE,
                channel_id: 1,
                timestamp_ms: 1_800_000_000_000,
                ..Default::default()
            },
            b"x",
        );
        assert_eq!(
            parse_event_envelope(&bytes).unwrap().validate(now),
            Err(EnvelopeError::InvalidChannel)
        );

        let (_, bytes) = build(
            EventHeader {
                event_type: TYPE_PRIVATE,
                flags: FLAG_HAS_REPLY,
                timestamp_ms: 1_800_000_000_000,
                ..Default::default()
            },
            b"x",
        );
        assert_eq!(
            parse_event_envelope(&bytes).unwrap().validate(now),
            Err(EnvelopeError::InvalidFlagCombination(
                FlagError::ReplyOnPrivateOuter
            ))
        );

        let (_, bytes) = build(
            EventHeader {
                event_type: TYPE_REACTION,
                flags: FLAG_HAS_REPLY,
                timestamp_ms: 1_800_000_000_000,
                ..Default::default()
            },
            b"x",
        );
        assert_eq!(
            parse_event_envelope(&bytes).unwrap().validate(now),
            Err(EnvelopeError::InvalidFlagCombination(
                FlagError::ReplyUnsupported
            ))
        );

        let (_, bytes) = build(
            EventHeader {
                flags: FLAG_SPONSORED,
                timestamp_ms: 1_800_000_000_000,
                ..Default::default()
            },
            b"x",
        );
        assert_eq!(
            parse_event_envelope(&bytes).unwrap().validate(now),
            Err(EnvelopeError::InvalidFlagCombination(
                FlagError::SponsoredRequiresRoomAuthority
            ))
        );

        let (_, bytes) = build(
            EventHeader {
                event_type: TYPE_CALL_SIGNAL,
                timestamp_ms: 1_800_000_000_000,
                ..Default::default()
            },
            b"x",
        );
        assert_eq!(
            parse_event_envelope(&bytes).unwrap().validate(now),
            Err(EnvelopeError::InvalidFlagCombination(
                FlagError::CallSignalRequiresEphemeral
            ))
        );

        let (_, bytes) = build(
            EventHeader {
                event_type: TYPE_CALL_SIGNAL,
                flags: FLAG_EPHEMERAL_NO_STORE,
                timestamp_ms: 1_800_000_000_000,
                ..Default::default()
            },
            b"x",
        );
        parse_event_envelope(&bytes).unwrap().validate(now).unwrap();

        let (header, _) = build(EventHeader::default(), b"x");
        let payload = b"x";
        let mut commit_on_draft = header;
        commit_on_draft.commit_ts_ms = 42;
        let mut draft_bytes = commit_on_draft.encode().to_vec();
        draft_bytes.extend_from_slice(payload);
        assert_eq!(
            parse_event_envelope(&draft_bytes).unwrap().validate(now),
            Err(EnvelopeError::InvalidCommitTimestamp)
        );

        let mut depth3_without_depth2 = header;
        depth3_without_depth2.sig_depth3 = [0x44; 64];
        let mut depth3_bytes = depth3_without_depth2.encode().to_vec();
        depth3_bytes.extend_from_slice(payload);
        assert_eq!(
            parse_event_envelope(&depth3_bytes).unwrap().validate(now),
            Err(EnvelopeError::InvalidDepth)
        );

        let (private_header, _) = build(
            EventHeader {
                event_type: TYPE_PRIVATE,
                timestamp_ms: 1_800_000_000_000,
                ..Default::default()
            },
            b"x",
        );
        let mut private_sig2 = private_header;
        private_sig2.sig_depth2 = [0x11; 64];
        let mut sig2_bytes = private_sig2.encode().to_vec();
        sig2_bytes.extend_from_slice(payload);
        assert_eq!(
            parse_event_envelope(&sig2_bytes).unwrap().validate(now),
            Err(EnvelopeError::InvalidDepth)
        );

        let mut private_commit = private_header;
        private_commit.commit_ts_ms = 7;
        let mut commit_bytes = private_commit.encode().to_vec();
        commit_bytes.extend_from_slice(payload);
        assert_eq!(
            parse_event_envelope(&commit_bytes).unwrap().validate(now),
            Err(EnvelopeError::InvalidCommitTimestamp)
        );

        let mut private_depth3 = private_header;
        private_depth3.sig_depth3 = [0x55; 64];
        let mut private_depth3_bytes = private_depth3.encode().to_vec();
        private_depth3_bytes.extend_from_slice(payload);
        let parsed = parse_event_envelope(&private_depth3_bytes).unwrap();
        assert_eq!(parsed.depth(), 3);
        parsed.validate(now).unwrap();

        let room = test_signing_key(33);
        let (mut signed, bytes) = build(
            EventHeader {
                flags: FLAG_SPONSORED,
                timestamp_ms: 1_800_000_000_000,
                room_or_tag: room.verifying_key().to_bytes(),
                ..Default::default()
            },
            b"x",
        );
        let eid = parse_event_envelope(&bytes).unwrap().eid();
        signed.commit_ts_ms = 99;
        sign_depth2(&mut signed, &eid, &room);
        let mut depth2 = signed.encode().to_vec();
        depth2.extend_from_slice(b"x");
        let parsed = parse_event_envelope(&depth2).unwrap();
        parsed.validate(now).unwrap();
        parsed.verify_depth2().unwrap();
    }

    #[test]
    fn rejects_bad_lengths_types_future_timestamp_and_bad_sizes() {
        let signing_key = test_signing_key(9);
        let mut header = EventHeader {
            timestamp_ms: 1_800_000_000_000,
            ..Default::default()
        };
        let bytes = build_depth1_envelope(&mut header, b"payload", &signing_key, 0).unwrap();
        let envelope = parse_event_envelope(&bytes).unwrap();
        assert!(envelope.verify(1_000, 0).is_err());
        assert!(envelope.verify(1_800_000_000_000, 0).is_ok());

        assert_eq!(
            parse_envelope(&[0u8; 1]).unwrap_err(),
            EnvelopeError::TooShort
        );
        assert_eq!(
            parse_event_envelope(&bytes[..EVENT_HEADER_BYTES - 1]).unwrap_err(),
            EnvelopeError::TooShort
        );
        let mut too_long = vec![0u8; MAX_ENVELOPE_BYTES + 1];
        too_long[..2].copy_from_slice(&TYPE_MESSAGE.to_le_bytes());
        assert_eq!(
            parse_envelope(&too_long).unwrap_err(),
            EnvelopeError::TooLong
        );
        let too_big_payload = vec![0u8; EVENT_MAX_PAYLOAD_BYTES + 1];
        assert_eq!(
            build_depth1_envelope(&mut header, &too_big_payload, &signing_key, 0).unwrap_err(),
            EnvelopeError::PayloadTooLarge
        );
    }

    #[test]
    fn statement_envelopes_sign_verify_and_reject_tampering() {
        let key = test_signing_key(7);
        let payload = b"room rules payload";
        let bytes =
            build_statement_envelope(TYPE_ROOM_RULES, 7, 1_800_000_000_000, payload, &key).unwrap();
        let envelope = parse_statement_envelope(&bytes).unwrap();
        assert_eq!(envelope.type_id, TYPE_ROOM_RULES);
        assert_eq!(envelope.class, EnvelopeClass::Room);
        assert_eq!(envelope.header.revision, 7);
        assert_eq!(envelope.header.timestamp_ms, 1_800_000_000_000);
        assert_eq!(envelope.payload, payload);
        envelope.verify().unwrap();
        envelope.validate(1_800_000_001_000).unwrap();
        let content_id = envelope.content_id();

        let generic = parse_envelope(&bytes).unwrap();
        assert!(matches!(generic, Envelope::Statement(_)));
        assert_eq!(generic.class(), EnvelopeClass::Room);
        assert_eq!(generic.id(), content_id);
        generic.validate_static().unwrap();

        let mut tampered = bytes.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            parse_statement_envelope(&tampered).unwrap().verify(),
            Err(EnvelopeError::InvalidSignature)
        );

        assert_eq!(
            build_statement_envelope(TYPE_MESSAGE, 1, 1_800_000_000_000, payload, &key)
                .unwrap_err(),
            EnvelopeError::InvalidClass
        );
        let bytes =
            build_statement_envelope(TYPE_USER_STATUS, 1, 1_800_000_000_000, b"x", &key).unwrap();
        assert!(parse_statement_envelope(&bytes).is_ok());
    }

    #[test]
    fn report_envelopes_seal_open_and_verify_signatures() {
        let issuer_private = [0x44u8; 32];
        let issuer_public = toloo::protocol::private::public_key_for(&issuer_private);
        let plaintext = b"report payload";
        let sealed = seal_report_body(TYPE_REPORT_BUG, &issuer_public, plaintext).unwrap();
        assert!(sealed.len() >= 60);

        let mut bytes = Vec::new();
        bytes.extend_from_slice(&TYPE_REPORT_BUG.to_le_bytes());
        bytes.extend_from_slice(&issuer_public);
        bytes.extend_from_slice(&[0x11; 16]);
        bytes.extend_from_slice(&1_800_000_000_000u64.to_le_bytes());
        bytes.extend_from_slice(&REPORT_FLAG_ANONYMOUS.to_le_bytes());
        bytes.extend_from_slice(&[0; 32]);
        bytes.extend_from_slice(&[0; 64]);
        bytes.extend_from_slice(&sealed);
        let envelope = parse_report_envelope(&bytes).unwrap();
        envelope.validate_static().unwrap();
        envelope.validate(1_800_000_001_000).unwrap();
        envelope.verify_reporter_signature().unwrap();
        assert_eq!(
            open_report_body(TYPE_REPORT_BUG, &issuer_private, &issuer_public, &sealed).unwrap(),
            plaintext
        );
        assert!(matches!(
            parse_envelope(&bytes).unwrap(),
            Envelope::Report(_)
        ));

        let mut tampered = bytes.clone();
        *tampered.last_mut().unwrap() ^= 1;
        let parsed = parse_report_envelope(&tampered).unwrap();
        assert!(
            open_report_body(
                TYPE_REPORT_BUG,
                &issuer_private,
                &issuer_public,
                parsed.sealed_body
            )
            .is_err()
        );

        let reporter = test_signing_key(5);
        let reporter_pk = reporter.verifying_key().to_bytes();
        let digest = report_signature_digest(
            TYPE_REPORT_BUG,
            &issuer_public,
            &[0x11; 16],
            1_800_000_000_000,
            REPORT_FLAG_SIGNED,
            &reporter_pk,
            &sealed,
        );
        let signature = reporter.sign(&digest).to_bytes();
        let mut signed = Vec::new();
        signed.extend_from_slice(&TYPE_REPORT_BUG.to_le_bytes());
        signed.extend_from_slice(&issuer_public);
        signed.extend_from_slice(&[0x11; 16]);
        signed.extend_from_slice(&1_800_000_000_000u64.to_le_bytes());
        signed.extend_from_slice(&REPORT_FLAG_SIGNED.to_le_bytes());
        signed.extend_from_slice(&reporter_pk);
        signed.extend_from_slice(&signature);
        signed.extend_from_slice(&sealed);
        let envelope = parse_report_envelope(&signed).unwrap();
        envelope.validate_static().unwrap();
        envelope.verify_reporter_signature().unwrap();
    }

    #[test]
    fn batch_verification_accepts_multiple_envelopes() {
        let key = test_signing_key(11);
        let mut first = EventHeader::default();
        let first = build_depth1_envelope(&mut first, b"one", &key, 0).unwrap();
        let mut second = EventHeader::default();
        let second = build_depth1_envelope(&mut second, b"two", &key, 0).unwrap();
        let parsed = [
            parse_event_envelope(&first).unwrap(),
            parse_event_envelope(&second).unwrap(),
        ];
        verify_depth1_batch(&parsed).unwrap();
    }
}

mod private {
    use toloo::protocol::envelope::{FLAG_HAS_REPLY, INNER_FLAG_BURN_AFTER_READ};
    use toloo::protocol::private::*;
    use toloo::protocol::types::{FlagError, TYPE_CALL_SIGNAL, TYPE_MESSAGE, TYPE_PRIVATE};

    const ALICE_PRIV: [u8; 32] = [0x11; 32];
    const BOB_PRIV: [u8; 32] = [0x22; 32];
    const SALT: [u8; 32] = [0x5a; 32];
    const TS: u64 = 1_800_000_000_000;

    fn message_inner(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(text.len() as u16).to_le_bytes());
        out.extend_from_slice(text.as_bytes());
        out.push(0);
        out.push(0);
        out
    }

    fn reply_message_inner() -> Vec<u8> {
        let mut out = vec![0x44; 36];
        out.extend_from_slice(&message_inner("reply"));
        out
    }

    fn message_header() -> PrivateInnerHeader {
        PrivateInnerHeader {
            inner_event_type: TYPE_MESSAGE,
            inner_flags: 0,
            burn_after_sec: 0,
        }
    }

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
        let header = message_header();
        let inner = message_inner("سلام Toloo 👋");
        let payload = encrypt_private(&ALICE_PRIV, &bob_pub, &SALT, TS, header, &inner).unwrap();
        assert_eq!(
            payload.len(),
            inner.len() + PRIVATE_OVERHEAD + PRIVATE_INNER_HEADER_LEN
        );

        let salt: &[u8; 32] = payload[..32].try_into().unwrap();
        let hint: &[u8; 32] = payload[32..64].try_into().unwrap();
        assert_eq!(
            recover_recipient_pub(&ALICE_PRIV, salt, hint),
            bob_pub,
            "sender can recover a one-off recipient public key from the hint"
        );

        let decoded_by_bob = decrypt_private(&BOB_PRIV, &alice_pub, &payload, TS).unwrap();
        assert_eq!(decoded_by_bob.header, header);
        assert_eq!(decoded_by_bob.inner_payload, inner);
        let decoded_by_alice = decrypt_private(&ALICE_PRIV, &bob_pub, &payload, TS).unwrap();
        assert_eq!(decoded_by_alice, decoded_by_bob);
    }

    #[test]
    fn inner_header_roundtrips_and_validates_burn_and_flags() {
        let header = PrivateInnerHeader {
            inner_event_type: TYPE_MESSAGE,
            inner_flags: INNER_FLAG_BURN_AFTER_READ | FLAG_HAS_REPLY,
            burn_after_sec: 60,
        };
        assert_eq!(header.encode(), [0x02, 0x00, 0x09, 0x00, 0x3c, 0x00]);
        assert_eq!(
            PrivateInnerHeader::decode(&header.encode()).unwrap(),
            header
        );
        header.validate().unwrap();

        let bob_pub = public_key_for(&BOB_PRIV);
        let inner = reply_message_inner();
        let payload = encrypt_private(&ALICE_PRIV, &bob_pub, &SALT, TS, header, &inner).unwrap();
        assert_eq!(
            decrypt_private(&BOB_PRIV, &public_key_for(&ALICE_PRIV), &payload, TS)
                .unwrap()
                .header,
            header
        );

        let missing_duration = PrivateInnerHeader {
            inner_event_type: TYPE_MESSAGE,
            inner_flags: INNER_FLAG_BURN_AFTER_READ,
            burn_after_sec: 0,
        };
        assert_eq!(
            missing_duration.validate(),
            Err(PrivateError::InvalidBurnAfterRead)
        );
        let stray_duration = PrivateInnerHeader {
            inner_event_type: TYPE_MESSAGE,
            inner_flags: 0,
            burn_after_sec: 5,
        };
        assert_eq!(
            stray_duration.validate(),
            Err(PrivateError::InvalidBurnAfterRead)
        );
        let nested_private = PrivateInnerHeader {
            inner_event_type: TYPE_PRIVATE,
            inner_flags: 0,
            burn_after_sec: 0,
        };
        assert_eq!(
            nested_private.validate(),
            Err(PrivateError::InvalidInnerEvent)
        );
        let unknown_event = PrivateInnerHeader {
            inner_event_type: 0x0000,
            inner_flags: 0,
            burn_after_sec: 0,
        };
        assert_eq!(
            unknown_event.validate(),
            Err(PrivateError::InvalidInnerEvent)
        );
        let reserved_flags = PrivateInnerHeader {
            inner_event_type: TYPE_MESSAGE,
            inner_flags: 0x0040,
            burn_after_sec: 0,
        };
        assert_eq!(
            reserved_flags.validate(),
            Err(PrivateError::InvalidInnerFlags(FlagError::ReservedBits))
        );
        let call_without_ephemeral = PrivateInnerHeader {
            inner_event_type: TYPE_CALL_SIGNAL,
            inner_flags: 0,
            burn_after_sec: 0,
        };
        assert_eq!(
            call_without_ephemeral.validate(),
            Err(PrivateError::InvalidInnerFlags(
                FlagError::CallSignalRequiresEphemeral
            ))
        );
    }

    #[test]
    fn rejects_tampered_ciphertext_and_oversized_inner_payload() {
        let bob_pub = public_key_for(&BOB_PRIV);
        let secret = message_inner("secret");
        let mut payload =
            encrypt_private(&ALICE_PRIV, &bob_pub, &SALT, TS, message_header(), &secret).unwrap();
        *payload.last_mut().unwrap() ^= 0xff;
        assert_eq!(
            decrypt_private(&BOB_PRIV, &public_key_for(&ALICE_PRIV), &payload, TS),
            Err(PrivateError::DecryptionFailed)
        );

        let too_large = vec![b'a'; MAX_PRIVATE_INNER_BYTES + 1];
        assert_eq!(
            encrypt_private(
                &ALICE_PRIV,
                &bob_pub,
                &SALT,
                TS,
                message_header(),
                &too_large
            ),
            Err(PrivateError::InnerPayloadTooLarge)
        );

        let max_inner = message_inner(&"a".repeat(3710));
        assert_eq!(max_inner.len(), MAX_PRIVATE_INNER_BYTES);
        let payload = encrypt_private(
            &ALICE_PRIV,
            &bob_pub,
            &SALT,
            TS,
            message_header(),
            &max_inner,
        )
        .unwrap();
        assert_eq!(payload.len(), 3800);
        assert_eq!(
            decrypt_private(&BOB_PRIV, &public_key_for(&ALICE_PRIV), &payload, TS)
                .unwrap()
                .inner_payload,
            max_inner
        );
    }

    #[test]
    fn deterministic_golden_vector_has_stable_layout() {
        let bob_pub = public_key_for(&BOB_PRIV);
        let inner = message_inner("hello");
        let payload =
            encrypt_private(&ALICE_PRIV, &bob_pub, &SALT, TS, message_header(), &inner).unwrap();
        assert_eq!(MAX_PRIVATE_INNER_BYTES, 3714);
        assert_eq!(MAX_PRIVATE_PLAINTEXT_BYTES, 3720);
        assert_eq!(PRIVATE_OVERHEAD, 80);
        assert_eq!(PRIVATE_INNER_HEADER_LEN, 6);
        assert_eq!(payload.len(), 6 + PRIVATE_OVERHEAD + inner.len());
        assert_eq!(&payload[..PRIVATE_SALT_LEN], &SALT);
        assert_eq!(
            &payload[PRIVATE_SALT_LEN..PRIVATE_SALT_LEN + PRIVATE_HINT_LEN],
            &recipient_hint(&ALICE_PRIV, &SALT, &bob_pub)
        );
    }

    #[test]
    fn rotating_dm_tag_is_eight_bytes_zero_padded_and_day_scoped() {
        let pair_key = [0x33; 32];
        assert_eq!(day_epoch(0), 0);
        assert_eq!(day_epoch(DM_TAG_EPOCH_MS * 20_000 + 1), 20_000);
        let tag = rotating_dm_tag(&pair_key, 20_000);
        assert_eq!(&tag[8..], &[0u8; 24]);
        assert_ne!(&tag[..8], &[0u8; 8]);
        assert_eq!(tag, rotating_dm_tag(&pair_key, 20_000));
        assert_ne!(tag, rotating_dm_tag(&pair_key, 20_001));
        assert_ne!(tag, rotating_dm_tag(&[0x34; 32], 20_000));
    }
}

mod budget {
    use toloo::protocol::budget::*;

    #[test]
    fn golden_public_budget_vectors() {
        let empty = measure_message_budget("", ChatMode::PublicRoom);
        assert_eq!(empty.text_bytes, 0);
        assert_eq!(empty.parts, 1);
        assert_eq!(empty.payload_bytes, 0);
        assert_eq!(empty.ratio, 0.0);
        assert_eq!(PUBLIC_MAX_PLAINTEXT_BYTES, 3796);
        assert_eq!(PUBLIC_MAX_PAYLOAD_BYTES, 3800);

        let ascii = "a".repeat(PUBLIC_MAX_PLAINTEXT_BYTES);
        let full = measure_message_budget(&ascii, ChatMode::PublicRoom);
        assert_eq!(full.text_bytes, 3796);
        assert_eq!(full.parts, 1);
        assert_eq!(full.payload_bytes, 3800);
        assert_eq!(full.max_plaintext_bytes, 3796);
        assert_eq!(full.max_payload_bytes, 3800);
        assert_eq!(full.ratio, 1.0);
        assert!(!full.exceeded);
        assert!(full.is_warning());
        assert!(full.is_exceeded());

        let over = format!("{ascii}b");
        let split = measure_message_budget(&over, ChatMode::PublicRoom);
        assert_eq!(split.parts, 2);
        assert_eq!(split.payload_bytes, 1 + 4);
        assert!(split.exceeded);
        assert_eq!(split.parts_label(), "2 messages");
    }

    #[test]
    fn utf8_emoji_counts_as_four_bytes() {
        let status = measure_message_budget("🚀", ChatMode::PublicRoom);
        assert_eq!(status.text_bytes, 4);
        assert_eq!(status.payload_bytes, 4 + 4);
    }

    #[test]
    fn golden_dm_budget_vectors_include_inner_header_and_crypto_overhead() {
        assert_eq!(DM_MAX_PLAINTEXT_BYTES, 3710);
        let one = "a".repeat(100);
        let status = measure_message_budget(&one, ChatMode::PrivateDm);
        assert_eq!(status.text_bytes, 100);
        assert_eq!(status.payload_bytes, 100 + 90);
        assert_eq!(status.parts, 1);
        assert_eq!(status.max_plaintext_bytes, 3710);
        assert_eq!(status.max_payload_bytes, 3800);

        let full = "a".repeat(3710);
        let full = measure_message_budget(&full, ChatMode::PrivateDm);
        assert_eq!(full.parts, 1);
        assert_eq!(full.payload_bytes, 3800);
        assert_eq!(full.ratio, 1.0);

        let over = "a".repeat(3711);
        let over = measure_message_budget(&over, ChatMode::PrivateDm);
        assert_eq!(over.parts, 2);
        assert!(over.exceeded);
        assert_eq!(over.payload_bytes, 1 + 90);
    }

    #[test]
    fn warning_threshold_is_eighty_eight_percent() {
        let below = measure_message_budget(&"a".repeat(3800 * 87 / 100), ChatMode::PublicRoom);
        assert!(!below.is_warning());
        let above = measure_message_budget(&"a".repeat(3800 * 89 / 100), ChatMode::PublicRoom);
        assert!(above.is_warning());
    }
}

mod asset {
    use toloo::protocol::asset::*;

    fn source(urls: &[&str]) -> AssetSource {
        AssetSource::new(
            [0x42; 32],
            ASSET_FORMAT_WEBP,
            Vec::new(),
            urls.iter().map(|url| (*url).to_owned()).collect(),
        )
        .unwrap()
    }

    #[test]
    fn asset_source_binary_layout_roundtrips_and_rejects_bad_inputs() {
        let urls = [
            "tl/logo.webp",
            "https://example.org/a",
            "http://example.org/b",
            "npm/pkg@1.2.3/file.js",
        ];
        let original = source(&urls);
        let encoded = original.encode().unwrap();
        assert_eq!(encoded[32], ASSET_FORMAT_WEBP);
        assert_eq!(encoded[33], 0);
        assert_eq!(encoded[34], 4);
        assert_eq!(AssetSource::parse(&encoded).unwrap(), original);
        assert_eq!(
            AssetSource::parse(&encoded[..encoded.len() - 1]),
            Err(AssetError::Truncated)
        );
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            AssetSource::parse(&trailing),
            Err(AssetError::TrailingBytes)
        );

        assert_eq!(
            AssetSource::new([0; 32], ASSET_FORMAT_WEBP, Vec::new(), Vec::new()),
            Err(AssetError::InvalidMirrorCount)
        );
        assert_eq!(
            AssetSource::new(
                [0; 32],
                ASSET_FORMAT_WEBP,
                Vec::new(),
                vec!["https://a.example/x".to_owned(); 5]
            ),
            Err(AssetError::InvalidMirrorCount)
        );
        assert_eq!(
            AssetSource::new([0; 32], ASSET_FORMAT_WEBP, Vec::new(), vec![String::new()]),
            Err(AssetError::EmptyUrl)
        );
        let long_url = format!("https://example.org/{}", "x".repeat(2040));
        assert!(long_url.len() > MAX_URL_BYTES);
        assert_eq!(
            AssetSource::new([0; 32], ASSET_FORMAT_WEBP, Vec::new(), vec![long_url]),
            Err(AssetError::UrlTooLong)
        );
        assert_eq!(
            AssetSource::new(
                [0; 32],
                ASSET_FORMAT_WEBP,
                Vec::new(),
                vec!["ftp://example.org/x".to_owned()]
            ),
            Err(AssetError::InvalidSource)
        );
        assert_eq!(
            AssetSource::new(
                [0; 32],
                ASSET_FORMAT_WEBP,
                vec![1; 24],
                vec!["tl/a".to_owned()]
            ),
            Err(AssetError::InvalidThumbhashLength)
        );
        assert_eq!(
            AssetSource::new(
                [0; 32],
                ASSET_FORMAT_WEBP,
                vec![1; 41],
                vec!["tl/a".to_owned()]
            ),
            Err(AssetError::InvalidThumbhashLength)
        );
        assert_eq!(
            AssetSource::new(
                [0; 32],
                ASSET_FORMAT_JSON,
                vec![1; 25],
                vec!["tl/a".to_owned()]
            ),
            Err(AssetError::JsonMustOmitThumbhash)
        );
        assert_eq!(
            AssetSource::new([0; 32], 0x7f, Vec::new(), vec!["tl/a".to_owned()]),
            Err(AssetError::InvalidFormat)
        );
        assert_eq!(AssetSource::parse(&[0; 34]), Err(AssetError::Truncated));
    }

    #[test]
    fn thumbhash_encoder_and_decoder_produce_alpha_and_opaque_previews() {
        let opaque = encode_thumbhash_rgba(
            2,
            2,
            &[
                255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 255, 255,
            ],
        )
        .unwrap();
        assert_eq!(opaque.len(), 25);
        let alpha = encode_thumbhash_rgba(
            2,
            2,
            &[
                255, 0, 0, 255, 0, 255, 0, 128, 0, 0, 255, 64, 255, 255, 255, 0,
            ],
        )
        .unwrap();
        assert!(alpha.len() >= 25 && alpha.len() <= 40);
        assert_eq!(decode_thumbhash_rgba(&alpha).unwrap().len(), 32 * 32 * 4);
        assert!(validate_thumbhash(&opaque).is_ok());
        assert!(validate_thumbhash(&[0u8; 24]).is_err());
        assert_eq!(
            encode_thumbhash_rgba(2, 2, &[0; 4]),
            Err(AssetError::InvalidThumbhash)
        );
    }

    #[test]
    fn asset_source_expansions_are_deterministic_and_https_first() {
        let original = source(&[
            "http://plain.example/x",
            "gh/alice/repo@v1/src/a.png",
            "npm/lib@2.0/index.js",
            "tl/icon.webp",
        ]);
        let expanded = original.expand().unwrap();
        assert_eq!(
            expanded,
            vec![
                "https://raw.githubusercontent.com/alice/repo/v1/src/a.png",
                "https://cdn.jsdelivr.net/gh/alice/repo@v1/src/a.png",
                "https://cdn.jsdelivr.net/npm/lib@2.0/index.js",
                "https://unpkg.com/lib@2.0/index.js",
                "https://toloo.org/icon.webp",
                "https://toloo.org/icon.webp",
                "http://plain.example/x",
            ]
        );
        assert_eq!(
            expand_source("gh/alice/repo/src/a.png").unwrap(),
            vec![
                "https://raw.githubusercontent.com/alice/repo/HEAD/src/a.png",
                "https://cdn.jsdelivr.net/gh/alice/repo/src/a.png",
            ]
        );
        assert_eq!(
            expand_source("npm/lib/index.js").unwrap(),
            vec![
                "https://cdn.jsdelivr.net/npm/lib/index.js",
                "https://unpkg.com/lib/index.js",
            ]
        );
        assert_eq!(
            expand_source("https://example.org/x").unwrap(),
            vec!["https://example.org/x"]
        );
        assert_eq!(
            expand_source("http://example.org/x").unwrap(),
            vec!["http://example.org/x"]
        );
        assert_eq!(
            expand_source("ftp://example.org/x"),
            Err(AssetError::InvalidSource)
        );
    }

    #[test]
    fn text_roundtrips_with_style_link_code_and_custom_emoji_entities() {
        let emoji_asset = source(&["tl/emoji.webp"]).encode().unwrap();
        let text = "Hello world code";
        let entities = vec![
            ParsedTextEntity {
                offset: 0,
                len: 5,
                kind: EntityKind::Bold,
                extra: b"",
            },
            ParsedTextEntity {
                offset: 6,
                len: 5,
                kind: EntityKind::ExplicitLink,
                extra: b"https://example.org",
            },
            ParsedTextEntity {
                offset: 12,
                len: 4,
                kind: EntityKind::CodeBlock,
                extra: b"rust",
            },
        ];
        let message = ParsedText { text, entities };
        let encoded = message.encode().unwrap();
        assert_eq!(ParsedText::parse(&encoded).unwrap(), message);

        let (prefix, used) = ParsedText::parse_prefix(&encoded).unwrap();
        assert_eq!(used, encoded.len());
        assert_eq!(prefix, message);
        let mut with_trailer = encoded.clone();
        with_trailer.extend_from_slice(b"has_media");
        let (_, prefix_used) = ParsedText::parse_prefix(&with_trailer).unwrap();
        assert_eq!(prefix_used, encoded.len());
        assert_eq!(
            ParsedText::parse(&with_trailer),
            Err(TextError::TrailingBytes)
        );

        let emoji_message = ParsedText {
            text: "Hi 👍",
            entities: vec![ParsedTextEntity {
                offset: 3,
                len: 4,
                kind: EntityKind::CustomEmoji,
                extra: &emoji_asset,
            }],
        };
        assert_eq!(
            ParsedText::parse(&emoji_message.encode().unwrap()).unwrap(),
            emoji_message
        );
    }

    #[test]
    fn text_table_validation_checks_shape_ordering_and_boundaries() {
        let table_extra = [1u8, 2, 2, 0, 6, 0];
        let table = ParsedText {
            text: "abcdef",
            entities: vec![ParsedTextEntity {
                offset: 0,
                len: 6,
                kind: EntityKind::Table,
                extra: &table_extra,
            }],
        };
        let encoded = table.encode().unwrap();
        assert_eq!(ParsedText::parse(&encoded).unwrap(), table);

        let bad_rows = [0u8, 1, 0, 0];
        assert_eq!(
            (ParsedText {
                text: "abcdef",
                entities: vec![ParsedTextEntity {
                    offset: 0,
                    len: 6,
                    kind: EntityKind::Table,
                    extra: &bad_rows,
                }],
            })
            .encode(),
            Err(TextError::InvalidTable)
        );
        let bad_cols = [1u8, 17, 0, 0, 0, 0];
        assert_eq!(
            (ParsedText {
                text: "abcdef",
                entities: vec![ParsedTextEntity {
                    offset: 0,
                    len: 6,
                    kind: EntityKind::Table,
                    extra: &bad_cols,
                }],
            })
            .validate(),
            Err(TextError::InvalidTable)
        );
        let bad_len = [1u8, 2, 2, 0];
        assert_eq!(
            (ParsedText {
                text: "abcdef",
                entities: vec![ParsedTextEntity {
                    offset: 0,
                    len: 6,
                    kind: EntityKind::Table,
                    extra: &bad_len,
                }],
            })
            .validate(),
            Err(TextError::InvalidTable)
        );
        let non_monotonic = [1u8, 2, 6, 0, 2, 0];
        assert_eq!(
            (ParsedText {
                text: "abcdef",
                entities: vec![ParsedTextEntity {
                    offset: 0,
                    len: 6,
                    kind: EntityKind::Table,
                    extra: &non_monotonic,
                }],
            })
            .validate(),
            Err(TextError::InvalidTable)
        );
        let outside = [1u8, 1, 7, 0];
        assert_eq!(
            (ParsedText {
                text: "abcdef",
                entities: vec![ParsedTextEntity {
                    offset: 0,
                    len: 6,
                    kind: EntityKind::Table,
                    extra: &outside,
                }],
            })
            .validate(),
            Err(TextError::InvalidTable)
        );
        let mid_char = [1u8, 1, 1, 0];
        assert_eq!(
            (ParsedText {
                text: "éa",
                entities: vec![ParsedTextEntity {
                    offset: 0,
                    len: 3,
                    kind: EntityKind::Table,
                    extra: &mid_char,
                }],
            })
            .validate(),
            Err(TextError::InvalidTable)
        );
    }

    #[test]
    fn text_rejects_invalid_spans_kinds_extras_and_counts() {
        assert_eq!(
            (ParsedText {
                text: "abc",
                entities: vec![
                    ParsedTextEntity {
                        offset: 0,
                        len: 2,
                        kind: EntityKind::Bold,
                        extra: b"",
                    },
                    ParsedTextEntity {
                        offset: 1,
                        len: 2,
                        kind: EntityKind::Italic,
                        extra: b"",
                    },
                ],
            })
            .validate(),
            Err(TextError::EntitiesNotSortedOrOverlapping)
        );
        assert_eq!(
            (ParsedText {
                text: "é",
                entities: vec![ParsedTextEntity {
                    offset: 1,
                    len: 1,
                    kind: EntityKind::Bold,
                    extra: b"",
                }],
            })
            .validate(),
            Err(TextError::EntityNotCharBoundary)
        );
        assert_eq!(
            (ParsedText {
                text: "a",
                entities: vec![ParsedTextEntity {
                    offset: 0,
                    len: 2,
                    kind: EntityKind::Bold,
                    extra: b"",
                }],
            })
            .validate(),
            Err(TextError::EntityOutOfBounds)
        );
        assert_eq!(
            ParsedText::parse(&[1, 0, b'a', 1, 0, 0, 1, 0, 0x0b, 0, 0]),
            Err(TextError::UnknownEntityKind(0x0b))
        );
        assert_eq!(
            (ParsedText {
                text: "a",
                entities: vec![ParsedTextEntity {
                    offset: 0,
                    len: 1,
                    kind: EntityKind::Bold,
                    extra: b"x",
                }],
            })
            .validate(),
            Err(TextError::InvalidExtra)
        );
        assert_eq!(
            (ParsedText {
                text: "a",
                entities: vec![ParsedTextEntity {
                    offset: 0,
                    len: 1,
                    kind: EntityKind::ExplicitLink,
                    extra: b"",
                }],
            })
            .validate(),
            Err(TextError::InvalidExtra)
        );
        assert_eq!(
            (ParsedText {
                text: "a",
                entities: vec![ParsedTextEntity {
                    offset: 0,
                    len: 1,
                    kind: EntityKind::CustomEmoji,
                    extra: b"",
                }],
            })
            .validate(),
            Err(TextError::InvalidAssetSource(AssetError::Truncated))
        );

        let too_many = vec![
            ParsedTextEntity {
                offset: 0,
                len: 0,
                kind: EntityKind::Bold,
                extra: b"",
            };
            256
        ];
        assert_eq!(
            (ParsedText {
                text: "",
                entities: too_many,
            })
            .encode(),
            Err(TextError::TooManyEntities)
        );
        let huge = "a".repeat(65_536);
        assert_eq!(
            (ParsedText {
                text: &huge,
                entities: Vec::new(),
            })
            .encode(),
            Err(TextError::TextTooLong)
        );
        assert_eq!(ParsedText::parse(&[5, 0, b'a']), Err(TextError::Truncated));
        assert_eq!(
            ParsedText::parse(&[1, 0, 0xff, 0]),
            Err(TextError::InvalidUtf8)
        );
    }
}

mod dictionary {
    use toloo::protocol::{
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
    use toloo::transport::stealth::*;

    #[test]
    fn generated_config_roundtrips_through_invite_uri_and_key_file() {
        let config = RelayConfig::generate("relay.example.org", 443).unwrap();
        let uri = config.invite_uri();
        assert!(uri.starts_with("fanak://relay/relay.example.org:443?pk="));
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

mod layers {
    #[test]
    fn protocol_api_and_transport_layers_expose_independent_versions() {
        assert_eq!(
            toloo::transport::TOLOO_TRANSPORT_NAME,
            "Toloo Stealth Transport"
        );
        assert_eq!(toloo::transport::TOLOO_TRANSPORT_VERSION, 1);
        assert_eq!(toloo::api::TOLOO_API_NAME, "Toloo Relay API");
        assert_eq!(toloo::api::TOLOO_API_VERSION, 1);
        assert_eq!(toloo::protocol::PROTOCOL_VERSION, 1);
    }
}

mod noise {
    use toloo::transport::noise::*;
    use toloo::transport::stealth::{FRAME_TYPE_DATA, FrameHeader, RelayConfig};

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

mod multi_server_protocol {
    use ed25519_dalek::SigningKey;
    use toloo::protocol::envelope::build_statement_envelope;
    use toloo::protocol::identity::IdentityKind;
    use toloo::protocol::rendezvous::{
        RENDEZVOUS_K, dm_inbox_servers, rendezvous_score, stripe_write_targets, top_k_servers,
        top_k_servers_with_homes,
    };
    use toloo::protocol::sequencing::{
        MERGE_ENVELOPE_LEN, MergeEnvelope, PrivateSequenceMeta, ROOM_SEQUENCER_CERT_LEN,
        ROOM_SEQUENCER_MAX_LEASE_MS, ROOM_SEQUENCER_MIN_LEASE_MS, RoomGenesis, RoomSequence,
        RoomSequencerCert, SeqRange, SequenceError, SequenceObservation, SequenceTracker,
        SequencerState, tail_first_slice,
    };
    use toloo::protocol::types::{TYPE_ROOM_GENESIS, TYPE_ROOM_MERGE, TYPE_ROOM_SEQUENCER_CERT};
    use toloo::protocol::validation::parse_validated_envelope;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn rendezvous_top3_is_deterministic_and_honors_home_hints_and_striping() {
        let reachable: Vec<[u8; 32]> = (1u8..=12)
            .map(|seed| key(seed).verifying_key().to_bytes())
            .collect();
        let target = [0x42; 32];
        let first = top_k_servers(&target, &reachable, RENDEZVOUS_K);
        let second = top_k_servers(&target, &reachable, RENDEZVOUS_K);
        assert_eq!(first, second);
        assert_eq!(first.len(), 3);
        assert_ne!(first[0], first[1]);
        assert!(
            first
                .windows(2)
                .all(|pair| rendezvous_score(&target, &pair[0])
                    >= rendezvous_score(&target, &pair[1]))
        );

        let hint = reachable[11];
        let with_hint = top_k_servers_with_homes(&target, &reachable, &[hint], RENDEZVOUS_K);
        assert_eq!(with_hint[0], hint);
        assert_eq!(with_hint.len(), 3);
        let dm = dm_inbox_servers(&target, &reachable, &[hint]);
        assert_eq!(dm[0], hint);
        let stripe = stripe_write_targets(&target, &reachable, &[hint]);
        assert!(stripe.len() >= 2);
        assert!(stripe.len() <= 3);
        assert_eq!(stripe[0], hint);
    }

    #[test]
    fn room_sequencer_cert_enforces_lease_dual_signatures_and_epoch_supersession() {
        let issued = 1_800_000_000_000u64;
        let now = issued + 10_000;
        let owner = key(51);
        let server = key(52);
        let room = [0x11; 32];
        let sequencer_pk = server.verifying_key().to_bytes();

        let cert = RoomSequencerCert::new_signed(
            room,
            &owner,
            &server,
            1,
            issued,
            issued + 365 * 24 * 60 * 60 * 1000,
        )
        .unwrap();
        cert.verify_at(
            now,
            Some(owner.verifying_key().to_bytes()),
            Some(sequencer_pk),
        )
        .unwrap();
        assert_eq!(cert.encode().len(), ROOM_SEQUENCER_CERT_LEN);
        assert_eq!(RoomSequencerCert::parse(&cert.encode()).unwrap(), cert);

        assert_eq!(
            RoomSequencerCert::new_unsigned(
                room,
                &owner,
                sequencer_pk,
                1,
                issued,
                issued + ROOM_SEQUENCER_MIN_LEASE_MS - 1,
            ),
            Err(SequenceError::InvalidLease)
        );
        let max_lease = RoomSequencerCert::new_unsigned(
            room,
            &owner,
            sequencer_pk,
            1,
            issued,
            issued + ROOM_SEQUENCER_MAX_LEASE_MS,
        )
        .unwrap();
        assert!(
            max_lease.verify_at(now, None, None).is_err(),
            "unsigned cert rejected"
        );

        let mut state = SequencerState::new(room);
        assert_eq!(state.stamp([1; 32]), Err(SequenceError::NotAuthorized));
        state
            .install_cert(
                cert.clone(),
                now,
                Some(owner.verifying_key().to_bytes()),
                Some(sequencer_pk),
            )
            .unwrap();
        let first = state.stamp([0xaa; 32]).unwrap();
        assert_eq!(first, RoomSequence::sequenced(0, [0; 32]));
        let second = state.stamp([0xbb; 32]).unwrap();
        assert_eq!(second, RoomSequence::sequenced(1, [0xaa; 32]));
        let branch = state.unsequenced_branch_tip();
        assert!(!branch.is_sequenced());
        assert_eq!(branch.prev_eid, [0xbb; 32]);

        // Instant emergency superseding before the old cert expires requires a
        // strictly higher epoch and a new dual-signed cert.
        let replacement_server = key(53);
        let mut next = RoomSequencerCert::new_signed(
            room,
            &owner,
            &replacement_server,
            2,
            issued + 100,
            issued + ROOM_SEQUENCER_MAX_LEASE_MS + 100,
        )
        .unwrap();
        state
            .install_cert(
                next.clone(),
                now,
                Some(owner.verifying_key().to_bytes()),
                Some(replacement_server.verifying_key().to_bytes()),
            )
            .unwrap();
        assert_eq!(state.cert().unwrap().sequencer_epoch, 2);
        next.sequencer_epoch = 1;
        next.sign_both(&owner, &replacement_server).unwrap();
        assert_eq!(
            RoomSequencerCert::verify_supersession(&cert, &next, now, None, None),
            Err(SequenceError::EpochNotMonotonic)
        );

        let mut tampered = cert;
        tampered.owner_sig[0] ^= 0x01;
        assert_eq!(
            tampered.verify_at(now, None, None),
            Err(SequenceError::InvalidSignature)
        );
    }

    #[test]
    fn causal_gap_private_acks_and_partition_merge_envelopes_work() {
        let mut tracker = SequenceTracker::default();
        assert_eq!(
            tracker.observe_room(RoomSequence::sequenced(0, [0; 32]), [1; 32]),
            Ok(SequenceObservation::Accepted)
        );
        assert_eq!(
            tracker.observe_room(RoomSequence::sequenced(2, [1; 32]), [3; 32]),
            Ok(SequenceObservation::Gap(SeqRange {
                from_seq: 1,
                to_seq: 1
            }))
        );
        assert_eq!(
            tracker.pending_gaps(),
            vec![SeqRange {
                from_seq: 1,
                to_seq: 1
            }]
        );
        assert_eq!(
            tracker.observe_room(RoomSequence::sequenced(1, [1; 32]), [2; 32]),
            Ok(SequenceObservation::Filled)
        );
        assert!(tracker.pending_gaps().is_empty());
        assert_eq!(tracker.expected_room_seq(), 3);
        assert_eq!(
            tracker.observe_room(RoomSequence::sequenced(2, [2; 32]), [3; 32]),
            Ok(SequenceObservation::Duplicate)
        );
        assert_eq!(
            tracker.observe_room(RoomSequence::unsequenced([4; 32]), [5; 32]),
            Ok(SequenceObservation::UnsequencedBranch([4; 32]))
        );
        assert!(tracker.branch_tips().contains(&[4; 32]));

        let meta0 = PrivateSequenceMeta {
            sender_seq: 0,
            prev_eid: [0; 32],
            ack_peer_seq: 0,
        };
        let meta2 = PrivateSequenceMeta {
            sender_seq: 2,
            prev_eid: [0x22; 32],
            ack_peer_seq: 1,
        };
        let meta1 = PrivateSequenceMeta {
            sender_seq: 1,
            prev_eid: [0x11; 32],
            ack_peer_seq: 4,
        };
        assert_eq!(PrivateSequenceMeta::parse(&meta2.encode()).unwrap(), meta2);
        assert_eq!(
            tracker.observe_private(&meta0, [0x10; 32]),
            Ok(SequenceObservation::Accepted)
        );
        assert_eq!(
            tracker.observe_private(&meta2, [0x12; 32]),
            Ok(SequenceObservation::Gap(SeqRange {
                from_seq: 1,
                to_seq: 1
            }))
        );
        assert_eq!(
            tracker.observe_private(&meta1, [0x11; 32]),
            Ok(SequenceObservation::Filled)
        );
        assert_eq!(tracker.peer_ack_for(2), Some(1));
        assert!(tracker.outbox_delivered(2, 2));
        assert!(!tracker.outbox_delivered(5, 2));
        assert!(meta1.acked_through(3));

        let room = [0x33; 32];
        let global_tip = [0x44; 32];
        let domestic_tip = [0x55; 32];
        let merge = MergeEnvelope::new_signed(
            room,
            global_tip,
            domestic_tip,
            10,
            4,
            1_800_000_000_000,
            &key(61),
        )
        .unwrap();
        assert!(merge.references_tips(global_tip, domestic_tip));
        merge.verify().unwrap();
        assert_eq!(merge.encode().len(), MERGE_ENVELOPE_LEN);
        assert_eq!(MergeEnvelope::parse(&merge.encode()).unwrap(), merge);

        // Tail-first pagination and ring-buffer GapReset signaling.
        assert_eq!(
            tail_first_slice(10, 100, None, 5).unwrap(),
            SeqRange {
                from_seq: 96,
                to_seq: 100
            }
        );
        assert_eq!(
            tail_first_slice(10, 100, Some(96), 5).unwrap(),
            SeqRange {
                from_seq: 91,
                to_seq: 95
            }
        );
        assert_eq!(
            tail_first_slice(10, 100, Some(9), 5).unwrap_err(),
            (10, 100, Some(9))
        );
    }

    #[test]
    fn room_genesis_and_new_room_statements_validate_as_signed_envelopes() {
        let owner = key(71);
        let server = key(72);
        let room = [0x91; 32];
        let genesis = RoomGenesis::new_signed(
            room,
            &owner,
            IdentityKind::Organization,
            1_800_000_000_000,
            vec![server.verifying_key().to_bytes()],
        )
        .unwrap();
        genesis.verify().unwrap();
        let encoded_genesis = genesis.encode().unwrap();
        assert_eq!(RoomGenesis::parse(&encoded_genesis).unwrap(), genesis);
        let statements = build_statement_envelope(
            TYPE_ROOM_GENESIS,
            1,
            1_800_000_000_000,
            &encoded_genesis,
            &owner,
        )
        .unwrap();
        parse_validated_envelope(&statements, None).unwrap();

        let cert = RoomSequencerCert::new_signed(
            room,
            &owner,
            &server,
            1,
            1_800_000_000_000,
            1_800_000_000_000 + ROOM_SEQUENCER_MIN_LEASE_MS,
        )
        .unwrap();
        let cert_envelope = build_statement_envelope(
            TYPE_ROOM_SEQUENCER_CERT,
            1,
            1_800_000_000_000,
            &cert.encode(),
            &server,
        )
        .unwrap();
        parse_validated_envelope(&cert_envelope, None).unwrap();

        let merge = MergeEnvelope::new_signed(
            room,
            [0x11; 32],
            [0x22; 32],
            1,
            1,
            1_800_000_000_000,
            &owner,
        )
        .unwrap();
        let merge_envelope = build_statement_envelope(
            TYPE_ROOM_MERGE,
            1,
            1_800_000_000_000,
            &merge.encode(),
            &owner,
        )
        .unwrap();
        parse_validated_envelope(&merge_envelope, None).unwrap();
    }
}

mod proxy_and_path_routing {
    use toloo::transport::path::{
        PATH_COOLDOWN_BACKOFF_SECS, PathKey, PathScoreEntry, PathScoreTable,
    };
    use toloo::transport::proxy::{
        ProxyEndpoint, ProxyList, ProxyScheme, encode_http_connect_request,
        encode_socks5_remote_request,
    };

    #[test]
    fn proxy_uris_support_direct_socks5_socks5h_and_http_connect() {
        let direct = ProxyEndpoint::parse("direct").unwrap();
        assert_eq!(direct.scheme, ProxyScheme::Direct);
        assert!(!direct.resolves_dns_remotely());

        let socks5 = ProxyEndpoint::parse("socks5://127.0.0.1:1080").unwrap();
        assert_eq!(socks5.scheme, ProxyScheme::Socks5);
        assert!(!socks5.resolves_dns_remotely());
        let socks5h = ProxyEndpoint::parse("socks5h://user:pass@[2001:db8::1]:9050").unwrap();
        assert_eq!(socks5h.scheme, ProxyScheme::Socks5h);
        assert!(socks5h.resolves_dns_remotely());
        assert_eq!(socks5h.username.as_deref(), Some("user"));
        assert_eq!(socks5h.password.as_deref(), Some("pass"));
        assert_eq!(socks5h.host, "2001:db8::1");
        assert_eq!(socks5h.port, 9050);

        let http = ProxyEndpoint::parse("http://proxy.example:8080").unwrap();
        assert_eq!(http.scheme, ProxyScheme::HttpConnect);
        assert_ne!(socks5.proxy_id(), socks5h.proxy_id());
        assert_ne!(direct.proxy_id(), http.proxy_id());
        assert_eq!(ProxyEndpoint::parse(&http.canonical_uri()).unwrap(), http);

        let list = ProxyList::parse_text(
            "# imported server proxies\ndirect\nsocks5h://resolver.example:1080\n",
        )
        .unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list.socks5h_remote_dns_count(), 1);
        let with_direct = ProxyList::default().with_direct();
        assert_eq!(with_direct.len(), 1);

        let socks_request = encode_socks5_remote_request("chat.example", 443).unwrap();
        assert_eq!(&socks_request[..5], &[0x05, 0x01, 0x00, 0x03, 12]);
        assert_eq!(&socks_request[5..17], b"chat.example");
        assert_eq!(&socks_request[17..], &443u16.to_be_bytes());
        let http_request = encode_http_connect_request("chat.example", 443);
        assert!(
            String::from_utf8(http_request)
                .unwrap()
                .starts_with("CONNECT chat.example:443 HTTP/1.1\r\n")
        );
    }

    #[test]
    fn path_scores_use_exponential_backoff_hot_resume_and_stale_pruning() {
        assert_eq!(PATH_COOLDOWN_BACKOFF_SECS, [5, 30, 300, 1800]);
        let now = 1_800_000_000i64;
        let proxy = ProxyEndpoint::parse("socks5h://p.example:1080").unwrap();
        let key = PathKey::new(proxy.proxy_id(), [0x77; 32]);
        let mut table = PathScoreTable::new();
        let entry = table.record_success(key, now, 120);
        assert_eq!(entry.ewma_rtt_ms, 120);
        assert!(entry.is_hot(now + 4 * 3600 - 1));
        assert!(!entry.is_hot(now + 4 * 3600));

        let first = table.record_failure(key, now);
        assert_eq!(first, now + 5);
        assert!(table.get(&key).unwrap().is_in_cooldown(now));
        assert_eq!(table.record_failure(key, now), now + 30);
        assert_eq!(table.record_failure(key, now), now + 300);
        assert_eq!(table.record_failure(key, now), now + 1800);
        assert_eq!(table.record_failure(key, now), now + 1800);
        assert_eq!(table.get(&key).unwrap().consecutive_failures, 5);
        assert_eq!(table.top_hot(now, 5).len(), 0);
        let recovered = table.record_success(key, now + 1801, 90);
        assert_eq!(recovered.consecutive_failures, 0);
        assert_eq!(
            table.top_hot(now + 1801, 2),
            vec![key],
            "recovered path is hot and selectable"
        );

        // Historical alive ranking for a specific server can exclude tried proxies.
        let other_proxy = ProxyEndpoint::parse("http://p2.example:8080").unwrap();
        let other_key = PathKey::new(other_proxy.proxy_id(), [0x77; 32]);
        table.record_success(other_key, now + 1801, 40);
        let top = table.top_for_server(&[0x77; 32], now + 1900, 2, &[]);
        assert_eq!(top.first(), Some(&other_key));
        let exclude = [other_key.proxy_id];
        let next = table.top_for_server(&[0x77; 32], now + 1900, 2, &exclude);
        assert_eq!(next, vec![key]);

        let mut snapshot = table;
        snapshot.insert(
            PathKey::new([9; 16], [8; 32]),
            PathScoreEntry {
                ewma_rtt_ms: 50,
                ewma_loss_bps: 0,
                consecutive_failures: 0,
                last_success_unix: now - 31 * 24 * 3600,
                cooldown_until_unix: 0,
            },
        );
        assert_eq!(snapshot.prune_stale(now), 1);
        let bytes = snapshot.encode_snapshot().unwrap();
        assert_eq!(PathScoreTable::decode_snapshot(&bytes).unwrap(), snapshot);
    }
}

mod chunk_auth {
    use ed25519_dalek::SigningKey;
    use toloo::protocol::chunk::*;

    fn descriptor(segment_id: u64, offset: u64, checksum: [u8; 32]) -> ChunkDescriptor {
        ChunkDescriptor {
            room_or_tag: [0x44; 32],
            room_epoch: 21_000,
            manifest_root: [0; 32],
            segment_id,
            bucket_day: 21_000,
            stream_id: [0x44; 32],
            min_timestamp_ms: 1_814_400_000_000,
            max_timestamp_ms: 1_814_400_001_000,
            chunk_offset: offset,
            stored_len: 1024,
            raw_len: 2048,
            record_count: 4,
            compressed: true,
            stored_checksum: checksum,
            merkle_root: [0x77; 32],
        }
    }

    #[test]
    fn manifest_signs_descriptors_and_rejects_substitution() {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let descs = vec![
            descriptor(1, 4096, [0x11; 32]),
            descriptor(1, 8192, [0x22; 32]),
            descriptor(2, 4096, [0x33; 32]),
        ];
        let mut manifest = RoomChunkManifest::new([0x44; 32], 21_000, descs.clone()).unwrap();
        manifest.sign(&key).unwrap();
        manifest.verify(None).unwrap();
        manifest
            .verify(Some(key.verifying_key().to_bytes()))
            .unwrap();
        manifest.verify(Some([0x99; 32])).unwrap_err();

        for index in 0..descs.len() {
            let leaf = &manifest.descriptors[index];
            let proof = manifest.proof(index).unwrap();
            RoomChunkManifest::verify_proof(leaf, manifest.manifest_root, &proof).unwrap();
            let auth = AuthenticatedChunkDescriptor::sign(leaf.clone(), &key).unwrap();
            auth.verify(
                Some(key.verifying_key().to_bytes()),
                Some(manifest.manifest_root),
            )
            .unwrap();
            let mut bad = auth.clone();
            bad.descriptor.stored_checksum[0] ^= 1;
            assert!(bad.verify(None, None).is_err());
        }

        let mut swapped = manifest.descriptors[0].clone();
        swapped.stored_checksum = [0x99; 32];
        manifest.verify_descriptor(&swapped, None).unwrap_err();
        let auth =
            AuthenticatedChunkDescriptor::sign(manifest.descriptors[0].clone(), &key).unwrap();
        auth.verify(None, Some([0x55; 32])).unwrap_err();
    }
}

mod websocket_and_proxy_dial {
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    use toloo::transport::proxy_dial::*;
    use toloo::transport::stealth::{RelayConfig, UriTransport};
    use toloo::transport::ws::{WebSocket, ws_accept_key};

    #[test]
    fn websocket_accept_key_matches_rfc6455_vector_and_binary_echo_works() {
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut ws = WebSocket::accept(stream).unwrap();
            let first = ws.recv_binary().unwrap().unwrap();
            assert_eq!(first, b"hello websocket");
            ws.send_binary(b"echo").unwrap();
            let second = ws.recv_binary().unwrap().unwrap();
            assert_eq!(second, b"fragmented");
        });
        let stream = TcpStream::connect(addr).unwrap();
        let mut ws = WebSocket::connect(stream, "localhost", "/").unwrap();
        ws.send_binary(b"hello websocket").unwrap();
        assert_eq!(ws.recv_binary().unwrap().unwrap(), b"echo");
        ws.send_binary(b"fragmented").unwrap();
        drop(ws);
        server.join().unwrap();
    }

    #[test]
    fn proxy_dial_npsk0_native_and_websocket_flights_roundtrip_with_ssrf_and_replay() {
        let proxy = RelayConfig::generate("proxy.example", 9443).unwrap();
        let timestamp = 1_800_000_000_000u64;
        let header = ProxyDialHeader::new(
            PROXY_TARGET_STEALTH_TCP,
            [0x77; 32],
            443,
            "127.0.0.1",
            timestamp,
        );
        let inner = b"inner noise ik flight one";
        let message =
            build_proxy_dial_message(&proxy.public_key, &proxy.psk, &header, inner).unwrap();
        let (decoded, opened) =
            open_proxy_dial_message(&proxy.private_key, &proxy.psk, &message).unwrap();
        assert_eq!(opened, inner);
        assert_eq!(decoded.target_addr, "127.0.0.1");
        assert_eq!(decoded.target_port, 443);
        assert_eq!(decoded.target_proto, PROXY_TARGET_STEALTH_TCP);

        let native = build_native_first_flight(
            &proxy.stealth,
            &proxy.public_key,
            &proxy.psk,
            &header,
            inner,
        )
        .unwrap();
        let (_, opened_native) =
            open_native_first_flight(&proxy.stealth, &proxy.private_key, &proxy.psk, &native)
                .unwrap();
        assert_eq!(opened_native, inner);

        let ws_flight =
            build_websocket_first_flight(&proxy.public_key, &proxy.psk, &header, inner).unwrap();
        let (_, opened_ws) =
            open_websocket_first_flight(&proxy.private_key, &proxy.psk, &ws_flight).unwrap();
        assert_eq!(opened_ws, inner);

        let mut replay = ProxyReplayGuard::new();
        assert!(matches!(
            validate_proxy_header(&header, timestamp, &mut replay, false),
            Err(ProxyDialError::PrivateTarget)
        ));
        assert!(validate_proxy_header(&header, timestamp, &mut replay, true).is_ok());
        assert!(matches!(
            validate_proxy_header(&header, timestamp, &mut replay, true),
            Err(ProxyDialError::Replay)
        ));
        let mut skewed = header.clone();
        skewed.nonce[0] ^= 1;
        assert!(matches!(
            validate_proxy_header(
                &skewed,
                timestamp + PROXY_CLOCK_SKEW_MS + 1,
                &mut replay,
                true
            ),
            Err(ProxyDialError::TimestampSkew)
        ));
        assert!(is_global_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_global_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_global_ip("::1".parse().unwrap()));

        // Wrong ppsk fails Noise_Npsk0 authentication.
        let mut wrong = proxy.psk;
        wrong[0] ^= 1;
        assert!(open_proxy_dial_message(&proxy.private_key, &wrong, &message).is_err());

        // Unified relay/proxy URI parsing and transport selection.
        let relay = proxy.invite_uri();
        assert!(toloo::transport::TolooUri::parse(&relay).is_ok());
        let proxy_tcp = proxy.proxy_invite_uri(UriTransport::StealthTcp);
        let parsed = toloo::transport::ProxyUri::parse(&proxy_tcp).unwrap();
        assert_eq!(parsed.host, proxy.host);
        assert_eq!(parsed.port, proxy.port);
        assert_eq!(parsed.public_key, proxy.public_key);
        assert_eq!(parsed.ppsk, proxy.psk);
        assert_eq!(parsed.transport, UriTransport::StealthTcp);
        assert_eq!(parsed.stealth, proxy.stealth);
        let proxy_ws = proxy.proxy_invite_uri(UriTransport::WebSocket);
        let parsed_ws = toloo::transport::ProxyUri::parse(&proxy_ws).unwrap();
        assert_eq!(parsed_ws.transport, UriTransport::WebSocket);
        assert_eq!(parsed_ws.public_key, proxy.public_key);
        assert!(matches!(
            toloo::transport::TolooUri::parse(&proxy_ws).unwrap(),
            toloo::transport::TolooUri::Proxy(_)
        ));
        let mut output = Vec::new();
        output.write_all(b"unused").unwrap();
    }
}

mod cipher_prologue_and_ws_path {
    use toloo::transport::noise::*;
    use toloo::transport::stealth::{
        CipherMode, FrameHeader, ProxyUri, RelayConfig, RelayUri, UriTransport,
    };
    use toloo::transport::ws::*;

    #[test]
    fn cipher_mode_prologue_binds_none_and_chachapoly_handshakes() {
        let relay = RelayConfig::generate("relay.example", 443).unwrap();
        let mut wrong_psk = relay.psk;
        wrong_psk[0] ^= 1;
        let client_private = [0x44u8; 32];
        let mut client = build_initiator_with_cipher(
            &client_private,
            &relay.public_key,
            &relay.psk,
            CipherMode::None,
        )
        .unwrap();
        let mut server =
            build_responder_with_cipher(&relay.private_key, &relay.psk, CipherMode::ChaChaPoly)
                .unwrap();
        let init =
            write_init_packet_with_payload(&relay.stealth, &mut client, 7, b"resume-request")
                .unwrap();
        assert!(read_init_packet_with_payload(&relay.stealth, &mut server, &init).is_err());

        let mut server =
            build_responder_with_cipher(&relay.private_key, &relay.psk, CipherMode::None).unwrap();
        let (device_id, payload) =
            read_init_packet_with_payload(&relay.stealth, &mut server, &init).unwrap();
        assert_eq!(device_id, 7);
        assert_eq!(payload, b"resume-request");
        let response = write_response_packet(&relay.stealth, &mut server, 1_800_000_000).unwrap();
        let ts = read_response_packet(&relay.stealth, &mut client, &response).unwrap();
        assert_eq!(ts, 1_800_000_000);
        let mut client_transport = client.into_transport_mode().unwrap();
        let mut server_transport = server.into_transport_mode().unwrap();
        let header = FrameHeader {
            frame_type: 1,
            stream_id: 5,
            payload_len: 5,
            flags: 0,
            reserved: 0,
        };
        let packet = write_data_packet_with_cipher(
            &relay.stealth,
            CipherMode::None,
            &mut client_transport,
            &header,
            b"plain",
        )
        .unwrap();
        assert_eq!(packet.len(), 4 + 8 + 5);
        let (decoded, plain) = read_data_packet_with_cipher(
            &relay.stealth,
            CipherMode::None,
            &mut server_transport,
            &packet,
        )
        .unwrap();
        assert_eq!(decoded, header);
        assert_eq!(plain, b"plain");

        let ws_header = FrameHeader {
            payload_len: 6,
            ..header
        };
        let ws_frame = write_ws_data_frame_with_cipher(
            CipherMode::None,
            &mut client_transport,
            &ws_header,
            b"raw-ws",
        )
        .unwrap();
        assert_eq!(ws_frame.len(), 8 + 6);
        let (decoded_ws, payload_ws) =
            read_ws_data_frame_with_cipher(CipherMode::None, &mut server_transport, &ws_frame)
                .unwrap();
        assert_eq!(decoded_ws, ws_header);
        assert_eq!(payload_ws, b"raw-ws");

        let mut ws_client = build_initiator_with_cipher(
            &client_private,
            &relay.public_key,
            &wrong_psk,
            CipherMode::ChaChaPoly,
        )
        .unwrap();
        let mut ws_server = build_responder(&relay.private_key, &relay.psk).unwrap();
        let ws_init = write_ws_handshake_init_with_payload(&mut ws_client, 11, b"sync").unwrap();
        let (device_id, payload) =
            read_ws_handshake_init_with_payload(&mut ws_server, &ws_init).unwrap();
        assert_eq!(device_id, 11);
        assert_eq!(payload, b"sync");
        let ws_response = write_ws_handshake_response(&mut ws_server, 7).unwrap();
        assert!(read_ws_handshake_response(&mut ws_client, &ws_response).is_err());
    }

    #[test]
    fn urn_cipher_tags_ws_path_and_frame_batch_are_canonical() {
        let config = RelayConfig::generate("relay.example", 443).unwrap();
        assert!(!config.invite_uri().contains("&c="));
        let none_uri = config.invite_uri_with_cipher(CipherMode::None);
        assert!(none_uri.contains("&c=0"));
        let parsed = RelayUri::parse(&none_uri).unwrap();
        assert_eq!(parsed.cipher, CipherMode::None);
        assert_eq!(parsed.invite_uri(), none_uri);
        let default_parsed = RelayUri::parse(&config.invite_uri()).unwrap();
        assert_eq!(default_parsed.cipher, CipherMode::ChaChaPoly);
        let proxy_uri =
            config.proxy_invite_uri_with_cipher(UriTransport::WebSocket, CipherMode::None);
        assert!(proxy_uri.contains("c=0"));
        let proxy_parsed = ProxyUri::parse(&proxy_uri).unwrap();
        assert_eq!(proxy_parsed.cipher, CipherMode::None);
        assert_eq!(proxy_parsed.invite_uri(), proxy_uri);

        let path = ws_path_for(&config.public_key, &config.psk);
        assert!(path.starts_with("/ws/"));
        assert_eq!(path.len(), 4 + 32);
        assert_eq!(path, ws_path_for(&config.public_key, &config.psk));
        let mut other = config.public_key;
        other[0] ^= 1;
        assert_ne!(path, ws_path_for(&other, &config.psk));

        let frames = vec![&b"one"[..], &b"two"[..], &b"three"[..]];
        let batch = encode_ws_frame_batch(&frames).unwrap().unwrap();
        let decoded = decode_ws_frame_batch(&batch).unwrap().unwrap();
        assert_eq!(decoded.len(), 3);
        assert_eq!(decoded[0], b"one");
        assert_eq!(decoded[2], b"three");
        assert!(decode_ws_frame_batch(b"plain").unwrap().is_none());
        let ambiguous_single = [0xFEu8, 0x00, 0x00, 0x01, 0x02];
        assert_eq!(
            decode_ws_message_frames(&ambiguous_single),
            vec![ambiguous_single.to_vec()]
        );
        assert_eq!(decode_ws_message_frames(&batch), decoded);
    }
}

mod protocol_unification {
    use toloo::protocol::envelope::{FLAG_EPHEMERAL_NO_STORE, INNER_FLAG_BURN_AFTER_READ};
    use toloo::protocol::private::*;
    use toloo::protocol::types::{TYPE_CALL_SIGNAL, TYPE_MESSAGE};

    #[test]
    fn private_call_signal_ephemeral_propagation_and_burn_rules() {
        let header = PrivateInnerHeader {
            inner_event_type: TYPE_CALL_SIGNAL,
            inner_flags: FLAG_EPHEMERAL_NO_STORE,
            burn_after_sec: 0,
        };
        validate_private_flag_propagation(FLAG_EPHEMERAL_NO_STORE, &header).unwrap();
        assert_eq!(
            validate_private_flag_propagation(0, &header),
            Err(PrivateError::InnerFlagsPropagation)
        );
        let missing_inner = PrivateInnerHeader {
            inner_event_type: TYPE_CALL_SIGNAL,
            inner_flags: 0,
            burn_after_sec: 0,
        };
        assert!(
            validate_private_flag_propagation(FLAG_EPHEMERAL_NO_STORE, &missing_inner).is_err()
        );
        let burn = PrivateInnerHeader {
            inner_event_type: TYPE_MESSAGE,
            inner_flags: INNER_FLAG_BURN_AFTER_READ,
            burn_after_sec: 30,
        };
        assert_eq!(
            validate_private_flag_propagation(INNER_FLAG_BURN_AFTER_READ, &burn),
            Err(PrivateError::OuterBurnAfterRead)
        );
        validate_private_flag_propagation(0, &burn).unwrap();
    }

    #[test]
    fn rotating_dm_tag_lookup_accepts_midnight_skew_window() {
        let pair_key = [0x44; 32];
        let ts = DM_TAG_EPOCH_MS * 20_000 + 1;
        let previous = rotating_dm_tag(&pair_key, 19_999);
        let current = rotating_dm_tag(&pair_key, 20_000);
        let next = rotating_dm_tag(&pair_key, 20_001);
        assert!(rotating_dm_tag_matches(&pair_key, &previous, ts));
        assert!(rotating_dm_tag_matches(&pair_key, &current, ts));
        assert!(rotating_dm_tag_matches(&pair_key, &next, ts));
        let candidates = dm_tag_candidates(&pair_key, ts);
        assert_eq!(candidates, [previous, current, next]);
        assert!(!rotating_dm_tag_matches(
            &pair_key,
            &rotating_dm_tag(&pair_key, 20_002),
            ts
        ));
    }
}

mod final_hardening_protocol {
    use std::io::Cursor;

    use ed25519_dalek::SigningKey;
    use toloo::protocol::asset::*;
    use toloo::protocol::envelope::*;
    use toloo::protocol::interactions::*;
    use toloo::protocol::primitives::*;
    use toloo::protocol::private::*;
    use toloo::protocol::report::*;
    use toloo::protocol::types::*;

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32])
    }

    fn message_payload(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(text.len() as u16).to_le_bytes());
        out.extend_from_slice(text.as_bytes());
        out.push(0);
        out.push(0);
        out
    }

    #[test]
    fn badge_domain_separation_target_stability_and_issued_tamper() {
        assert_eq!(BADGE_ISSUER_DOMAIN, b"toloo-badge-issuer-v1");
        assert_eq!(BADGE_TARGET_DOMAIN, b"toloo-badge-target-v1");
        assert_eq!(BADGE_AFFILIATE_DOMAIN, b"toloo-badge-affiliate-v1");
        let issuer = key(1);
        let signer = key(2);
        let org = key(3);
        let signer_pk = signer.verifying_key().to_bytes();
        let org_pk = org.verifying_key().to_bytes();

        let mut badge = VerificationBadge::default();
        badge
            .sign_issuer(
                TYPE_ROOM_META,
                &signer_pk,
                0,
                b"body-without-badge",
                &issuer,
                100,
                1_000,
                5,
            )
            .unwrap();
        badge
            .verify_issuer(
                TYPE_ROOM_META,
                &signer_pk,
                0,
                b"body-without-badge",
                Some(&issuer.verifying_key().to_bytes()),
            )
            .unwrap();
        assert!(
            badge
                .verify_issuer(
                    TYPE_DIRECTORY_CATALOG,
                    &signer_pk,
                    0,
                    b"body-without-badge",
                    None
                )
                .is_err(),
            "badge issuer signature cannot replay across envelope types"
        );
        assert!(
            badge
                .verify_issuer(TYPE_ROOM_META, &signer_pk, 1, b"body-without-badge", None)
                .is_err()
        );
        assert!(
            badge
                .verify_issuer(TYPE_ROOM_META, &signer_pk, 0, b"other-body", None)
                .is_err()
        );

        let target_id = badge_target_id(TYPE_ROOM_META, &signer_pk);
        assert_eq!(target_id, badge_target_id(TYPE_ROOM_META, &signer_pk));
        assert_ne!(
            target_id,
            badge_target_id(TYPE_IDENTITY, &signer_pk),
            "target_id commits to type + signer"
        );
        badge
            .sign_affiliation(TYPE_ROOM_META, &signer_pk, &org, 2, 500, 900)
            .unwrap();
        badge
            .verify_affiliation(TYPE_ROOM_META, &signer_pk, Some(&org_pk))
            .unwrap();
        assert!(
            badge
                .verify_affiliation(TYPE_IDENTITY, &signer_pk, Some(&org_pk))
                .is_err()
        );
        let mut tampered = badge.clone();
        tampered.affiliate_issued_at_ms += 1;
        assert!(
            tampered
                .verify_affiliation(TYPE_ROOM_META, &signer_pk, Some(&org_pk))
                .is_err()
        );
        assert!(badge.issuer_active_at(1_000));
        assert!(!badge.issuer_active_at(1_001));
        assert!(badge.org_active_at(900));
        assert!(!badge.org_active_at(901));
    }

    #[test]
    fn report_aad_type_binding_replay_age_and_fault_proofs() {
        let issuer_private = [0x44u8; 32];
        let issuer_public = public_key_for(&issuer_private);
        let sealed = seal_report_body(TYPE_REPORT_BUG, &issuer_public, b"report").unwrap();
        assert_eq!(
            open_report_body(TYPE_REPORT_BUG, &issuer_private, &issuer_public, &sealed).unwrap(),
            b"report"
        );
        assert!(
            open_report_body(TYPE_REPORT_ABUSE, &issuer_private, &issuer_public, &sealed).is_err(),
            "shell type ID is AEAD AAD"
        );

        let envelope = ReportEnvelope {
            type_id: TYPE_REPORT_BUG,
            issuer_pk: issuer_public,
            report_id: [0x11; 16],
            created_at_ms: 1_800_000_000_000,
            report_flags: REPORT_FLAG_ANONYMOUS,
            reporter_pk: [0; 32],
            reporter_signature: [0; 64],
            sealed_body: &sealed,
        };
        let created = envelope.created_at_ms;
        envelope.validate(created + MAX_REPORT_AGE_MS).unwrap();
        assert_eq!(
            envelope.validate(created + MAX_REPORT_AGE_MS + 1),
            Err(EnvelopeError::ReportTooOld)
        );
        assert_eq!(
            envelope.validate(created - MAX_FUTURE_SKEW_MS - 1),
            Err(EnvelopeError::TimestampTooFarInFuture)
        );
        assert_eq!(MAX_REPORT_AGE_MS, 86_400_000);

        let signer = key(9);
        let first = build_statement_envelope(
            TYPE_TRUST_STATEMENT,
            0,
            1_800_000_000_000,
            b"stance-a",
            &signer,
        )
        .unwrap();
        let second = build_statement_envelope(
            TYPE_TRUST_STATEMENT,
            0,
            1_800_000_000_000,
            b"stance-b",
            &signer,
        )
        .unwrap();
        let fault = ReportPayload {
            targets: vec![ReportTarget::Pubkey(signer.verifying_key().to_bytes())],
            description: "equivocation".to_owned(),
            evidence: vec![first.clone(), second.clone()],
            type_tail: vec![0x01, 0x00, 0x01],
        };
        let encoded = fault.encode();
        let parsed = ReportPayload::parse(TYPE_REPORT_FAULT, &encoded).unwrap();
        assert_eq!(
            parsed.type_tail,
            vec![FAULT_RULE_STATEMENT_EQUIVOCATION as u8, 0x00, 0x01]
        );
        parsed.verify_fault_proof(TYPE_REPORT_FAULT).unwrap();

        let duplicate = ReportPayload {
            evidence: vec![first.clone(), first.clone()],
            ..parsed.clone()
        };
        assert!(duplicate.verify_fault_proof(TYPE_REPORT_FAULT).is_err());
        let mut mismatch = parsed.clone();
        let third = build_statement_envelope(
            TYPE_TRUST_STATEMENT,
            1,
            1_800_000_000_000,
            b"stance-c",
            &signer,
        )
        .unwrap();
        mismatch.evidence = vec![first.clone(), third];
        assert!(mismatch.verify_fault_proof(TYPE_REPORT_FAULT).is_err());
        let mut tampered = parsed;
        tampered.evidence[0][60] ^= 1;
        assert!(tampered.verify_fault_proof(TYPE_REPORT_FAULT).is_err());
    }

    #[test]
    fn private_outer_flags_whitelist_kdf_reply_and_self_recovery() {
        let alice_priv = [0x31; 32];
        let bob_priv = [0x32; 32];
        let alice_pub = public_key_for(&alice_priv);
        let bob_pub = public_key_for(&bob_priv);
        let ts = 1_800_000_000_000u64;
        let now = ts + 1_000;

        for flags in [
            FLAG_HAS_REPLY,
            FLAG_IS_BOT_SENDER,
            FLAG_BURN_AFTER_READ,
            FLAG_SPONSORED,
            FLAG_AD_SPONSORED,
        ] {
            let mut header = EventHeader {
                event_type: TYPE_PRIVATE,
                flags,
                timestamp_ms: ts,
                ..Default::default()
            };
            let bytes = build_depth1_envelope(&mut header, &[0u8; 86], &key(5), 0).unwrap();
            assert!(
                parse_event_envelope(&bytes).unwrap().validate(now).is_err(),
                "outer Private flag {flags:#x} must be rejected"
            );
        }
        let mut ok_header = EventHeader {
            event_type: TYPE_PRIVATE,
            flags: FLAG_EPHEMERAL_NO_STORE,
            timestamp_ms: ts,
            ..Default::default()
        };
        let ok_bytes = build_depth1_envelope(&mut ok_header, &[0u8; 86], &key(5), 0).unwrap();
        parse_event_envelope(&ok_bytes)
            .unwrap()
            .validate(now)
            .unwrap();

        for inner_type in [TYPE_IDENTITY, TYPE_USER_STATUS, 0x0007] {
            let header = PrivateInnerHeader {
                inner_event_type: inner_type,
                inner_flags: 0,
                burn_after_sec: 0,
            };
            assert_eq!(header.validate(), Err(PrivateError::InvalidInnerEvent));
        }
        let sponsored = PrivateInnerHeader {
            inner_event_type: TYPE_MESSAGE,
            inner_flags: FLAG_SPONSORED,
            burn_after_sec: 0,
        };
        assert_eq!(
            sponsored.validate(),
            Err(PrivateError::InvalidInnerFlags(
                FlagError::SponsoredInvalidInPrivate
            ))
        );

        let header = PrivateInnerHeader {
            inner_event_type: TYPE_MESSAGE,
            inner_flags: 0,
            burn_after_sec: 0,
        };
        let salt = [0x77; 32];
        let inner = message_payload("hello");
        let payload = encrypt_private(&alice_priv, &bob_pub, &salt, ts, header, &inner).unwrap();
        let payload_other_ts =
            encrypt_private(&alice_priv, &bob_pub, &salt, ts + 1, header, &inner).unwrap();
        assert_ne!(payload, payload_other_ts);
        assert_eq!(
            decrypt_private(&bob_priv, &alice_pub, &payload, ts + 1),
            Err(PrivateError::DecryptionFailed)
        );
        let decoded = decrypt_private(&bob_priv, &alice_pub, &payload, ts).unwrap();
        assert_eq!(decoded.inner_payload, inner);
        // Sender secondary-device self-recovery from recipient_hint.
        let recovered = decrypt_private_sent(&alice_priv, &payload, ts).unwrap();
        assert_eq!(recovered, decoded);
        let recovered_payload_salt: &[u8; 32] = payload[..32].try_into().unwrap();
        let recovered_hint: &[u8; 32] = payload[32..64].try_into().unwrap();
        assert_eq!(
            recover_recipient_pub_checked(&alice_priv, recovered_payload_salt, recovered_hint)
                .unwrap(),
            bob_pub
        );
        assert_eq!(
            encrypt_private(&alice_priv, &[0u8; 32], &salt, ts, header, &inner),
            Err(PrivateError::InvalidRecipientPublicKey)
        );

        // HAS_REPLY inner flag places the 36-byte ReplyHeader at decrypted +0x06.
        let reply_header = PrivateInnerHeader {
            inner_event_type: TYPE_MESSAGE,
            inner_flags: FLAG_HAS_REPLY,
            burn_after_sec: 0,
        };
        let mut reply_inner = vec![0x55; 36];
        reply_inner.extend_from_slice(&message_payload("reply"));
        let reply_payload =
            encrypt_private(&alice_priv, &bob_pub, &salt, ts, reply_header, &reply_inner).unwrap();
        let decoded = decrypt_private(&bob_priv, &alice_pub, &reply_payload, ts).unwrap();
        assert_eq!(&decoded.inner_payload[..36], &[0x55; 36]);
        // The same bytes with HAS_REPLY unset fail strict inner parsing.
        let wrong_flags =
            encrypt_private(&alice_priv, &bob_pub, &salt, ts, header, &reply_inner).unwrap();
        assert_eq!(
            decrypt_private(&bob_priv, &alice_pub, &wrong_flags, ts),
            Err(PrivateError::InvalidInnerPayload)
        );

        // Rotating DM tag is domain-separated.
        let pair_key = [0x44; 32];
        let day = 20_000u64;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"toloo-v1-dm-tag");
        hasher.update(&pair_key);
        hasher.update(&day.to_le_bytes());
        let digest = hasher.finalize();
        let mut expected = [0u8; 32];
        expected[..8].copy_from_slice(&digest.as_bytes()[..8]);
        assert_eq!(rotating_dm_tag(&pair_key, day), expected);

        // Retired X25519 private keys remain usable for the 7-day grace window.
        let old_priv = [0x66; 32];
        let old_pub = public_key_for(&old_priv);
        let new_priv = [0x67; 32];
        let in_flight = encrypt_private(&alice_priv, &old_pub, &salt, ts, header, &inner).unwrap();
        let mut ring = X25519KeyRing::new(old_priv);
        ring.rotate(new_priv, ts);
        assert_eq!(ring.retired_count(), 1);
        let keys = ring.candidates(ts + KEY_ROTATION_GRACE_MS);
        assert!(keys.contains(&old_priv));
        let candidate = keys
            .iter()
            .find_map(|candidate| decrypt_private(candidate, &alice_pub, &in_flight, ts).ok())
            .unwrap();
        assert_eq!(candidate.inner_payload, inner);
        assert_eq!(ring.purge(ts + KEY_ROTATION_GRACE_MS + 1), 1);
        assert!(
            !ring
                .candidates(ts + KEY_ROTATION_GRACE_MS + 1)
                .contains(&old_priv)
        );
    }

    #[test]
    fn reaction_poll_scope_table_and_stream_caps() {
        assert_eq!(REACTION_REMOVE, 0);
        assert_eq!(REACTION_ADD, 1);
        let add = ReactionPayload {
            action: REACTION_ADD,
            target_eid: [1; 32],
            fallback: "👍".to_owned(),
            custom: None,
        };
        assert_eq!(ReactionPayload::parse(&add.encode().unwrap()).unwrap(), add);
        let mut bad = add.clone();
        bad.action = 2;
        assert!(bad.validate().is_err());

        let records = [
            ReactionRecord {
                target_eid: [1; 32],
                sender_pk: [2; 32],
                timestamp_ms: 10,
                eid: [1; 32],
                action: REACTION_ADD,
                fallback: "👍".to_owned(),
                custom_hash: None,
            },
            ReactionRecord {
                target_eid: [1; 32],
                sender_pk: [2; 32],
                timestamp_ms: 20,
                eid: [2; 32],
                action: REACTION_REMOVE,
                fallback: "👍".to_owned(),
                custom_hash: None,
            },
            ReactionRecord {
                target_eid: [1; 32],
                sender_pk: [2; 32],
                timestamp_ms: 20,
                eid: [3; 32],
                action: REACTION_ADD,
                fallback: "👍".to_owned(),
                custom_hash: None,
            },
        ];
        let resolved = aggregate_reactions(&records);
        assert_eq!(resolved.len(), 1);
        assert_eq!(
            resolved.values().next().unwrap().action,
            REACTION_ADD,
            "latest (timestamp, eid) add wins over earlier remove"
        );

        let vote = PollVotePayload {
            target_eid: [4; 32],
            option_mask: 0b101,
        };
        assert_eq!(PollVotePayload::parse(&vote.encode()).unwrap(), vote);
        assert!(validate_poll_vote_mask(3, true, 0b101).is_ok());
        assert!(validate_poll_vote_mask(3, false, 0b101).is_err());
        assert!(validate_poll_vote_mask(3, true, 0b1001).is_err());
        assert!(validate_poll_vote_mask(3, true, 0).is_ok());
        let votes = [
            PollVoteRecord {
                target_eid: [4; 32],
                sender_pk: [1; 32],
                timestamp_ms: 10,
                eid: [1; 32],
                option_mask: 0b11,
            },
            PollVoteRecord {
                target_eid: [4; 32],
                sender_pk: [1; 32],
                timestamp_ms: 20,
                eid: [1; 32],
                option_mask: 0b10,
            },
            PollVoteRecord {
                target_eid: [4; 32],
                sender_pk: [2; 32],
                timestamp_ms: 15,
                eid: [2; 32],
                option_mask: 0b00,
            },
        ];
        let tally = resolve_poll_votes(2, true, &votes).unwrap();
        assert_eq!(tally.counts, vec![0, 1]);
        assert!(same_event_scope(&[1; 32], 3, &[1; 32], 3));
        assert!(!same_event_scope(&[1; 32], 3, &[1; 32], 4));
        assert!(!same_event_scope(&[1; 32], 0, &[2; 32], 0));

        // Table cell end offsets are relative to the entity span offset.
        let relative_extra = [1u8, 1, 3, 0];
        let table = ParsedText {
            text: "xxxabc",
            entities: vec![ParsedTextEntity {
                offset: 3,
                len: 3,
                kind: EntityKind::Table,
                extra: &relative_extra,
            }],
        };
        table.validate().unwrap();
        let absolute_extra = [1u8, 1, 6, 0];
        let absolute = ParsedText {
            text: "xxxabc",
            entities: vec![ParsedTextEntity {
                offset: 3,
                len: 3,
                kind: EntityKind::Table,
                extra: &absolute_extra,
            }],
        };
        assert_eq!(absolute.validate(), Err(TextError::InvalidTable));

        assert_eq!(MAX_URI_DECOMPRESSED_BYTES, 262_144);
        assert_eq!(MAX_CURATOR_LIST_BYTES, 262_144);
        assert_eq!(MAX_MARKET_JSON_BYTES, 262_144);
        assert_eq!(MAX_APPS_JSON_BYTES, 524_288);
        let mut exact = Cursor::new(vec![0u8; MAX_CURATOR_LIST_BYTES]);
        assert_eq!(
            read_stream_capped(&mut exact, MAX_CURATOR_LIST_BYTES)
                .unwrap()
                .len(),
            MAX_CURATOR_LIST_BYTES
        );
        let mut over = Cursor::new(vec![0u8; MAX_MARKET_JSON_BYTES + 1]);
        assert!(read_stream_capped(&mut over, MAX_MARKET_JSON_BYTES).is_err());

        // Strict Ed25519 check rejects a mutated non-canonical signature.
        let author = key(8);
        let mut header = EventHeader {
            event_type: TYPE_MESSAGE,
            timestamp_ms: 1_800_000_000_000,
            room_or_tag: [0x22; 32],
            ..Default::default()
        };
        let mut bytes =
            build_depth1_envelope(&mut header, &message_payload("strict"), &author, 0).unwrap();
        let parsed = parse_event_envelope(&bytes).unwrap();
        parsed.verify_depth1().unwrap();
        bytes[86] ^= 0x80;
        let tampered = parse_event_envelope(&bytes).unwrap();
        assert_eq!(
            tampered.verify_depth1(),
            Err(EnvelopeError::InvalidSignature)
        );
    }
}

mod ws_outbound_client {
    use toloo::transport::noise::*;
    use toloo::transport::stealth::{
        CipherMode, FRAME_TYPE_DATA, FrameHeader, RelayConfig, RelayUri,
    };
    use toloo::transport::ws_client::{WsNoiseClient, relay_ws_url};
    use toloo::transport::ws_codec::{encode_ws_frame_batch, ws_path_for};

    #[test]
    fn outbound_noise_ikpsk2_over_ws_handshake_and_frames_roundtrip() {
        let cfg = RelayConfig::generate("relay.example", 443).unwrap();
        let uri = cfg.invite_uri();
        let relay_uri = RelayUri::parse(&uri).unwrap();
        let path = ws_path_for(&cfg.public_key, &cfg.psk);
        assert_eq!(
            relay_ws_url(&relay_uri, None).unwrap(),
            format!("wss://relay.example{path}")
        );
        assert_eq!(
            relay_ws_url(&relay_uri, Some("ws://127.0.0.1:8080/")).unwrap(),
            format!("ws://127.0.0.1:8080{path}")
        );

        let local_private = [0x33u8; 32];
        let (mut client, first) =
            WsNoiseClient::connect(&uri, None, &local_private, 42, b"hello").unwrap();
        assert_eq!(client.ws_path(), path);
        assert_eq!(client.cipher(), CipherMode::ChaChaPoly);
        assert!(!client.is_established());

        let mut responder =
            build_responder_with_cipher(&cfg.private_key, &cfg.psk, CipherMode::ChaChaPoly)
                .unwrap();
        let (device_id, initial) =
            read_ws_handshake_init_with_payload(&mut responder, &first).unwrap();
        assert_eq!(device_id, 42);
        assert_eq!(initial, b"hello");
        let response = write_ws_handshake_response(&mut responder, 1_800_000_000).unwrap();
        assert_eq!(
            client.accept_handshake_response(&response).unwrap(),
            1_800_000_000
        );
        assert!(client.is_established());
        assert!(client.accept_handshake_response(&response).is_err());
        let mut server_transport = responder.into_transport_mode().unwrap();

        let client_frame = client.seal_frame(FRAME_TYPE_DATA, 0, b"api-hello").unwrap();
        let (header, payload) = read_ws_data_frame_with_cipher(
            CipherMode::ChaChaPoly,
            &mut server_transport,
            &client_frame,
        )
        .unwrap();
        assert_eq!(header.frame_type, FRAME_TYPE_DATA);
        assert_eq!(header.stream_id, 0);
        assert_eq!(payload, b"api-hello");

        let header1 = FrameHeader {
            frame_type: FRAME_TYPE_DATA,
            stream_id: 0,
            payload_len: 3,
            flags: 0,
            reserved: 0,
        };
        let header2 = FrameHeader {
            frame_type: FRAME_TYPE_DATA,
            stream_id: 0,
            payload_len: 4,
            flags: 0,
            reserved: 0,
        };
        let f1 = write_ws_data_frame_with_cipher(
            CipherMode::ChaChaPoly,
            &mut server_transport,
            &header1,
            b"one",
        )
        .unwrap();
        let f2 = write_ws_data_frame_with_cipher(
            CipherMode::ChaChaPoly,
            &mut server_transport,
            &header2,
            b"two!",
        )
        .unwrap();
        let batch = encode_ws_frame_batch(&[&f1, &f2]).unwrap().unwrap();
        let frames = client.open_message(&batch).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].1, b"one");
        assert_eq!(frames[1].1, b"two!");

        // A second handshake instance exercises CipherMode::None and ws URL
        // override validation.
        let none_cfg = RelayConfig::generate("relay.example", 8443).unwrap();
        let none_uri = none_cfg.invite_uri_with_cipher(CipherMode::None);
        let parsed_none = RelayUri::parse(&none_uri).unwrap();
        assert_eq!(
            relay_ws_url(&parsed_none, None).unwrap(),
            format!(
                "wss://relay.example:8443{}",
                ws_path_for(&none_cfg.public_key, &none_cfg.psk)
            )
        );
        assert!(relay_ws_url(&parsed_none, Some("https://bad.example")).is_err());
        let (mut none_client, _) = WsNoiseClient::connect(
            &none_uri,
            Some("ws://localhost:9000"),
            &local_private,
            7,
            &[],
        )
        .unwrap();
        assert_eq!(none_client.cipher(), CipherMode::None);
        assert!(none_client.seal_frame(FRAME_TYPE_DATA, 0, b"x").is_err());
    }
}

mod fanak_bundles {
    use ed25519_dalek::SigningKey;
    use toloo::protocol::bundle::{
        BUNDLE_URI_PREFIX, Bundle, BundleError, COMPRESSION_NONE, COMPRESSION_ZSTD,
        COMPRESSION_ZSTD_DICT, MAX_BUNDLE_BYTES, MAX_BUNDLE_EVENTS,
    };
    use toloo::protocol::envelope::{EventHeader, build_depth1_envelope};
    use toloo::protocol::primitives::ATTACH_KIND_NONE;
    use toloo::protocol::types::TYPE_MESSAGE;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn message_envelope(author: &SigningKey, room_id: [u8; 32], text: &str) -> Vec<u8> {
        let bytes = text.as_bytes();
        let mut payload = Vec::with_capacity(4 + bytes.len());
        payload.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
        payload.extend_from_slice(bytes);
        payload.push(0);
        payload.push(ATTACH_KIND_NONE);
        let mut header = EventHeader {
            event_type: TYPE_MESSAGE,
            timestamp_ms: 1_800_000_000_000,
            room_or_tag: room_id,
            ..Default::default()
        };
        build_depth1_envelope(&mut header, &payload, author, 0).unwrap()
    }

    fn sample_bundle() -> (Bundle, [u8; 32], [u8; 32]) {
        let owner = key(7);
        let author = key(9);
        let room_id = [0x42; 32];
        let thread_id = [0x43; 32];
        let room = Bundle::room_identity_envelope(room_id, &owner, 1_800_000_000_000).unwrap();
        let thread =
            Bundle::thread_envelope(room_id, thread_id, &owner, 1_800_000_000_000).unwrap();
        let events = vec![
            message_envelope(&author, room_id, "hello offline room"),
            message_envelope(&author, thread_id, "hello offline thread"),
        ];
        (Bundle::new(room, vec![thread], events), room_id, thread_id)
    }

    #[test]
    fn bundle_roundtrips_all_compression_modes_and_uri() {
        let (bundle, room_id, _thread_id) = sample_bundle();
        let info = bundle.verify().unwrap();
        assert_eq!(info.room_id, room_id);
        assert_eq!(info.thread_ids.len(), 1);
        assert_eq!(info.event_ids.len(), 2);

        for compression in [COMPRESSION_NONE, COMPRESSION_ZSTD, COMPRESSION_ZSTD_DICT] {
            let encoded = bundle.encode_with_compression(compression).unwrap();
            assert_eq!(&encoded[..4], b"FNK1");
            assert_eq!(encoded[4], compression);
            let decoded = Bundle::decode(&encoded).unwrap();
            assert_eq!(decoded, bundle);
            let inspection = Bundle::inspect(&encoded).unwrap();
            assert_eq!(inspection.room_id, room_id);
            assert_eq!(inspection.thread_count, 1);
            assert_eq!(inspection.event_count, 2);
            assert_eq!(inspection.compression, compression);
        }
        let encoded = bundle.encode().unwrap();
        assert!(
            encoded[4] == COMPRESSION_NONE
                || encoded[4] == COMPRESSION_ZSTD
                || encoded[4] == COMPRESSION_ZSTD_DICT
        );
        assert_eq!(Bundle::decode(&encoded).unwrap(), bundle);

        let uri = bundle.to_uri().unwrap();
        assert!(uri.starts_with(BUNDLE_URI_PREFIX));
        assert!(!uri.contains('='));
        assert_eq!(Bundle::from_uri(&uri).unwrap(), bundle);
    }

    #[test]
    fn bundle_rejects_limits_tampering_and_cross_room_spoofing() {
        let (bundle, _room_id, _) = sample_bundle();
        let mut too_many = bundle.clone();
        too_many.events = vec![bundle.events[0].clone(); MAX_BUNDLE_EVENTS + 1];
        assert!(matches!(
            too_many.encode(),
            Err(BundleError::TooManyEvents(_))
        ));

        let mut bomb = bundle.encode_with_compression(COMPRESSION_NONE).unwrap();
        bomb[5..9].copy_from_slice(&((MAX_BUNDLE_BYTES as u32) + 1).to_le_bytes());
        assert!(matches!(
            Bundle::decode(&bomb),
            Err(BundleError::UncompressedTooLarge(_))
        ));

        let mut bad_magic = bundle.encode().unwrap();
        bad_magic[0] = b'X';
        assert_eq!(Bundle::decode(&bad_magic), Err(BundleError::InvalidMagic));

        let mut bad_signature = bundle.clone();
        let last = bad_signature.events[0].len() - 1;
        bad_signature.events[0][last] ^= 1;
        assert!(Bundle::decode(&bad_signature.encode().unwrap()).is_err());

        let other_room = [0x99; 32];
        let mut spoof = bundle.clone();
        spoof
            .events
            .push(message_envelope(&key(9), other_room, "cross room"));
        assert!(matches!(
            Bundle::decode(&spoof.encode().unwrap()),
            Err(BundleError::InvalidEvent(_))
        ));

        let mut bad_room = bundle.clone();
        bad_room.room[0] ^= 0xff;
        assert!(bad_room.verify().is_err());
    }
}

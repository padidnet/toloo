use ed25519_dalek::SigningKey;
use toloo::protocol::asset::*;
use toloo::protocol::envelope::{
    EventHeader, FLAG_HAS_REPLY, build_depth1_envelope, build_statement_envelope,
};
use toloo::protocol::interactions::*;
use toloo::protocol::media::*;
use toloo::protocol::payload::{
    PayloadError, TRUST_STANCE_FLAG, TRUST_STANCE_VOUCH, validate_event_payload,
    validate_statement_payload,
};
use toloo::protocol::primitives::*;
use toloo::protocol::registry::{
    REGISTRY_FORMAT, RegistryPayload, TypeDefinition, TypeStatus, encode_hex, sign_registry,
    verify_baseline_registry, verify_registry,
};
use toloo::protocol::report::*;
use toloo::protocol::schema::{FieldKind, FieldSchema, Schema};
use toloo::protocol::types::*;
use toloo::protocol::validation::{ValidationError, parse_validated_envelope};

fn asset_bytes(format: u8) -> Vec<u8> {
    AssetSource::new(
        [0x11; 32],
        format,
        Vec::new(),
        vec!["https://example.org/a.webp".to_owned()],
    )
    .unwrap()
    .encode()
    .unwrap()
}

fn text(value: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
    out.push(0);
    out
}

fn message_text(value: &str) -> Vec<u8> {
    let mut out = text(value);
    out.push(ATTACH_KIND_NONE);
    out
}

fn empty_attachment(kind: u8) -> Vec<u8> {
    let mut out = text("");
    out.push(kind);
    out
}

fn media_bytes(kind: u8) -> Vec<u8> {
    MediaAttachment {
        media_kind: kind,
        group_index: 0,
        group_total: 1,
        group_id: 0,
        width: 512,
        height: 512,
        duration_sec: 0,
        byte_size: 1024,
        media_key: [0u8; 32],
        source: AssetSource::new(
            [0x22; 32],
            ASSET_FORMAT_WEBP,
            Vec::new(),
            vec!["https://example.org/sticker.webp".to_owned()],
        )
        .unwrap(),
    }
    .encode()
    .unwrap()
}

fn empty_profile() -> Vec<u8> {
    EntityProfile::new("Room", "").encode().unwrap()
}

#[test]
fn core_event_payload_layouts_accept_valid_and_reject_malformed() {
    validate_event_payload(TYPE_MESSAGE, 0, &message_text("hello")).unwrap();
    validate_event_payload(TYPE_MESSAGE, 0, &empty_attachment(ATTACH_KIND_MEDIA)).unwrap_err();
    // Sticker with empty caption is valid when attach_kind != 0.
    let mut sticker = empty_attachment(ATTACH_KIND_MEDIA);
    sticker.extend_from_slice(&media_bytes(MEDIA_KIND_STICKER));
    validate_event_payload(TYPE_MESSAGE, 0, &sticker).unwrap();
    // Empty text-only Messages remain invalid.
    let empty_text = text("");
    let mut empty_text_only = empty_text.clone();
    empty_text_only.push(ATTACH_KIND_NONE);
    assert!(validate_event_payload(TYPE_MESSAGE, 0, &empty_text_only).is_err());
    let mut trailing = message_text("hi");
    trailing.push(0);
    assert_eq!(
        validate_event_payload(TYPE_MESSAGE, 0, &trailing).unwrap_err(),
        PayloadError::TrailingBytes
    );
    let mut reply = vec![0x11; 36];
    reply.extend_from_slice(&message_text("hi"));
    validate_event_payload(TYPE_MESSAGE, FLAG_HAS_REPLY, &reply).unwrap();

    // Location attachment inside unified Message.
    let mut location = text("place");
    location.push(ATTACH_KIND_LOCATION);
    location.extend_from_slice(&900_000_000i32.to_le_bytes());
    location.extend_from_slice(&(-1_800_000_000i32).to_le_bytes());
    location.extend_from_slice(&5u16.to_le_bytes());
    location.push(0);
    validate_event_payload(TYPE_MESSAGE, 0, &location).unwrap();
    let mut bad_location = location.clone();
    bad_location[9..13].copy_from_slice(&900_000_001i32.to_le_bytes());
    assert!(validate_event_payload(TYPE_MESSAGE, 0, &bad_location).is_err());

    // ContactCard attachment inside unified Message.
    let mut card = text("");
    card.push(ATTACH_KIND_CONTACT_CARD);
    card.extend_from_slice(&[0x55; 32]);
    card.push(1);
    card.push(b'N');
    let relay = b"toloo://relay/x:443?p";
    card.extend_from_slice(&(relay.len() as u16).to_le_bytes());
    card.extend_from_slice(relay);
    validate_event_payload(TYPE_MESSAGE, 0, &card).unwrap();
    let mut bad_uri = card.clone();
    let uri_start = bad_uri.len() - relay.len();
    bad_uri[uri_start] = b'X';
    assert!(validate_event_payload(TYPE_MESSAGE, 0, &bad_uri).is_err());

    // Poll attachment inside unified Message.
    let mut poll = text("question");
    poll.push(ATTACH_KIND_POLL);
    poll.push(POLL_FLAG_ANONYMOUS);
    poll.push(2);
    for option in ["a", "b"] {
        poll.push(option.len() as u8);
        poll.extend_from_slice(option.as_bytes());
    }
    validate_event_payload(TYPE_MESSAGE, 0, &poll).unwrap();
    let mut bad_poll_flags = poll.clone();
    bad_poll_flags[12] |= 0x04;
    assert!(validate_event_payload(TYPE_MESSAGE, 0, &bad_poll_flags).is_err());

    let mut reaction = vec![REACTION_ADD];
    reaction.extend_from_slice(&[0x33; 32]);
    reaction.push(2);
    reaction.extend_from_slice(b"ok");
    reaction.push(0);
    validate_event_payload(TYPE_REACTION, 0, &reaction).unwrap();
    reaction[0] = 2;
    assert!(validate_event_payload(TYPE_REACTION, 0, &reaction).is_err());

    let tombstone = vec![0x44; 32];
    validate_event_payload(TYPE_TOMBSTONE, 0, &tombstone).unwrap();
    assert!(validate_event_payload(TYPE_TOMBSTONE, 0, &tombstone[..31]).is_err());

    let mut vote = vec![0x66; 32];
    vote.extend_from_slice(&0x0001u16.to_le_bytes());
    validate_event_payload(TYPE_POLL_VOTE, 0, &vote).unwrap();
    vote.pop();
    assert!(validate_event_payload(TYPE_POLL_VOTE, 0, &vote).is_err());

    let mut call = vec![0x77; 16];
    call.push(1);
    call.extend_from_slice(&2u16.to_le_bytes());
    call.extend_from_slice(b"ab");
    validate_event_payload(TYPE_CALL_SIGNAL, 0, &call).unwrap();

    validate_event_payload(TYPE_PRIVATE, 0, &[0u8; 86]).unwrap();
    assert!(validate_event_payload(TYPE_PRIVATE, 0, &[0u8; 85]).is_err());
    // Removed legacy EVENT IDs are rejected.
    assert!(validate_event_payload(0x0007, 0, &message_text("x")).is_err());
    assert!(validate_event_payload(0x0008, 0, &message_text("x")).is_err());
}

#[test]
fn core_statement_payload_layouts_accept_valid_and_reject_malformed() {
    let mut status = 123u64.to_le_bytes().to_vec();
    status.extend_from_slice(&text("alive"));
    status.push(1);
    status.extend_from_slice(&media_bytes(MEDIA_KIND_PHOTO));
    validate_statement_payload(TYPE_USER_STATUS, &status).unwrap();

    let mut vouch = vec![0x33; 32];
    vouch.push(TRUST_STANCE_VOUCH);
    vouch.extend_from_slice(&text("trusted note"));
    validate_statement_payload(TYPE_TRUST_STATEMENT, &vouch).unwrap();
    vouch[32] = TRUST_STANCE_FLAG;
    validate_statement_payload(TYPE_TRUST_STATEMENT, &vouch).unwrap();
    vouch[32] = 3;
    assert!(validate_statement_payload(TYPE_TRUST_STATEMENT, &vouch).is_err());

    let mut curator = vec![1];
    curator.extend_from_slice(&asset_bytes(ASSET_FORMAT_JSON));
    validate_statement_payload(TYPE_CURATOR_LIST, &curator).unwrap();
    curator[0] = 2;
    assert!(validate_statement_payload(TYPE_CURATOR_LIST, &curator).is_err());

    let mut room_meta = Vec::new();
    room_meta.extend_from_slice(&[0, 0]);
    room_meta.extend_from_slice(&empty_profile());
    room_meta.push(1);
    room_meta.extend_from_slice(&1u16.to_le_bytes());
    room_meta.push(1);
    room_meta.push(b'c');
    validate_statement_payload(TYPE_ROOM_META, &room_meta).unwrap();
    let mut duplicate_channel = room_meta.clone();
    duplicate_channel.push(1);
    duplicate_channel.extend_from_slice(&1u16.to_le_bytes());
    duplicate_channel.push(1);
    duplicate_channel.push(b'd');
    let dup_len = duplicate_channel.len();
    duplicate_channel[dup_len - 6] = b'7';
    assert!(validate_statement_payload(TYPE_ROOM_META, &duplicate_channel).is_err());

    let mut rules = vec![8, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    validate_statement_payload(TYPE_ROOM_RULES, &rules).unwrap();
    rules[0] = 33;
    assert!(validate_statement_payload(TYPE_ROOM_RULES, &rules).is_err());
    let bad_access = vec![8, 0, 0, 0, 0, 0, 0, 0, 2, 0];
    assert_eq!(
        validate_statement_payload(TYPE_ROOM_RULES, &bad_access).unwrap_err(),
        PayloadError::Invalid("access_mode")
    );
    let mut rules_with_curator = vec![8, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    rules_with_curator.extend_from_slice(&[0x77; 32]);
    validate_statement_payload(TYPE_ROOM_RULES, &rules_with_curator).unwrap();
    rules_with_curator.pop();
    assert!(validate_statement_payload(TYPE_ROOM_RULES, &rules_with_curator).is_err());

    let mut member = vec![0x55; 32];
    member.push(2);
    member.extend_from_slice(&text("welcome"));
    validate_statement_payload(TYPE_ROOM_MEMBER, &member).unwrap();
    let mut bad_member = member.clone();
    bad_member[32] = 4;
    assert!(validate_statement_payload(TYPE_ROOM_MEMBER, &bad_member).is_err());

    let mut rotate = vec![0x66; 32];
    rotate.extend_from_slice(&[0x77; 64]);
    rotate.extend_from_slice(&text("rotation reason"));
    validate_statement_payload(TYPE_ROOM_ROTATE, &rotate).unwrap();
    let mut bad_rotate = rotate.clone();
    bad_rotate[32..96].fill(0);
    assert!(validate_statement_payload(TYPE_ROOM_ROTATE, &bad_rotate).is_err());

    let mut pin = vec![0x77; 32];
    pin.push(1);
    validate_statement_payload(TYPE_ROOM_PIN, &pin).unwrap();
    pin[32] = 2;
    assert!(validate_statement_payload(TYPE_ROOM_PIN, &pin).is_err());

    let mut announce = 0u16.to_le_bytes().to_vec();
    announce.extend_from_slice(&text("news"));
    announce.push(0);
    validate_statement_payload(TYPE_ROOM_ANNOUNCE, &announce).unwrap();
    let mut announce_media = 0u16.to_le_bytes().to_vec();
    announce_media.extend_from_slice(&text("news"));
    announce_media.push(1);
    announce_media.extend_from_slice(&media_bytes(MEDIA_KIND_PHOTO));
    validate_statement_payload(TYPE_ROOM_ANNOUNCE, &announce_media).unwrap();

    let mut fork = vec![0x11; 32];
    fork.extend_from_slice(&0u64.to_le_bytes());
    fork.extend_from_slice(&[0x33; 32]);
    fork.extend_from_slice(&text("fork reason"));
    validate_statement_payload(TYPE_ROOM_FORK, &fork).unwrap();

    let checkpoint = vec![0u8; 112];
    validate_statement_payload(TYPE_ROOM_STATE_CHECKPOINT, &checkpoint).unwrap();
    assert!(validate_statement_payload(TYPE_ROOM_STATE_CHECKPOINT, &checkpoint[..111]).is_err());

    let uri = "toloo://relay/example.org:443";
    let mut announce = (uri.len() as u16).to_le_bytes().to_vec();
    announce.extend_from_slice(uri.as_bytes());
    validate_statement_payload(TYPE_RELAY_ANNOUNCE, &announce).unwrap();
    announce[10] = b'x';
    assert!(validate_statement_payload(TYPE_RELAY_ANNOUNCE, &announce).is_err());

    let catalog = DirectoryCatalog {
        catalog_kind: 1,
        badge: VerificationBadge::default(),
        profile: EntityProfile::new("Pack", "description"),
        source: AssetSource::new(
            [0x44; 32],
            ASSET_FORMAT_JSON,
            Vec::new(),
            vec!["tl/packs/index.json".to_owned()],
        )
        .unwrap(),
    };
    let catalog_bytes = catalog.encode().unwrap();
    validate_statement_payload(TYPE_DIRECTORY_CATALOG, &catalog_bytes).unwrap();
    let mut bad_catalog = catalog;
    bad_catalog.catalog_kind = 5;
    assert!(bad_catalog.encode().is_err());
    assert!(validate_statement_payload(0x0403, &catalog_bytes).is_err());
}

#[test]
fn shared_primitives_roundtrip_and_enforce_bounds() {
    let thumb = encode_thumbhash_rgba(
        2,
        2,
        &[
            255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 10, 20, 30, 128,
        ],
    )
    .unwrap();
    assert_eq!(thumb.len(), 40);
    assert!(validate_thumbhash(&thumb).is_ok());
    let decoded = decode_thumbhash_rgba(&thumb).unwrap();
    assert_eq!(decoded.len(), 32 * 32 * 4);

    let source = AssetSource::new(
        [0xAA; 32],
        ASSET_FORMAT_WEBP,
        thumb,
        vec!["tl/a.webp".to_owned()],
    )
    .unwrap();
    assert_eq!(
        AssetSource::parse(&source.encode().unwrap()).unwrap(),
        source
    );
    assert_eq!(
        AssetSource::new(
            [0; 32],
            ASSET_FORMAT_WEBP,
            vec![0; 24],
            vec!["tl/a".to_owned()]
        ),
        Err(AssetError::InvalidThumbhashLength)
    );
    assert_eq!(
        AssetSource::new(
            [0; 32],
            ASSET_FORMAT_JSON,
            vec![0; 25],
            vec!["tl/a".to_owned()]
        ),
        Err(AssetError::JsonMustOmitThumbhash)
    );
    assert_eq!(
        AssetSource::new([0; 32], 9, Vec::new(), vec!["tl/a".to_owned()]),
        Err(AssetError::InvalidFormat)
    );

    let profile = EntityProfile {
        name: "Alice".to_owned(),
        about: "bio".to_owned(),
        avatar: Some(source.clone()),
    };
    assert_eq!(
        EntityProfile::parse(&profile.encode().unwrap()).unwrap(),
        profile
    );
    assert!(
        EntityProfile {
            name: String::new(),
            ..profile.clone()
        }
        .encode()
        .is_err()
    );
    assert!(
        EntityProfile {
            about: "x".repeat(1025),
            ..profile
        }
        .encode()
        .is_err()
    );

    let mut badge = VerificationBadge::default();
    assert_eq!(badge.encode().unwrap().len(), 2);
    badge.has_issuer_sig = true;
    badge.issued_at_ms = 10;
    badge.expires_at_ms = 100;
    badge.issuer_pk = [0x11; 32];
    badge.issuer_sig = [0x22; 64];
    badge.has_org_sig = true;
    badge.org_pk = [0x33; 32];
    badge.affiliate_slot = 1;
    badge.affiliate_issued_at_ms = 15;
    badge.affiliate_expires_at_ms = 30;
    badge.org_sig = [0x44; 64];
    let encoded_badge = badge.encode().unwrap();
    assert_eq!(VerificationBadge::parse(&encoded_badge).unwrap(), badge);

    let media = MediaAttachment {
        media_kind: MEDIA_KIND_STICKER,
        group_index: 0,
        group_total: 1,
        group_id: 0,
        width: 512,
        height: 512,
        duration_sec: 0,
        byte_size: 4096,
        media_key: [7; 32],
        source: AssetSource::new(
            [9; 32],
            ASSET_FORMAT_TGS,
            Vec::new(),
            vec!["tl/sticker.tgs".to_owned()],
        )
        .unwrap(),
    };
    assert_eq!(
        MediaAttachment::parse(&media.encode().unwrap()).unwrap(),
        media
    );
    let mut too_big = media.clone();
    too_big.width = 513;
    assert!(too_big.encode().is_err());
    let mut too_large_tgs = media.clone();
    too_large_tgs.byte_size = 65 * 1024;
    assert!(too_large_tgs.encode().is_err());

    // Media encryption helpers use ChaCha20-Poly1305 and album invariants are strict.
    let ciphertext = media.encrypt_bytes(b"attachment bytes").unwrap();
    assert_ne!(ciphertext, b"attachment bytes");
    assert_eq!(
        media.decrypt_bytes(&ciphertext).unwrap(),
        b"attachment bytes"
    );
    let mut wrong_key = media.clone();
    wrong_key.media_key[0] ^= 1;
    assert!(wrong_key.decrypt_bytes(&ciphertext).is_err());
    let mut album = media.clone();
    album.media_kind = MEDIA_KIND_PHOTO;
    album.group_index = 0;
    album.group_total = 2;
    album.group_id = 7;
    album.encode().unwrap();
    album.media_kind = MEDIA_KIND_STICKER;
    assert!(album.encode().is_err());
    let mut sticker_album = media.clone();
    sticker_album.media_kind = MEDIA_KIND_STICKER;
    sticker_album.group_total = 2;
    sticker_album.group_id = 9;
    assert!(sticker_album.encode().is_err());
    let mut single_with_id = media.clone();
    single_with_id.group_id = 1;
    assert!(single_with_id.encode().is_err());

    // PollVote aggregation is deterministic with latest-(timestamp,eid)-wins.
    let tally = resolve_poll_votes(
        3,
        false,
        &[
            PollVoteRecord {
                target_eid: [1; 32],
                sender_pk: [1; 32],
                timestamp_ms: 10,
                eid: [1; 32],
                option_mask: 1 << 0,
            },
            PollVoteRecord {
                target_eid: [1; 32],
                sender_pk: [1; 32],
                timestamp_ms: 20,
                eid: [2; 32],
                option_mask: 1 << 2,
            },
            PollVoteRecord {
                target_eid: [1; 32],
                sender_pk: [2; 32],
                timestamp_ms: 15,
                eid: [3; 32],
                option_mask: 1 << 0,
            },
        ],
    )
    .unwrap();
    assert_eq!(tally.counts, vec![1, 0, 1]);
}

#[test]
fn webp_and_tgs_media_validators_enforce_profiles() {
    // Minimal valid 1x1 lossless WebP container.
    let mut webp = Vec::new();
    webp.extend_from_slice(b"RIFF");
    let mut body = Vec::new();
    body.extend_from_slice(b"WEBP");
    body.extend_from_slice(b"VP8L");
    body.extend_from_slice(&8u32.to_le_bytes());
    let mut vp8l = vec![0x2f, 0, 0, 0, 0];
    vp8l.resize(8, 0);
    body.extend_from_slice(&vp8l);
    let riff_len = body.len() as u32;
    webp.extend_from_slice(&riff_len.to_le_bytes());
    webp.extend_from_slice(&body);
    let info = validate_webp(&webp, &STICKER_LIMITS).unwrap();
    assert_eq!(info.width, 1);
    assert_eq!(info.height, 1);
    assert_eq!(validate_webp(&webp, &CUSTOM_EMOJI_LIMITS).unwrap().width, 1);
    assert_eq!(
        validate_webp(&webp[..webp.len() - 1], &STICKER_LIMITS),
        Err(MediaError::InvalidContainer)
    );
    let mut too_big = webp.clone();
    too_big.extend_from_slice(&vec![0u8; 513 * 1024]);
    assert_eq!(
        validate_webp(&too_big, &PHOTO_LIMITS),
        Err(MediaError::TooLarge)
    );

    // TGS gzip Lottie JSON validation (512x512, 60 FPS, 3s).
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;
    let lottie = br#"{"w":512,"h":512,"fr":60,"ip":0,"op":180,"layers":[]}"#;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(lottie).unwrap();
    let tgs = encoder.finish().unwrap();
    let info = validate_tgs(&tgs, &TGS_LIMITS).unwrap();
    assert_eq!(info.width, 512);
    assert_eq!(info.frames, 180);
    let bad_fps = br#"{"w":512,"h":512,"fr":30,"ip":0,"op":90,"layers":[]}"#;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bad_fps).unwrap();
    assert_eq!(
        validate_tgs(&encoder.finish().unwrap(), &TGS_LIMITS),
        Err(MediaError::InvalidFps)
    );
}

#[test]
fn report_payload_targets_include_asset_hash_and_custom_bytes() {
    let payload = ReportPayload {
        targets: vec![
            ReportTarget::Eid([1; 32]),
            ReportTarget::Pubkey([2; 32]),
            ReportTarget::RoomPk([3; 32]),
            ReportTarget::AssetHash([4; 32]),
            ReportTarget::Custom(vec![5, 6, 7]),
        ],
        description: "abuse".to_owned(),
        evidence: vec![vec![1, 2, 3]],
        type_tail: vec![1, 1, 0, b'x'],
    };
    let bytes = payload.encode();
    assert_eq!(
        ReportPayload::parse(TYPE_REPORT_ABUSE, &bytes).unwrap(),
        payload
    );
    let bad = ReportPayload {
        targets: vec![ReportTarget::Custom(Vec::new())],
        ..payload.clone()
    };
    assert!(ReportPayload::parse(TYPE_REPORT_ABUSE, &bad.encode()).is_err());
}

#[test]
fn registry_aware_pipeline_validates_core_and_dynamic_payloads() {
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let mut header = EventHeader {
        event_type: TYPE_MESSAGE,
        timestamp_ms: 1_800_000_000_000,
        room_or_tag: [0x22; 32],
        ..Default::default()
    };
    let valid = build_depth1_envelope(&mut header, &message_text("hello"), &key, 0).unwrap();
    parse_validated_envelope(&valid, None).unwrap();

    let mut header = EventHeader {
        event_type: TYPE_MESSAGE,
        timestamp_ms: 1_800_000_000_000,
        room_or_tag: [0x22; 32],
        ..Default::default()
    };
    let invalid = build_depth1_envelope(&mut header, b"malformed payload", &key, 0).unwrap();
    assert!(matches!(
        parse_validated_envelope(&invalid, None),
        Err(ValidationError::Payload(_))
    ));

    let rules = vec![8u8, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let statement =
        build_statement_envelope(TYPE_ROOM_RULES, 1, 1_800_000_000_000, &rules, &key).unwrap();
    parse_validated_envelope(&statement, None).unwrap();
    let bad_statement =
        build_statement_envelope(TYPE_ROOM_RULES, 1, 1_800_000_000_000, b"short", &key).unwrap();
    assert!(matches!(
        parse_validated_envelope(&bad_statement, None),
        Err(ValidationError::Payload(_))
    ));

    let baseline = verify_baseline_registry(&TEST_IDENTITY).unwrap();
    let payload = RegistryPayload {
        format: REGISTRY_FORMAT,
        protocol_version: 1,
        minimum_engine_version: 1,
        epoch: 2,
        previous_epoch_blake3: Some(encode_hex(&baseline.digest)),
        types: vec![TypeDefinition {
            id: 0x000B,
            name: "Counter".to_owned(),
            schema: Schema {
                fields: vec![FieldSchema {
                    name: "value".to_owned(),
                    optional: false,
                    kind: FieldKind::U32,
                }],
            },
            status: TypeStatus::Active,
        }],
    };
    let registry_bytes = sign_registry(&payload, &key).unwrap();
    let registry = verify_registry(&registry_bytes, &TEST_IDENTITY).unwrap();
    let mut header = EventHeader {
        event_type: 0x000B,
        timestamp_ms: 1_800_000_000_000,
        room_or_tag: [0x22; 32],
        ..Default::default()
    };
    let dynamic = build_depth1_envelope(&mut header, &7u32.to_le_bytes(), &key, 0).unwrap();
    assert!(matches!(
        parse_validated_envelope(&dynamic, None),
        Err(ValidationError::Envelope(_))
    ));
    parse_validated_envelope(&dynamic, Some(&registry)).unwrap();
    let bad_dynamic = build_depth1_envelope(&mut header, b"bad", &key, 0).unwrap();
    assert!(matches!(
        parse_validated_envelope(&bad_dynamic, Some(&registry)),
        Err(ValidationError::Registry(_))
    ));
}

const TEST_IDENTITY: [u8; 32] = [
    0xea, 0x4a, 0x6c, 0x63, 0xe2, 0x9c, 0x52, 0x0a, 0xbe, 0xf5, 0x50, 0x7b, 0x13, 0x2e, 0xc5, 0xf9,
    0x95, 0x47, 0x76, 0xae, 0xbe, 0xbe, 0x7b, 0x92, 0x42, 0x1e, 0xea, 0x69, 0x14, 0x46, 0xd2, 0x2c,
];

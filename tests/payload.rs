use ed25519_dalek::SigningKey;
use toloo::protocol::asset::AssetSource;
use toloo::protocol::envelope::{
    EventHeader, FLAG_HAS_REPLY, build_depth1_envelope, build_statement_envelope,
};
use toloo::protocol::payload::{PayloadError, validate_event_payload, validate_statement_payload};
use toloo::protocol::registry::{
    REGISTRY_FORMAT, RegistryPayload, TypeDefinition, TypeStatus, encode_hex, sign_registry,
    verify_baseline_registry, verify_registry,
};
use toloo::protocol::schema::{FieldKind, FieldSchema, Schema};
use toloo::protocol::types::*;
use toloo::protocol::validation::{ValidationError, parse_validated_envelope};

fn asset_source() -> Vec<u8> {
    AssetSource::new(vec!["https://example.org/a.webp".to_owned()])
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
    out.push(0);
    out
}

#[test]
fn core_event_payload_layouts_accept_valid_and_reject_malformed() {
    validate_event_payload(TYPE_MESSAGE, 0, &message_text("hello")).unwrap();
    validate_event_payload(TYPE_MESSAGE, 0, &[0, 0, 0, 0]).unwrap();
    assert!(matches!(
        validate_event_payload(TYPE_MESSAGE, 0, b"hello"),
        Err(PayloadError::Invalid(_)) | Err(PayloadError::Truncated)
    ));
    let mut trailing = message_text("hi");
    trailing.push(0);
    assert_eq!(
        validate_event_payload(TYPE_MESSAGE, 0, &trailing).unwrap_err(),
        PayloadError::TrailingBytes
    );
    let mut reply = vec![0x11; 36];
    reply.extend_from_slice(&message_text("hi"));
    validate_event_payload(TYPE_MESSAGE, FLAG_HAS_REPLY, &reply).unwrap();

    let mut media = text("album");
    media.push(1);
    media.push(1);
    media.push(1);
    media.push(2);
    media.extend_from_slice(&100u16.to_le_bytes());
    media.extend_from_slice(&100u16.to_le_bytes());
    media.extend_from_slice(&0u16.to_le_bytes());
    media.extend_from_slice(&512u64.to_le_bytes());
    media.extend_from_slice(&[0x22; 32]);
    media.extend_from_slice(&[0; 32]);
    media.extend_from_slice(&[0; 25]);
    media.extend_from_slice(&asset_source());
    validate_event_payload(TYPE_MESSAGE, 0, &media).unwrap();
    // Reply on non-first album item is invalid.
    let mut reply_album = vec![0x11; 36];
    reply_album.extend_from_slice(&media);
    assert!(validate_event_payload(TYPE_MESSAGE, FLAG_HAS_REPLY, &reply_album).is_err());

    let mut reaction = vec![0x33; 32];
    reaction.push(2);
    reaction.extend_from_slice(b"ok");
    reaction.push(0);
    validate_event_payload(TYPE_REACTION, 0, &reaction).unwrap();
    reaction.pop();
    reaction.push(2);
    assert!(validate_event_payload(TYPE_REACTION, 0, &reaction).is_err());

    let tombstone = vec![0x44; 32];
    validate_event_payload(TYPE_TOMBSTONE, 0, &tombstone).unwrap();
    assert!(validate_event_payload(TYPE_TOMBSTONE, 0, &tombstone[..31]).is_err());

    let mut sticker = vec![2];
    sticker.extend_from_slice(b"ok");
    sticker.extend_from_slice(&asset_source());
    validate_event_payload(TYPE_STICKER, 0, &sticker).unwrap();

    let mut location = Vec::new();
    location.extend_from_slice(&900_000_000i32.to_le_bytes());
    location.extend_from_slice(&(-1_800_000_000i32).to_le_bytes());
    location.extend_from_slice(&5u16.to_le_bytes());
    location.push(0);
    validate_event_payload(TYPE_LOCATION, 0, &location).unwrap();
    let mut bad_location = location.clone();
    bad_location[..4].copy_from_slice(&900_000_001i32.to_le_bytes());
    assert!(validate_event_payload(TYPE_LOCATION, 0, &bad_location).is_err());

    let mut card = vec![0x55; 32];
    card.push(1);
    card.push(b'N');
    card.extend_from_slice(&0u16.to_le_bytes());
    validate_event_payload(TYPE_CONTACT_CARD, 0, &card).unwrap();

    let mut poll = vec![2];
    poll.extend_from_slice(&text("question"));
    for option in ["a", "b"] {
        poll.push(option.len() as u8);
        poll.extend_from_slice(option.as_bytes());
    }
    validate_event_payload(TYPE_POLL, 0, &poll).unwrap();
    assert!(validate_event_payload(TYPE_POLL, 0, &[1, 0, 0, 0, 1, b'a']).is_err());
    let empty_option = vec![2, 0, 0, 0, 0, 1, b'a'];
    assert!(validate_event_payload(TYPE_POLL, 0, &empty_option).is_err());

    let mut vote = vec![0x66; 32];
    vote.push(1);
    validate_event_payload(TYPE_POLL_VOTE, 0, &vote).unwrap();

    let mut call = vec![0x77; 16];
    call.push(1);
    call.extend_from_slice(&2u16.to_le_bytes());
    call.extend_from_slice(b"ab");
    validate_event_payload(TYPE_CALL_SIGNAL, 0, &call).unwrap();

    validate_event_payload(TYPE_PRIVATE, 0, &[0u8; 85]).unwrap();
    assert!(validate_event_payload(TYPE_PRIVATE, 0, &[0u8; 84]).is_err());
}

#[test]
fn core_statement_payload_layouts_accept_valid_and_reject_malformed() {
    let mut user_meta = vec![1, b'a'];
    user_meta.extend_from_slice(&[0x11; 32]);
    user_meta.push(1);
    user_meta.extend_from_slice(&[0x22; 32]);
    user_meta.extend_from_slice(&asset_source());
    user_meta.push(1);
    user_meta.push(1);
    user_meta.push(b'k');
    user_meta.extend_from_slice(&1u16.to_le_bytes());
    user_meta.push(b'v');
    validate_statement_payload(TYPE_USER_META, &user_meta).unwrap();
    user_meta.pop();
    assert!(validate_statement_payload(TYPE_USER_META, &user_meta).is_err());

    let mut status = 123u64.to_le_bytes().to_vec();
    status.extend_from_slice(&text("alive"));
    status.push(0);
    validate_statement_payload(TYPE_USER_STATUS, &status).unwrap();

    let mut vouch = vec![0x33; 32];
    vouch.extend_from_slice(&2u16.to_le_bytes());
    vouch.extend_from_slice(b"ok");
    validate_statement_payload(TYPE_TRUST_VOUCH, &vouch).unwrap();
    validate_statement_payload(TYPE_TRUST_FLAG, &vouch).unwrap();

    let mut curator = vec![1];
    curator.extend_from_slice(&[0x44; 32]);
    curator.extend_from_slice(&asset_source());
    validate_statement_payload(TYPE_CURATOR_LIST, &curator).unwrap();
    curator[0] = 2;
    assert!(validate_statement_payload(TYPE_CURATOR_LIST, &curator).is_err());

    let mut room_meta = vec![1, b'R', 0, 1];
    room_meta.extend_from_slice(&1u16.to_le_bytes());
    room_meta.push(1);
    room_meta.push(b'c');
    validate_statement_payload(TYPE_ROOM_META, &room_meta).unwrap();
    let mut duplicate_channel = room_meta.clone();
    duplicate_channel[3] = 2;
    duplicate_channel.extend_from_slice(&1u16.to_le_bytes());
    duplicate_channel.push(1);
    duplicate_channel.push(b'd');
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

    let mut member = vec![1];
    member.extend_from_slice(&[0x55; 32]);
    member.push(1);
    member.extend_from_slice(&0u16.to_le_bytes());
    validate_statement_payload(TYPE_ROOM_MEMBER, &member).unwrap();
    let mut bad_member = member.clone();
    bad_member[33] = 0;
    assert!(validate_statement_payload(TYPE_ROOM_MEMBER, &bad_member).is_err());

    let mut rotate = vec![0x66; 32];
    rotate.extend_from_slice(&0u16.to_le_bytes());
    validate_statement_payload(TYPE_ROOM_ROTATE, &rotate).unwrap();

    let mut pin = vec![0x77; 32];
    pin.push(1);
    validate_statement_payload(TYPE_ROOM_PIN, &pin).unwrap();
    pin[32] = 2;
    assert!(validate_statement_payload(TYPE_ROOM_PIN, &pin).is_err());

    let mut announce = 0u16.to_le_bytes().to_vec();
    announce.extend_from_slice(&text("news"));
    validate_statement_payload(TYPE_ROOM_ANNOUNCE, &announce).unwrap();

    let mut fork = vec![0x11; 32];
    fork.extend_from_slice(&[0x22; 32]);
    fork.extend_from_slice(&0u64.to_le_bytes());
    fork.extend_from_slice(&[0x33; 32]);
    fork.extend_from_slice(&0u16.to_le_bytes());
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

    let mut market = vec![1];
    market.extend_from_slice(&[0x44; 32]);
    market.extend_from_slice(&asset_source());
    validate_statement_payload(TYPE_ASSET_MARKET, &market).unwrap();
    market[0] = 4;
    assert!(validate_statement_payload(TYPE_ASSET_MARKET, &market).is_err());

    let mut apps = vec![0x55; 32];
    apps.extend_from_slice(&asset_source());
    validate_statement_payload(TYPE_APP_MARKET, &apps).unwrap();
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

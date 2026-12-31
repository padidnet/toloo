use ed25519_dalek::SigningKey;
use toloo::config::IDENTITY_ISSUER;
use toloo::protocol::envelope::{
    Envelope, EventHeader, FLAG_AD_SPONSORED, FLAG_RESERVED_MASK, build_depth1_envelope,
    has_ad_sponsored_flag, parse_envelope, parse_identity_envelope, parse_statement_envelope,
};
use toloo::protocol::identity::{
    IDENTITY_MAX_TERM_MS, IDENTITY_MIN_TERM_MS, IDENTITY_YEAR_MS, IdentityDirectory, IdentityError,
    IdentityKind, IdentityRecord,
};
use toloo::protocol::types::{
    FlagError, TYPE_IDENTITY, TYPE_MESSAGE, TYPE_REACTION, TypeId, validate_flags,
};
use toloo::protocol::validation::{ValidationError, parse_validated_envelope};

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn issuer_key() -> SigningKey {
    key(11)
}

fn user_key() -> SigningKey {
    key(12)
}

fn org_key() -> SigningKey {
    key(13)
}

fn member_key() -> SigningKey {
    key(14)
}

fn other_member_key() -> SigningKey {
    key(15)
}

fn draft(
    signing_key: &SigningKey,
    sequence: u64,
    issued_at_ms: u64,
    kind: IdentityKind,
    handle: &str,
) -> IdentityRecord {
    let mut record = IdentityRecord::new_draft(
        signing_key.verifying_key().to_bytes(),
        sequence,
        issued_at_ms,
        kind,
        handle,
        "Display Name",
        [0x42; 32],
    );
    record.sign_user(signing_key).unwrap();
    record
}

#[test]
fn identity_kind_values_and_policy_flags_are_frozen() {
    let cases = [
        (
            0x00,
            IdentityKind::Standard,
            "Standard",
            false,
            false,
            false,
            false,
        ),
        (
            0x01,
            IdentityKind::Personal,
            "Personal",
            true,
            false,
            false,
            false,
        ),
        (
            0x02,
            IdentityKind::Organization,
            "Organization",
            true,
            true,
            true,
            true,
        ),
        (
            0x03,
            IdentityKind::Community,
            "Community",
            true,
            true,
            true,
            true,
        ),
        (
            0x04,
            IdentityKind::Government,
            "Government",
            true,
            true,
            true,
            true,
        ),
        (
            0x05,
            IdentityKind::Unofficial,
            "Unofficial",
            true,
            false,
            false,
            false,
        ),
    ];
    for (raw, kind, name, premium, docs, kyc, parent) in cases {
        assert_eq!(IdentityKind::from_u8(raw), Some(kind));
        assert_eq!(kind.as_u8(), raw);
        assert_eq!(kind.name(), name);
        assert_eq!(kind.grants_premium_access(), premium);
        assert_eq!(kind.requires_documents(), docs);
        assert_eq!(kind.requires_kyc(), kyc);
        assert_eq!(kind.can_affiliate(), parent);
    }
    assert_eq!(IdentityKind::from_u8(6), None);
    assert_eq!(TypeId::from_u16(TYPE_IDENTITY), Some(TypeId::Identity));
    assert_eq!(TypeId::Identity.as_u16(), TYPE_IDENTITY);
    assert_eq!(TypeId::Identity.class().name(), "USER");
}

#[test]
fn identity_drafts_and_issuer_cosigns_verify_and_encode() {
    assert_eq!(
        issuer_key().verifying_key().to_bytes(),
        IDENTITY_ISSUER,
        "test issuer fixture must match compiled IdentityIssuer"
    );
    let issued = 1_800_000_000_000u64;
    let user = user_key();
    let mut personal = draft(&user, 1, issued, IdentityKind::Personal, "alice");
    assert!(!personal.has_issuer());
    assert_eq!(personal.depth(), 1);
    assert_eq!(personal.validate_static(), Ok(()));
    personal.verify_user_signature().unwrap();

    let expires = issued + 2 * IDENTITY_YEAR_MS;
    personal.cosign_issuer(&issuer_key(), expires, 0).unwrap();
    assert!(personal.has_issuer());
    assert_eq!(personal.depth(), 2);
    assert_eq!(personal.expires_at_ms(), expires);
    assert_eq!(personal.issuer_pk(), IDENTITY_ISSUER);
    personal.verify_user_signature().unwrap();
    personal.verify_issuer_signature(&IDENTITY_ISSUER).unwrap();
    personal.validate_at(issued + 1_000).unwrap();
    assert!(personal.is_verified_at(issued + 1_000));
    assert_eq!(
        personal.effective_kind_at(issued + 1_000),
        IdentityKind::Personal
    );
    // Graceful badge expiry: the Identity stays valid as Standard.
    personal.validate_at(expires).unwrap();
    assert!(personal.is_verified_at(expires));
    personal.validate_at(expires + 1).unwrap();
    assert!(!personal.is_verified_at(expires + 1));
    assert_eq!(
        personal.effective_kind_at(expires + 1),
        IdentityKind::Standard
    );

    let bytes = personal.encode().unwrap();
    assert_eq!(&bytes[..2], &TYPE_IDENTITY.to_le_bytes());
    let parsed = IdentityRecord::parse(&bytes).unwrap();
    assert_eq!(parsed, personal);
    assert_eq!(parse_identity_envelope(&bytes).unwrap(), personal);
    let envelope = parse_envelope(&bytes).unwrap();
    assert_eq!(envelope.type_id(), TYPE_IDENTITY);
    assert_eq!(envelope.class().name(), "USER");
    assert_eq!(envelope.id(), personal.content_id());
    assert!(matches!(envelope, Envelope::Identity(_)));
    envelope.validate(issued + 1_000).unwrap();
    parse_validated_envelope(&bytes, None).unwrap();
    assert_eq!(
        parse_statement_envelope(&bytes).unwrap_err(),
        toloo::protocol::envelope::EnvelopeError::InvalidClass
    );
    assert!(matches!(
        parse_validated_envelope(b"short", None),
        Err(ValidationError::Envelope(_))
    ));

    // A self-signed draft is publishable immediately, without a badge.
    let draft_bytes = draft(&user, 2, issued, IdentityKind::Standard, "alice2")
        .encode()
        .unwrap();
    let parsed_draft = parse_identity_envelope(&draft_bytes).unwrap();
    assert!(!parsed_draft.has_issuer());
    parse_validated_envelope(&draft_bytes, None).unwrap();

    // Tampering with the payload or signature fails verification.
    let mut tampered = parsed;
    tampered.profile.name = "Mallory".to_owned();
    assert_eq!(
        tampered.verify_user_signature(),
        Err(IdentityError::InvalidSignature)
    );
    assert_eq!(
        tampered.verify_issuer_signature(&IDENTITY_ISSUER),
        Err(IdentityError::InvalidIssuer)
    );
    let mut wrong_issuer = personal.clone();
    wrong_issuer.badge.issuer_pk = key(9).verifying_key().to_bytes();
    assert_eq!(
        wrong_issuer.verify_issuer_signature(&IDENTITY_ISSUER),
        Err(IdentityError::InvalidIssuer)
    );
}

#[test]
fn identity_term_limits_and_issuer_rules_are_enforced() {
    let issued = 1_800_000_000_000u64;
    let user = user_key();
    let issuer = issuer_key();

    for bad_term in [
        IDENTITY_MIN_TERM_MS - 1,
        IDENTITY_MAX_TERM_MS + 1,
        IDENTITY_YEAR_MS - 1,
        5 * IDENTITY_YEAR_MS + 1,
    ] {
        let mut record = draft(&user, 1, issued, IdentityKind::Personal, "alice");
        assert_eq!(
            record.cosign_issuer(&issuer, issued + bad_term, 0),
            Err(IdentityError::InvalidTerm)
        );
    }
    for good_term in [IDENTITY_YEAR_MS, 4 * IDENTITY_YEAR_MS, IDENTITY_MAX_TERM_MS] {
        let mut record = draft(&user, 1, issued, IdentityKind::Personal, "alice");
        record
            .cosign_issuer(&issuer, issued + good_term, 0)
            .unwrap();
        record.validate_static().unwrap();
    }

    let mut standard = draft(&user, 1, issued, IdentityKind::Standard, "plain");
    assert_eq!(
        standard.cosign_issuer(&issuer, issued + IDENTITY_YEAR_MS, 0),
        Err(IdentityError::InvalidField("verified Standard identity"))
    );

    let mut personal_with_quota = draft(&user, 1, issued, IdentityKind::Personal, "alice");
    assert_eq!(
        personal_with_quota.cosign_issuer(&issuer, issued + IDENTITY_YEAR_MS, 10),
        Err(IdentityError::InvalidField("max_affiliates"))
    );

    let mut org = draft(&user, 1, issued, IdentityKind::Organization, "acme");
    org.cosign_issuer(&issuer, issued + 3 * IDENTITY_YEAR_MS, 25)
        .unwrap();
    assert_eq!(org.max_affiliates(), 25);
    org.verify_issuer_signature(&IDENTITY_ISSUER).unwrap();
}

#[test]
fn identity_directory_full_chain_slot_quota_and_replacement() {
    let issued = 1_800_000_000_000u64;
    let now = issued + 10_000;
    let issuer = issuer_key();
    let issuer_pk = IDENTITY_ISSUER;
    let org = org_key();
    let member = member_key();
    let other_member = other_member_key();

    let parent_expires = issued + 3 * IDENTITY_YEAR_MS;
    let mut org_record = draft(&org, 1, issued, IdentityKind::Organization, "acme");
    org_record
        .cosign_issuer(&issuer, parent_expires, 2)
        .unwrap();

    let mut directory = IdentityDirectory::default();
    let org_verdict = directory
        .ingest(org_record.clone(), &issuer_pk, now)
        .unwrap();
    assert!(org_verdict.verified);
    assert_eq!(org_verdict.kind, IdentityKind::Organization);
    assert_eq!(org_verdict.max_affiliates, 2);

    // Parent must be verified by the hard-coded issuer.
    let mut wrong_issuer_org = draft(&org, 2, issued + 1, IdentityKind::Organization, "acme2");
    wrong_issuer_org
        .cosign_issuer(&key(19), parent_expires, 2)
        .unwrap();
    assert_eq!(
        directory
            .ingest(wrong_issuer_org, &issuer_pk, now)
            .unwrap_err(),
        IdentityError::InvalidIssuer
    );

    // A member signs self-signed and receives Depth-3 affiliation in slot 1.
    let mut member_record = draft(&member, 1, issued, IdentityKind::Standard, "bob");
    member_record
        .cosign_affiliation(&org, 1, parent_expires - 1_000)
        .unwrap();
    let member_bytes = member_record.encode().unwrap();
    parse_validated_envelope(&member_bytes, None).unwrap();
    let verdict = directory
        .ingest(member_record.clone(), &issuer_pk, now)
        .unwrap();
    assert!(!verdict.verified);
    let affiliation = verdict.affiliation.unwrap();
    assert_eq!(affiliation.parent_pk, org.verifying_key().to_bytes());
    assert_eq!(affiliation.slot, 1);
    assert!(directory.verify_affiliation(
        &org.verifying_key().to_bytes(),
        1,
        &member.verifying_key().to_bytes(),
        now
    ));
    assert_eq!(
        directory
            .affiliation_for_member(&member.verifying_key().to_bytes())
            .unwrap()
            .member_pk,
        member.verifying_key().to_bytes()
    );

    // Slot >= parent max_affiliates is rejected.
    let mut out_of_quota = draft(&member, 2, issued + 2, IdentityKind::Standard, "bob2");
    out_of_quota
        .cosign_affiliation(&org, 2, parent_expires - 1_000)
        .unwrap();
    assert_eq!(
        directory.ingest(out_of_quota, &issuer_pk, now).unwrap_err(),
        IdentityError::AffiliateSlotOutOfRange
    );

    // Affiliation expiry may not exceed parent expiry.
    let mut too_long = draft(&member, 3, issued + 3, IdentityKind::Standard, "bob3");
    too_long
        .cosign_affiliation(&org, 1, parent_expires + 1)
        .unwrap();
    assert_eq!(
        directory.ingest(too_long, &issuer_pk, now).unwrap_err(),
        IdentityError::AffiliateExpiresAfterParent
    );

    // Another org identity cannot verify without its parent record.
    let mut stranger = draft(&member, 4, issued + 4, IdentityKind::Standard, "bob4");
    stranger
        .cosign_affiliation(&key(21), 0, parent_expires - 1_000)
        .unwrap();
    assert_eq!(
        directory.ingest(stranger, &issuer_pk, now).unwrap_err(),
        IdentityError::UnknownParent
    );

    // Newest issuance in the same slot supersedes the old member (offboarding).
    let mut replacement = draft(
        &other_member,
        1,
        issued + 500,
        IdentityKind::Standard,
        "carol",
    );
    replacement
        .cosign_affiliation(&org, 1, parent_expires - 1_000)
        .unwrap();
    directory
        .ingest(replacement.clone(), &issuer_pk, now)
        .unwrap();
    assert!(!directory.verify_affiliation(
        &org.verifying_key().to_bytes(),
        1,
        &member.verifying_key().to_bytes(),
        now
    ));
    assert!(directory.verify_affiliation(
        &org.verifying_key().to_bytes(),
        1,
        &other_member.verifying_key().to_bytes(),
        now
    ));
    assert_eq!(
        directory
            .slot_holder(&org.verifying_key().to_bytes(), 1)
            .unwrap()
            .member_pk,
        other_member.verifying_key().to_bytes()
    );

    // An older issuance cannot take a hotter occupied slot.
    let mut stale = draft(&member, 5, issued + 1, IdentityKind::Standard, "bob5");
    stale
        .cosign_affiliation(&org, 1, parent_expires - 1_000)
        .unwrap();
    assert_eq!(
        directory.ingest(stale, &issuer_pk, now).unwrap_err(),
        IdentityError::SlotConflict
    );

    // Equivocation at the same sequence and stale sequence are rejected.
    let mut equivocation = member_record.clone();
    equivocation.profile.name = "Bob Clone".to_owned();
    assert_eq!(
        directory.ingest(equivocation, &issuer_pk, now).unwrap_err(),
        IdentityError::InvalidSignature
    );
    let mut stale_sequence = draft(&member, 0, issued, IdentityKind::Standard, "old");
    stale_sequence
        .cosign_affiliation(&org, 0, parent_expires - 1_000)
        .unwrap();
    assert_eq!(
        directory
            .ingest(stale_sequence, &issuer_pk, now)
            .unwrap_err(),
        IdentityError::StaleSequence
    );

    // Affiliations expire independently before the parent.
    assert!(!directory.verify_affiliation(
        &org.verifying_key().to_bytes(),
        1,
        &other_member.verifying_key().to_bytes(),
        parent_expires
    ));
}

#[test]
fn ad_sponsored_flag_preserves_message_rendering_and_filters_by_bit() {
    assert_eq!(FLAG_AD_SPONSORED, 0x0020);
    assert_eq!(FLAG_RESERVED_MASK, 0xFFC0);
    assert!(has_ad_sponsored_flag(0x0020));
    assert!(!has_ad_sponsored_flag(0x0010));
    assert_eq!(
        validate_flags(TYPE_MESSAGE, FLAG_AD_SPONSORED, false, false),
        Ok(())
    );
    assert_eq!(
        validate_flags(TYPE_REACTION, FLAG_AD_SPONSORED, false, false),
        Err(FlagError::AdRequiresMessage)
    );
    assert_eq!(
        validate_flags(TYPE_MESSAGE, 0x0040, false, false),
        Err(FlagError::ReservedBits)
    );

    let key = key(7);
    let payload = {
        let mut payload = Vec::new();
        payload.extend_from_slice(&2u16.to_le_bytes());
        payload.extend_from_slice(b"ad");
        payload.push(0);
        payload.push(0);
        payload
    };
    let mut header = EventHeader {
        event_type: TYPE_MESSAGE,
        flags: FLAG_AD_SPONSORED,
        timestamp_ms: 1_800_000_000_000,
        room_or_tag: [0x22; 32],
        ..Default::default()
    };
    let bytes = build_depth1_envelope(&mut header, &payload, &key, 0).unwrap();
    let envelope = parse_envelope(&bytes).unwrap();
    let Envelope::Event(event) = envelope else {
        panic!("expected event");
    };
    assert!(event.header.is_ad_sponsored());
    parse_validated_envelope(&bytes, None).unwrap();

    // Same-text Message without the flag remains unchanged except for the badge bit.
    let mut plain_header = header;
    plain_header.flags = 0;
    let plain = build_depth1_envelope(&mut plain_header, &payload, &key, 0).unwrap();
    parse_validated_envelope(&plain, None).unwrap();
}

#[test]
fn badge_domains_affiliate_issued_timestamp_and_revocation_are_enforced() {
    use toloo::protocol::primitives::{badge_affiliate_digest, badge_target_id};
    use toloo::protocol::types::{TYPE_DIRECTORY_CATALOG, TYPE_ROOM_META};

    let issued = 1_800_000_000_000u64;
    let issuer = issuer_key();
    let issuer_pk = IDENTITY_ISSUER;
    let org = org_key();
    let member = member_key();
    let parent_expires = issued + 3 * IDENTITY_YEAR_MS;

    let mut org_record = draft(&org, 1, issued, IdentityKind::Organization, "acme");
    org_record
        .cosign_issuer(&issuer, parent_expires, 2)
        .unwrap();

    let mut member_record = draft(&member, 1, issued, IdentityKind::Standard, "bob");
    member_record
        .cosign_affiliation_at(&org, 1, issued + 100, parent_expires - 1_000)
        .unwrap();

    // target_id is stable across revisions/content because it binds type + signer.
    let target = badge_target_id(TYPE_IDENTITY, &member.verifying_key().to_bytes());
    assert_eq!(
        target,
        badge_target_id(TYPE_IDENTITY, &member.verifying_key().to_bytes())
    );
    assert_ne!(
        target,
        badge_target_id(TYPE_ROOM_META, &member.verifying_key().to_bytes())
    );
    let expected_affiliate_digest = badge_affiliate_digest(
        TYPE_IDENTITY,
        &member.verifying_key().to_bytes(),
        &org.verifying_key().to_bytes(),
        1,
        issued + 100,
        parent_expires - 1_000,
    );
    assert_eq!(
        member_record.affiliate_sig_digest(&org.verifying_key().to_bytes()),
        expected_affiliate_digest
    );

    // Cross-envelope-type replay of the same badge signature fails.
    assert!(
        member_record
            .badge
            .verify_affiliation(
                TYPE_ROOM_META,
                &member.verifying_key().to_bytes(),
                Some(&org.verifying_key().to_bytes())
            )
            .is_err()
    );
    member_record
        .badge
        .verify_affiliation(
            TYPE_IDENTITY,
            &member.verifying_key().to_bytes(),
            Some(&org.verifying_key().to_bytes()),
        )
        .unwrap();

    // Updating profile/revision keeps the parent org affiliation valid.
    let mut updated = draft(&member, 2, issued + 500, IdentityKind::Standard, "bob");
    updated.profile.name = "Bob Updated".to_owned();
    updated.sign_user(&member).unwrap();
    updated.badge = member_record.badge.clone();
    updated
        .verify_org_signature(&org.verifying_key().to_bytes())
        .unwrap();

    // Only org_pk can set affiliate_issued_at_ms; tampering invalidates org_sig.
    let mut tampered = member_record.clone();
    tampered.badge.affiliate_issued_at_ms += 1;
    assert_eq!(
        tampered.verify_org_signature(&org.verifying_key().to_bytes()),
        Err(IdentityError::InvalidSignature)
    );

    // Directory ingest accepts expired badges as Standard, not errors, and
    // revocation immediately drops the verified projection.
    let mut directory = IdentityDirectory::default();
    let mut verified = draft(&user_key(), 1, issued, IdentityKind::Personal, "alice");
    verified
        .cosign_issuer(&issuer, issued + IDENTITY_YEAR_MS, 0)
        .unwrap();
    let verdict = directory
        .ingest(verified.clone(), &issuer_pk, issued + 10)
        .unwrap();
    assert!(verdict.verified);
    assert_eq!(verdict.kind, IdentityKind::Personal);
    let expired_verdict = directory
        .ingest(verified.clone(), &issuer_pk, issued + IDENTITY_YEAR_MS + 1)
        .unwrap();
    assert!(!expired_verdict.verified);
    assert_eq!(expired_verdict.kind, IdentityKind::Standard);
    assert!(directory.revoke_verification(&verified.subject_pk));
    assert_eq!(
        directory.effective_kind_at(&verified.subject_pk, issued + 10),
        IdentityKind::Standard
    );
    let _ = TYPE_DIRECTORY_CATALOG;
    let _ = TYPE_ROOM_META;
}

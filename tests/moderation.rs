use ed25519_dalek::SigningKey;
use toloo::config::{DIRECTORY_CURATOR, MODERATOR, RELEASE_PUBLISHER, RELEASE_SIGNER};
use toloo::protocol::envelope::{build_statement_envelope, parse_statement_envelope};
use toloo::protocol::moderation::{
    ClientEnforcement, ModerationAction, ModerationActionHint, ModerationCategory, ModerationError,
    ModerationTargetKind, ModerationTier, PolicyRegion, default_enforcement, sign_policy_update,
    verify_policy_update,
};
use toloo::protocol::types::TYPE_MODERATION_ACTION;
use toloo::protocol::validation::parse_validated_envelope;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[test]
fn moderation_categories_and_tiers_are_frozen() {
    let cases = [
        (
            0x0000,
            ModerationCategory::ClearLabel,
            "ClearLabel",
            ModerationTier::PolicyLabel,
            false,
        ),
        (
            0x0001,
            ModerationCategory::Csam,
            "Csam",
            ModerationTier::EmergencyPurge,
            true,
        ),
        (
            0x0002,
            ModerationCategory::Terrorism,
            "Terrorism",
            ModerationTier::EmergencyPurge,
            true,
        ),
        (
            0x0003,
            ModerationCategory::Ncii,
            "Ncii",
            ModerationTier::EmergencyPurge,
            true,
        ),
        (
            0x0004,
            ModerationCategory::Malware,
            "Malware",
            ModerationTier::EmergencyPurge,
            true,
        ),
        (
            0x0005,
            ModerationCategory::SelfHarm,
            "SelfHarm",
            ModerationTier::EmergencyPurge,
            true,
        ),
        (
            0x0006,
            ModerationCategory::Doxxing,
            "Doxxing",
            ModerationTier::EmergencyPurge,
            true,
        ),
        (
            0x0007,
            ModerationCategory::Copyright,
            "Copyright",
            ModerationTier::LegalTakedown,
            false,
        ),
        (
            0x0008,
            ModerationCategory::CourtOrder,
            "CourtOrder",
            ModerationTier::LegalTakedown,
            false,
        ),
        (
            0x0009,
            ModerationCategory::Impersonation,
            "Impersonation",
            ModerationTier::LegalTakedown,
            false,
        ),
        (
            0x000A,
            ModerationCategory::HateSpeech,
            "HateSpeech",
            ModerationTier::PolicyLabel,
            false,
        ),
        (
            0x000B,
            ModerationCategory::UnconstitutionalSymbol,
            "UnconstitutionalSymbol",
            ModerationTier::PolicyLabel,
            false,
        ),
        (
            0x000C,
            ModerationCategory::Nsfw,
            "Nsfw",
            ModerationTier::PolicyLabel,
            false,
        ),
        (
            0x000D,
            ModerationCategory::GraphicViolence,
            "GraphicViolence",
            ModerationTier::PolicyLabel,
            false,
        ),
        (
            0x000E,
            ModerationCategory::Gambling,
            "Gambling",
            ModerationTier::PolicyLabel,
            false,
        ),
        (
            0x000F,
            ModerationCategory::Spam,
            "Spam",
            ModerationTier::PolicyLabel,
            false,
        ),
        (
            0x0010,
            ModerationCategory::RevokeVerification,
            "RevokeVerification",
            ModerationTier::LegalTakedown,
            false,
        ),
    ];
    for (raw, category, name, tier, hard_ban) in cases {
        assert_eq!(ModerationCategory::from_u16(raw), Some(category));
        assert_eq!(category.as_u16(), raw);
        assert_eq!(category.name(), name);
        assert_eq!(category.tier(), tier);
        assert_eq!(category.is_universal_hard_ban(), hard_ban);
        assert_eq!(
            tier.default_action_hint(),
            if hard_ban {
                ModerationActionHint::HardBan
            } else {
                ModerationActionHint::Label
            }
        );
    }
    assert_eq!(ModerationCategory::from_u16(0x0011), None);
    assert_eq!(ModerationTier::EmergencyPurge.as_u8(), 1);
    assert_eq!(ModerationTier::LegalTakedown.as_u8(), 2);
    assert_eq!(ModerationTier::PolicyLabel.as_u8(), 3);
}

#[test]
fn moderation_action_roundtrips_and_enforces_tier_and_country_rules() {
    for (raw, kind) in [
        (1, ModerationTargetKind::Eid),
        (2, ModerationTargetKind::RoomId),
        (3, ModerationTargetKind::Pubkey),
        (4, ModerationTargetKind::AssetHash),
        (5, ModerationTargetKind::Custom),
    ] {
        assert_eq!(ModerationTargetKind::from_u8(raw), Some(kind));
        assert_eq!(kind.as_u8(), raw);
    }
    assert_eq!(ModerationTargetKind::from_u8(6), None);

    let hard = ModerationAction {
        target_kind: ModerationTargetKind::AssetHash,
        target: [0xAB; 32],
        action: ModerationActionHint::HardBan,
        category: ModerationCategory::Malware,
        country_code: [0, 0],
    };
    let bytes = hard.encode().unwrap();
    assert_eq!(bytes.len(), 38);
    assert_eq!(ModerationAction::parse(&bytes).unwrap(), hard);

    let court = ModerationAction {
        target_kind: ModerationTargetKind::Eid,
        target: [0xCD; 32],
        action: ModerationActionHint::Label,
        category: ModerationCategory::CourtOrder,
        country_code: *b"DE",
    };
    let court_bytes = court.encode().unwrap();
    assert_eq!(ModerationAction::parse(&court_bytes).unwrap(), court);

    let global_court = ModerationAction {
        country_code: [0, 0],
        ..court.clone()
    };
    global_court.encode().unwrap();

    let bad_country = ModerationAction {
        country_code: *b"de",
        ..court.clone()
    };
    assert_eq!(
        bad_country.encode().unwrap_err(),
        ModerationError::InvalidField("country code")
    );

    let wrong_tier_action = ModerationAction {
        action: ModerationActionHint::Label,
        category: ModerationCategory::Csam,
        ..hard.clone()
    };
    assert!(matches!(
        wrong_tier_action.encode(),
        Err(ModerationError::InvalidField(_))
    ));
    assert_eq!(
        ModerationAction::parse(&bytes[..37]).unwrap_err(),
        ModerationError::InvalidLength
    );
    let mut bad_kind = bytes.clone();
    bad_kind[0] = 9;
    assert_eq!(
        ModerationAction::parse(&bad_kind).unwrap_err(),
        ModerationError::InvalidTargetKind(9)
    );
    let mut bad_category = bytes.clone();
    bad_category[34..36].copy_from_slice(&0x00FFu16.to_le_bytes());
    assert_eq!(
        ModerationAction::parse(&bad_category).unwrap_err(),
        ModerationError::InvalidCategory(0x00FF)
    );

    // Non-CourtOrder labels cannot carry a country code.
    let mut country_on_label = bytes.clone();
    country_on_label[36..38].copy_from_slice(b"DE");
    assert_eq!(
        ModerationAction::parse(&country_on_label).unwrap_err(),
        ModerationError::InvalidField("country code only permitted on CourtOrder")
    );
}

#[test]
fn regional_policy_matrix_applies_three_tiers() {
    assert_eq!(
        PolicyRegion::from_country_code(*b"DE"),
        PolicyRegion::Germany
    );
    assert_eq!(
        PolicyRegion::from_country_code(*b"US"),
        PolicyRegion::UnitedStates
    );
    assert_eq!(
        PolicyRegion::from_country_code(*b"IR"),
        PolicyRegion::Global
    );

    for category in [
        ModerationCategory::Csam,
        ModerationCategory::Terrorism,
        ModerationCategory::Ncii,
        ModerationCategory::Malware,
        ModerationCategory::SelfHarm,
        ModerationCategory::Doxxing,
    ] {
        for region in [
            PolicyRegion::Germany,
            PolicyRegion::Europe,
            PolicyRegion::UnitedStates,
            PolicyRegion::Global,
        ] {
            assert_eq!(
                default_enforcement(category, region),
                ClientEnforcement::EmergencyPurge
            );
        }
    }
    for category in [
        ModerationCategory::Copyright,
        ModerationCategory::CourtOrder,
        ModerationCategory::Impersonation,
    ] {
        assert_eq!(
            default_enforcement(category, PolicyRegion::Global),
            ClientEnforcement::LegalTakedown
        );
    }

    assert_eq!(
        default_enforcement(ModerationCategory::HateSpeech, PolicyRegion::Germany),
        ClientEnforcement::HardHide
    );
    assert_eq!(
        default_enforcement(ModerationCategory::HateSpeech, PolicyRegion::Europe),
        ClientEnforcement::HardHide
    );
    assert_eq!(
        default_enforcement(ModerationCategory::HateSpeech, PolicyRegion::UnitedStates),
        ClientEnforcement::Warn
    );
    assert_eq!(
        default_enforcement(ModerationCategory::HateSpeech, PolicyRegion::Global),
        ClientEnforcement::Warn
    );
    assert_eq!(
        default_enforcement(
            ModerationCategory::UnconstitutionalSymbol,
            PolicyRegion::Germany
        ),
        ClientEnforcement::HardHide
    );
    assert_eq!(
        default_enforcement(
            ModerationCategory::UnconstitutionalSymbol,
            PolicyRegion::Global
        ),
        ClientEnforcement::Warn
    );
    assert_eq!(
        default_enforcement(ModerationCategory::Nsfw, PolicyRegion::Germany),
        ClientEnforcement::AgeGate
    );
    assert_eq!(
        default_enforcement(ModerationCategory::Nsfw, PolicyRegion::Global),
        ClientEnforcement::BlurWarning
    );
    assert_eq!(
        default_enforcement(ModerationCategory::GraphicViolence, PolicyRegion::Germany),
        ClientEnforcement::BlurWarning
    );
    assert_eq!(
        default_enforcement(ModerationCategory::Gambling, PolicyRegion::Germany),
        ClientEnforcement::HideInSearch
    );
    assert_eq!(
        default_enforcement(ModerationCategory::Gambling, PolicyRegion::UnitedStates),
        ClientEnforcement::Collapse
    );
    assert_eq!(
        default_enforcement(ModerationCategory::Spam, PolicyRegion::Global),
        ClientEnforcement::Collapse
    );
}

#[test]
fn moderator_and_directory_curator_authorities_verify_envelopes() {
    assert_eq!(RELEASE_PUBLISHER, RELEASE_SIGNER);
    assert_eq!(MODERATOR, key(16).verifying_key().to_bytes());
    assert_eq!(DIRECTORY_CURATOR, key(17).verifying_key().to_bytes());

    let action = ModerationAction {
        target_kind: ModerationTargetKind::Pubkey,
        target: [0x11; 32],
        action: ModerationActionHint::HardBan,
        category: ModerationCategory::Csam,
        country_code: [0, 0],
    };
    let payload = action.encode().unwrap();
    let envelope = build_statement_envelope(
        TYPE_MODERATION_ACTION,
        1,
        1_800_000_000_000,
        &payload,
        &key(16),
    )
    .unwrap();
    let parsed = parse_statement_envelope(&envelope).unwrap();
    parsed.verify().unwrap();
    assert_eq!(parsed.header.signer_pk, MODERATOR);
    parse_validated_envelope(&envelope, None).unwrap();

    let malformed = build_statement_envelope(
        TYPE_MODERATION_ACTION,
        1,
        1_800_000_000_000,
        b"short",
        &key(16),
    )
    .unwrap();
    assert!(parse_validated_envelope(&malformed, None).is_err());

    let policy = b"{\"version\":1}";
    let signature = sign_policy_update(&key(17), policy);
    verify_policy_update(policy, &signature, &DIRECTORY_CURATOR).unwrap();
    assert!(verify_policy_update(policy, &signature, &MODERATOR).is_err());
    let mut tampered = signature;
    tampered[0] ^= 1;
    assert!(verify_policy_update(policy, &tampered, &DIRECTORY_CURATOR).is_err());
    assert!(verify_policy_update(b"{\"version\":2}", &signature, &DIRECTORY_CURATOR).is_err());
}

#[test]
fn authority_sets_are_role_scoped_and_directory_curator_issues_sponsored() {
    use toloo::protocol::authority::{AuthorityError, AuthorityRole, AuthoritySet};
    use toloo::protocol::directory::{
        DirectoryListing, ListingKind, can_display_sponsored, verify_directory_listing,
    };
    use toloo::protocol::identity::IdentityKind;
    use toloo::protocol::types::TYPE_DIRECTORY_LISTING;

    let mut authorities = AuthoritySet::with_builtin_hq();
    assert_eq!(authorities.keys_for(AuthorityRole::Moderator).count(), 1);
    assert_eq!(
        authorities.remove(
            AuthorityRole::Moderator,
            &AuthorityRole::Moderator.builtin_key()
        ),
        Err(AuthorityError::BuiltinCannotBeRemoved)
    );
    let custom = key(29).verifying_key().to_bytes();
    let custom_hex = toloo::api::encode_hex(&custom);
    let warning = authorities
        .add_custom(AuthorityRole::DirectoryCurator, custom, &custom_hex)
        .unwrap();
    assert!(warning.contains("DirectoryCurator"));
    assert!(authorities.is_trusted(AuthorityRole::DirectoryCurator, &custom));
    assert!(!authorities.is_trusted(AuthorityRole::Moderator, &custom));
    assert_eq!(
        authorities.add_custom(AuthorityRole::DirectoryCurator, custom, &custom_hex),
        Err(AuthorityError::Duplicate)
    );
    assert!(
        authorities
            .add_custom(
                AuthorityRole::Moderator,
                key(30).verifying_key().to_bytes(),
                &toloo_hex(key(30).verifying_key().to_bytes())
            )
            .is_ok()
    );

    let listing = DirectoryListing {
        listing_kind: ListingKind::Sponsored,
        target: [0x77; 32],
        title: "Sponsored Room".to_owned(),
        asset_hash: [0; 32],
    };
    let payload = listing.encode().unwrap();
    assert_eq!(DirectoryListing::parse(&payload).unwrap(), listing);
    let envelope = build_statement_envelope(
        TYPE_DIRECTORY_LISTING,
        1,
        1_800_000_000_000,
        &payload,
        &key(17),
    )
    .unwrap();
    let statement = parse_statement_envelope(&envelope).unwrap();
    assert_eq!(
        verify_directory_listing(&statement, &authorities).unwrap(),
        listing
    );
    let wrong_signer = build_statement_envelope(
        TYPE_DIRECTORY_LISTING,
        1,
        1_800_000_000_000,
        &payload,
        &key(16),
    )
    .unwrap();
    assert!(
        verify_directory_listing(
            &parse_statement_envelope(&wrong_signer).unwrap(),
            &authorities
        )
        .is_err()
    );
    assert!(can_display_sponsored(IdentityKind::Standard));
    assert!(can_display_sponsored(IdentityKind::Unofficial));
    assert!(!can_display_sponsored(IdentityKind::Personal));
    assert!(!can_display_sponsored(IdentityKind::Organization));
    assert!(!can_display_sponsored(IdentityKind::Community));
    assert!(!can_display_sponsored(IdentityKind::Government));
}

fn toloo_hex(bytes: [u8; 32]) -> String {
    toloo::api::encode_hex(&bytes)
}

#[test]
fn clear_label_revoke_verification_and_asset_hash_targets_are_validated() {
    let clear = ModerationAction {
        target_kind: ModerationTargetKind::Pubkey,
        target: [0x11; 32],
        action: ModerationActionHint::Label,
        category: ModerationCategory::ClearLabel,
        country_code: [0, 0],
    };
    let clear_bytes = clear.encode().unwrap();
    assert_eq!(ModerationAction::parse(&clear_bytes).unwrap(), clear);

    let revoke = ModerationAction {
        target_kind: ModerationTargetKind::Pubkey,
        target: [0x22; 32],
        action: ModerationActionHint::Label,
        category: ModerationCategory::RevokeVerification,
        country_code: [0, 0],
    };
    let revoke_bytes = revoke.encode().unwrap();
    assert_eq!(ModerationAction::parse(&revoke_bytes).unwrap(), revoke);

    let wrong_target = ModerationAction {
        target_kind: ModerationTargetKind::Eid,
        ..revoke.clone()
    };
    assert!(wrong_target.encode().is_err());

    // country_code MUST be [0,0] unless CourtOrder with uppercase ASCII.
    let mut bad_global = revoke_bytes.clone();
    bad_global[36..38].copy_from_slice(b"US");
    assert!(ModerationAction::parse(&bad_global).is_err());

    let court = ModerationAction {
        target_kind: ModerationTargetKind::AssetHash,
        target: [0x33; 32],
        action: ModerationActionHint::Label,
        category: ModerationCategory::CourtOrder,
        country_code: *b"DE",
    };
    court.encode().unwrap();
    let mut bad_court = court.clone();
    bad_court.country_code = *b"d3";
    assert!(bad_court.encode().is_err());
    bad_court.country_code = [b'A', 0x7f];
    assert!(bad_court.encode().is_err());
}

use ed25519_dalek::SigningKey;
use toloo::api::sparks::*;
use toloo::client::badges::{badge_label, badge_svg, badge_symbol};
use toloo::client::sparks::ClientSparks;
use toloo::client::store::{ChatStore, LocalStore};
use toloo::protocol::identity::IdentityKind;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[test]
fn sparks_pricing_hold_and_two_sub_balances_are_usd_pegged() {
    assert_eq!(IAP_USD_MICROS_PER_SPARK, 19_900);
    assert_eq!(WEB_USD_MICROS_PER_SPARK, 15_000);
    assert_eq!(WITHDRAW_USD_MICROS_PER_SPARK, 13_000);
    assert_eq!(INTERNAL_SPEND_USD_MICROS_PER_SPARK, 15_000);
    assert_eq!(iap_price_micros(1_000), 19_900_000);
    assert_eq!(web_price_micros(1_000), 15_000_000);
    assert_eq!(withdraw_payout_micros(1_000), 13_000_000);
    assert_eq!(reinvest_value_micros(1_000), 15_000_000);
    assert_eq!(MIN_WITHDRAW_SPARKS, 1_000);
    assert_eq!(EARNED_HOLD_MS, 21 * 24 * 60 * 60 * 1000);

    let mut wallet = SparksWallet {
        purchased_sparks: 300,
        earned_available_sparks: 500,
        earned_pending_sparks: 1_000,
        earned_pending_unlock_at_ms: 10_000,
        sequence: 4,
    };
    wallet.debit_spend(450).unwrap();
    assert_eq!(wallet.purchased_sparks, 0);
    assert_eq!(wallet.earned_available_sparks, 350);
    assert_eq!(
        wallet.debit_spend(351),
        Err(SparksError::InsufficientBalance)
    );
    assert_eq!(
        wallet.debit_withdraw(999),
        Err(SparksError::WithdrawBelowMinimum)
    );
    assert_eq!(
        wallet.debit_withdraw(350),
        Err(SparksError::WithdrawBelowMinimum)
    );
    assert_eq!(wallet.settle_pending(9_999), 0);
    assert_eq!(wallet.settle_pending(10_000), 1_000);
    assert_eq!(wallet.earned_available_sparks, 1_350);
    assert_eq!(wallet.earned_pending_sparks, 0);
    wallet.purchased_sparks = 100;
    wallet.debit_withdraw(1_000).unwrap();
    assert_eq!(wallet.earned_available_sparks, 350);
    assert_eq!(
        wallet.purchased_sparks, 100,
        "purchased Sparks are never withdrawable"
    );
}

#[test]
fn sparks_session_pow_write_signatures_and_serialized_writes_work() {
    let subject = key(41);
    let pubkey = subject.verifying_key().to_bytes();
    let challenge = SparksSessionChallenge {
        subject_pubkey: pubkey,
        server_nonce: [0x33; 32],
        required_pow_bits: 4,
        issued_at_ms: 1_000,
        max_sessions: SPARKS_MAX_CONCURRENT_SESSIONS,
    };
    let mut nonce = 0u64;
    while leading_zero_bits(&session_pow_digest(&pubkey, &challenge.server_nonce, nonce)) < 4 {
        nonce += 1;
    }
    let request = sign_session_request(&subject, &challenge, nonce).unwrap();
    verify_session_request(&challenge, &request).unwrap();
    let mut tampered = request.clone();
    tampered.pow_nonce += 1;
    assert!(matches!(
        verify_session_request(&challenge, &tampered),
        Err(SparksError::InvalidPow { .. }) | Err(SparksError::InvalidSignature)
    ));
    assert!(session_pow_bits(0, false) > session_pow_bits(99, true));
    assert!(max_concurrent_sessions(0, false) <= max_concurrent_sessions(99, true));

    let target = Some(key(42).verifying_key().to_bytes());
    let write = sign_write_request(
        &subject,
        SparksWriteAction::Gift,
        250,
        target,
        [0x44; 32],
        7,
        Some(1),
    )
    .unwrap();
    verify_write_request(&write).unwrap();
    let mut tampered_write = write.clone();
    tampered_write.amount += 1;
    assert_eq!(
        verify_write_request(&tampered_write),
        Err(SparksError::InvalidSignature)
    );
    assert_eq!(
        sign_write_request(
            &subject,
            SparksWriteAction::Withdraw,
            999,
            target,
            [0x55; 32],
            8,
            None
        ),
        Err(SparksError::WithdrawBelowMinimum)
    );
    assert_eq!(
        sign_write_request(
            &subject,
            SparksWriteAction::Gift,
            10,
            None,
            [0x66; 32],
            9,
            None
        ),
        Err(SparksError::InvalidField("gift target"))
    );
    assert_ne!(
        sparks_write_digest(SparksWriteAction::Purchase, 10, None, &[1; 32], 1),
        sparks_write_digest(SparksWriteAction::Purchase, 11, None, &[1; 32], 1)
    );
}

#[test]
fn client_sparks_caches_wallet_session_and_serializes_per_subject_writes() {
    let subject = key(43);
    let pubkey = subject.verifying_key().to_bytes();
    let path = std::env::temp_dir().join(format!(
        "toloo-sparks-{}-{}.redb",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let store = LocalStore::open(&path).unwrap();
    let mut state = ClientSparks::new(pubkey);
    state
        .apply_snapshot(&SparksWalletSnapshot {
            subject_pubkey: pubkey,
            wallet: SparksWallet {
                purchased_sparks: 500,
                earned_available_sparks: 200,
                earned_pending_sparks: 1_000,
                earned_pending_unlock_at_ms: 50_000,
                sequence: 1,
            },
            server_time_ms: 1_000,
        })
        .unwrap();
    state
        .apply_delta(&SparksWalletDelta {
            subject_pubkey: pubkey,
            sequence: 2,
            purchased_delta: -100,
            earned_available_delta: 50,
            earned_pending_delta: 0,
            earned_pending_unlock_at_ms: Some(50_000),
        })
        .unwrap();
    assert_eq!(state.wallet.purchased_sparks, 400);
    assert_eq!(state.wallet.earned_available_sparks, 250);
    assert!(matches!(
        state.apply_delta(&SparksWalletDelta {
            subject_pubkey: pubkey,
            sequence: 2,
            purchased_delta: 0,
            earned_available_delta: 0,
            earned_pending_delta: 0,
            earned_pending_unlock_at_ms: None,
        }),
        Err(SparksError::SequenceMismatch {
            expected: 3,
            got: 2
        })
    ));
    state.cache(&store).unwrap();
    let mut restored = ClientSparks::new(pubkey);
    assert!(restored.load_cached(&store).unwrap());
    assert_eq!(restored.wallet, state.wallet);

    let token = SparksSessionToken {
        subject_pubkey: pubkey,
        token: [0x99; 32],
        expires_at_ms: 3_601_000,
        sequence: 2,
    };
    state.register_session(token.clone(), 1_000, 2).unwrap();
    assert!(state.session_valid(1_000));
    state.register_session(token.clone(), 1_000, 2).unwrap();
    assert_eq!(
        state.register_session(token.clone(), 1_000, 2),
        Err(SparksError::SessionLimitReached)
    );
    assert_eq!(
        state.register_session(token.clone(), 3_601_000, 2),
        Err(SparksError::SessionExpired)
    );

    state.begin_write(pubkey).unwrap();
    assert_eq!(state.begin_write(pubkey), Err(SparksError::WriteInFlight));
    let other = key(44).verifying_key().to_bytes();
    assert!(state.begin_write(other).is_ok());
    state.finish_write(pubkey);
    assert!(!state.is_write_in_flight(&pubkey));
    drop(store);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn mock_corpus_has_all_badges_affiliate_member_and_sponsored_visibility() {
    let mut store = ChatStore::seeded();
    let room0 = &store.rooms()[0];
    let kinds: Vec<IdentityKind> = room0.messages[..6]
        .iter()
        .map(|message| message.sender_kind)
        .collect();
    assert_eq!(
        kinds,
        vec![
            IdentityKind::Standard,
            IdentityKind::Personal,
            IdentityKind::Organization,
            IdentityKind::Community,
            IdentityKind::Government,
            IdentityKind::Unofficial,
        ]
    );
    assert!(room0.messages.iter().any(|message| message.affiliate));
    for kind in [
        IdentityKind::Personal,
        IdentityKind::Organization,
        IdentityKind::Community,
        IdentityKind::Government,
        IdentityKind::Unofficial,
    ] {
        assert!(badge_svg(kind).is_some());
        assert!(!badge_symbol(kind).is_empty());
        assert_eq!(badge_label(kind), kind.name());
    }
    assert_eq!(badge_symbol(IdentityKind::Standard), "");

    assert!(store.rooms()[1].sponsored);
    assert!(store.sponsored_visible(1), "Standard sees Sponsored rooms");
    store.set_identity_kind(IdentityKind::Unofficial);
    assert!(
        store.sponsored_visible(1),
        "Unofficial sees Sponsored rooms"
    );
    for verified in [
        IdentityKind::Personal,
        IdentityKind::Organization,
        IdentityKind::Community,
        IdentityKind::Government,
    ] {
        store.set_identity_kind(verified);
        assert!(!store.sponsored_visible(1), "verified identities hide ads");
    }
}

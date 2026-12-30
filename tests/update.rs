use ed25519_dalek::SigningKey;
use toloo::config::{
    DEFAULT_UPSTREAM_URL, DEVELOPER_IDENTITY, RELEASE_HEAD_FILE, RELEASE_PROOF_FILE,
};
use toloo::update::{
    AcceptedRelease, RELEASE_HEAD_FORMAT, ReleaseAsset, ReleaseHead, ReleaseProof, ReleaseVersion,
    UpdateError, encode_hex, sign_release_head, verify_asset, verify_release_head,
    verify_transition,
};

fn test_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn asset(name: &str, platform: &str, bytes: &[u8]) -> ReleaseAsset {
    ReleaseAsset {
        name: name.to_owned(),
        platform: platform.to_owned(),
        size: bytes.len() as u64,
        blake3: encode_hex(blake3::hash(bytes).as_bytes()),
        url: format!("releases/download/v1.0.0/{name}"),
    }
}

fn release_head(epoch: u64, previous: Option<[u8; 32]>) -> ReleaseHead {
    ReleaseHead {
        format: RELEASE_HEAD_FORMAT,
        kind: "server".to_owned(),
        channel: "stable".to_owned(),
        epoch,
        version: "1.0.0".to_owned(),
        protocol_version: 1,
        registry_epoch: 1,
        transport_version: 1,
        api_version: 1,
        minimum_from_version: Some("0.9.0".to_owned()),
        previous_head_blake3: previous.map(|hash| encode_hex(&hash)),
        created_at_ms: 1_800_000_000_000,
        assets: vec![asset(
            "toloo-server-v1.0.0-linux-x86_64-musl.tar.gz",
            "linux-x86_64-musl",
            b"server-binary",
        )],
    }
}

#[test]
fn config_identity_matches_test_key() {
    assert!(DEFAULT_UPSTREAM_URL.starts_with("https://github.com/"));
    assert_eq!(
        DEVELOPER_IDENTITY,
        test_key().verifying_key().to_bytes(),
        "update the test fixture or DEVELOPER_IDENTITY consistently"
    );
}

#[test]
fn signed_release_head_roundtrips_and_rejects_tampering() {
    let head = release_head(1, None);
    let (head_bytes, proof_bytes) = sign_release_head(&head, &test_key()).unwrap();
    let verified = verify_release_head(&head_bytes, &proof_bytes, &DEVELOPER_IDENTITY).unwrap();
    assert_eq!(verified.head, head);
    assert_eq!(verified.canonical_bytes, head.canonical_bytes().unwrap());

    // Even a whitespace-only change breaks canonical equality or signature.
    let mut spaced = head_bytes.clone();
    spaced.insert(0, b' ');
    assert!(matches!(
        verify_release_head(&spaced, &proof_bytes, &DEVELOPER_IDENTITY),
        Err(UpdateError::Json(_)) | Err(UpdateError::NonCanonical)
    ));

    let mut mutated = head_bytes.clone();
    let position = mutated
        .windows(b"1.0.0".len())
        .position(|window| window == b"1.0.0")
        .unwrap();
    mutated[position] = b'2';
    assert_eq!(
        verify_release_head(&mutated, &proof_bytes, &DEVELOPER_IDENTITY),
        Err(UpdateError::HeadHashMismatch)
    );

    // A valid signature for a different head must not verify against the proof.
    let other_head = release_head(2, None);
    let (other_bytes, other_proof) = sign_release_head(&other_head, &test_key()).unwrap();
    assert_eq!(
        verify_release_head(&other_bytes, &proof_bytes, &DEVELOPER_IDENTITY),
        Err(UpdateError::HeadHashMismatch)
    );
    assert_eq!(
        verify_release_head(&head_bytes, &other_proof, &DEVELOPER_IDENTITY),
        Err(UpdateError::HeadHashMismatch)
    );

    let wrong_identity = SigningKey::from_bytes(&[9u8; 32])
        .verifying_key()
        .to_bytes();
    assert_eq!(
        verify_release_head(&head_bytes, &proof_bytes, &wrong_identity),
        Err(UpdateError::WrongSigner)
    );
}

#[test]
fn release_proof_parses_canonically() {
    let head = release_head(1, None);
    let (_, proof_bytes) = sign_release_head(&head, &test_key()).unwrap();
    let proof = ReleaseProof::parse(&proof_bytes).unwrap();
    assert_eq!(proof.format, RELEASE_HEAD_FORMAT);
    assert_eq!(proof.signer, encode_hex(&DEVELOPER_IDENTITY));
    assert_eq!(
        proof.signature.len(),
        128,
        "Ed25519 signature must be 64 bytes hex"
    );
}

#[test]
fn transition_requires_monotonic_epoch_and_previous_hash() {
    let head1 = release_head(1, None);
    let (bytes1, proof1) = sign_release_head(&head1, &test_key()).unwrap();
    let verified1 = verify_release_head(&bytes1, &proof1, &DEVELOPER_IDENTITY).unwrap();
    let accepted1 = verify_transition(None, &verified1.head, verified1.digest).unwrap();
    assert_eq!(
        accepted1,
        AcceptedRelease {
            epoch: 1,
            head_hash: verified1.digest,
            version: ReleaseVersion::parse("1.0.0").unwrap(),
        }
    );

    let head2 = release_head(2, Some(verified1.digest));
    let (bytes2, proof2) = sign_release_head(&head2, &test_key()).unwrap();
    let verified2 = verify_release_head(&bytes2, &proof2, &DEVELOPER_IDENTITY).unwrap();
    let accepted2 = verify_transition(Some(&accepted1), &verified2.head, verified2.digest).unwrap();
    assert_eq!(accepted2.epoch, 2);

    let same_epoch = release_head(2, Some(verified1.digest));
    assert_eq!(
        verify_transition(Some(&accepted2), &same_epoch, verified2.digest),
        Err(UpdateError::NotNewer)
    );

    let bad_previous = release_head(3, Some([0xaa; 32]));
    assert_eq!(
        verify_transition(Some(&accepted2), &bad_previous, [0xbb; 32]),
        Err(UpdateError::PreviousHeadMismatch)
    );

    let missing_previous = release_head(3, None);
    assert_eq!(
        verify_transition(Some(&accepted2), &missing_previous, [0xbb; 32]),
        Err(UpdateError::PreviousHeadMismatch)
    );
}

#[test]
fn asset_verification_checks_size_and_hash() {
    let bytes = b"server-binary";
    let entry = asset("server.tar.gz", "linux-x86_64-musl", bytes);
    verify_asset(&entry, bytes).unwrap();

    let wrong_size = ReleaseAsset {
        size: entry.size + 1,
        ..entry.clone()
    };
    assert_eq!(
        verify_asset(&wrong_size, bytes),
        Err(UpdateError::AssetSizeMismatch)
    );

    let wrong_hash = ReleaseAsset {
        blake3: encode_hex(&[0x11; 32]),
        ..entry
    };
    assert_eq!(
        verify_asset(&wrong_hash, bytes),
        Err(UpdateError::AssetHashMismatch)
    );
}

#[test]
fn invalid_release_heads_fail_structure_checks() {
    let head = release_head(1, None);
    assert!(head.validate().is_ok());
    assert!(head.asset_for_platform("linux-x86_64-musl").is_ok());
    assert_eq!(
        head.asset_for_platform("missing"),
        Err(UpdateError::MissingAsset)
    );

    let mut bad = head.clone();
    bad.assets.clear();
    assert_eq!(bad.validate(), Err(UpdateError::InvalidField("assets")));

    let mut bad = head.clone();
    bad.version = "1.0".to_owned();
    assert_eq!(bad.validate(), Err(UpdateError::InvalidVersion));

    let mut bad = head.clone();
    bad.previous_head_blake3 = Some("ABCDEF".to_owned());
    assert!(matches!(bad.validate(), Err(UpdateError::InvalidHex(_))));

    let mut bad_asset = head;
    bad_asset.assets[0].name = "../evil".to_owned();
    assert_eq!(
        bad_asset.validate(),
        Err(UpdateError::InvalidField("asset"))
    );

    let a = ReleaseVersion::parse("1.2.3").unwrap();
    let b = ReleaseVersion::parse("1.2.4").unwrap();
    assert!(a < b);
    assert!(ReleaseVersion::parse("1.2").is_err());
    assert!(ReleaseVersion::parse("v1.2.3").is_err());
    assert!(ReleaseVersion::parse("1.2.3.4").is_err());
}

#[test]
fn third_party_identity_validates_its_own_signed_release_head() {
    let alt_key = SigningKey::from_bytes(&[9u8; 32]);
    let alt_identity = alt_key.verifying_key().to_bytes();
    assert_ne!(alt_identity, DEVELOPER_IDENTITY);

    let head = release_head(1, None);
    let (head_bytes, proof_bytes) = sign_release_head(&head, &alt_key).unwrap();
    let verified = verify_release_head(&head_bytes, &proof_bytes, &alt_identity).unwrap();
    assert_eq!(verified.head, head);
    assert_eq!(
        verify_release_head(&head_bytes, &proof_bytes, &DEVELOPER_IDENTITY),
        Err(UpdateError::WrongSigner)
    );
}

#[test]
fn release_cli_signs_and_verifies_canonical_heads() {
    let exe = env!("CARGO_BIN_EXE_toloo-release");
    let base = std::env::temp_dir().join(format!(
        "toloo-release-cli-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&base).unwrap();
    let asset_path = base.join("server.tar.gz");
    let asset_bytes = b"signed server artifact";
    std::fs::write(&asset_path, asset_bytes).unwrap();
    let head_path = base.join(RELEASE_HEAD_FILE);
    let proof_path = base.join(RELEASE_PROOF_FILE);

    let asset_spec = format!(
        "server.tar.gz|linux-x86_64-musl|releases/download/v1.0.0/server.tar.gz|{}",
        asset_path.display()
    );
    let output = std::process::Command::new(exe)
        .args([
            "build-head",
            "--kind",
            "server",
            "--channel",
            "stable",
            "--epoch",
            "7",
            "--version",
            "1.0.0",
            "--previous",
            "none",
            "--minimum-from",
            "none",
            "--created-at-ms",
            "1800000000000",
            "--asset",
            &asset_spec,
            "--out",
            head_path.to_str().unwrap(),
            "--proof-out",
            proof_path.to_str().unwrap(),
        ])
        .env("TOLOO_DEVELOPER_PRIVATE_KEY", encode_hex(&[7u8; 32]))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "build-head failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let head_bytes = std::fs::read(&head_path).unwrap();
    let proof_bytes = std::fs::read(&proof_path).unwrap();
    let verified = verify_release_head(&head_bytes, &proof_bytes, &DEVELOPER_IDENTITY).unwrap();
    assert_eq!(verified.head.epoch, 7);
    assert_eq!(verified.head.version, "1.0.0");
    assert_eq!(verified.head.assets.len(), 1);
    verify_asset(&verified.head.assets[0], asset_bytes).unwrap();

    let verify_output = std::process::Command::new(exe)
        .args([
            "verify",
            "--head",
            head_path.to_str().unwrap(),
            "--proof",
            proof_path.to_str().unwrap(),
            "--asset",
            &format!("server.tar.gz={}", asset_path.display()),
        ])
        .output()
        .unwrap();
    assert!(
        verify_output.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify_output.stderr)
    );

    // Tampered asset fails verification.
    std::fs::write(&asset_path, b"tampered").unwrap();
    let tampered = std::process::Command::new(exe)
        .args([
            "verify",
            "--head",
            head_path.to_str().unwrap(),
            "--proof",
            proof_path.to_str().unwrap(),
            "--asset",
            &format!("server.tar.gz={}", asset_path.display()),
        ])
        .output()
        .unwrap();
    assert!(!tampered.status.success());

    // Wrong signing seed cannot produce a head for the compiled identity.
    let wrong_key = std::process::Command::new(exe)
        .args([
            "build-head",
            "--kind",
            "server",
            "--epoch",
            "8",
            "--version",
            "1.0.1",
            "--previous",
            "none",
            "--asset",
            &asset_spec,
            "--out",
            base.join("wrong-head.json").to_str().unwrap(),
            "--proof-out",
            base.join("wrong-proof.json").to_str().unwrap(),
        ])
        .env("TOLOO_DEVELOPER_PRIVATE_KEY", encode_hex(&[9u8; 32]))
        .output()
        .unwrap();
    assert!(!wrong_key.status.success());

    let _ = std::fs::remove_dir_all(&base);
}

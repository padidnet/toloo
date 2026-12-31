#![cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod cli {
    //! Offline/CI release signing helper.
    //!
    //! Reads the developer signing seed only from an environment variable, signs
    //! canonical release heads and the baseline registry, and verifies published
    //! release proofs against the identity compiled into `src/config.rs`.

    use std::collections::BTreeSet;
    use std::env;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use ed25519_dalek::SigningKey;
    use toloo::config::{RELEASE_HEAD_FILE, RELEASE_PROOF_FILE, RELEASE_SIGNER};
    use toloo::protocol::registry::{
        REGISTRY_FORMAT, RegistryPayload, SCHEMA_ENGINE_VERSION, sign_registry,
    };
    use toloo::update::head::{
        RELEASE_HEAD_FORMAT, ReleaseAsset, ReleaseHead, decode_hex_32, encode_hex,
        release_head_digest, sign_release_head, verify_asset, verify_release_head,
    };

    const DEFAULT_KEY_ENV: &str = "TOLOO_RELEASE_SIGNER_PRIVATE_KEY";

    const HELP: &str = "\
toloo-release — Toloo signed release and registry helper

Usage:
  toloo-release build-head [OPTIONS]
  toloo-release verify --head <path> --proof <path> [--asset <name=path>]...
                         [--asset-dir <dir>] [--require-all-assets]
  toloo-release head-digest <path>
  toloo-release hash <path>
  toloo-release keygen
  toloo-release sign-empty-registry [OPTIONS]
  toloo-release --version | --help

build-head options:
  --kind <kind>                 Release kind (server, client, ...) [required]
  --channel <channel>           Release channel (default: stable)
  --epoch <u64>                 Monotonic release epoch [required]
  --version <x.y.z>             Semantic release version [required]
  --previous <hash|none>        Previous release head digest [required]
  --minimum-from <x.y.z|none>   Minimum updatable version (default: none)
  --created-at-ms <u64>         Creation timestamp (default: current time)
  --protocol-version <u16>      Default: 1
  --registry-epoch <u64>        Default: 1
  --transport-version <u16>     Default: 1
  --api-version <u16>           Default: 1
  --asset <name>|<platform>|<url>|<path>
                                Add an asset and hash it from disk (repeatable)
  --key-env <name>              Signing seed env var (default: TOLOO_RELEASE_SIGNER_PRIVATE_KEY)
  --out <path>                  Head output (default: release-head.json)
  --proof-out <path>            Proof output (default: release-head.sig)

verify options:
  --head <path>                 Signed release head JSON
  --proof <path>                Detached proof JSON
  --asset <name>=<path>         Verify a local asset file (repeatable)
  --asset-dir <dir>             Verify referenced assets found in directory
  --require-all-assets          Fail unless every head asset was verified
";

    pub fn main() -> ExitCode {
        match run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("error: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn run() -> Result<(), String> {
        let args: Vec<String> = env::args().skip(1).collect();
        let Some(command) = args.first() else {
            print!("{HELP}");
            return Ok(());
        };
        let rest = args[1..].to_vec();
        match command.as_str() {
            "-h" | "--help" | "help" => {
                print!("{HELP}");
                Ok(())
            }
            "-V" | "--version" => {
                println!("toloo-release {}", env!("CARGO_PKG_VERSION"));
                Ok(())
            }
            "build-head" => command_build_head(rest),
            "verify" => command_verify(rest),
            "head-digest" => command_head_digest(rest),
            "hash" => command_hash(rest),
            "keygen" => command_keygen(rest),
            "sign-empty-registry" => command_sign_empty_registry(rest),
            other => Err(format!("unknown command `{other}`")),
        }
    }

    fn next_value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
        iter.next()
            .ok_or_else(|| format!("{flag} requires a value"))
    }

    fn load_signing_key(env_name: &str) -> Result<SigningKey, String> {
        let value = env::var(env_name)
            .map_err(|_| format!("missing signing seed environment variable {env_name}"))?;
        let seed = decode_hex_32(value.trim(), "signing key")
            .map_err(|_| "signing seed must be 64 lowercase hex characters".to_owned())?;
        let key = SigningKey::from_bytes(&seed);
        if key.verifying_key().to_bytes() != RELEASE_SIGNER {
            return Err(
                "signing key does not match RELEASE_SIGNER compiled into src/config.rs".to_owned(),
            );
        }
        Ok(key)
    }

    fn command_build_head(args: Vec<String>) -> Result<(), String> {
        let mut iter = args.into_iter();
        let mut kind = None;
        let mut channel = "stable".to_owned();
        let mut epoch = None;
        let mut version = None;
        let mut previous = None;
        let mut minimum_from = None;
        let mut created_at_ms = None;
        let mut protocol_version = 1u16;
        let mut registry_epoch = 1u64;
        let mut transport_version = 1u16;
        let mut api_version = 1u16;
        let mut key_env = DEFAULT_KEY_ENV.to_owned();
        let mut out = PathBuf::from(RELEASE_HEAD_FILE);
        let mut proof_out = PathBuf::from(RELEASE_PROOF_FILE);
        let mut asset_specs = Vec::new();

        while let Some(flag) = iter.next() {
            match flag.as_str() {
                "--kind" => kind = Some(next_value(&mut iter, "--kind")?),
                "--channel" => channel = next_value(&mut iter, "--channel")?,
                "--epoch" => {
                    epoch = Some(
                        next_value(&mut iter, "--epoch")?
                            .parse::<u64>()
                            .map_err(|_| "invalid --epoch".to_owned())?,
                    );
                }
                "--version" => version = Some(next_value(&mut iter, "--version")?),
                "--previous" => previous = Some(next_value(&mut iter, "--previous")?),
                "--minimum-from" => minimum_from = Some(next_value(&mut iter, "--minimum-from")?),
                "--created-at-ms" => {
                    created_at_ms = Some(
                        next_value(&mut iter, "--created-at-ms")?
                            .parse::<u64>()
                            .map_err(|_| "invalid --created-at-ms".to_owned())?,
                    );
                }
                "--protocol-version" => {
                    protocol_version = next_value(&mut iter, "--protocol-version")?
                        .parse()
                        .map_err(|_| "invalid --protocol-version".to_owned())?;
                }
                "--registry-epoch" => {
                    registry_epoch = next_value(&mut iter, "--registry-epoch")?
                        .parse()
                        .map_err(|_| "invalid --registry-epoch".to_owned())?;
                }
                "--transport-version" => {
                    transport_version = next_value(&mut iter, "--transport-version")?
                        .parse()
                        .map_err(|_| "invalid --transport-version".to_owned())?;
                }
                "--api-version" => {
                    api_version = next_value(&mut iter, "--api-version")?
                        .parse()
                        .map_err(|_| "invalid --api-version".to_owned())?;
                }
                "--key-env" => key_env = next_value(&mut iter, "--key-env")?,
                "--out" => out = PathBuf::from(next_value(&mut iter, "--out")?),
                "--proof-out" => proof_out = PathBuf::from(next_value(&mut iter, "--proof-out")?),
                "--asset" => asset_specs.push(next_value(&mut iter, "--asset")?),
                "-h" | "--help" => {
                    print!("{HELP}");
                    return Ok(());
                }
                other => return Err(format!("unknown build-head option `{other}`")),
            }
        }

        let kind = kind.ok_or_else(|| "build-head requires --kind".to_owned())?;
        let epoch = epoch.ok_or_else(|| "build-head requires --epoch".to_owned())?;
        let version = version.ok_or_else(|| "build-head requires --version".to_owned())?;
        let previous = previous.ok_or_else(|| "build-head requires --previous".to_owned())?;
        let created_at_ms = created_at_ms.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64
        });

        let mut assets = Vec::with_capacity(asset_specs.len());
        for spec in asset_specs {
            let parts: Vec<&str> = spec.split('|').collect();
            if parts.len() != 4 {
                return Err("--asset must be <name>|<platform>|<url>|<path>".to_owned());
            }
            let bytes = fs::read(parts[3])
                .map_err(|error| format!("cannot read asset {}: {error}", parts[3]))?;
            let digest = *blake3::hash(&bytes).as_bytes();
            assets.push(ReleaseAsset {
                name: parts[0].to_owned(),
                platform: parts[1].to_owned(),
                size: bytes.len() as u64,
                blake3: encode_hex(&digest),
                url: parts[2].to_owned(),
            });
        }
        if assets.is_empty() {
            return Err("build-head requires at least one --asset".to_owned());
        }

        let previous = normalize_optional(previous);
        let minimum_from = minimum_from.and_then(normalize_optional);
        let head = ReleaseHead {
            format: RELEASE_HEAD_FORMAT,
            kind,
            channel,
            epoch,
            version,
            protocol_version,
            registry_epoch,
            transport_version,
            api_version,
            minimum_from_version: minimum_from,
            previous_head_blake3: previous,
            created_at_ms,
            assets,
        };
        let key = load_signing_key(&key_env)?;
        let (head_bytes, proof_bytes) =
            sign_release_head(&head, &key).map_err(|error| error.to_string())?;
        verify_release_head(&head_bytes, &proof_bytes, &RELEASE_SIGNER)
            .map_err(|error| format!("self-verification failed: {error}"))?;
        write_file(&out, &head_bytes)?;
        write_file(&proof_out, &proof_bytes)?;
        println!(
            "signed release head epoch={} version={} assets={} head={} proof={}",
            epoch,
            head.version,
            head.assets.len(),
            out.display(),
            proof_out.display()
        );
        Ok(())
    }

    fn command_verify(args: Vec<String>) -> Result<(), String> {
        let mut iter = args.into_iter();
        let mut head_path = None;
        let mut proof_path = None;
        let mut asset_paths = Vec::new();
        let mut asset_dirs = Vec::new();
        let mut require_all = false;
        while let Some(flag) = iter.next() {
            match flag.as_str() {
                "--head" => head_path = Some(PathBuf::from(next_value(&mut iter, "--head")?)),
                "--proof" => proof_path = Some(PathBuf::from(next_value(&mut iter, "--proof")?)),
                "--asset" => asset_paths.push(next_value(&mut iter, "--asset")?),
                "--asset-dir" => {
                    asset_dirs.push(PathBuf::from(next_value(&mut iter, "--asset-dir")?))
                }
                "--require-all-assets" => require_all = true,
                "-h" | "--help" => {
                    print!("{HELP}");
                    return Ok(());
                }
                other => return Err(format!("unknown verify option `{other}`")),
            }
        }
        let head_path = head_path.ok_or_else(|| "verify requires --head".to_owned())?;
        let proof_path = proof_path.ok_or_else(|| "verify requires --proof".to_owned())?;
        let head_bytes = fs::read(&head_path)
            .map_err(|error| format!("cannot read {}: {error}", head_path.display()))?;
        let proof_bytes = fs::read(&proof_path)
            .map_err(|error| format!("cannot read {}: {error}", proof_path.display()))?;
        let verified = verify_release_head(&head_bytes, &proof_bytes, &RELEASE_SIGNER)
            .map_err(|error| format!("release head verification failed: {error}"))?;
        let mut verified_names = BTreeSet::new();
        for spec in asset_paths {
            let (name, path) = spec
                .split_once('=')
                .ok_or_else(|| "--asset must be <name>=<path>".to_owned())?;
            let asset = verified
                .head
                .assets
                .iter()
                .find(|asset| asset.name == name)
                .ok_or_else(|| format!("asset {name} is not referenced by the release head"))?;
            let bytes =
                fs::read(path).map_err(|error| format!("cannot read asset {path}: {error}"))?;
            verify_asset(asset, &bytes)
                .map_err(|error| format!("asset {name} verification failed: {error}"))?;
            verified_names.insert(name.to_owned());
        }
        for asset in &verified.head.assets {
            if verified_names.contains(&asset.name) {
                continue;
            }
            for directory in &asset_dirs {
                let path = directory.join(&asset.name);
                if path.is_file() {
                    let bytes = fs::read(&path).map_err(|error| {
                        format!("cannot read asset {}: {error}", path.display())
                    })?;
                    verify_asset(asset, &bytes).map_err(|error| {
                        format!("asset {} verification failed: {error}", asset.name)
                    })?;
                    verified_names.insert(asset.name.clone());
                    break;
                }
            }
        }
        if require_all {
            for asset in &verified.head.assets {
                if !verified_names.contains(&asset.name) {
                    return Err(format!("required release asset {} is missing", asset.name));
                }
            }
        }
        println!(
            "verified release head epoch={} version={} signer={} assets={}",
            verified.head.epoch,
            verified.head.version,
            encode_hex(&RELEASE_SIGNER),
            verified_names.len()
        );
        Ok(())
    }

    fn command_head_digest(args: Vec<String>) -> Result<(), String> {
        if args.len() != 1 {
            return Err("head-digest requires exactly one head path".to_owned());
        }
        let bytes =
            fs::read(&args[0]).map_err(|error| format!("cannot read {}: {error}", args[0]))?;
        let digest = release_head_digest(&bytes);
        println!("{}", encode_hex(&digest));
        Ok(())
    }

    fn command_hash(args: Vec<String>) -> Result<(), String> {
        if args.len() != 1 {
            return Err("hash requires exactly one file path".to_owned());
        }
        let bytes =
            fs::read(&args[0]).map_err(|error| format!("cannot read {}: {error}", args[0]))?;
        println!("{}", encode_hex(blake3::hash(&bytes).as_bytes()));
        Ok(())
    }

    fn command_keygen(args: Vec<String>) -> Result<(), String> {
        if !args.is_empty() {
            return Err("keygen takes no arguments".to_owned());
        }
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|_| "OS randomness unavailable".to_owned())?;
        let key = SigningKey::from_bytes(&seed);
        let public = key.verifying_key().to_bytes();
        println!("TOLOO_RELEASE_SIGNER_PRIVATE_KEY={}", encode_hex(&seed));
        println!("developer_identity_hex={}", encode_hex(&public));
        println!("RELEASE_SIGNER = [");
        for chunk in public.chunks(16) {
            let line = chunk
                .iter()
                .map(|byte| format!("0x{byte:02x}"))
                .collect::<Vec<_>>()
                .join(", ");
            println!("    {line},");
        }
        println!("];");
        Ok(())
    }

    fn command_sign_empty_registry(args: Vec<String>) -> Result<(), String> {
        let mut iter = args.into_iter();
        let mut epoch = 1u64;
        let mut previous = None;
        let mut key_env = DEFAULT_KEY_ENV.to_owned();
        let mut out = PathBuf::from("src/protocol/baseline_types.json");
        while let Some(flag) = iter.next() {
            match flag.as_str() {
                "--epoch" => {
                    epoch = next_value(&mut iter, "--epoch")?
                        .parse()
                        .map_err(|_| "invalid --epoch".to_owned())?;
                }
                "--previous" => previous = Some(next_value(&mut iter, "--previous")?),
                "--key-env" => key_env = next_value(&mut iter, "--key-env")?,
                "--out" => out = PathBuf::from(next_value(&mut iter, "--out")?),
                "-h" | "--help" => {
                    print!("{HELP}");
                    return Ok(());
                }
                other => return Err(format!("unknown sign-empty-registry option `{other}`")),
            }
        }
        let payload = RegistryPayload {
            format: REGISTRY_FORMAT,
            protocol_version: 1,
            minimum_engine_version: SCHEMA_ENGINE_VERSION,
            epoch,
            previous_epoch_blake3: previous.and_then(normalize_optional),
            types: Vec::new(),
        };
        let key = load_signing_key(&key_env)?;
        let bytes = sign_registry(&payload, &key).map_err(|error| error.to_string())?;
        write_file(&out, &bytes)?;
        println!(
            "signed baseline registry epoch={} out={}",
            epoch,
            out.display()
        );
        Ok(())
    }

    fn normalize_optional(value: String) -> Option<String> {
        let trimmed = value.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            None
        } else {
            Some(trimmed.to_owned())
        }
    }

    fn write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
        }
        fs::write(path, bytes).map_err(|error| format!("cannot write {}: {error}", path.display()))
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        cli::main()
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        eprintln!(
            "Toloo mobile is built as a library (cdylib/staticlib); use the mobile host project."
        );
        std::process::ExitCode::SUCCESS
    }
}

#![cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod cli {
    use ed25519_dalek::SigningKey;
    use gpui_kit::component::{Theme, ThemeMode};
    use gpui_kit::prelude::*;
    use gpui_kit::*;
    use std::collections::BTreeSet;
    use std::time::{SystemTime, UNIX_EPOCH};
    use toloo::client::bootstrap_state::BootstrapState;
    use toloo::client::cli::{ClientCli, ClientCommand, HELP_TEXT};
    use toloo::client::identity::{IdentityError, create_identity, ensure_identity, load_identity};
    use toloo::client::paths::ClientPaths;
    use toloo::client::store::LocalStore;
    use toloo::client::ui::{ChatView, ClientOptions};
    use toloo::protocol::bundle::{Bundle, MAX_BUNDLE_EVENTS, base64url_decode};
    use toloo::protocol::envelope::{Envelope, parse_envelope};
    use toloo::transport::optical::{
        OpticalPreset, qr_matrix, render_pdf, render_svg, slice_bundle,
    };

    pub fn main() {
        let cli = match ClientCli::parse(std::env::args().skip(1)) {
            Ok(cli) => cli,
            Err(error) => {
                eprintln!("error: {error}\n\nRun `toloo --help` for usage.");
                std::process::exit(2);
            }
        };
        if let Err(error) = run(cli) {
            eprintln!("error: {error}");
            std::process::exit(1);
        }
    }

    fn run(cli: ClientCli) -> Result<(), String> {
        match &cli.command {
            ClientCommand::Help => {
                print!("{HELP_TEXT}");
                return Ok(());
            }
            ClientCommand::Version => {
                println!("toloo {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            ClientCommand::Paths => {
                let paths = resolve_paths(&cli)?;
                print_paths(&paths);
                return Ok(());
            }
            ClientCommand::Keygen { force, print_seed } => {
                let paths = resolve_paths(&cli)?;
                paths
                    .ensure_directories()
                    .map_err(|error| error.to_string())?;
                let database = paths.database_path();
                let store = LocalStore::open(&database)
                    .map_err(|error| format!("cannot open {}: {error}", database.display()))?;
                let (identity, replaced) =
                    create_identity(&store, *force).map_err(|error| match error {
                        IdentityError::AlreadyExists => format!(
                            "identity already exists at {}; pass --force to replace it",
                            database.display()
                        ),
                        other => other.to_string(),
                    })?;
                println!("identity {}", if replaced { "replaced" } else { "created" });
                println!("public_key: {}", identity.public_key_hex());
                println!("encryption_key: {}", identity.encryption_key_hex());
                println!("database: {}", database.display());
                if *print_seed {
                    println!("seed: {}", identity.seed_hex());
                }
                return Ok(());
            }
            ClientCommand::Identity => {
                let paths = resolve_paths(&cli)?;
                let database = paths.database_path();
                if !database.is_file() {
                    return Err(format!(
                        "no stored identity at {}; run `toloo keygen` first",
                        database.display()
                    ));
                }
                let store = LocalStore::open(&database)
                    .map_err(|error| format!("cannot open {}: {error}", database.display()))?;
                let Some(identity) = load_identity(&store).map_err(|error| error.to_string())?
                else {
                    return Err(format!(
                        "no stored identity at {}; run `toloo keygen` first",
                        database.display()
                    ));
                };
                println!("public_key: {}", identity.public_key_hex());
                println!("encryption_key: {}", identity.encryption_key_hex());
                println!("database: {}", database.display());
                return Ok(());
            }
            ClientCommand::BundleExport {
                room,
                thread,
                limit,
                out,
                uri,
            } => {
                let paths = resolve_paths(&cli)?;
                paths
                    .ensure_directories()
                    .map_err(|error| error.to_string())?;
                let store = LocalStore::open(paths.database_path())
                    .map_err(|error| format!("cannot open local store: {error}"))?;
                let bundle = export_bundle_from_store(&store, room, thread.as_deref(), *limit)?;
                let encoded = bundle
                    .encode()
                    .map_err(|error| format!("cannot encode bundle: {error}"))?;
                if let Some(parent) = out.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)
                        .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
                }
                std::fs::write(out, &encoded)
                    .map_err(|error| format!("cannot write {}: {error}", out.display()))?;
                println!(
                    "wrote {} ({} bytes, {} threads, {} events)",
                    out.display(),
                    encoded.len(),
                    bundle.threads.len(),
                    bundle.events.len()
                );
                if *uri {
                    println!(
                        "{}",
                        bundle
                            .to_uri()
                            .map_err(|error| format!("cannot build bundle URI: {error}"))?
                    );
                }
                return Ok(());
            }
            ClientCommand::BundleImport { source } => {
                let paths = resolve_paths(&cli)?;
                paths
                    .ensure_directories()
                    .map_err(|error| error.to_string())?;
                let store = LocalStore::open(paths.database_path())
                    .map_err(|error| format!("cannot open local store: {error}"))?;
                let (bundle, _) = read_bundle_source(source)?;
                let summary = store
                    .import_bundle(&bundle)
                    .map_err(|error| error.to_string())?;
                println!("imported room {}", toloo::api::encode_hex(&summary.room_id));
                println!("room_pk: {}", toloo::api::encode_hex(&summary.room_pk));
                println!("threads: {}", summary.threads_imported);
                println!(
                    "events: {} ({} duplicates skipped)",
                    summary.events_imported, summary.events_deduplicated
                );
                return Ok(());
            }
            ClientCommand::BundleInspect { source } => {
                let (_bundle, bytes) = read_bundle_source(source)?;
                let inspection = Bundle::inspect(&bytes)
                    .map_err(|error| format!("bundle verification failed: {error}"))?;
                let compression = match inspection.compression {
                    0x00 => "none",
                    0x01 => "zstd",
                    0x02 => "zstd+dict",
                    _ => "unknown",
                };
                println!("format: FNK1");
                println!("room_id: {}", toloo::api::encode_hex(&inspection.room_id));
                println!("room_pk: {}", toloo::api::encode_hex(&inspection.room_pk));
                println!("threads: {}", inspection.thread_count);
                println!("events: {}", inspection.event_count);
                println!(
                    "compression: {compression} (0x{:02x})",
                    inspection.compression
                );
                println!(
                    "sizes: encoded={} uncompressed={}",
                    inspection.encoded_len, inspection.uncompressed_len
                );
                for preset in OpticalPreset::all() {
                    let frames = inspection
                        .encoded_len
                        .max(1)
                        .div_ceil(preset.max_payload_bytes());
                    println!(
                        "{}: {} frames (V{}-{})",
                        preset.name(),
                        frames,
                        preset.qr_version(),
                        preset.ecc_name()
                    );
                }
                return Ok(());
            }
            ClientCommand::OpticalExport {
                input,
                preset,
                format,
                out,
            } => {
                let preset = OpticalPreset::parse(preset)
                    .map_err(|error| format!("invalid preset: {error}"))?;
                let bytes = std::fs::read(input)
                    .map_err(|error| format!("cannot read {}: {error}", input.display()))?;
                Bundle::decode(&bytes).map_err(|error| format!("invalid bundle: {error}"))?;
                let frames = slice_bundle(&bytes, preset).map_err(|error| error.to_string())?;
                match format.to_ascii_lowercase().as_str() {
                    "pdf" => {
                        let pdf = render_pdf(&frames, preset).map_err(|error| error.to_string())?;
                        if let Some(parent) = out.parent()
                            && !parent.as_os_str().is_empty()
                        {
                            std::fs::create_dir_all(parent).map_err(|error| {
                                format!("cannot create {}: {error}", parent.display())
                            })?;
                        }
                        std::fs::write(out, pdf)
                            .map_err(|error| format!("cannot write {}: {error}", out.display()))?;
                        println!("wrote {} ({} frames)", out.display(), frames.len());
                    }
                    "svg" => {
                        std::fs::create_dir_all(out)
                            .map_err(|error| format!("cannot create {}: {error}", out.display()))?;
                        for (index, frame) in frames.iter().enumerate() {
                            let label = format!("{} / {}", index + 1, frames.len());
                            let svg = render_svg(frame, preset, Some(&label))
                                .map_err(|error| error.to_string())?;
                            let path = out.join(format!("frame-{:04}.svg", index + 1));
                            std::fs::write(&path, svg).map_err(|error| {
                                format!("cannot write {}: {error}", path.display())
                            })?;
                        }
                        write_optical_manifest(out, preset, &frames)?;
                        println!("wrote {} SVG frames to {}", frames.len(), out.display());
                    }
                    "webp" => {
                        std::fs::create_dir_all(out)
                            .map_err(|error| format!("cannot create {}: {error}", out.display()))?;
                        for (index, frame) in frames.iter().enumerate() {
                            let path = out.join(format!("frame-{:04}.webp", index + 1));
                            write_webp_frame(frame, preset, &path)?;
                        }
                        write_optical_manifest(out, preset, &frames)?;
                        println!("wrote {} WebP frames to {}", frames.len(), out.display());
                    }
                    other => {
                        return Err(format!(
                            "unsupported optical export format `{other}` (expected svg|webp|pdf)"
                        ));
                    }
                }
                if let Some(hint) = preset.placement_hint() {
                    println!("{hint}");
                }
                return Ok(());
            }
            ClientCommand::Run => {}
        }

        let paths = resolve_paths(&cli)?;
        if cli.verbose > 0 {
            eprintln!("toloo: version={}", env!("CARGO_PKG_VERSION"));
            eprintln!("toloo: data_dir={}", paths.data_dir.display());
            eprintln!("toloo: database={}", paths.database_path().display());
            if let Some(runtime_dir) = &paths.runtime_dir {
                eprintln!("toloo: runtime_dir={}", runtime_dir.display());
            }
            eprintln!("toloo: mock={}", cli.mock);
        }

        toloo::client::bootstrap_worker::set_bootstrap_verbose(cli.verbose > 0);
        toloo::client::bootstrap_worker::set_bootstrap_transport(cli.transport);
        toloo::client::bootstrap_worker::set_bootstrap_slow(cli.slow);
        if cli.verbose > 0 {
            eprintln!("toloo: transport={}", cli.transport.name());
            eprintln!("toloo: slow_mode={}", cli.slow);
        }
        if let Some(proxy_path) = &cli.proxy_list {
            let proxies = toloo::transport::ProxyList::load(proxy_path).map_err(|error| {
                format!("cannot load proxy list {}: {error}", proxy_path.display())
            })?;
            if cli.verbose > 0 {
                eprintln!(
                    "toloo: proxy_list={} endpoints={}",
                    proxy_path.display(),
                    proxies.len()
                );
            }
            toloo::client::bootstrap_worker::set_bootstrap_proxy_endpoints(proxies.endpoints);
        }

        if cli.mock {
            if cli.verbose > 0 {
                eprintln!(
                    "toloo: mock mode enabled; {} is not touched",
                    paths.data_dir.display()
                );
            }
        } else {
            paths
                .ensure_directories()
                .map_err(|error| error.to_string())?;
            let database = paths.database_path();
            let store = LocalStore::open(&database)
                .map_err(|error| format!("cannot open {}: {error}", database.display()))?;
            let (identity, created) = ensure_identity(&store).map_err(|error| error.to_string())?;
            // Keep the bootstrap chat identity unified with the local client
            // identity: preserve an existing bootstrap identity (and update the
            // local store to match), otherwise seed bootstrap from the CLI key.
            let bootstrap_state = match BootstrapState::load() {
                Some(state) => {
                    if state.seed != identity.seed {
                        store
                            .put_identity(
                                toloo::client::identity::IDENTITY_KIND_ED25519,
                                &state.seed,
                            )
                            .map_err(|error| error.to_string())?;
                    }
                    state
                }
                None => BootstrapState::create_with_seed(identity.seed)?,
            };
            if cli.verbose > 0 {
                eprintln!(
                    "toloo: identity {} public_key={}",
                    if created { "created" } else { "loaded" },
                    bootstrap_state.public_key_hex()
                );
                eprintln!(
                    "toloo: bootstrap handle={} device_id={}",
                    bootstrap_state.handle, bootstrap_state.device_id
                );
            }
        }

        let mock = cli.mock;
        gpui_kit::application()
            .with_assets(gpui_kit::assets::Assets)
            .run(move |cx| {
                gpui_kit::init(cx);
                Theme::change(ThemeMode::Dark, None, cx);
                cx.activate(true);

                let bounds = Bounds::centered(None, size(px(1180.), px(760.)), cx);
                gpui_kit::open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(bounds)),
                        window_min_size: Some(size(px(820.), px(560.))),
                        ..Default::default()
                    },
                    cx,
                    move |window, cx| {
                        cx.new(|cx| {
                            ChatView::new_with_options(
                                window,
                                cx,
                                ClientOptions {
                                    mock,
                                    bootstrap: !mock,
                                },
                            )
                        })
                    },
                )
                .detach_and_log_err(cx);
            });
        Ok(())
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }

    fn parse_id_32(value: &str, label: &'static str) -> Result<[u8; 32], String> {
        let bytes = toloo::api::decode_hex(value.trim(), label)
            .map_err(|error| format!("invalid {label}: {error}"))?;
        bytes
            .try_into()
            .map_err(|_| format!("{label} must be 32 bytes (64 hex characters)"))
    }

    fn read_bundle_source(source: &str) -> Result<(Bundle, Vec<u8>), String> {
        if source.starts_with("fanak://b/") {
            let payload = source
                .strip_prefix("fanak://b/")
                .ok_or_else(|| "invalid fanak bundle URI".to_owned())?;
            let bytes = base64url_decode(payload)
                .map_err(|error| format!("invalid fanak bundle URI: {error}"))?;
            let bundle = Bundle::decode(&bytes)
                .map_err(|error| format!("bundle verification failed: {error}"))?;
            Ok((bundle, bytes))
        } else {
            let bytes =
                std::fs::read(source).map_err(|error| format!("cannot read {source}: {error}"))?;
            let bundle = Bundle::decode(&bytes)
                .map_err(|error| format!("bundle verification failed: {error}"))?;
            Ok((bundle, bytes))
        }
    }

    fn export_bundle_from_store(
        store: &LocalStore,
        room_text: &str,
        thread_text: Option<&str>,
        limit: usize,
    ) -> Result<Bundle, String> {
        let room_id = parse_id_32(room_text, "room id")?;
        let thread_id = thread_text
            .map(|value| parse_id_32(value, "thread id"))
            .transpose()?;
        let identity = load_identity(store)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "no local identity; run `toloo keygen` first".to_owned())?;
        let signing = SigningKey::from_bytes(&identity.seed);
        let created_at_ms = now_ms().max(1);
        let room = match store
            .bundle_room(&room_id)
            .map_err(|error| error.to_string())?
        {
            Some(raw) => raw,
            None => Bundle::room_identity_envelope(room_id, &signing, created_at_ms)
                .map_err(|error| error.to_string())?,
        };
        let mut threads: Vec<Vec<u8>> = Vec::new();
        let mut thread_ids = BTreeSet::new();
        let stored_threads = store
            .bundle_threads(&room_id)
            .map_err(|error| error.to_string())?;
        for raw in stored_threads {
            if let Ok(envelope) = parse_envelope(&raw)
                && let Envelope::Statement(statement) = envelope
                && statement.type_id == toloo::protocol::types::TYPE_ROOM_GENESIS
                && let Ok(genesis) =
                    toloo::protocol::sequencing::RoomGenesis::parse(statement.payload)
            {
                if thread_id.is_some_and(|wanted| wanted != genesis.room_id) {
                    continue;
                }
                thread_ids.insert(genesis.room_id);
                threads.push(raw);
            }
        }
        if let Some(thread_id) = thread_id
            && !thread_ids.contains(&thread_id)
        {
            let raw = Bundle::thread_envelope(room_id, thread_id, &signing, created_at_ms)
                .map_err(|error| error.to_string())?;
            thread_ids.insert(thread_id);
            threads.push(raw);
        }
        let mut events = store
            .bundle_events(&room_id)
            .map_err(|error| error.to_string())?;
        if events.is_empty() {
            events.extend(
                store
                    .stream_event_envelopes(&room_id)
                    .map_err(|error| error.to_string())?,
            );
        }
        if let Some(thread_id) = thread_id {
            events.retain(|raw| {
                parse_envelope(raw).is_ok_and(|envelope| {
                    matches!(envelope, Envelope::Event(event) if event.header.room_or_tag == thread_id)
                })
            });
        }
        let limit = limit.clamp(1, MAX_BUNDLE_EVENTS);
        if events.len() > limit {
            events = events.split_off(events.len() - limit);
        }
        let mut event_tags = BTreeSet::new();
        for raw in &events {
            if let Ok(envelope) = parse_envelope(raw)
                && let Envelope::Event(event) = envelope
            {
                event_tags.insert(event.header.room_or_tag);
            }
        }
        for tag in event_tags {
            if tag != room_id && !thread_ids.contains(&tag) {
                let raw = Bundle::thread_envelope(room_id, tag, &signing, created_at_ms)
                    .map_err(|error| error.to_string())?;
                thread_ids.insert(tag);
                threads.push(raw);
            }
        }
        Ok(Bundle {
            room,
            threads,
            events,
        })
    }

    fn write_optical_manifest(
        out: &std::path::Path,
        preset: OpticalPreset,
        frames: &[String],
    ) -> Result<(), String> {
        let mut manifest = String::new();
        manifest.push_str(&format!(
            "preset={} version={} ecc={} modules={} fps={} frame_ms={} quiet_zone={}\n",
            preset.name(),
            preset.qr_version(),
            preset.ecc_name(),
            preset.qr_width_modules(),
            preset.fps(),
            preset.frame_duration_ms(),
            preset.quiet_zone_modules()
        ));
        for (index, uri) in frames.iter().enumerate() {
            manifest.push_str(&format!("{:04}\t{}\n", index + 1, uri));
        }
        std::fs::write(out.join("frames.tsv"), manifest)
            .map_err(|error| format!("cannot write manifest: {error}"))
    }

    fn write_webp_frame(
        uri: &str,
        preset: OpticalPreset,
        path: &std::path::Path,
    ) -> Result<(), String> {
        let matrix = qr_matrix(uri, preset).map_err(|error| error.to_string())?;
        let quiet = usize::from(preset.quiet_zone_modules());
        let modules = matrix.len();
        let total = modules + quiet * 2;
        let cell = 8usize;
        let size = total * cell;
        let dark = parse_hex_color(preset.dark_color());
        let light = parse_hex_color(preset.light_color());
        let mut rgb = vec![0u8; size * size * 3];
        for y in 0..size {
            for x in 0..size {
                let mx = x / cell;
                let my = y / cell;
                let is_dark = mx >= quiet
                    && my >= quiet
                    && mx < quiet + modules
                    && my < quiet + modules
                    && matrix[my - quiet][mx - quiet];
                let color = if is_dark { dark } else { light };
                let index = (y * size + x) * 3;
                rgb[index..index + 3].copy_from_slice(&color);
            }
        }
        let file = std::fs::File::create(path)
            .map_err(|error| format!("cannot create {}: {error}", path.display()))?;
        image::codecs::webp::WebPEncoder::new_lossless(std::io::BufWriter::new(file))
            .encode(
                &rgb,
                size as u32,
                size as u32,
                image::ExtendedColorType::Rgb8,
            )
            .map_err(|error| format!("cannot encode {}: {error}", path.display()))
    }

    fn parse_hex_color(value: &str) -> [u8; 3] {
        let value = value.trim_start_matches('#');
        let parse = |index: usize| u8::from_str_radix(&value[index..index + 2], 16).unwrap_or(0);
        if value.len() == 6 {
            [parse(0), parse(2), parse(4)]
        } else {
            [0, 0, 0]
        }
    }

    fn resolve_paths(cli: &ClientCli) -> Result<ClientPaths, String> {
        let paths = ClientPaths::discover().map_err(|error| error.to_string())?;
        Ok(match &cli.data_dir {
            Some(data_dir) => paths.with_data_dir(data_dir),
            None => paths,
        })
    }

    fn print_paths(paths: &ClientPaths) {
        println!("data_dir: {}", paths.data_dir.display());
        println!("config_dir: {}", paths.config_dir.display());
        println!("cache_dir: {}", paths.cache_dir.display());
        println!("state_dir: {}", paths.state_dir.display());
        match &paths.runtime_dir {
            Some(runtime_dir) => println!("runtime_dir: {}", runtime_dir.display()),
            None => println!("runtime_dir: (unset)"),
        }
        println!("database: {}", paths.database_path().display());
    }
}

fn main() {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    cli::main();
    #[cfg(any(target_os = "android", target_os = "ios"))]
    eprintln!(
        "Toloo mobile is built as a library (cdylib/staticlib); use the mobile host project."
    );
}

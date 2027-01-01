#![cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod cli {
    use gpui_kit::component::{Theme, ThemeMode};
    use gpui_kit::prelude::*;
    use gpui_kit::*;
    use toloo::client::bootstrap_state::BootstrapState;
    use toloo::client::cli::{ClientCli, ClientCommand, HELP_TEXT};
    use toloo::client::identity::{IdentityError, create_identity, ensure_identity, load_identity};
    use toloo::client::paths::ClientPaths;
    use toloo::client::store::LocalStore;
    use toloo::client::ui::{ChatView, ClientOptions};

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
        if cli.verbose > 0 {
            eprintln!("toloo: transport={}", cli.transport.name());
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

//! Bare-metal Linux / OpenWrt relay entry point (`toloo-server`).

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use snow::TransportState;
use toloo::api::sync::{
    MAX_RAW_CHUNK_FRAGMENT_BYTES, RAW_CHUNK_FRAME_HEADER_BYTES, RawChunkFrameHeader, RawChunkPlan,
    RawChunkRangePlan, encode_raw_chunk_frame_into,
};
use toloo::api::{
    API_STREAM_ID, ApiMessage, decode_message, encode_hex, encode_message,
    parse_idempotent_flight1_payload,
};
use toloo::server::{
    CostTimer, DashboardStats, Metrics, PrivateRelayPolicy, ProxyPolicy, ProxyUdpRouter,
    RelayTomlConfig, Router, RouterProfile, ServerRole, StorageBrokerHandle, Supervisor,
    TieredConfig, run_dashboard, serve_proxy_native_tcp_shared, serve_proxy_websocket_shared,
};
use toloo::transport::{
    CipherMode, DataPacketBuffer, FRAME_TYPE_ARCHIVE_CHUNK, FRAME_TYPE_DATA, FrameHeader,
    ProxyList, ProxyReplayGuard, RelayConfig, ResumeBody, WebSocket, build_responder_with_cipher,
    decode_ws_message_frames, encode_ws_frame_batch, handshake_ephemeral_key, has_known_magic,
    read_data_packet_with_cipher, read_init_packet_with_payload, read_tcp_packet,
    read_ws_data_frame_with_cipher, read_ws_handshake_init_with_payload, ssh_mimic,
    tcp_length_mask, write_data_packet_buffered_with_cipher, write_response_packet,
    write_tcp_packet, write_ws_data_frame_with_cipher, write_ws_handshake_response, ws_path_for,
};

const HELP: &str = "\
toloo-server — Paddi.net relay daemon

Usage:
  toloo-server [OPTIONS]
  toloo-server keygen [OPTIONS]
  toloo-server uri [OPTIONS]

Options:
  --config <path>                    Relay key file or multi-role TOML config (default: relay.key)
  --key <path>                       Relay key file when --config is TOML (default: relay.key)
  --role <role>                      node | edge | proxy | hybrid (default: from TOML or node)
  --pool <path>                      Flat storage pool path (default: pool.dat)
  --capacity <bytes>                 Pre-allocated pool size (default: 67108864)
  --bind <addr>                      Listen address (default: 0.0.0.0)
  --host <host>                      Public host or DDNS name for URI output
  --port <port>                      Public/listen port (default: 443)
  --profile <server|router>          Device-slot profile (default: server)
  --max-devices-per-identity <n>     Override device-slot limit (default: 4 / 2)
  --allowed-pks <pks>                Comma-separated allowed public keys (private relay; filters flags & 0x20)
  --authorities <path>               Authority trust JSON file (default: built-in HQ keys)
  --proxy-list <path>                Multi-proxy list (direct/socks5/socks5h/http)
  --archive-dir <path>               Cold archive directory (default: <pool>.archive)
  --hot-retention-hours <hours>      Hot pool retention window (default: 72)
  --hot-max-bytes <bytes>            Hot pool compaction threshold (default: 256 MiB)
  --no-archive                       Disable cold archive compaction (router profile does this)
  --no-push                          Disable stateless wake-up push gateway delivery
  --metrics                          Enable per-operation server cost accounting
  --metrics-interval-secs <secs>     Metrics log interval when --metrics is enabled (default 60)
  --self-host-profile <profile>      Preset: router, low-memory, low-cpu, archive
  --tui                              Show the ratatui operator dashboard
  --out <path>                       keygen output file (default: relay.key)
  -h, --help                         Show this help
  -V, --version                      Show the server version
";

struct Options {
    config: PathBuf,
    key: Option<PathBuf>,
    role: Option<String>,
    pool: PathBuf,
    capacity: u64,
    bind: String,
    host: Option<String>,
    port: Option<u16>,
    profile: RouterProfile,
    max_devices: Option<usize>,
    allowed_pks: Option<String>,
    authorities: Option<PathBuf>,
    proxy_list: Option<PathBuf>,
    no_push: bool,
    archive_dir: Option<PathBuf>,
    hot_retention_hours: Option<u64>,
    hot_max_bytes: Option<u64>,
    no_archive: bool,
    metrics: bool,
    metrics_interval_secs: u64,
    self_host_profile: Option<String>,
    tui: bool,
    out: Option<PathBuf>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            config: PathBuf::from("relay.key"),
            key: None,
            role: None,
            pool: PathBuf::from("pool.dat"),
            capacity: 64 * 1024 * 1024,
            bind: "0.0.0.0".to_string(),
            host: None,
            port: None,
            profile: RouterProfile::Server,
            max_devices: None,
            allowed_pks: None,
            authorities: None,
            proxy_list: None,
            no_push: false,
            archive_dir: None,
            hot_retention_hours: None,
            hot_max_bytes: None,
            no_archive: false,
            metrics: false,
            metrics_interval_secs: 60,
            self_host_profile: None,
            tui: false,
            out: None,
        }
    }
}

enum Command {
    Help,
    Version,
    Keygen(Options),
    Uri(Options),
    Daemon(Options),
}

struct Shared {
    config: RelayConfig,
    router: Mutex<Router>,
    broker: StorageBrokerHandle,
    supervisor: Mutex<Supervisor>,
    tui: Arc<RwLock<DashboardStats>>,
    session_counter: AtomicU64,
    tcp_mask: u16,
    policy: PrivateRelayPolicy,
    proxy_list: ProxyList,
    metrics: Option<Arc<Metrics>>,
    udp_cipher: CipherMode,
    tcp_cipher: CipherMode,
    ws_cipher: CipherMode,
    ssh_cipher: CipherMode,
}

struct UdpSession {
    transport: TransportState,
    session_id: u64,
    worker_id: u64,
    packet_buf: DataPacketBuffer,
}

struct TcpSession {
    transport: TransportState,
    sender_pk: [u8; 32],
    device_id: u64,
    worker_id: u64,
    packet_buf: DataPacketBuffer,
}

fn main() {
    match parse_command() {
        Ok(Command::Help) => print!("{HELP}"),
        Ok(Command::Version) => println!("toloo-server {}", env!("CARGO_PKG_VERSION")),
        Ok(Command::Keygen(options)) => {
            if let Err(error) = run_keygen(options) {
                eprintln!("error: {error}");
                std::process::exit(1);
            }
        }
        Ok(Command::Uri(options)) => {
            if let Err(error) = run_uri(options) {
                eprintln!("error: {error}");
                std::process::exit(1);
            }
        }
        Ok(Command::Daemon(options)) => {
            if let Err(error) = run_daemon(options) {
                eprintln!("error: {error}");
                std::process::exit(1);
            }
        }
        Err(message) => {
            eprintln!("error: {message}\n");
            eprint!("{HELP}");
            std::process::exit(2);
        }
    }
}

fn parse_command() -> Result<Command, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut iter = args.into_iter().peekable();
    let mut mode = "daemon";
    if let Some(first) = iter.peek() {
        if matches!(first.as_str(), "keygen" | "uri") {
            mode = if first == "keygen" { "keygen" } else { "uri" };
            iter.next();
        }
    }
    let mut options = Options::default();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            "--tui" => options.tui = true,
            "--no-push" => options.no_push = true,
            "--no-archive" => options.no_archive = true,
            "--metrics" => options.metrics = true,
            "--metrics-interval-secs" => {
                options.metrics_interval_secs = next_value(&mut iter, "--metrics-interval-secs")?
                    .parse()
                    .map_err(|_| "invalid --metrics-interval-secs".to_string())?;
            }
            "--self-host-profile" => {
                options.self_host_profile = Some(next_value(&mut iter, "--self-host-profile")?);
            }
            "--config" => {
                options.config = PathBuf::from(next_value(&mut iter, "--config")?);
            }
            "--key" => {
                options.key = Some(PathBuf::from(next_value(&mut iter, "--key")?));
            }
            "--role" => {
                options.role = Some(next_value(&mut iter, "--role")?);
            }
            "--pool" => options.pool = PathBuf::from(next_value(&mut iter, "--pool")?),
            "--capacity" => {
                options.capacity = next_value(&mut iter, "--capacity")?
                    .parse()
                    .map_err(|_| "invalid --capacity".to_string())?;
            }
            "--bind" => options.bind = next_value(&mut iter, "--bind")?,
            "--host" => options.host = Some(next_value(&mut iter, "--host")?),
            "--port" => {
                options.port = Some(
                    next_value(&mut iter, "--port")?
                        .parse()
                        .map_err(|_| "invalid --port".to_string())?,
                );
            }
            "--profile" => {
                let value = next_value(&mut iter, "--profile")?;
                options.profile = RouterProfile::parse(&value)
                    .ok_or_else(|| format!("unknown profile `{value}`"))?;
            }
            "--max-devices-per-identity" => {
                options.max_devices = Some(
                    next_value(&mut iter, "--max-devices-per-identity")?
                        .parse()
                        .map_err(|_| "invalid --max-devices-per-identity".to_string())?,
                );
            }
            "--allowed-pks" => options.allowed_pks = Some(next_value(&mut iter, "--allowed-pks")?),
            "--authorities" => {
                options.authorities = Some(PathBuf::from(next_value(&mut iter, "--authorities")?));
            }
            "--proxy-list" => {
                options.proxy_list = Some(PathBuf::from(next_value(&mut iter, "--proxy-list")?));
            }
            "--archive-dir" => {
                options.archive_dir = Some(PathBuf::from(next_value(&mut iter, "--archive-dir")?));
            }
            "--hot-retention-hours" => {
                options.hot_retention_hours = Some(
                    next_value(&mut iter, "--hot-retention-hours")?
                        .parse()
                        .map_err(|_| "invalid --hot-retention-hours".to_string())?,
                );
            }
            "--hot-max-bytes" => {
                options.hot_max_bytes = Some(
                    next_value(&mut iter, "--hot-max-bytes")?
                        .parse()
                        .map_err(|_| "invalid --hot-max-bytes".to_string())?,
                );
            }
            "--out" => options.out = Some(PathBuf::from(next_value(&mut iter, "--out")?)),
            other => return Err(format!("unknown option `{other}`")),
        }
    }
    Ok(match mode {
        "keygen" => Command::Keygen(options),
        "uri" => Command::Uri(options),
        _ => Command::Daemon(options),
    })
}

fn next_value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("{flag} requires a value"))
}

struct LoadedConfig {
    relay: RelayConfig,
    toml: Option<RelayTomlConfig>,
}

fn load_config_bundle(options: &Options, generate_missing: bool) -> Result<LoadedConfig, String> {
    let toml = match fs::read_to_string(&options.config) {
        Ok(text) if RelayTomlConfig::looks_like_toml(&text) => {
            Some(RelayTomlConfig::parse(&text).map_err(|error| error.to_string())?)
        }
        Ok(_) => None,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(format!("cannot read {}: {error}", options.config.display()));
        }
    };
    let key_path = if toml.is_some() {
        options
            .key
            .clone()
            .unwrap_or_else(|| PathBuf::from("relay.key"))
    } else {
        options.config.clone()
    };
    let mut relay = match fs::read_to_string(&key_path) {
        Ok(text) => RelayConfig::from_key_file(&text).map_err(|error| error.to_string())?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && generate_missing => {
            let host = options.host.clone().unwrap_or_else(|| "127.0.0.1".into());
            let port = options.port.unwrap_or(443);
            let config = RelayConfig::generate(host, port).map_err(|error| error.to_string())?;
            fs::write(&key_path, config.to_key_file())
                .map_err(|error| format!("cannot write {}: {error}", key_path.display()))?;
            config
        }
        Err(error) => {
            return Err(format!("cannot read {}: {error}", key_path.display()));
        }
    };
    if let Some(host) = &options.host {
        relay.host = host.clone();
    }
    if let Some(port) = options.port {
        relay.port = port;
    }
    Ok(LoadedConfig { relay, toml })
}

fn load_config(options: &Options) -> Result<RelayConfig, String> {
    Ok(load_config_bundle(options, false)?.relay)
}

fn run_keygen(options: Options) -> Result<(), String> {
    let host = options.host.clone().unwrap_or_else(|| "127.0.0.1".into());
    let port = options.port.unwrap_or(443);
    let config = RelayConfig::generate(host, port).map_err(|error| error.to_string())?;
    let out = options.out.unwrap_or(options.config);
    fs::write(&out, config.to_key_file())
        .map_err(|error| format!("cannot write {}: {error}", out.display()))?;
    println!("{}", config.invite_uri());
    eprintln!("wrote relay key to {}", out.display());
    Ok(())
}

fn run_uri(options: Options) -> Result<(), String> {
    let config = load_config(&options)?;
    println!("{}", config.invite_uri());
    Ok(())
}

fn run_daemon(options: Options) -> Result<(), String> {
    let LoadedConfig { relay, toml } = load_config_bundle(&options, true)?;
    let role = match &options.role {
        Some(raw) => ServerRole::parse(raw)
            .ok_or_else(|| format!("unknown --role `{raw}` (expected node|edge|proxy|hybrid)"))?,
        None => toml
            .as_ref()
            .map(ServerRole::from_sections)
            .unwrap_or(ServerRole::Node),
    };
    let node_section = toml.as_ref().and_then(|config| config.node.clone());
    let proxy_section = toml.as_ref().and_then(|config| config.proxy.clone());
    let node_enabled = role.serves_node() && node_section.as_ref().is_none_or(|s| s.enabled);
    let proxy_enabled = role.serves_proxy()
        && match &proxy_section {
            Some(section) => section.enabled,
            None => true,
        };
    if !node_enabled && !proxy_enabled {
        return Err("no enabled roles (check --role and [node]/[proxy] enabled)".to_owned());
    }

    let mut node_tui = None;
    if node_enabled {
        let section = node_section.unwrap_or_default();
        node_tui = spawn_node_daemon(relay.clone(), &options, &section)?;
    }
    if proxy_enabled {
        let section = proxy_section.unwrap_or_else(|| {
            let default_addr = format!("{}:{}", options.bind, relay.port);
            toloo::server::ProxySection {
                listen_udp: Some(default_addr.clone()),
                listen_tcp: Some(default_addr),
                ..toloo::server::ProxySection::default()
            }
        });
        spawn_proxy_daemon(relay.clone(), &section)?;
    }

    if options.tui {
        if let Some(tui_stats) = node_tui {
            run_dashboard(tui_stats).map_err(|error| error.to_string())?;
            return Ok(());
        }
    }
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

fn spawn_node_daemon(
    config: RelayConfig,
    options: &Options,
    section: &toloo::server::NodeSection,
) -> Result<Option<Arc<RwLock<DashboardStats>>>, String> {
    let pool_path = section
        .pool_path
        .clone()
        .unwrap_or_else(|| options.pool.clone());
    let registry_dir = pool_path.with_extension("registry");
    let quarantine_path = pool_path.with_extension("quarantine");
    let mut tiered = TieredConfig::default();
    if let Some(dir) = &options.archive_dir {
        tiered.archive_dir = Some(dir.clone());
    }
    if let Some(hours) = options.hot_retention_hours {
        tiered.hot_retention_ms = hours.saturating_mul(60 * 60 * 1000).max(1);
    }
    if let Some(bytes) = options.hot_max_bytes {
        tiered.hot_max_bytes = bytes.max(1);
    }
    if let Some(profile) = &options.self_host_profile {
        tiered = match profile.as_str() {
            "router" => TieredConfig::router(),
            "low-memory" => TieredConfig::low_memory(),
            "low-cpu" => TieredConfig::low_cpu(),
            "archive" => TieredConfig::default(),
            other => return Err(format!("unknown --self-host-profile `{other}`")),
        };
    }
    if options.no_archive || options.profile == RouterProfile::Router {
        tiered.enabled = false;
        if options.profile == RouterProfile::Router {
            tiered.ring_mode = true;
        }
    }
    tiered.metrics_enabled = options.metrics;
    let authorities = match &options.authorities {
        Some(path) => Some(toloo::config::load_authorities(path).map_err(|e| e.to_string())?),
        None => None,
    };
    let capacity = section
        .max_pool_bytes
        .map(|max| options.capacity.min(max))
        .unwrap_or(options.capacity);
    let broker = StorageBrokerHandle::open_with_config(
        &pool_path,
        capacity,
        &registry_dir,
        &quarantine_path,
        authorities,
        tiered,
    )
    .map_err(|error| error.to_string())?;
    if options.no_push {
        broker
            .set_push_enabled(false)
            .map_err(|error| error.to_string())?;
    }
    let proxy_list = match &options.proxy_list {
        Some(path) => ProxyList::load(path)
            .map_err(|error| format!("cannot load proxy list {}: {error}", path.display()))?,
        None => ProxyList::default(),
    };
    let metrics_handle = broker.metrics_handle();
    let broker_stats = broker.stats().map_err(|error| error.to_string())?;
    let router = Router::for_profile(options.profile, options.max_devices);
    let mut supervisor = Supervisor::new(30_000);
    let started_at_ms = now_ms();
    let worker = supervisor.register_worker(
        env!("CARGO_PKG_VERSION"),
        toloo::protocol::PROTOCOL_VERSION,
        toloo::api::TOLOO_API_VERSION,
        toloo::transport::TOLOO_TRANSPORT_VERSION,
        started_at_ms,
    );
    supervisor
        .activate_worker(worker, started_at_ms)
        .map_err(|error| error.to_string())?;
    let stats = DashboardStats {
        pool_capacity_bytes: broker_stats.pool.capacity_bytes,
        pool_data_end: broker_stats.pool.data_end,
        envelope_count: broker_stats.pool.envelope_count,
        identity_count: 0,
        active_sessions: 0,
        total_connects: 0,
        total_evictions: 0,
        udp_packets: 0,
        tcp_connections: 0,
        dropped_scanners: 0,
        room_aliases: 0,
        peer_aliases: 0,
        last_relay_timestamp: now_secs(),
    };
    let tui_stats = Arc::new(RwLock::new(stats));
    let default_addr = format!("{}:{}", options.bind, config.port);
    let explicit_listeners = section.listen_udp.is_some()
        || section.listen_tcp.is_some()
        || section.listen_ws.is_some()
        || section.listen_ssh.is_some();
    let udp_addr = if explicit_listeners {
        section.listen_udp.clone()
    } else {
        Some(default_addr.clone())
    };
    let tcp_addr = if explicit_listeners {
        section.listen_tcp.clone()
    } else {
        Some(default_addr.clone())
    };
    let ws_addr = section.listen_ws.clone();
    let ssh_addr = section.listen_ssh.clone();
    if udp_addr.is_none() && tcp_addr.is_none() && ws_addr.is_none() && ssh_addr.is_none() {
        return Err("node role has no listeners configured".to_owned());
    }
    let tcp_mask = tcp_length_mask(&config.stealth);
    let policy = match &options.allowed_pks {
        Some(value) => {
            let keys = PrivateRelayPolicy::parse_allowed(value)?;
            PrivateRelayPolicy::with_allowed(keys)
        }
        None => PrivateRelayPolicy::public(),
    };
    let shared = Arc::new(Shared {
        config,
        router: Mutex::new(router),
        broker,
        supervisor: Mutex::new(supervisor),
        tui: tui_stats.clone(),
        session_counter: AtomicU64::new(1),
        tcp_mask,
        policy,
        proxy_list,
        metrics: metrics_handle,
        udp_cipher: section.udp_cipher,
        tcp_cipher: section.tcp_cipher,
        ws_cipher: section.ws_cipher,
        ssh_cipher: section.ssh_cipher,
    });
    if !shared.proxy_list.is_empty() {
        eprintln!(
            "toloo-server: loaded {} proxy endpoints",
            shared.proxy_list.len()
        );
    }
    let workers = section.workers.clamp(1, 32);
    if let Some(addr) = udp_addr {
        let socket =
            UdpSocket::bind(&addr).map_err(|error| format!("cannot bind UDP {addr}: {error}"))?;
        let udp_shared = shared.clone();
        thread::spawn(move || run_udp_loop(udp_shared, socket));
        eprintln!("toloo-server node UDP listening on {addr}");
    }
    if let Some(addr) = tcp_addr {
        let listener =
            TcpListener::bind(&addr).map_err(|error| format!("cannot bind TCP {addr}: {error}"))?;
        let tcp_shared = shared.clone();
        thread::spawn(move || run_tcp_loop(tcp_shared, listener, workers));
        eprintln!("toloo-server node TCP listening on {addr}");
    }
    if let Some(addr) = ws_addr {
        let listener =
            TcpListener::bind(&addr).map_err(|error| format!("cannot bind WS {addr}: {error}"))?;
        let ws_shared = shared.clone();
        thread::spawn(move || run_ws_loop(ws_shared, listener));
        eprintln!("toloo-server node WebSocket listening on ws://{addr}");
    }
    if let Some(addr) = ssh_addr {
        let listener = TcpListener::bind(&addr)
            .map_err(|error| format!("cannot bind SSH mimic {addr}: {error}"))?;
        let ssh_shared = shared.clone();
        thread::spawn(move || run_ssh_loop(ssh_shared, listener));
        eprintln!("toloo-server node SSH-mimic listening on ssh://{addr}");
    }
    let maintenance_shared = shared.clone();
    let metric_interval = options.metrics_interval_secs.max(1);
    thread::spawn(move || {
        let mut compact_ticks = 0u32;
        let mut metric_ticks = 0u64;
        loop {
            thread::sleep(Duration::from_secs(1));
            let now = now_ms();
            metric_ticks = metric_ticks.saturating_add(1);
            maintenance_shared
                .supervisor
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .expire_drains(now);
            compact_ticks = compact_ticks.wrapping_add(1);
            if compact_ticks >= 60 {
                compact_ticks = 0;
                let _ = maintenance_shared.broker.compact(now);
            }
            if maintenance_shared.metrics.is_some() && metric_ticks >= metric_interval {
                metric_ticks = 0;
                if let Ok(Some(counter)) = maintenance_shared.broker.metrics_snapshot() {
                    eprintln!("toloo-server metrics: {}", counter.summary());
                }
            }
        }
    });
    eprintln!("invite URI: {}", shared.config.invite_uri());
    eprintln!(
        "storage broker active; worker {} generation 1; drain timeout {}ms",
        worker,
        shared
            .supervisor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .drain_timeout_ms()
    );
    Ok(Some(tui_stats))
}

struct ProxyShared {
    config: RelayConfig,
    policy: ProxyPolicy,
    replay: Arc<Mutex<ProxyReplayGuard>>,
}

fn spawn_proxy_daemon(
    config: RelayConfig,
    section: &toloo::server::ProxySection,
) -> Result<(), String> {
    if section.listen_udp.is_none() && section.listen_tcp.is_none() && section.listen_ws.is_none() {
        return Err("proxy role has no listeners configured".to_owned());
    }
    let base_policy = ProxyPolicy {
        allow_private_targets: section.allow_private_targets,
        max_rate_kbps: section.max_rate_kbps,
        connect_timeout_ms: 5000,
        max_streams_per_conn: section.max_streams_per_conn.max(1),
        cipher: CipherMode::ChaChaPoly,
        udp_anti_amplification: true,
    };
    let replay = Arc::new(Mutex::new(ProxyReplayGuard::new()));
    let proxy_for_cipher = |cipher: CipherMode| {
        Arc::new(ProxyShared {
            config: config.clone(),
            policy: ProxyPolicy {
                cipher,
                ..base_policy
            },
            replay: replay.clone(),
        })
    };
    let workers = section.workers.clamp(1, 32);
    if let Some(addr) = &section.listen_udp {
        let socket = UdpSocket::bind(addr)
            .map_err(|error| format!("cannot bind proxy UDP {addr}: {error}"))?;
        let udp_shared = proxy_for_cipher(section.udp_cipher);
        thread::spawn(move || run_proxy_udp_loop(udp_shared, socket));
        eprintln!("toloo-server proxy UDP listening on {addr}");
    }
    if let Some(addr) = &section.listen_tcp {
        let listener = TcpListener::bind(addr)
            .map_err(|error| format!("cannot bind proxy TCP {addr}: {error}"))?;
        let tcp_shared = proxy_for_cipher(section.tcp_cipher);
        thread::spawn(move || run_proxy_tcp_listener(tcp_shared, listener, workers, false));
        eprintln!("toloo-server proxy TCP listening on {addr}");
    }
    if let Some(addr) = &section.listen_ws {
        let listener = TcpListener::bind(addr)
            .map_err(|error| format!("cannot bind proxy WS {addr}: {error}"))?;
        let ws_shared = proxy_for_cipher(section.ws_cipher);
        thread::spawn(move || run_proxy_tcp_listener(ws_shared, listener, workers, true));
        eprintln!("toloo-server proxy WebSocket listening on ws://{addr}");
    }
    eprintln!(
        "proxy URI (ws): {}",
        config.proxy_invite_uri_with_cipher(
            toloo::transport::UriTransport::WebSocket,
            section.ws_cipher
        )
    );
    eprintln!(
        "proxy URI (tcp): {}",
        config.proxy_invite_uri_with_cipher(
            toloo::transport::UriTransport::StealthTcp,
            section.tcp_cipher
        )
    );
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn next_session_id(shared: &Shared) -> u64 {
    let counter = shared.session_counter.fetch_add(1, Ordering::Relaxed);
    let mix = (now_ms() as u128) ^ ((counter as u128) << 64);
    let digest = blake3::hash(&mix.to_le_bytes());
    u64::from_le_bytes(digest.as_bytes()[..8].try_into().unwrap())
}

fn publish_stats(shared: &Shared) {
    let (identities, sessions, evictions, connects, room_aliases, peer_aliases) = {
        let router = shared
            .router
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (
            router.identity_count(),
            router.active_sessions(),
            router.total_evictions(),
            router.total_connects(),
            router.aliases.room_count(),
            router.aliases.peer_count(),
        )
    };
    let mut stats = shared
        .tui
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Ok(broker_stats) = shared.broker.stats() {
        stats.pool_capacity_bytes = broker_stats.pool.capacity_bytes;
        stats.pool_data_end = broker_stats.pool.data_end;
        stats.envelope_count = broker_stats.pool.envelope_count;
    }
    stats.identity_count = identities;
    stats.active_sessions = sessions;
    stats.total_connects = connects;
    stats.total_evictions = evictions;
    stats.room_aliases = room_aliases;
    stats.peer_aliases = peer_aliases;
    stats.last_relay_timestamp = now_secs();
}

enum ApiOutput {
    Data(u8, Vec<u8>),
    RawChunk(RawChunkPlan),
    RawChunkRange(RawChunkRangePlan),
}

fn accept_wire_envelopes(shared: &Shared, endpoint: &str, payload: Vec<u8>) {
    match shared.broker.accept_batch(vec![payload], now_ms()) {
        Ok(results) => {
            for result in results {
                match result {
                    Ok(toloo::server::EnvelopeDisposition::Authoritative { id }) => {
                        eprintln!(
                            "toloo-server: {endpoint} accepted envelope {}",
                            encode_hex(&id)
                        );
                    }
                    Ok(toloo::server::EnvelopeDisposition::Quarantined { id }) => {
                        eprintln!(
                            "toloo-server: {endpoint} quarantined envelope {}",
                            encode_hex(&id)
                        );
                    }
                    Ok(toloo::server::EnvelopeDisposition::Ephemeral { id }) => {
                        eprintln!(
                            "toloo-server: {endpoint} accepted ephemeral envelope {}",
                            encode_hex(&id)
                        );
                    }
                    Err(error) => {
                        eprintln!("toloo-server: {endpoint} rejected envelope: {error}");
                    }
                }
            }
        }
        Err(error) => {
            eprintln!("toloo-server: {endpoint} broker accept failed: {error}");
        }
    }
}

fn record_network(shared: &Shared, rx_bytes: u64, tx_bytes: u64, frames: u64) {
    if let Some(metrics) = &shared.metrics {
        metrics.add_network(rx_bytes, tx_bytes, frames);
    }
}

fn handle_api_payload(shared: &Shared, payload: &[u8]) -> Vec<ApiOutput> {
    let Ok(message) = decode_message(payload) else {
        return Vec::new();
    };
    if let ApiMessage::RoomChunkRequest { request } = &message {
        if let Ok(Some(plan)) = shared.broker.prepare_raw_chunk(request.clone()) {
            let mut out = Vec::new();
            if let Ok(encoded) = encode_message(&ApiMessage::RoomChunkHeader {
                header: plan.header.clone(),
            }) {
                out.push(ApiOutput::Data(FRAME_TYPE_DATA, encoded));
            }
            out.push(ApiOutput::RawChunk(plan));
            return out;
        }
    }
    if let ApiMessage::RawChunkRangeRequest { request } = &message {
        if let Ok(Some(plan)) = shared.broker.prepare_raw_chunk_range(request.clone()) {
            let mut out = Vec::new();
            if let Ok(encoded) = encode_message(&ApiMessage::RawChunkRangeHeader {
                header: plan.header.clone(),
            }) {
                out.push(ApiOutput::Data(FRAME_TYPE_DATA, encoded));
            }
            out.push(ApiOutput::RawChunkRange(plan));
            return out;
        }
    }
    let Ok(responses) = shared.broker.handle_api(message, now_ms()) else {
        return Vec::new();
    };
    responses
        .iter()
        .filter_map(|response| {
            encode_message(response)
                .ok()
                .map(|bytes| ApiOutput::Data(FRAME_TYPE_DATA, bytes))
        })
        .collect()
}

fn stream_raw_plan(shared: &Shared, plan: &RawChunkPlan, mut emit: impl FnMut(u8, &[u8])) {
    let Ok(mut file) = File::open(&plan.path) else {
        return;
    };
    if file
        .seek(SeekFrom::Start(plan.header.chunk_offset))
        .is_err()
    {
        return;
    }
    let mut raw_buf = [0u8; MAX_RAW_CHUNK_FRAGMENT_BYTES];
    let mut frame_buf =
        Vec::with_capacity(RAW_CHUNK_FRAME_HEADER_BYTES + MAX_RAW_CHUNK_FRAGMENT_BYTES);
    if let Some(metrics) = &shared.metrics {
        metrics.add_alloc(frame_buf.capacity() as u64);
    }
    let mut offset = 0u32;
    while offset < plan.header.stored_len {
        let want = (plan.header.stored_len - offset).min(raw_buf.len() as u32) as usize;
        if file.read_exact(&mut raw_buf[..want]).is_err() {
            break;
        }
        let header = RawChunkFrameHeader {
            request_id: plan.header.request_id,
            segment_id: plan.header.segment_id,
            chunk_offset: plan.header.chunk_offset,
            total_len: plan.header.stored_len,
            fragment_offset: offset,
            fragment_len: want as u32,
            compressed: plan.header.compressed,
            stored_checksum: plan.header.stored_checksum,
        };
        if encode_raw_chunk_frame_into(&header, &raw_buf[..want], &mut frame_buf).is_err() {
            break;
        }
        if let Some(metrics) = &shared.metrics {
            metrics.add_disk_read(want as u64);
            metrics.add_syscalls(2);
        }
        emit(FRAME_TYPE_ARCHIVE_CHUNK, &frame_buf);
        offset += want as u32;
    }
}

fn stream_raw_range_plan(
    shared: &Shared,
    plan: &RawChunkRangePlan,
    mut emit: impl FnMut(u8, &[u8]),
) {
    let descriptor = &plan.header.descriptor.descriptor;
    let Ok(mut file) = File::open(&plan.path) else {
        return;
    };
    let start = descriptor
        .chunk_offset
        .saturating_add(plan.header.byte_offset as u64);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return;
    }
    let mut raw_buf = [0u8; MAX_RAW_CHUNK_FRAGMENT_BYTES];
    let mut frame_buf =
        Vec::with_capacity(RAW_CHUNK_FRAME_HEADER_BYTES + MAX_RAW_CHUNK_FRAGMENT_BYTES);
    if let Some(metrics) = &shared.metrics {
        metrics.add_alloc(frame_buf.capacity() as u64);
    }
    let fragment_limit = plan
        .header
        .max_fragment_len
        .min(MAX_RAW_CHUNK_FRAGMENT_BYTES as u32) as usize;
    let mut offset = plan.header.byte_offset;
    while offset < descriptor.stored_len {
        let want = (descriptor.stored_len - offset).min(fragment_limit as u32) as usize;
        if file.read_exact(&mut raw_buf[..want]).is_err() {
            break;
        }
        let header = RawChunkFrameHeader {
            request_id: plan.header.request_id,
            segment_id: descriptor.segment_id,
            chunk_offset: descriptor.chunk_offset,
            total_len: descriptor.stored_len,
            fragment_offset: offset,
            fragment_len: want as u32,
            compressed: descriptor.compressed,
            stored_checksum: descriptor.stored_checksum,
        };
        if encode_raw_chunk_frame_into(&header, &raw_buf[..want], &mut frame_buf).is_err() {
            break;
        }
        if let Some(metrics) = &shared.metrics {
            metrics.add_disk_read(want as u64);
            metrics.add_syscalls(2);
        }
        emit(FRAME_TYPE_ARCHIVE_CHUNK, &frame_buf);
        offset = offset.saturating_add(want as u32);
    }
}

#[allow(clippy::too_many_arguments)]
fn send_udp_frame(
    shared: &Shared,
    socket: &UdpSocket,
    addr: SocketAddr,
    transport: &mut TransportState,
    buffer: &mut DataPacketBuffer,
    cipher: CipherMode,
    frame_type: u8,
    payload: &[u8],
) -> bool {
    if payload.len() > u16::MAX as usize {
        return false;
    }
    let frame = FrameHeader {
        frame_type,
        stream_id: API_STREAM_ID,
        payload_len: payload.len() as u16,
        flags: 0,
        reserved: 0,
    };
    match write_data_packet_buffered_with_cipher(
        &shared.config.stealth,
        cipher,
        transport,
        &frame,
        payload,
        buffer,
    ) {
        Ok(packet) if socket.send_to(packet, addr).is_ok() => {
            record_network(shared, 0, packet.len() as u64, 1);
            true
        }
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn send_tcp_frame(
    shared: &Shared,
    stream: &mut TcpStream,
    transport: &mut TransportState,
    buffer: &mut DataPacketBuffer,
    cipher: CipherMode,
    frame_type: u8,
    payload: &[u8],
) -> bool {
    if payload.len() > u16::MAX as usize {
        return false;
    }
    let frame = FrameHeader {
        frame_type,
        stream_id: API_STREAM_ID,
        payload_len: payload.len() as u16,
        flags: 0,
        reserved: 0,
    };
    match write_data_packet_buffered_with_cipher(
        &shared.config.stealth,
        cipher,
        transport,
        &frame,
        payload,
        buffer,
    ) {
        Ok(packet) if write_tcp_packet(stream, packet, shared.tcp_mask).is_ok() => {
            record_network(shared, 0, packet.len() as u64, 1);
            true
        }
        _ => false,
    }
}

fn release_worker(shared: &Shared, worker_id: u64) {
    let mut supervisor = shared
        .supervisor
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let _ = supervisor.release_session(worker_id, now_ms());
}

fn run_udp_loop(shared: Arc<Shared>, socket: UdpSocket) {
    let mut sessions: HashMap<SocketAddr, UdpSession> = HashMap::new();
    let mut buf = [0u8; 4096];
    loop {
        let Ok((len, addr)) = socket.recv_from(&mut buf) else {
            continue;
        };
        let packet = &buf[..len];
        {
            let mut stats = shared
                .tui
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            stats.udp_packets += 1;
        }
        if !has_known_magic(&shared.config.stealth, packet) {
            increment_dropped(&shared);
            continue;
        }
        let magic = shared.config.stealth.magic;
        if packet.len() >= 4 && packet[..4] == magic[0].to_le_bytes() {
            if let Some(accepted) = accept_handshake(&shared, packet, Some(addr), shared.udp_cipher)
            {
                let mut released_workers = Vec::new();
                for old in [accepted.session.replaced_id, accepted.session.evicted_id]
                    .into_iter()
                    .flatten()
                {
                    released_workers.extend(
                        sessions
                            .iter()
                            .filter(|(_, existing)| existing.session_id == old)
                            .map(|(_, existing)| existing.worker_id),
                    );
                    sessions.retain(|_, existing| existing.session_id != old);
                }
                for worker_id in released_workers {
                    release_worker(&shared, worker_id);
                }
                let worker_id = accepted.session.worker_id;
                let initial_payload = accepted.session.initial_payload;
                let response_ok = socket.send_to(&accepted.response, addr).is_ok();
                if response_ok {
                    sessions.insert(
                        addr,
                        UdpSession {
                            transport: accepted.session.transport,
                            session_id: accepted.session.session_id,
                            worker_id,
                            packet_buf: DataPacketBuffer::with_capacity(
                                MAX_RAW_CHUNK_FRAGMENT_BYTES,
                            ),
                        },
                    );
                    if !initial_payload.is_empty()
                        && let Some(session) = sessions.get_mut(&addr)
                    {
                        let responses = handle_api_payload(&shared, &initial_payload);
                        for output in responses {
                            if let ApiOutput::Data(frame_type, response) = output {
                                let _ = send_udp_frame(
                                    &shared,
                                    &socket,
                                    addr,
                                    &mut session.transport,
                                    &mut session.packet_buf,
                                    shared.udp_cipher,
                                    frame_type,
                                    &response,
                                );
                            }
                        }
                    }
                } else {
                    release_worker(&shared, worker_id);
                }
            } else {
                increment_dropped(&shared);
            }
        } else if packet.len() >= 4 && packet[..4] == magic[3].to_le_bytes() {
            let Some(session) = sessions.get_mut(&addr) else {
                continue;
            };
            let Ok((header, payload)) = read_data_packet_with_cipher(
                &shared.config.stealth,
                shared.udp_cipher,
                &mut session.transport,
                packet,
            ) else {
                continue;
            };
            if header.frame_type != FRAME_TYPE_DATA {
                continue;
            }
            if header.stream_id == API_STREAM_ID {
                let responses = handle_api_payload(&shared, &payload);
                for output in responses {
                    match output {
                        ApiOutput::Data(frame_type, response) => {
                            let _ = send_udp_frame(
                                &shared,
                                &socket,
                                addr,
                                &mut session.transport,
                                &mut session.packet_buf,
                                shared.udp_cipher,
                                frame_type,
                                &response,
                            );
                        }
                        ApiOutput::RawChunk(plan) => {
                            let timer = CostTimer::start(shared.metrics.as_ref());
                            stream_raw_plan(&shared, &plan, |frame_type, bytes| {
                                let _ = send_udp_frame(
                                    &shared,
                                    &socket,
                                    addr,
                                    &mut session.transport,
                                    &mut session.packet_buf,
                                    shared.udp_cipher,
                                    frame_type,
                                    bytes,
                                );
                            });
                            timer.finish(false);
                        }
                        ApiOutput::RawChunkRange(_) => {
                            // Bulk resumable ranges require reliable ordered
                            // delivery; use TCP/WebSocket (or a future UDP
                            // bitmap/ack layer) instead of silently dropping.
                        }
                    }
                }
            } else if shared.policy.admits(&payload) {
                accept_wire_envelopes(&shared, "udp", payload);
                publish_stats(&shared);
            } else {
                increment_dropped(&shared);
            }
        } else if packet.len() >= 4 && packet[..4] == magic[2].to_le_bytes() {
            let _ = ResumeBody::decode_packet(packet, magic[2]);
        }
    }
}

fn run_tcp_loop(shared: Arc<Shared>, listener: TcpListener, workers: usize) {
    // Long-lived chat sessions each need a blocking reader, so spawn a
    // lightweight connection thread instead of pinning them to the small
    // handshake worker pool. Keep a generous cap to bound resource use.
    let max_connections = workers.clamp(1, 32).saturating_mul(64).max(64);
    let active_connections = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        {
            let mut stats = shared
                .tui
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            stats.tcp_connections += 1;
        }
        if active_connections.load(Ordering::Relaxed) >= max_connections {
            increment_dropped(&shared);
            continue;
        }
        active_connections.fetch_add(1, Ordering::Relaxed);
        let shared = shared.clone();
        let thread_connections = Arc::clone(&active_connections);
        let spawned = thread::Builder::new()
            .name("toloo-tcp-conn".to_owned())
            .stack_size(256 * 1024)
            .spawn(move || {
                handle_tcp_connection(shared, stream);
                thread_connections.fetch_sub(1, Ordering::Relaxed);
            });
        if let Err(error) = spawned {
            eprintln!("toloo-server: cannot spawn TCP connection worker: {error}");
            active_connections.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

fn handle_tcp_connection(shared: Arc<Shared>, mut stream: TcpStream) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let mut session: Option<TcpSession> = None;
    while let Ok(Some(packet)) = read_tcp_packet(&mut stream, shared.tcp_mask) {
        record_network(&shared, packet.len() as u64, 0, 1);
        if !has_known_magic(&shared.config.stealth, &packet) {
            increment_dropped(&shared);
            continue;
        }
        let magic = shared.config.stealth.magic;
        if session.is_none() && packet.len() >= 4 && packet[..4] == magic[0].to_le_bytes() {
            let Some(accepted) = accept_handshake(&shared, &packet, None, shared.tcp_cipher) else {
                increment_dropped(&shared);
                break;
            };
            if write_tcp_packet(&mut stream, &accepted.response, shared.tcp_mask).is_err() {
                release_worker(&shared, accepted.session.worker_id);
                break;
            }
            let initial_payload = accepted.session.initial_payload;
            session = Some(TcpSession {
                transport: accepted.session.transport,
                sender_pk: accepted.session.sender_pk,
                device_id: accepted.session.device_id,
                worker_id: accepted.session.worker_id,
                packet_buf: DataPacketBuffer::with_capacity(MAX_RAW_CHUNK_FRAGMENT_BYTES),
            });
            if !initial_payload.is_empty()
                && let Some(active) = session.as_mut()
            {
                let responses = handle_api_payload(&shared, &initial_payload);
                for output in responses {
                    if let ApiOutput::Data(frame_type, response) = output {
                        let _ = send_tcp_frame(
                            &shared,
                            &mut stream,
                            &mut active.transport,
                            &mut active.packet_buf,
                            shared.tcp_cipher,
                            frame_type,
                            &response,
                        );
                    }
                }
            }
        } else if let Some(active) = session.as_mut() {
            if packet.len() >= 4 && packet[..4] == magic[3].to_le_bytes() {
                let Ok((header, payload)) = read_data_packet_with_cipher(
                    &shared.config.stealth,
                    shared.tcp_cipher,
                    &mut active.transport,
                    &packet,
                ) else {
                    continue;
                };
                if header.frame_type != FRAME_TYPE_DATA {
                    continue;
                }
                if header.stream_id == API_STREAM_ID {
                    let responses = handle_api_payload(&shared, &payload);
                    for output in responses {
                        match output {
                            ApiOutput::Data(frame_type, response) => {
                                let _ = send_tcp_frame(
                                    &shared,
                                    &mut stream,
                                    &mut active.transport,
                                    &mut active.packet_buf,
                                    shared.tcp_cipher,
                                    frame_type,
                                    &response,
                                );
                            }
                            ApiOutput::RawChunk(plan) => {
                                let timer = CostTimer::start(shared.metrics.as_ref());
                                stream_raw_plan(&shared, &plan, |frame_type, bytes| {
                                    let _ = send_tcp_frame(
                                        &shared,
                                        &mut stream,
                                        &mut active.transport,
                                        &mut active.packet_buf,
                                        shared.tcp_cipher,
                                        frame_type,
                                        bytes,
                                    );
                                });
                                timer.finish(false);
                            }
                            ApiOutput::RawChunkRange(plan) => {
                                let timer = CostTimer::start(shared.metrics.as_ref());
                                stream_raw_range_plan(&shared, &plan, |frame_type, bytes| {
                                    let _ = send_tcp_frame(
                                        &shared,
                                        &mut stream,
                                        &mut active.transport,
                                        &mut active.packet_buf,
                                        shared.tcp_cipher,
                                        frame_type,
                                        bytes,
                                    );
                                });
                                timer.finish(false);
                            }
                        }
                    }
                } else if shared.policy.admits(&payload) {
                    accept_wire_envelopes(&shared, "tcp", payload);
                    publish_stats(&shared);
                } else {
                    increment_dropped(&shared);
                }
            } else if packet.len() >= 4 && packet[..4] == magic[2].to_le_bytes() {
                let _ = ResumeBody::decode_packet(&packet, magic[2]);
            }
        }
    }
    if let Some(active) = session {
        {
            let mut router = shared
                .router
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            router.remove_device(&active.sender_pk, active.device_id);
        }
        release_worker(&shared, active.worker_id);
    }
    publish_stats(&shared);
}

struct AcceptedHandshake {
    response: Vec<u8>,
    session: AcceptedSession,
}

struct AcceptedSession {
    transport: TransportState,
    sender_pk: [u8; 32],
    device_id: u64,
    session_id: u64,
    worker_id: u64,
    replaced_id: Option<u64>,
    evicted_id: Option<u64>,
    initial_payload: Vec<u8>,
}

fn accept_handshake(
    shared: &Shared,
    packet: &[u8],
    peer: Option<SocketAddr>,
    cipher: CipherMode,
) -> Option<AcceptedHandshake> {
    let config = &shared.config;
    let ephemeral = handshake_ephemeral_key(packet, config.stealth.s1 as usize)?;
    let now_seconds = now_secs();
    {
        let mut router = shared
            .router
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !router.accept_ephemeral_key(&ephemeral, now_seconds) {
            return None;
        }
    }
    let mut handshake =
        build_responder_with_cipher(&config.private_key, &config.psk, cipher).ok()?;
    let (device_id, initial_payload) =
        read_init_packet_with_payload(&config.stealth, &mut handshake, packet).ok()?;
    if !initial_payload.is_empty() && parse_idempotent_flight1_payload(&initial_payload).is_none() {
        return None;
    }
    let sender_pk: [u8; 32] = handshake.get_remote_static()?.try_into().ok()?;
    let response = write_response_packet(&config.stealth, &mut handshake, now_seconds).ok()?;
    let transport = handshake.into_transport_mode().ok()?;
    let session_id = next_session_id(shared);
    let worker_id = {
        let mut supervisor = shared
            .supervisor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        supervisor.assign_session(now_ms()).ok()?.worker_id
    };
    let outcome = {
        let mut router = shared
            .router
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        router.register_device(sender_pk, device_id, session_id, peer, now_ms())
    };
    let response = AcceptedHandshake {
        response,
        session: AcceptedSession {
            transport,
            sender_pk,
            device_id,
            session_id,
            worker_id,
            replaced_id: outcome.replaced.map(|old| old.session_id),
            evicted_id: outcome.evicted.map(|old| old.session_id),
            initial_payload,
        },
    };
    publish_stats(shared);
    Some(response)
}

fn increment_dropped(shared: &Shared) {
    let mut stats = shared
        .tui
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    stats.dropped_scanners += 1;
}

fn send_ws_frame(
    shared: &Shared,
    ws: &mut WebSocket,
    transport: &mut TransportState,
    cipher: CipherMode,
    frame_type: u8,
    payload: &[u8],
) -> bool {
    if payload.len() > u16::MAX as usize {
        return false;
    }
    let frame = FrameHeader {
        frame_type,
        stream_id: API_STREAM_ID,
        payload_len: payload.len() as u16,
        flags: 0,
        reserved: 0,
    };
    match write_ws_data_frame_with_cipher(cipher, transport, &frame, payload) {
        Ok(message) if ws.send_binary(&message).is_ok() => {
            record_network(shared, 0, message.len() as u64, 1);
            true
        }
        _ => false,
    }
}

fn flush_ws_batch(shared: &Shared, ws: &mut WebSocket, pending: &mut Vec<Vec<u8>>) -> bool {
    if pending.is_empty() {
        return true;
    }
    if pending.len() > 1 {
        let refs: Vec<&[u8]> = pending.iter().map(Vec::as_slice).collect();
        if let Ok(Some(batch)) = encode_ws_frame_batch(&refs)
            && ws.send_binary(&batch).is_ok()
        {
            record_network(shared, 0, batch.len() as u64, 1);
            pending.clear();
            return true;
        }
    }
    let mut ok = true;
    for frame in pending.iter() {
        if ws.send_binary(frame).is_err() {
            ok = false;
            break;
        }
        record_network(shared, 0, frame.len() as u64, 1);
    }
    pending.clear();
    ok
}

fn send_ws_api_outputs(
    shared: &Shared,
    ws: &mut WebSocket,
    transport: &mut TransportState,
    cipher: CipherMode,
    outputs: Vec<ApiOutput>,
) {
    let mut pending: Vec<Vec<u8>> = Vec::new();
    for output in outputs {
        match output {
            ApiOutput::Data(frame_type, response) => {
                if response.len() > u16::MAX as usize {
                    continue;
                }
                let frame = FrameHeader {
                    frame_type,
                    stream_id: API_STREAM_ID,
                    payload_len: response.len() as u16,
                    flags: 0,
                    reserved: 0,
                };
                if let Ok(encrypted) =
                    write_ws_data_frame_with_cipher(cipher, transport, &frame, &response)
                {
                    pending.push(encrypted);
                    if pending.len() >= toloo::transport::MAX_WS_COALESCED_FRAMES {
                        let _ = flush_ws_batch(shared, ws, &mut pending);
                    }
                }
            }
            ApiOutput::RawChunk(plan) => {
                let _ = flush_ws_batch(shared, ws, &mut pending);
                let timer = CostTimer::start(shared.metrics.as_ref());
                stream_raw_plan(shared, &plan, |frame_type, bytes| {
                    let _ = send_ws_frame(shared, ws, transport, cipher, frame_type, bytes);
                });
                timer.finish(false);
            }
            ApiOutput::RawChunkRange(plan) => {
                let _ = flush_ws_batch(shared, ws, &mut pending);
                let timer = CostTimer::start(shared.metrics.as_ref());
                stream_raw_range_plan(shared, &plan, |frame_type, bytes| {
                    let _ = send_ws_frame(shared, ws, transport, cipher, frame_type, bytes);
                });
                timer.finish(false);
            }
        }
    }
    let _ = flush_ws_batch(shared, ws, &mut pending);
}

fn run_ws_loop(shared: Arc<Shared>, listener: TcpListener) {
    for stream in listener.incoming().flatten() {
        let shared = shared.clone();
        let _ = thread::Builder::new()
            .name("toloo-ws-conn".to_owned())
            .stack_size(256 * 1024)
            .spawn(move || handle_ws_connection(shared, stream));
    }
}

fn handle_ws_connection(shared: Arc<Shared>, stream: TcpStream) {
    let expected_path = ws_path_for(&shared.config.public_key, &shared.config.psk);
    let mut ws = match WebSocket::accept_with_path(stream, Some(&expected_path)) {
        Ok(ws) => ws,
        Err(_) => {
            increment_dropped(&shared);
            return;
        }
    };
    ws.start_keepalive(Duration::from_secs(toloo::transport::WS_PING_INTERVAL_SECS));
    let first = match ws.recv_binary() {
        Ok(Some(message)) => message,
        _ => {
            increment_dropped(&shared);
            return;
        }
    };
    let Some(ephemeral) = first
        .get(..32)
        .and_then(|slice| <[u8; 32]>::try_from(slice).ok())
    else {
        increment_dropped(&shared);
        return;
    };
    {
        let mut router = shared
            .router
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !router.accept_ephemeral_key(&ephemeral, now_secs()) {
            increment_dropped(&shared);
            return;
        }
    }
    let mut handshake = match build_responder_with_cipher(
        &shared.config.private_key,
        &shared.config.psk,
        shared.ws_cipher,
    ) {
        Ok(handshake) => handshake,
        Err(_) => {
            increment_dropped(&shared);
            return;
        }
    };
    let (device_id, initial_payload) =
        match read_ws_handshake_init_with_payload(&mut handshake, &first) {
            Ok(values) => values,
            Err(_) => {
                increment_dropped(&shared);
                return;
            }
        };
    if !initial_payload.is_empty() && parse_idempotent_flight1_payload(&initial_payload).is_none() {
        increment_dropped(&shared);
        return;
    }
    let sender_pk: [u8; 32] = match handshake
        .get_remote_static()
        .and_then(|bytes| bytes.try_into().ok())
    {
        Some(bytes) => bytes,
        None => {
            increment_dropped(&shared);
            return;
        }
    };
    let response = match write_ws_handshake_response(&mut handshake, now_secs()) {
        Ok(response) => response,
        Err(_) => {
            increment_dropped(&shared);
            return;
        }
    };
    if ws.send_binary(&response).is_err() {
        increment_dropped(&shared);
        return;
    }
    let mut transport = match handshake.into_transport_mode() {
        Ok(transport) => transport,
        Err(_) => {
            increment_dropped(&shared);
            return;
        }
    };
    let session_id = next_session_id(&shared);
    let worker_id = {
        let mut supervisor = shared
            .supervisor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match supervisor.assign_session(now_ms()) {
            Ok(assignment) => assignment.worker_id,
            Err(_) => return,
        }
    };
    {
        let mut router = shared
            .router
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        router.register_device(sender_pk, device_id, session_id, None, now_ms());
    }
    publish_stats(&shared);
    if !initial_payload.is_empty() {
        let responses = handle_api_payload(&shared, &initial_payload);
        send_ws_api_outputs(
            &shared,
            &mut ws,
            &mut transport,
            shared.ws_cipher,
            responses,
        );
    }
    while let Ok(Some(message)) = ws.recv_binary() {
        record_network(&shared, message.len() as u64, 0, 1);
        let messages = decode_ws_message_frames(&message);
        for message in messages {
            let (header, payload) =
                match read_ws_data_frame_with_cipher(shared.ws_cipher, &mut transport, &message) {
                    Ok(frame) => frame,
                    Err(_) => continue,
                };
            if header.frame_type != FRAME_TYPE_DATA {
                continue;
            }
            if header.stream_id == API_STREAM_ID {
                let responses = handle_api_payload(&shared, &payload);
                send_ws_api_outputs(
                    &shared,
                    &mut ws,
                    &mut transport,
                    shared.ws_cipher,
                    responses,
                );
            } else if shared.policy.admits(&payload) {
                accept_wire_envelopes(&shared, "ws", payload);
                publish_stats(&shared);
            } else {
                increment_dropped(&shared);
            }
        }
    }
    {
        let mut router = shared
            .router
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        router.remove_device(&sender_pk, device_id);
    }
    release_worker(&shared, worker_id);
    publish_stats(&shared);
}

fn run_ssh_loop(shared: Arc<Shared>, listener: TcpListener) {
    for stream in listener.incoming().flatten() {
        let shared = shared.clone();
        let _ = thread::Builder::new()
            .name("toloo-ssh-conn".to_owned())
            .stack_size(256 * 1024)
            .spawn(move || handle_ssh_connection(shared, stream));
    }
}

#[allow(clippy::too_many_arguments)]
fn send_ssh_frame(
    shared: &Shared,
    stream: &mut TcpStream,
    transport: &mut TransportState,
    cipher: CipherMode,
    frame_type: u8,
    payload: &[u8],
) -> bool {
    if payload.len() > u16::MAX as usize {
        return false;
    }
    let header = FrameHeader {
        frame_type,
        stream_id: API_STREAM_ID,
        payload_len: payload.len() as u16,
        flags: 0,
        reserved: 0,
    };
    match write_ws_data_frame_with_cipher(cipher, transport, &header, payload) {
        Ok(message) if ssh_mimic::write_packet(stream, &message).is_ok() => {
            record_network(shared, 0, (message.len() + 5) as u64, 1);
            true
        }
        _ => false,
    }
}

fn send_ssh_api_outputs(
    shared: &Shared,
    stream: &mut TcpStream,
    transport: &mut TransportState,
    cipher: CipherMode,
    outputs: Vec<ApiOutput>,
) {
    for output in outputs {
        match output {
            ApiOutput::Data(frame_type, response) => {
                let _ = send_ssh_frame(shared, stream, transport, cipher, frame_type, &response);
            }
            ApiOutput::RawChunk(plan) => {
                let timer = CostTimer::start(shared.metrics.as_ref());
                stream_raw_plan(shared, &plan, |frame_type, bytes| {
                    let _ = send_ssh_frame(shared, stream, transport, cipher, frame_type, bytes);
                });
                timer.finish(false);
            }
            ApiOutput::RawChunkRange(plan) => {
                let timer = CostTimer::start(shared.metrics.as_ref());
                stream_raw_range_plan(shared, &plan, |frame_type, bytes| {
                    let _ = send_ssh_frame(shared, stream, transport, cipher, frame_type, bytes);
                });
                timer.finish(false);
            }
        }
    }
}

fn handle_ssh_connection(shared: Arc<Shared>, mut stream: TcpStream) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(300)));
    if ssh_mimic::exchange_banners(&mut stream, false).is_err() {
        increment_dropped(&shared);
        return;
    }
    let first = match ssh_mimic::read_packet(&mut stream) {
        Ok(packet) => packet,
        Err(_) => {
            increment_dropped(&shared);
            return;
        }
    };
    let Some(ephemeral) = first
        .get(..32)
        .and_then(|slice| <[u8; 32]>::try_from(slice).ok())
    else {
        increment_dropped(&shared);
        return;
    };
    {
        let mut router = shared
            .router
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !router.accept_ephemeral_key(&ephemeral, now_secs()) {
            increment_dropped(&shared);
            return;
        }
    }
    let mut handshake = match build_responder_with_cipher(
        &shared.config.private_key,
        &shared.config.psk,
        shared.ssh_cipher,
    ) {
        Ok(handshake) => handshake,
        Err(_) => {
            increment_dropped(&shared);
            return;
        }
    };
    let (device_id, initial_payload) =
        match read_ws_handshake_init_with_payload(&mut handshake, &first) {
            Ok(values) => values,
            Err(_) => {
                increment_dropped(&shared);
                return;
            }
        };
    if !initial_payload.is_empty() && parse_idempotent_flight1_payload(&initial_payload).is_none() {
        increment_dropped(&shared);
        return;
    }
    let sender_pk: [u8; 32] = match handshake
        .get_remote_static()
        .and_then(|bytes| bytes.try_into().ok())
    {
        Some(bytes) => bytes,
        None => {
            increment_dropped(&shared);
            return;
        }
    };
    let response = match write_ws_handshake_response(&mut handshake, now_secs()) {
        Ok(response) => response,
        Err(_) => {
            increment_dropped(&shared);
            return;
        }
    };
    if ssh_mimic::write_packet(&mut stream, &response).is_err() {
        increment_dropped(&shared);
        return;
    }
    let mut transport = match handshake.into_transport_mode() {
        Ok(transport) => transport,
        Err(_) => {
            increment_dropped(&shared);
            return;
        }
    };
    let session_id = next_session_id(&shared);
    let worker_id = {
        let mut supervisor = shared
            .supervisor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match supervisor.assign_session(now_ms()) {
            Ok(assignment) => assignment.worker_id,
            Err(_) => return,
        }
    };
    {
        let mut router = shared
            .router
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        router.register_device(sender_pk, device_id, session_id, None, now_ms());
    }
    publish_stats(&shared);
    if !initial_payload.is_empty() {
        let responses = handle_api_payload(&shared, &initial_payload);
        send_ssh_api_outputs(
            &shared,
            &mut stream,
            &mut transport,
            shared.ssh_cipher,
            responses,
        );
    }
    while let Ok(packet) = ssh_mimic::read_packet(&mut stream) {
        record_network(&shared, (packet.len() + 5) as u64, 0, 1);
        let (header, payload) =
            match read_ws_data_frame_with_cipher(shared.ssh_cipher, &mut transport, &packet) {
                Ok(frame) => frame,
                Err(_) => continue,
            };
        if header.frame_type != FRAME_TYPE_DATA {
            continue;
        }
        if header.stream_id == API_STREAM_ID {
            let responses = handle_api_payload(&shared, &payload);
            send_ssh_api_outputs(
                &shared,
                &mut stream,
                &mut transport,
                shared.ssh_cipher,
                responses,
            );
        } else if shared.policy.admits(&payload) {
            accept_wire_envelopes(&shared, "ssh", payload);
            publish_stats(&shared);
        } else {
            increment_dropped(&shared);
        }
    }
    {
        let mut router = shared
            .router
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        router.remove_device(&sender_pk, device_id);
    }
    release_worker(&shared, worker_id);
    publish_stats(&shared);
}

fn run_proxy_tcp_listener(
    shared: Arc<ProxyShared>,
    listener: TcpListener,
    workers: usize,
    websocket: bool,
) {
    let workers = workers.clamp(1, 32);
    let (tx, rx) = std::sync::mpsc::sync_channel::<TcpStream>(256);
    let rx = Arc::new(Mutex::new(rx));
    for index in 0..workers {
        let shared = shared.clone();
        let rx = rx.clone();
        let _ = thread::Builder::new()
            .name(format!("toloo-proxy-{index}"))
            .stack_size(256 * 1024)
            .spawn(move || {
                loop {
                    let stream = {
                        let receiver = rx.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                        receiver.recv()
                    };
                    match stream {
                        Ok(stream) => {
                            let _ = if websocket {
                                serve_proxy_websocket_shared(
                                    stream,
                                    &shared.config,
                                    &shared.policy,
                                    &shared.replay,
                                )
                            } else {
                                serve_proxy_native_tcp_shared(
                                    stream,
                                    &shared.config,
                                    &shared.policy,
                                    &shared.replay,
                                )
                            };
                        }
                        Err(_) => break,
                    }
                }
            });
    }
    for stream in listener.incoming().flatten() {
        if tx.send(stream).is_err() {
            break;
        }
    }
}

fn run_proxy_udp_loop(shared: Arc<ProxyShared>, socket: UdpSocket) {
    let mut router = ProxyUdpRouter::new();
    let mut buffer = vec![0u8; 65535];
    loop {
        let Ok((len, addr)) = socket.recv_from(&mut buffer) else {
            continue;
        };
        let mut replay = shared
            .replay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = router.handle_packet(
            &socket,
            addr,
            buffer[..len].to_vec(),
            &shared.config,
            &shared.policy,
            &mut replay,
        );
    }
}

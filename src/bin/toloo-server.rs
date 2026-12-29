//! Bare-metal Linux / OpenWrt relay entry point (`toloo-server`).

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use snow::TransportState;
use toloo::net::{
    FRAME_TYPE_DATA, RelayConfig, ResumeBody, build_responder, handshake_ephemeral_key,
    has_known_magic, read_data_packet, read_init_packet, write_response_packet,
};
use toloo::server::{DashboardStats, Router, RouterProfile, StoragePool, run_dashboard};

const HELP: &str = "\
toloo-server — Paddi.net relay daemon

Usage:
  toloo-server [OPTIONS]
  toloo-server keygen [OPTIONS]
  toloo-server uri [OPTIONS]

Options:
  --config <path>                    Relay key file (default: relay.key)
  --pool <path>                      Flat storage pool path (default: pool.dat)
  --capacity <bytes>                 Pre-allocated pool size (default: 67108864)
  --bind <addr>                      Listen address (default: 0.0.0.0)
  --host <host>                      Public host or DDNS name for URI output
  --port <port>                      Public/listen port (default: 443)
  --profile <server|router>          Device-slot profile (default: server)
  --max-devices-per-identity <n>     Override device-slot limit (default: 4 / 2)
  --tui                              Show the ratatui operator dashboard
  --out <path>                       keygen output file (default: relay.key)
  -h, --help                         Show this help
  -V, --version                      Show the server version
";

struct Options {
    config: PathBuf,
    pool: PathBuf,
    capacity: u64,
    bind: String,
    host: Option<String>,
    port: Option<u16>,
    profile: RouterProfile,
    max_devices: Option<usize>,
    tui: bool,
    out: Option<PathBuf>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            config: PathBuf::from("relay.key"),
            pool: PathBuf::from("pool.dat"),
            capacity: 64 * 1024 * 1024,
            bind: "0.0.0.0".to_string(),
            host: None,
            port: None,
            profile: RouterProfile::Server,
            max_devices: None,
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
    state: Mutex<DaemonState>,
    tui: Arc<RwLock<DashboardStats>>,
    session_counter: AtomicU64,
    tcp_mask: u16,
}

struct DaemonState {
    pool: StoragePool,
    router: Router,
}

struct UdpSession {
    transport: TransportState,
    session_id: u64,
}

struct TcpSession {
    transport: TransportState,
    sender_pk: [u8; 32],
    device_id: u64,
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
            "--config" => {
                options.config = PathBuf::from(next_value(&mut iter, "--config")?);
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

fn load_config(options: &Options) -> Result<RelayConfig, String> {
    let text = fs::read_to_string(&options.config)
        .map_err(|error| format!("cannot read {}: {error}", options.config.display()))?;
    let mut config = RelayConfig::from_key_file(&text).map_err(|error| error.to_string())?;
    if let Some(host) = &options.host {
        config.host = host.clone();
    }
    if let Some(port) = options.port {
        config.port = port;
    }
    Ok(config)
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
    let config = if options.config.exists() {
        load_config(&options)?
    } else {
        let host = options.host.clone().unwrap_or_else(|| "127.0.0.1".into());
        let port = options.port.unwrap_or(443);
        let config = RelayConfig::generate(host, port).map_err(|error| error.to_string())?;
        fs::write(&options.config, config.to_key_file())
            .map_err(|error| format!("cannot write {}: {error}", options.config.display()))?;
        config
    };

    let pool = StoragePool::open_with_capacity(&options.pool, options.capacity)
        .map_err(|error| error.to_string())?;
    let router = Router::for_profile(options.profile, options.max_devices);
    let stats = DashboardStats {
        pool_capacity_bytes: pool.stats().capacity_bytes,
        pool_data_end: pool.stats().data_end,
        envelope_count: pool.stats().envelope_count,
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
    let bind = format!("{}:{}", options.bind, config.port);
    let udp = UdpSocket::bind(&bind).map_err(|error| format!("cannot bind UDP {bind}: {error}"))?;
    let tcp =
        TcpListener::bind(&bind).map_err(|error| format!("cannot bind TCP {bind}: {error}"))?;
    let tcp_mask = (config.stealth.magic[0] as u16) ^ 0x5a3c;
    let shared = Arc::new(Shared {
        config,
        state: Mutex::new(DaemonState { pool, router }),
        tui: tui_stats.clone(),
        session_counter: AtomicU64::new(1),
        tcp_mask,
    });

    let udp_shared = shared.clone();
    thread::spawn(move || run_udp_loop(udp_shared, udp));
    let tcp_shared = shared.clone();
    thread::spawn(move || run_tcp_loop(tcp_shared, tcp));

    eprintln!("toloo-server listening on {bind} (UDP + TCP)");
    eprintln!("invite URI: {}", shared.config.invite_uri());

    if options.tui {
        run_dashboard(tui_stats).map_err(|error| error.to_string())?;
    } else {
        loop {
            thread::sleep(Duration::from_secs(3600));
        }
    }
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
    let (pool_stats, identities, sessions, evictions, connects, room_aliases, peer_aliases) = {
        let state = shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (
            state.pool.stats(),
            state.router.identity_count(),
            state.router.active_sessions(),
            state.router.total_evictions(),
            state.router.total_connects(),
            state.router.aliases.room_count(),
            state.router.aliases.peer_count(),
        )
    };
    let mut stats = shared
        .tui
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    stats.pool_capacity_bytes = pool_stats.capacity_bytes;
    stats.pool_data_end = pool_stats.data_end;
    stats.envelope_count = pool_stats.envelope_count;
    stats.identity_count = identities;
    stats.active_sessions = sessions;
    stats.total_connects = connects;
    stats.total_evictions = evictions;
    stats.room_aliases = room_aliases;
    stats.peer_aliases = peer_aliases;
    stats.last_relay_timestamp = now_secs();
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
            if let Some(accepted) = accept_handshake(&shared, packet, Some(addr)) {
                for old in [accepted.session.replaced_id, accepted.session.evicted_id]
                    .into_iter()
                    .flatten()
                {
                    sessions.retain(|_, existing| existing.session_id != old);
                }
                let response_ok = socket.send_to(&accepted.response, addr).is_ok();
                if response_ok {
                    sessions.insert(
                        addr,
                        UdpSession {
                            transport: accepted.session.transport,
                            session_id: accepted.session.session_id,
                        },
                    );
                }
            } else {
                increment_dropped(&shared);
            }
        } else if packet.len() >= 4 && packet[..4] == magic[3].to_le_bytes() {
            let Some(session) = sessions.get_mut(&addr) else {
                continue;
            };
            if let Ok((header, payload)) =
                read_data_packet(&shared.config.stealth, &mut session.transport, packet)
                && header.frame_type == FRAME_TYPE_DATA
                && shared
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .pool
                    .append_envelope(&payload)
                    .is_ok()
            {
                publish_stats(&shared);
            }
        } else if packet.len() >= 4 && packet[..4] == magic[2].to_le_bytes() {
            let _ = ResumeBody::decode_packet(packet, magic[2]);
        }
    }
}

fn run_tcp_loop(shared: Arc<Shared>, listener: TcpListener) {
    for stream in listener.incoming().flatten() {
        let shared = shared.clone();
        {
            let mut stats = shared
                .tui
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            stats.tcp_connections += 1;
        }
        thread::spawn(move || handle_tcp_connection(shared, stream));
    }
}

fn handle_tcp_connection(shared: Arc<Shared>, mut stream: TcpStream) {
    let _ = stream.set_nodelay(true);
    let mut session: Option<TcpSession> = None;
    loop {
        let packet = match read_tcp_packet(&mut stream, shared.tcp_mask) {
            Ok(Some(packet)) => packet,
            Ok(None) | Err(_) => break,
        };
        if !has_known_magic(&shared.config.stealth, &packet) {
            increment_dropped(&shared);
            continue;
        }
        let magic = shared.config.stealth.magic;
        if session.is_none() && packet.len() >= 4 && packet[..4] == magic[0].to_le_bytes() {
            let Some(accepted) = accept_handshake(&shared, &packet, None) else {
                increment_dropped(&shared);
                break;
            };
            if write_tcp_packet(&mut stream, &accepted.response, shared.tcp_mask).is_err() {
                break;
            }
            session = Some(TcpSession {
                transport: accepted.session.transport,
                sender_pk: accepted.session.sender_pk,
                device_id: accepted.session.device_id,
            });
        } else if let Some(active) = session.as_mut() {
            if packet.len() >= 4 && packet[..4] == magic[3].to_le_bytes() {
                if let Ok((header, payload)) =
                    read_data_packet(&shared.config.stealth, &mut active.transport, &packet)
                    && header.frame_type == FRAME_TYPE_DATA
                {
                    let _ = shared
                        .state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .pool
                        .append_envelope(&payload);
                    publish_stats(&shared);
                }
            } else if packet.len() >= 4 && packet[..4] == magic[2].to_le_bytes() {
                let _ = ResumeBody::decode_packet(&packet, magic[2]);
            }
        }
    }
    if let Some(active) = session {
        let mut state = shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state
            .router
            .remove_device(&active.sender_pk, active.device_id);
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
    replaced_id: Option<u64>,
    evicted_id: Option<u64>,
}

fn accept_handshake(
    shared: &Shared,
    packet: &[u8],
    peer: Option<SocketAddr>,
) -> Option<AcceptedHandshake> {
    let config = &shared.config;
    let ephemeral = handshake_ephemeral_key(packet, config.stealth.s1 as usize)?;
    let now_seconds = now_secs();
    {
        let mut state = shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !state.router.accept_ephemeral_key(&ephemeral, now_seconds) {
            return None;
        }
    }
    let mut handshake = build_responder(&config.private_key, &config.psk).ok()?;
    let device_id = read_init_packet(&config.stealth, &mut handshake, packet).ok()?;
    let sender_pk: [u8; 32] = handshake.get_remote_static()?.try_into().ok()?;
    let response = write_response_packet(&config.stealth, &mut handshake, now_seconds).ok()?;
    let transport = handshake.into_transport_mode().ok()?;
    let session_id = next_session_id(shared);
    let outcome = {
        let mut state = shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state
            .router
            .register_device(sender_pk, device_id, session_id, peer, now_ms())
    };
    let response = AcceptedHandshake {
        response,
        session: AcceptedSession {
            transport,
            sender_pk,
            device_id,
            session_id,
            replaced_id: outcome.replaced.map(|old| old.session_id),
            evicted_id: outcome.evicted.map(|old| old.session_id),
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

fn read_tcp_packet(stream: &mut TcpStream, mask: u16) -> io::Result<Option<Vec<u8>>> {
    let mut length_bytes = [0u8; 2];
    match stream.read_exact(&mut length_bytes) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let length = u16::from_le_bytes(length_bytes) ^ mask;
    if length == 0 || length > 8192 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TCP frame length",
        ));
    }
    let mut packet = vec![0u8; length as usize];
    stream.read_exact(&mut packet)?;
    Ok(Some(packet))
}

fn write_tcp_packet(stream: &mut TcpStream, packet: &[u8], mask: u16) -> io::Result<()> {
    if packet.len() > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP frame too large",
        ));
    }
    let masked = (packet.len() as u16) ^ mask;
    stream.write_all(&masked.to_le_bytes())?;
    stream.write_all(packet)?;
    stream.flush()
}

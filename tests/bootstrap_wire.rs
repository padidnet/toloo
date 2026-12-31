use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use toloo::bootstrap::BOOTSTRAP_CHANNELS;
use toloo::client::bootstrap_state::BootstrapState;
use toloo::client::bootstrap_wire::{
    build_identity_envelope, build_message_envelope, parse_wire_message,
};
use toloo::client::node::NodeClient;
use toloo::protocol::envelope::statement_stream_id;
use toloo::protocol::types::TYPE_IDENTITY;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn temp_dir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("toloo-{name}-{}-{}", std::process::id(), now_ms()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn bootstrap_catalog_has_categories_subcategories_and_unique_identities() {
    assert_eq!(BOOTSTRAP_CHANNELS.len(), 24);
    assert_eq!(toloo::bootstrap::category_count(), 4);
    assert_eq!(toloo::bootstrap::subcategory_count(), 8);
    let mut identities = std::collections::BTreeSet::new();
    for channel in BOOTSTRAP_CHANNELS {
        assert!(identities.insert(channel.room_id));
        assert_eq!(channel.room_id.len(), 32);
    }
}

#[test]
fn bootstrap_identity_and_message_roundtrip_over_native_tcp() {
    let server_exe = env!("CARGO_BIN_EXE_toloo-server");
    let dir = temp_dir("bootstrap-wire");
    let key_path = dir.join("relay.key");
    let pool_path = dir.join("pool.dat");
    let config_path = dir.join("server.toml");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let keygen = Command::new(server_exe)
        .args([
            "keygen",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--out",
            key_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        keygen.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&keygen.stderr)
    );
    let relay_uri = String::from_utf8(keygen.stdout).unwrap().trim().to_owned();
    assert!(relay_uri.starts_with("toloo://relay/127.0.0.1:"));

    fs::write(
        &config_path,
        format!(
            "[node]\nenabled = true\nlisten_tcp = \"127.0.0.1:{port}\"\nworkers = 2\npool_path = \"{}\"\nmax_pool_bytes = 4194304\n",
            pool_path.display()
        ),
    )
    .unwrap();

    let child = Command::new(server_exe)
        .args([
            "--role",
            "node",
            "--config",
            config_path.to_str().unwrap(),
            "--key",
            key_path.to_str().unwrap(),
            "--pool",
            pool_path.to_str().unwrap(),
            "--capacity",
            "4194304",
            "--no-push",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _guard = ChildGuard(child);

    let probe_addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if TcpStream::connect_timeout(&probe_addr, Duration::from_millis(200)).is_ok() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "test relay did not start listening"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let state = BootstrapState {
        seed: [0x42; 32],
        device_id: 42,
        issued_at_ms: now_ms(),
        handle: "wire-test".to_owned(),
    };
    let mut client = NodeClient::connect(&relay_uri, &state.seed, state.device_id).unwrap();
    let hello = client.hello().unwrap();
    assert_eq!(hello.api_version, toloo::api::TOLOO_API_VERSION);

    let (identity_bytes, identity_eid, _) = build_identity_envelope(&state).unwrap();
    client.send_envelope(&identity_bytes).unwrap();
    let identity_stream = statement_stream_id(state.identity().public_key, TYPE_IDENTITY);
    let identity_history = client.room_history(&identity_stream, 1).unwrap();
    assert!(
        identity_history
            .iter()
            .any(|record| record.eid == identity_eid),
        "identity envelope was not accepted into the relay pool"
    );

    let channel = &BOOTSTRAP_CHANNELS[0];
    assert_eq!(channel.name, "Lobby");
    let (message_bytes, message_eid) = build_message_envelope(
        &state,
        channel.room_id,
        "hello from bootstrap wire",
        now_ms(),
    )
    .unwrap();
    client.send_envelope(&message_bytes).unwrap();
    let room_history = client.room_history(&channel.room_id, 16).unwrap();
    let record = room_history
        .iter()
        .find(|record| record.eid == message_eid)
        .expect("message envelope was not returned by room history");
    let message = parse_wire_message(&record.bytes)
        .unwrap()
        .expect("stored envelope is not a text message");
    assert_eq!(message.text, "hello from bootstrap wire");
    assert_eq!(message.sender_pk, state.identity().public_key);

    let _ = fs::remove_dir_all(&dir);
}

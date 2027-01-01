use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use toloo::bootstrap::{
    BOOTSTRAP_CHANNELS, BOOTSTRAP_ROOMS, private_stream_id, room_count, room_for_thread,
    thread_range_for_room,
};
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
    assert_eq!(room_count(), 4);
    let mut identities = std::collections::BTreeSet::new();
    for channel in BOOTSTRAP_CHANNELS {
        assert!(identities.insert(channel.room_id));
        assert_eq!(channel.room_id.len(), 32);
    }
    for (room_index, room) in BOOTSTRAP_ROOMS.iter().enumerate() {
        let range = thread_range_for_room(room_index).expect("room has thread range");
        assert_eq!(range.len(), room.thread_count);
        for thread_index in range {
            assert_eq!(room_for_thread(thread_index), Some(room_index));
            assert_eq!(BOOTSTRAP_CHANNELS[thread_index].category_id, room.id);
        }
    }
    let a = [0x11; 32];
    let b = [0x22; 32];
    assert_eq!(private_stream_id(&a, &b), private_stream_id(&b, &a));
    assert_ne!(private_stream_id(&a, &b), a);
}

#[test]
fn bootstrap_store_tracks_unread_previews_and_private_rooms() {
    use gpui_kit::SharedString;
    use toloo::client::bidi::first_strong_direction;
    use toloo::client::data::{Message, initial_of};
    use toloo::client::store::ChatStore;
    use toloo::protocol::identity::IdentityKind;

    let wire_message = |id: u64, own: bool, text: &str| {
        let author = if own { "You" } else { "Peer" };
        let text = SharedString::from(text);
        Message {
            id,
            author: SharedString::from(author),
            sender_initial: initial_of(author),
            text: text.clone(),
            time: SharedString::from("12:34"),
            own,
            direction: first_strong_direction(&text),
            single_emoji: false,
            sender_kind: IdentityKind::Standard,
            affiliate: false,
            media: None,
            sender_pk: (!own).then_some([0x33; 32]),
            timestamp_ms: Some(1_000 + id),
            pending: false,
            failed: false,
        }
    };

    let mut store = ChatStore::bootstrap_catalog();
    let first = store.apply_wire_messages(3, vec![wire_message(1, false, "hello there")], false);
    assert!(first.changed);
    assert_eq!(first.incoming_new, 1);
    assert_eq!(store.rooms()[3].unread, 1);
    assert_eq!(store.rooms()[3].preview, "hello there");
    assert_eq!(store.rooms()[3].time, "12:34");

    let duplicate = store.apply_wire_messages(3, vec![wire_message(1, false, "hello there")], true);
    assert!(!duplicate.changed);
    assert_eq!(store.rooms()[3].unread, 0);

    let index = store.add_private_room(
        [0x33; 32],
        SharedString::from("Peer"),
        SharedString::from("@peer · Standard"),
        initial_of("Peer"),
        0,
    );
    assert_eq!(index, BOOTSTRAP_CHANNELS.len());
    assert_eq!(store.rooms()[index].title, "Peer");
    assert_eq!(store.rooms()[index].preview, "Private chat");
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
    let ws_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ws_port = ws_listener.local_addr().unwrap().port();
    drop(ws_listener);
    let ssh_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ssh_port = ssh_listener.local_addr().unwrap().port();
    drop(ssh_listener);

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
    assert!(relay_uri.starts_with("fanak://relay/127.0.0.1:"));

    fs::write(
        &config_path,
        format!(
            "[node]\nenabled = true\nlisten_tcp = \"127.0.0.1:{port}\"\nlisten_ws = \"127.0.0.1:{ws_port}\"\nlisten_ssh = \"127.0.0.1:{ssh_port}\"\nssh_cipher = \"none\"\nworkers = 2\npool_path = \"{}\"\nmax_pool_bytes = 4194304\n",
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

    // Verify the WebSocket ingress as well (used as a port-80 fallback).
    let mut ws_client = NodeClient::connect_websocket(
        &relay_uri,
        &format!("ws://127.0.0.1:{ws_port}"),
        &state.seed,
        state.device_id,
    )
    .unwrap();
    assert_eq!(ws_client.transport_label(), "websocket");
    let ws_hello = ws_client.hello().unwrap();
    assert_eq!(ws_hello.api_version, toloo::api::TOLOO_API_VERSION);
    let (ws_message_bytes, ws_message_eid) =
        build_message_envelope(&state, channel.room_id, "hello from websocket", now_ms()).unwrap();
    ws_client.send_envelope(&ws_message_bytes).unwrap();
    let ws_history = ws_client.room_history(&channel.room_id, 16).unwrap();
    let ws_record = ws_history
        .iter()
        .find(|record| record.eid == ws_message_eid)
        .expect("websocket message was not returned by room history");
    let ws_message = parse_wire_message(&ws_record.bytes)
        .unwrap()
        .expect("stored websocket envelope is not a text message");
    assert_eq!(ws_message.text, "hello from websocket");

    // Verify the SSH-2.0-shaped Noise ingress (including the auth-only
    // `c=0` cipher option) works end to end.
    let ssh_uri = format!("{relay_uri}&c=0");
    let mut ssh_client =
        NodeClient::connect_ssh_mimic_at(&ssh_uri, Some(ssh_port), &state.seed, state.device_id)
            .unwrap();
    assert_eq!(ssh_client.transport_label(), "ssh-mimic");
    let ssh_hello = ssh_client.hello().unwrap();
    assert_eq!(ssh_hello.api_version, toloo::api::TOLOO_API_VERSION);
    let (ssh_message_bytes, ssh_message_eid) =
        build_message_envelope(&state, channel.room_id, "hello from ssh mimic", now_ms()).unwrap();
    ssh_client.send_envelope(&ssh_message_bytes).unwrap();
    let ssh_history = ssh_client
        .room_history_ids_before(&channel.room_id, 16, None)
        .unwrap();
    assert!(
        ssh_history
            .0
            .iter()
            .any(|entry| entry.eid == ssh_message_eid),
        "ssh-mimic envelope was not returned by RoomHistoryIds"
    );

    let _ = fs::remove_dir_all(&dir);
}

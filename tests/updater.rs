use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use toloo::update::fetch::{DownloadControl, DownloadPhase, FetchError, resolve_source_url};
use toloo::update::{
    FetchResponse, Fetcher, HttpFetcher, RELEASE_HEAD_FILE, RELEASE_PROOF_FILE, ReleaseAsset,
    ReleaseHead, ReleaseVersion, UpdateConfig, UpdatePoller, UpdaterError, encode_hex,
    install_staged_standalone, jittered_poll_delay, prune_installed, rollback_pointer,
    sign_release_head, verify_release_head,
};

const PLATFORM: &str = "test-platform";

fn test_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedRequest {
    path: String,
    if_none_match: Option<String>,
    range: Option<String>,
}

#[derive(Clone, Debug)]
struct MockResponse {
    status: u16,
    body: Vec<u8>,
    etag: Option<String>,
}

struct MockServer {
    addr: SocketAddr,
    routes: Arc<Mutex<HashMap<String, MockResponse>>>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl MockServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let routes: Arc<Mutex<HashMap<String, MockResponse>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_routes = routes.clone();
        let thread_requests = requests.clone();
        let thread_stop = stop.clone();
        let join = thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        handle_http_connection(stream, &thread_routes, &thread_requests)
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            routes,
            requests,
            stop,
            join: Some(join),
        }
    }

    fn base(&self, prefix: &str) -> String {
        format!("http://{}/{}", self.addr, prefix.trim_matches('/'))
    }

    fn set_route(&self, path: &str, response: MockResponse) {
        self.routes
            .lock()
            .unwrap()
            .insert(path.to_owned(), response);
    }

    fn serve_release(
        &self,
        prefix: &str,
        head: &[u8],
        proof: &[u8],
        etag: Option<&str>,
        assets: &[(&str, &[u8])],
    ) {
        let base = format!("/{}", prefix.trim_matches('/'));
        self.set_route(
            &format!("{base}/{RELEASE_HEAD_FILE}"),
            MockResponse {
                status: 200,
                body: head.to_vec(),
                etag: etag.map(str::to_owned),
            },
        );
        self.set_route(
            &format!("{base}/{RELEASE_PROOF_FILE}"),
            MockResponse {
                status: 200,
                body: proof.to_vec(),
                etag: None,
            },
        );
        for (name, bytes) in assets {
            self.set_route(
                &format!("{base}/{name}"),
                MockResponse {
                    status: 200,
                    body: bytes.to_vec(),
                    etag: None,
                },
            );
        }
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle_http_connection(
    mut stream: TcpStream,
    routes: &Arc<Mutex<HashMap<String, MockResponse>>>,
    requests: &Arc<Mutex<Vec<RecordedRequest>>>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buffer = Vec::new();
    let mut temp = [0u8; 1024];
    loop {
        match stream.read(&mut temp) {
            Ok(0) => break,
            Ok(count) => {
                buffer.extend_from_slice(&temp[..count]);
                if buffer.windows(4).any(|window| window == b"\r\n\r\n") || buffer.len() > 16 * 1024
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if buffer.is_empty() {
        return;
    }
    let text = String::from_utf8_lossy(&buffer);
    let first_line = text.lines().next().unwrap_or_default();
    let path = first_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_owned();
    let mut if_none_match = None;
    let mut range = None;
    for line in text.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("if-none-match") {
                if_none_match = Some(value.trim().to_owned());
            } else if name.trim().eq_ignore_ascii_case("range") {
                range = Some(value.trim().to_owned());
            }
        }
    }
    requests.lock().unwrap().push(RecordedRequest {
        path: path.clone(),
        if_none_match: if_none_match.clone(),
        range: range.clone(),
    });
    let route = routes.lock().unwrap().get(&path).cloned();
    let (mut status, mut body, etag) = match route {
        Some(route) => {
            if route.etag.is_some() && route.etag == if_none_match {
                (304, Vec::new(), route.etag)
            } else {
                (route.status, route.body, route.etag)
            }
        }
        None => (404, b"not found".to_vec(), None),
    };
    let mut content_range = None;
    if status == 200
        && let Some(offset) = range
            .as_deref()
            .and_then(|value| value.strip_prefix("bytes="))
            .and_then(|value| value.split('-').next())
            .and_then(|value| value.parse::<u64>().ok())
        && offset < body.len() as u64
    {
        let total = body.len();
        content_range = Some(format!(
            "bytes {offset}-{}/{}",
            total.saturating_sub(1),
            total
        ));
        body = body[offset as usize..].to_vec();
        status = 206;
    }
    let reason = match status {
        200 => "OK",
        206 => "Partial Content",
        304 => "Not Modified",
        404 => "Not Found",
        _ => "Status",
    };
    let mut header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(etag) = etag {
        header.push_str(&format!("ETag: {etag}\r\n"));
    }
    if let Some(content_range) = content_range {
        header.push_str(&format!("Content-Range: {content_range}\r\n"));
    }
    header.push_str("\r\n");
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(&body);
    let _ = stream.flush();
}

fn temp_base(label: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "toloo-updater-{label}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[allow(clippy::type_complexity)]
fn build_head(
    epoch: u64,
    previous: Option<[u8; 32]>,
    version: &str,
    protocol_version: u16,
    asset_name: &str,
    asset_bytes: &[u8],
) -> (ReleaseHead, Vec<u8>, Vec<u8>, [u8; 32]) {
    let asset = ReleaseAsset {
        name: asset_name.to_owned(),
        platform: PLATFORM.to_owned(),
        size: asset_bytes.len() as u64,
        blake3: encode_hex(blake3::hash(asset_bytes).as_bytes()),
        url: format!("releases/download/v{version}/{asset_name}"),
    };
    let head = ReleaseHead {
        format: toloo::update::RELEASE_HEAD_FORMAT,
        kind: "toloo".to_owned(),
        channel: "stable".to_owned(),
        epoch,
        version: version.to_owned(),
        protocol_version,
        registry_epoch: 1,
        transport_version: 1,
        api_version: 1,
        minimum_from_version: Some("0.1.0".to_owned()),
        previous_head_blake3: previous.map(|digest| encode_hex(&digest)),
        created_at_ms: 1_800_000_000_000 + epoch,
        assets: vec![asset],
    };
    let (head_bytes, proof_bytes) = sign_release_head(&head, &test_key()).unwrap();
    let digest = verify_release_head(&head_bytes, &proof_bytes, &TEST_IDENTITY)
        .unwrap()
        .digest;
    (head, head_bytes, proof_bytes, digest)
}

fn http_poller(config: UpdateConfig) -> UpdatePoller {
    let fetcher = HttpFetcher::new(Duration::from_secs(3)).unwrap();
    UpdatePoller::new(config, Box::new(fetcher)).unwrap()
}

#[test]
fn resolve_source_url_is_bounded_to_base_and_safe_names() {
    assert_eq!(
        resolve_source_url("http://127.0.0.1:9/upstream", "artifact.bin").unwrap(),
        "http://127.0.0.1:9/upstream/artifact.bin"
    );
    assert_eq!(
        resolve_source_url("https://example.org/base/", "release-head.json").unwrap(),
        "https://example.org/base/release-head.json"
    );
    assert_eq!(
        resolve_source_url("file:///etc", "passwd").unwrap_err(),
        FetchError::SchemeNotAllowed("file".to_owned())
    );
    assert_eq!(
        resolve_source_url("https://example.org/base?x=1", "a").unwrap_err(),
        FetchError::InvalidUrl("base URL must not contain query or fragment".to_owned())
    );
    for bad in ["../evil", "dir/file", "", ".hidden", ".."] {
        assert_eq!(
            resolve_source_url("https://example.org/base", bad).unwrap_err(),
            FetchError::InvalidName
        );
    }
}

#[test]
fn poller_verifies_conditional_cache_and_persists_accepted_chain() {
    let asset_bytes = b"release artifact bytes";
    let (_head, head_bytes, proof_bytes, digest) =
        build_head(1, None, "1.0.0", 1, "artifact.bin", asset_bytes);
    let mut server = MockServer::start();
    server.serve_release(
        "upstream",
        &head_bytes,
        &proof_bytes,
        Some("\"head-v1\""),
        &[("artifact.bin", asset_bytes)],
    );
    let base = temp_base("conditional");
    let state_dir = base.join("state");
    let install_root = base.join("versions");
    let mut config = UpdateConfig::new(
        PLATFORM,
        &state_dir,
        &install_root,
        ReleaseVersion::parse("0.9.0").unwrap(),
    );
    config.upstream_url = server.base("upstream");
    config.mirror_urls.clear();
    config.developer_identity = TEST_IDENTITY;

    let mut poller = http_poller(config.clone());
    let first = poller.poll(1).unwrap();
    assert!(first.changed);
    assert_eq!(first.verified.head.epoch, 1);
    assert_eq!(first.verified.digest, digest);
    assert_eq!(poller.accepted().unwrap().epoch, 1);
    assert!(state_dir.join("accepted-release.json").is_file());
    let first_requests = server.requests();
    assert_eq!(
        first_requests
            .iter()
            .filter(|request| request.path.ends_with(RELEASE_HEAD_FILE))
            .count(),
        1
    );
    assert_eq!(
        first_requests
            .iter()
            .filter(|request| request.path.ends_with(RELEASE_PROOF_FILE))
            .count(),
        1
    );
    assert!(first_requests[0].if_none_match.is_none());

    let second = poller.poll(2).unwrap();
    assert!(!second.changed);
    assert_eq!(second.verified.digest, digest);
    let requests = server.requests();
    let head_requests: Vec<&RecordedRequest> = requests
        .iter()
        .filter(|request| request.path.ends_with(RELEASE_HEAD_FILE))
        .collect();
    assert_eq!(head_requests.len(), 2);
    assert_eq!(
        head_requests[1].if_none_match.as_deref(),
        Some("\"head-v1\"")
    );
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.path.ends_with(RELEASE_PROOF_FILE))
            .count(),
        1,
        "304 uses cached proof"
    );

    // A restarted poller reloads accepted state and source cache.
    let mut restarted = http_poller(config);
    let third = restarted.poll(3).unwrap();
    assert!(!third.changed);
    assert_eq!(restarted.accepted().unwrap().head_hash, digest);
    let head_requests: Vec<RecordedRequest> = server
        .requests()
        .into_iter()
        .filter(|request| request.path.ends_with(RELEASE_HEAD_FILE))
        .collect();
    assert_eq!(head_requests.len(), 3);
    assert_eq!(
        head_requests[2].if_none_match.as_deref(),
        Some("\"head-v1\"")
    );

    for _ in 0..32 {
        let delay = jittered_poll_delay(1_000, 100);
        assert!((900..=1_100).contains(&delay));
    }
    assert_eq!(jittered_poll_delay(500, 0), 500);
    server.stop();
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn poller_rejects_conflicts_rollbacks_tampering_and_reports_no_source() {
    let asset_bytes = b"artifact";
    let (_h1, head1, proof1, digest1) = build_head(1, None, "1.0.0", 1, "a.bin", asset_bytes);
    let (_h2, head2, proof2, digest2) =
        build_head(2, Some(digest1), "1.1.0", 1, "a.bin", asset_bytes);
    let (_hc, head_conflict, proof_conflict, conflict_digest) =
        build_head(2, Some(digest1), "1.1.1", 1, "a.bin", asset_bytes);
    assert_ne!(digest2, conflict_digest);

    let mut server = MockServer::start();
    server.serve_release("upstream", &head1, &proof1, None, &[]);
    server.serve_release("mirror-a", &head1, &proof1, None, &[]);
    server.serve_release("mirror-b", &head1, &proof1, None, &[]);
    // mirror-a serves a tampered head; it must be ignored.
    let mut tampered = head1.clone();
    let position = tampered
        .windows(b"1.0.0".len())
        .position(|window| window == b"1.0.0")
        .unwrap();
    tampered[position] = b'2';
    server.set_route(
        &format!("/mirror-a/{RELEASE_HEAD_FILE}"),
        MockResponse {
            status: 200,
            body: tampered,
            etag: None,
        },
    );

    let base = temp_base("conflicts");
    let state_one = base.join("state1");
    let mut config = UpdateConfig::new(
        PLATFORM,
        &state_one,
        base.join("versions"),
        ReleaseVersion::parse("0.9.0").unwrap(),
    );
    config.upstream_url = server.base("upstream");
    config.mirror_urls = vec![server.base("mirror-a"), server.base("mirror-b")];
    config.developer_identity = TEST_IDENTITY;
    let mut poller = http_poller(config.clone());
    let outcome = poller.poll(1).unwrap();
    assert!(outcome.changed);
    assert_eq!(outcome.verified.digest, digest1);

    // Newer signed epoch on upstream wins over stale mirror heads.
    server.serve_release("upstream", &head2, &proof2, None, &[]);
    let outcome = poller.poll(2).unwrap();
    assert!(outcome.changed);
    assert_eq!(outcome.verified.head.epoch, 2);
    assert_eq!(poller.accepted().unwrap().epoch, 2);

    // A valid but older signed head is rejected as a rollback attempt.
    server.serve_release("upstream", &head1, &proof1, None, &[]);
    server.serve_release("mirror-b", &head1, &proof1, None, &[]);
    assert!(matches!(
        poller.poll(3),
        Err(UpdaterError::ConflictingHeads)
    ));
    assert_eq!(poller.accepted().unwrap().epoch, 2);

    // Same epoch with a different valid signed head is a conflict.
    server.serve_release("upstream", &head2, &proof2, None, &[]);
    server.serve_release("mirror-b", &head_conflict, &proof_conflict, None, &[]);
    assert!(matches!(
        poller.poll(4),
        Err(UpdaterError::ConflictingHeads)
    ));

    // Fresh poller with conflicting signed heads at epoch 2 also fails closed.
    let state_two = base.join("state2");
    let mut config_two = config.clone();
    config_two.state_dir = state_two;
    let mut fresh = http_poller(config_two);
    assert!(matches!(fresh.poll(5), Err(UpdaterError::ConflictingHeads)));
    assert!(fresh.accepted().is_none());

    // All sources unreachable fails with NoValidSource.
    server.stop();
    let state_three = base.join("state3");
    let mut config_three = config;
    config_three.state_dir = state_three;
    let mut offline = http_poller(config_three);
    assert!(matches!(
        offline.poll(6),
        Err(UpdaterError::NoValidSource(_))
    ));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn download_stage_install_rollback_prune_and_fail_closed() {
    let bytes1 = vec![0x11u8; 2500];
    let (head1, head1_bytes, proof1_bytes, digest1) =
        build_head(1, None, "1.0.0", 1, "artifact.bin", &bytes1);
    let mut server = MockServer::start();
    server.serve_release(
        "upstream",
        &head1_bytes,
        &proof1_bytes,
        None,
        &[("artifact.bin", &bytes1)],
    );
    server.serve_release("mirror-a", &head1_bytes, &proof1_bytes, None, &[]);
    let mut tampered_asset = bytes1.clone();
    tampered_asset[0] ^= 0xff;
    server.set_route(
        "/mirror-a/artifact.bin",
        MockResponse {
            status: 200,
            body: tampered_asset,
            etag: None,
        },
    );

    let base = temp_base("install");
    let state_dir = base.join("state");
    let install_root = base.join("versions");
    let mut config = UpdateConfig::new(
        PLATFORM,
        &state_dir,
        &install_root,
        ReleaseVersion::parse("0.9.0").unwrap(),
    );
    config.upstream_url = server.base("upstream");
    config.mirror_urls = vec![server.base("mirror-a")];
    config.developer_identity = TEST_IDENTITY;
    let mut poller = http_poller(config.clone());
    let first = poller.poll(1).unwrap();
    assert!(first.changed);
    let staged1 = poller.download_and_stage(&first.verified).unwrap();
    assert_eq!(staged1.epoch, 1);
    assert_eq!(staged1.version, "1.0.0");
    assert_eq!(staged1.size, bytes1.len() as u64);
    assert_eq!(
        std::fs::read(&staged1.artifact_path).unwrap(),
        bytes1,
        "tampered mirror asset falls back to valid upstream"
    );
    let installed1 = poller.install_staged(&staged1).unwrap();
    assert_eq!(installed1.epoch, 1);
    assert_eq!(installed1.manifest.asset_name, "artifact.bin");
    assert!(installed1.directory.join("artifact").is_file());
    assert!(installed1.directory.join("manifest.json").is_file());
    assert_eq!(
        std::fs::read(installed1.directory.join("artifact")).unwrap(),
        bytes1
    );
    assert_eq!(poller.current_install().unwrap().unwrap().epoch, 1);

    // Package-managed replacement can be disabled while staging still works.
    assert!(matches!(
        install_staged_standalone(&install_root, &staged1, false),
        Err(UpdaterError::SelfReplaceDisabled)
    ));

    // Second version proves atomic rule-pointer swap + rollback.
    let bytes2 = vec![0x22u8; 3000];
    let (_head2, head2_bytes, proof2_bytes, _digest2) =
        build_head(2, Some(digest1), "1.1.0", 1, "artifact-v2.bin", &bytes2);
    server.serve_release(
        "upstream",
        &head2_bytes,
        &proof2_bytes,
        None,
        &[("artifact-v2.bin", &bytes2)],
    );
    let second = poller.poll(2).unwrap();
    assert!(second.changed);
    assert_eq!(second.verified.head.epoch, 2);
    let staged2 = poller.download_and_stage(&second.verified).unwrap();
    assert_eq!(std::fs::read(&staged2.artifact_path).unwrap(), bytes2);
    let installed2 = poller.install_staged(&staged2).unwrap();
    assert_eq!(poller.current_install().unwrap().unwrap().epoch, 2);
    assert_eq!(installed2.manifest.asset_name, "artifact-v2.bin");

    let rolled_back = rollback_pointer(&install_root).unwrap();
    assert_eq!(rolled_back.epoch, 1);
    assert_eq!(poller.current_install().unwrap().unwrap().epoch, 1);
    assert_eq!(poller.current_install().unwrap().unwrap().version, "1.0.0");

    let stale = install_root.join("v0.0.1-epoch0");
    std::fs::create_dir_all(&stale).unwrap();
    std::fs::write(stale.join("old"), b"stale").unwrap();
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 60_000;
    let removed = prune_installed(&install_root, now_ms, 0).unwrap();
    assert_eq!(removed, vec!["v0.0.1-epoch0".to_owned()]);
    assert!(!stale.exists());
    assert!(installed1.directory.is_dir());
    assert!(installed2.directory.is_dir());

    // Version compatibility and upgrade-path checks fail before download.
    let (_hv, head_v2_bytes, proof_v2_bytes, _) =
        build_head(3, None, "1.2.0", 2, "artifact3.bin", b"v3");
    let verified_v2 = verify_release_head(&head_v2_bytes, &proof_v2_bytes, &TEST_IDENTITY).unwrap();
    assert!(matches!(
        poller.download_and_stage(&verified_v2),
        Err(UpdaterError::UnsupportedProtocolVersion { .. })
    ));

    let mut current_config = config.clone();
    current_config.current_version = ReleaseVersion::parse("1.0.0").unwrap();
    let current_poller = http_poller(current_config);
    let verified_head1 = verify_release_head(&head1_bytes, &proof1_bytes, &TEST_IDENTITY).unwrap();
    assert!(matches!(
        current_poller.download_and_stage(&verified_head1),
        Err(UpdaterError::AlreadyCurrent { .. })
    ));

    // All mirrors tampered and upstream missing fails verification.
    let (_h3, head3_bytes, proof3_bytes, _) =
        build_head(3, Some(_digest2), "1.3.0", 1, "artifact-v3.bin", b"v3-good");
    server.serve_release("upstream", &head3_bytes, &proof3_bytes, None, &[]);
    let third = poller.poll(3).unwrap();
    assert!(matches!(
        poller.download_and_stage(&third.verified),
        Err(UpdaterError::AssetVerification(_))
    ));
    // Head1 was from epoch 1; keep variable used to avoid accidental dead code.
    assert_eq!(head1.epoch, 1);
    server.stop();
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn controlled_download_pauses_resumes_cancels_and_verifies_checksum() {
    let bytes = (0..200_000usize)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    let (_head, head_bytes, proof_bytes, _digest) =
        build_head(1, None, "1.0.0", 1, "artifact.bin", &bytes);
    let mut server = MockServer::start();
    server.serve_release(
        "upstream",
        &head_bytes,
        &proof_bytes,
        None,
        &[("artifact.bin", &bytes)],
    );
    let base = temp_base("resumable");
    let state_dir = base.join("state");
    let mut config = UpdateConfig::new(
        PLATFORM,
        &state_dir,
        base.join("versions"),
        ReleaseVersion::parse("0.9.0").unwrap(),
    );
    config.upstream_url = server.base("upstream");
    config.mirror_urls.clear();
    config.developer_identity = TEST_IDENTITY;
    let mut poller = http_poller(config);
    let outcome = poller.poll(1).unwrap();
    let verified = &outcome.verified;

    let control = std::sync::Arc::new(DownloadControl::new());
    let callback_control = control.clone();
    let mut paused_once = false;
    let mut phases = Vec::new();
    let paused =
        poller.download_and_stage_controlled(verified, control.as_ref(), &mut |progress| {
            phases.push(progress.phase);
            if progress.downloaded >= 64 * 1024 && !paused_once {
                paused_once = true;
                callback_control.pause();
            }
        });
    let paused = match paused {
        Err(UpdaterError::DownloadPaused { downloaded, total }) => {
            assert!(downloaded >= 64 * 1024);
            assert!(downloaded < bytes.len() as u64);
            assert_eq!(total, bytes.len() as u64);
            downloaded
        }
        other => panic!("expected paused download, got {other:?}"),
    };
    assert!(phases.contains(&DownloadPhase::Paused));
    let part_path = state_dir.join("downloads").join("artifact.bin.part");
    assert_eq!(
        std::fs::metadata(&part_path).unwrap().len(),
        paused,
        "paused partial file remains resumable"
    );

    control.resume();
    let staged = poller
        .download_and_stage_controlled(verified, control.as_ref(), &mut |_| {})
        .unwrap();
    assert_eq!(std::fs::read(&staged.artifact_path).unwrap(), bytes);
    let downloads = server
        .requests()
        .into_iter()
        .filter(|request| request.path.ends_with("artifact.bin"))
        .collect::<Vec<_>>();
    assert!(
        downloads.len() >= 2,
        "resume must issue a second Range request"
    );
    assert_eq!(downloads[0].range, None);
    assert_eq!(
        downloads[1].range.as_deref(),
        Some(format!("bytes={paused}-").as_str())
    );
    assert!(!part_path.exists());

    // Cancel mid-download removes the partial file and never stages it.
    let cancel_control = std::sync::Arc::new(DownloadControl::new());
    let cancel_callback = cancel_control.clone();
    let mut cancelled_once = false;
    let cancelled =
        poller.download_and_stage_controlled(verified, cancel_control.as_ref(), &mut |progress| {
            if progress.downloaded >= 64 * 1024 && !cancelled_once {
                cancelled_once = true;
                cancel_callback.cancel();
            }
        });
    assert!(matches!(cancelled, Err(UpdaterError::DownloadCancelled)));
    assert!(!part_path.exists());

    // Cancel before any byte is fetched also cleans up cleanly.
    let pre_cancel = DownloadControl::new();
    pre_cancel.cancel();
    assert!(matches!(
        poller.download_and_stage_controlled(verified, &pre_cancel, &mut |_| {}),
        Err(UpdaterError::DownloadCancelled)
    ));
    server.stop();
    let _ = std::fs::remove_dir_all(&base);
}

struct MemoryFetcher {
    responses: Mutex<HashMap<String, FetchResponse>>,
}

impl Fetcher for MemoryFetcher {
    fn fetch(
        &self,
        url: &str,
        _etag: Option<&str>,
        _max_bytes: usize,
    ) -> Result<FetchResponse, FetchError> {
        self.responses
            .lock()
            .unwrap()
            .get(url)
            .cloned()
            .ok_or(FetchError::Status(404))
    }
}

#[test]
fn memory_fetcher_poll_handles_missing_sources() {
    let fetcher = MemoryFetcher {
        responses: Mutex::new(HashMap::new()),
    };
    let base = temp_base("memory");
    let mut config = UpdateConfig::new(
        PLATFORM,
        base.join("state"),
        base.join("versions"),
        ReleaseVersion::parse("0.1.0").unwrap(),
    );
    config.upstream_url = "https://updates.example.test/releases".to_owned();
    config.mirror_urls.clear();
    config.developer_identity = TEST_IDENTITY;
    let mut poller = UpdatePoller::new(config, Box::new(fetcher)).unwrap();
    assert!(matches!(
        poller.poll(1),
        Err(UpdaterError::NoValidSource(_))
    ));
    let _ = std::fs::remove_dir_all(&base);
}

const TEST_IDENTITY: [u8; 32] = [
    0xea, 0x4a, 0x6c, 0x63, 0xe2, 0x9c, 0x52, 0x0a, 0xbe, 0xf5, 0x50, 0x7b, 0x13, 0x2e, 0xc5, 0xf9,
    0x95, 0x47, 0x76, 0xae, 0xbe, 0xbe, 0x7b, 0x92, 0x42, 0x1e, 0xea, 0x69, 0x14, 0x46, 0xd2, 0x2c,
];

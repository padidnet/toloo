use std::process::Command;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use toloo::api::sync::{RoomChunkRequest, RoomHistoryRequest};
use toloo::api::{ApiMessage, encode_message};
use toloo::protocol::authority::AuthoritySet;
use toloo::protocol::envelope::{EventHeader, build_depth1_envelope};
use toloo::protocol::types::TYPE_MESSAGE;
use toloo::server::{RelayEngine, TieredConfig};

const TEST_IDENTITY: [u8; 32] = [7u8; 32];
const MESSAGES_PER_ROOM: usize = 4_000;
const ROOMS: usize = 3;
const ITERATIONS: usize = 500;
const PAGE_LIMIT: usize = 128;

fn temp_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "toloo-bench-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn message_envelope(author: &SigningKey, room: [u8; 32], ts: u64, text: &str) -> Vec<u8> {
    let mut header = EventHeader {
        event_type: TYPE_MESSAGE,
        timestamp_ms: ts,
        room_or_tag: room,
        ..Default::default()
    };
    let mut payload = Vec::new();
    payload.extend_from_slice(&(text.len() as u16).to_le_bytes());
    payload.extend_from_slice(text.as_bytes());
    payload.push(0);
    payload.push(0);
    build_depth1_envelope(&mut header, &payload, author, 0).unwrap()
}

fn build_fixture() -> (RelayEngine, [u8; 32], Vec<u64>, std::path::PathBuf, u64) {
    let dir = temp_dir("host");
    let pool = dir.join("pool.dat");
    let registry = dir.join("registry");
    let quarantine = dir.join("quarantine");
    let room = [0x42; 32];
    let base_ts = 1_800_000_000_000u64;
    let config = TieredConfig {
        enabled: true,
        archive_dir: Some(dir.join("archive")),
        hot_retention_ms: 0,
        hot_max_bytes: 1,
        segment_max_bytes: 8 * 1024 * 1024,
        chunk_target_bytes: 64 * 1024,
        compress: true,
        cache_bytes: 0,
        metrics_enabled: true,
        ring_mode: false,
    };
    let mut relay = RelayEngine::open_with_authorities_and_tiered(
        &pool,
        128 * 1024 * 1024,
        &registry,
        &quarantine,
        TEST_IDENTITY,
        toloo::config::IDENTITY_ISSUER,
        AuthoritySet::with_builtin_hq(),
        config,
    )
    .unwrap();
    let author = SigningKey::from_bytes(&[11u8; 32]);
    let short = ["سلام", "خوبی", "?", "چطوری", "👍"];
    let medium = "این یک پیام آزمایشی با طول متوسط برای شبیه‌سازی چت واقعی است";
    let long = "This is a longer mixed-script message used to stress archive chunk boundaries, zstd dictionary compression, and pagination ordering across multiple days of room history.";
    for room_index in 0..ROOMS {
        // All fixture messages belong to one benchmark room to keep the page cursor comparable.
        let _ = room_index;
        for index in 0..MESSAGES_PER_ROOM {
            let ts = base_ts + (index as u64) * 20_000;
            let text = match index % 8 {
                0..=4 => short[index % short.len()],
                5..=6 => medium,
                _ => long,
            };
            let envelope = message_envelope(&author, room, ts, text);
            relay.pool_mut().append_envelope(&envelope).unwrap();
        }
    }
    let now = base_ts + 30 * 24 * 60 * 60 * 1000;
    let report = relay.compact_storage(now).unwrap();
    let archived = report.archived_records;
    let mut cursors = Vec::with_capacity(40);
    for step in 0..40u64 {
        let index =
            127 + (step * (MESSAGES_PER_ROOM as u64 / 40)).min((MESSAGES_PER_ROOM - 128) as u64);
        cursors.push(base_ts + index * 20_000 + 1);
    }
    (relay, room, cursors, dir, archived)
}

#[test]
#[ignore]
fn storage_bench_child_worker() {
    let Ok(mode) = std::env::var("TOLOO_BENCH_MODE") else {
        return;
    };
    let (mut relay, room, cursors, dir, archived) = build_fixture();
    let now = 1_800_000_000_000u64 + 30 * 24 * 60 * 60 * 1000;
    relay.reset_metrics();
    let start_metrics = relay.metrics_snapshot().unwrap();
    let start = Instant::now();
    let mut wire_bytes = 0u64;
    if mode == "old" {
        for index in 0..ITERATIONS {
            let cursor = cursors[index % cursors.len()];
            let responses = relay
                .handle_api(
                    ApiMessage::RoomHistoryRequest {
                        request: RoomHistoryRequest {
                            request_id: (index + 1) as u32,
                            room_or_tag: room,
                            before_timestamp_ms: Some(cursor),
                            limit: PAGE_LIMIT as u16,
                        },
                    },
                    now,
                )
                .unwrap();
            for response in &responses {
                wire_bytes += encode_message(response).unwrap().len() as u64;
            }
        }
    } else {
        for index in 0..ITERATIONS {
            let cursor = cursors[index % cursors.len()];
            let request = RoomChunkRequest {
                request_id: (index + 1) as u32,
                room_or_tag: room,
                before_timestamp_ms: Some(cursor),
                max_chunks: 1,
            };
            let (header, frames) = relay.raw_chunk_frames(&request).unwrap().unwrap();
            wire_bytes += encode_message(&ApiMessage::RoomChunkHeader { header })
                .unwrap()
                .len() as u64;
            for frame in frames {
                wire_bytes += frame.len() as u64;
            }
        }
    }
    let wall_us = start.elapsed().as_micros() as u64;
    let end_metrics = relay.metrics_snapshot().unwrap();
    let delta = |f: &dyn Fn(&toloo::server::CostCounter) -> u64| -> u64 {
        f(&end_metrics).saturating_sub(f(&start_metrics))
    };
    let result = json!({
        "mode": mode,
        "iterations": ITERATIONS,
        "messages_total": MESSAGES_PER_ROOM * ROOMS,
        "archived_records": archived,
        "wall_us": wall_us,
        "handler_cpu_us": delta(&|c| c.cpu_ns) / 1000,
        "process_cpu_us": delta(&|c| c.process_cpu_ns) / 1000,
        "rss_start_bytes": start_metrics.rss_bytes,
        "rss_end_bytes": end_metrics.rss_bytes,
        "rss_delta_bytes": end_metrics.rss_bytes.saturating_sub(start_metrics.rss_bytes),
        "peak_rss_bytes": end_metrics.peak_rss_bytes,
        "alloc_bytes": delta(&|c| c.allocations),
        "disk_read_bytes": delta(&|c| c.disk_read_bytes),
        "zstd_decompress_bytes": delta(&|c| c.zstd_decompress_bytes),
        "zstd_compress_bytes": delta(&|c| c.zstd_compress_bytes),
        "envelope_rebuilds": delta(&|c| c.envelope_rebuilds),
        "hex_bytes": delta(&|c| c.hex_bytes),
        "json_bytes": delta(&|c| c.json_bytes),
        "wire_bytes": wire_bytes,
        "requests": delta(&|c| c.requests),
        "frames": delta(&|c| c.frames),
        "syscalls": delta(&|c| c.syscalls)
    });
    println!("BENCH_CHILD {}", serde_json::to_string(&result).unwrap());
    drop(relay);
    let _ = std::fs::remove_dir_all(&dir);
}

fn run_child(mode: &str) -> Value {
    let exe = std::env::current_exe().unwrap();
    let output = Command::new(exe)
        .args([
            "--exact",
            "storage_bench_child_worker",
            "--ignored",
            "--nocapture",
        ])
        .env("TOLOO_BENCH_MODE", mode)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child {mode} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout
        .lines()
        .find_map(|line| line.strip_prefix("BENCH_CHILD "))
        .expect("child benchmark output");
    serde_json::from_str(line).unwrap()
}

fn pct(old: f64, new: f64) -> f64 {
    if old <= 0.0 {
        0.0
    } else {
        (old - new) * 100.0 / old
    }
}

#[test]
fn storage_bench_before_after_raw_streaming() {
    let old = run_child("old");
    let new = run_child("new");
    let field = |value: &Value, name: &str| -> f64 { value[name].as_f64().unwrap_or(0.0) };
    let report = json!({"old": old, "new": new, "improvement_pct": {
        "wall": pct(field(&old,"wall_us"), field(&new,"wall_us")),
        "handler_cpu": pct(field(&old,"handler_cpu_us"), field(&new,"handler_cpu_us")),
        "process_cpu": pct(field(&old,"process_cpu_us"), field(&new,"process_cpu_us")),
        "alloc": pct(field(&old,"alloc_bytes"), field(&new,"alloc_bytes")),
        "disk_read": pct(field(&old,"disk_read_bytes"), field(&new,"disk_read_bytes")),
        "wire": pct(field(&old,"wire_bytes"), field(&new,"wire_bytes")),
        "rss_end": pct(field(&old,"rss_end_bytes"), field(&new,"rss_end_bytes")),
        "peak_rss": pct(field(&old,"peak_rss_bytes"), field(&new,"peak_rss_bytes")),
        "zstd_decompress": pct(field(&old,"zstd_decompress_bytes"), field(&new,"zstd_decompress_bytes"))
    }});
    println!("BENCH_REPORT {}", serde_json::to_string(&report).unwrap());
    eprintln!(
        "BENCH_OLD wall_us={} handler_cpu_us={} process_cpu_us={} alloc={} disk_read={} wire={} rss={} peak_rss={} rebuilds={} hex={}",
        field(&old, "wall_us"),
        field(&old, "handler_cpu_us"),
        field(&old, "process_cpu_us"),
        field(&old, "alloc_bytes"),
        field(&old, "disk_read_bytes"),
        field(&old, "wire_bytes"),
        field(&old, "rss_end_bytes"),
        field(&old, "peak_rss_bytes"),
        field(&old, "envelope_rebuilds"),
        field(&old, "hex_bytes")
    );
    eprintln!(
        "BENCH_NEW wall_us={} handler_cpu_us={} process_cpu_us={} alloc={} disk_read={} wire={} rss={} peak_rss={} rebuilds={} hex={}",
        field(&new, "wall_us"),
        field(&new, "handler_cpu_us"),
        field(&new, "process_cpu_us"),
        field(&new, "alloc_bytes"),
        field(&new, "disk_read_bytes"),
        field(&new, "wire_bytes"),
        field(&new, "rss_end_bytes"),
        field(&new, "peak_rss_bytes"),
        field(&new, "envelope_rebuilds"),
        field(&new, "hex_bytes")
    );
    eprintln!(
        "BENCH_IMPROVEMENT wall_pct={:.2} handler_cpu_pct={:.2} process_cpu_pct={:.2} alloc_pct={:.2} disk_pct={:.2} wire_pct={:.2} rss_pct={:.2} peak_rss_pct={:.2} zstd_pct={:.2}",
        pct(field(&old, "wall_us"), field(&new, "wall_us")),
        pct(field(&old, "handler_cpu_us"), field(&new, "handler_cpu_us")),
        pct(field(&old, "process_cpu_us"), field(&new, "process_cpu_us")),
        pct(field(&old, "alloc_bytes"), field(&new, "alloc_bytes")),
        pct(
            field(&old, "disk_read_bytes"),
            field(&new, "disk_read_bytes")
        ),
        pct(field(&old, "wire_bytes"), field(&new, "wire_bytes")),
        pct(field(&old, "rss_end_bytes"), field(&new, "rss_end_bytes")),
        pct(field(&old, "peak_rss_bytes"), field(&new, "peak_rss_bytes")),
        pct(
            field(&old, "zstd_decompress_bytes"),
            field(&new, "zstd_decompress_bytes")
        )
    );
    assert!(field(&old, "wall_us") > field(&new, "wall_us"));
    assert!(field(&old, "alloc_bytes") > field(&new, "alloc_bytes"));
    assert_eq!(field(&new, "zstd_decompress_bytes"), 0.0);
    assert_eq!(field(&new, "envelope_rebuilds"), 0.0);
    assert_eq!(field(&new, "hex_bytes"), 0.0);
}

use std::time::Instant;

use ed25519_dalek::SigningKey;
use toloo::api::sync::{RoomChunkRequest, RoomHistoryRequest};
use toloo::api::{ApiMessage, encode_message};
use toloo::protocol::authority::AuthoritySet;
use toloo::protocol::envelope::{EventHeader, build_depth1_envelope};
use toloo::protocol::types::TYPE_MESSAGE;
use toloo::server::{RelayEngine, TieredConfig};

const TEST_IDENTITY: [u8; 32] = [7u8; 32];
const MESSAGES: usize = 4000;
const ITERATIONS: usize = 120;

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

fn message_envelope(author: &SigningKey, room: [u8; 32], timestamp_ms: u64, text: &str) -> Vec<u8> {
    let mut header = EventHeader {
        event_type: TYPE_MESSAGE,
        timestamp_ms,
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

#[test]
fn storage_bench_before_after_raw_streaming() {
    let dir = temp_dir("report");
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
        segment_max_bytes: 4 * 1024 * 1024,
        chunk_target_bytes: 48 * 1024,
        compress: true,
        cache_bytes: 0,
        metrics_enabled: true,
    };
    let mut relay = RelayEngine::open_with_authorities_and_tiered(
        &pool,
        64 * 1024 * 1024,
        &registry,
        &quarantine,
        TEST_IDENTITY,
        toloo::config::IDENTITY_ISSUER,
        AuthoritySet::with_builtin_hq(),
        config,
    )
    .unwrap();
    let author = SigningKey::from_bytes(&[11u8; 32]);
    let phrases = ["سلام", "خوبی", "?", "چطوری", "👍"];
    for index in 0..MESSAGES {
        let ts = base_ts + (index as u64) * 1000;
        let envelope = message_envelope(&author, room, ts, phrases[index % phrases.len()]);
        relay.pool_mut().append_envelope(&envelope).unwrap();
    }
    let report = relay
        .compact_storage(base_ts + 30 * 24 * 60 * 60 * 1000)
        .unwrap();
    assert!(report.archived_records >= MESSAGES as u64 - 4);
    let now = base_ts + 30 * 24 * 60 * 60 * 1000;
    // Determine the latest chunk size for a fair one-page workload.
    let warm_request = RoomChunkRequest {
        request_id: 1,
        room_or_tag: room,
        before_timestamp_ms: None,
        max_chunks: 1,
    };
    let warm = relay
        .raw_chunk_frames(&warm_request)
        .unwrap()
        .expect("archived chunk");
    let page_limit = warm.0.record_count.min(200) as usize;
    assert!(page_limit > 0);

    // BEFORE: legacy RoomHistory path (decompress, rebuild records, hex+JSON).
    relay.reset_metrics();
    let start = Instant::now();
    let mut old_wire_bytes = 0u64;
    let mut old_records = 0u64;
    for index in 0..ITERATIONS {
        let responses = relay
            .handle_api(
                ApiMessage::RoomHistoryRequest {
                    request: RoomHistoryRequest {
                        request_id: index as u32 + 100,
                        room_or_tag: room,
                        before_timestamp_ms: None,
                        limit: page_limit as u16,
                    },
                },
                now,
            )
            .unwrap();
        for response in &responses {
            if let ApiMessage::RoomHistoryStatus { status } = response {
                old_records += u64::from(status.returned);
            }
            old_wire_bytes += encode_message(response).unwrap().len() as u64;
        }
    }
    let old_elapsed = start.elapsed();
    let old_metrics = relay.metrics_snapshot().unwrap();

    // AFTER: raw compressed archive chunk streaming.
    relay.reset_metrics();
    let start = Instant::now();
    let mut new_wire_bytes = 0u64;
    let mut new_chunks = 0u64;
    for index in 0..ITERATIONS {
        let request = RoomChunkRequest {
            request_id: index as u32 + 10_000,
            room_or_tag: room,
            before_timestamp_ms: None,
            max_chunks: 1,
        };
        let (header, frames) = relay.raw_chunk_frames(&request).unwrap().unwrap();
        new_chunks += 1;
        new_wire_bytes += encode_message(&ApiMessage::RoomChunkHeader { header })
            .unwrap()
            .len() as u64;
        for frame in frames {
            new_wire_bytes += frame.len() as u64;
        }
    }
    let new_elapsed = start.elapsed();
    let new_metrics = relay.metrics_snapshot().unwrap();

    let old_us = old_elapsed.as_micros() as u64;
    let new_us = new_elapsed.as_micros() as u64;
    let pct = |old: u64, new: u64| -> f64 {
        if old == 0 {
            0.0
        } else {
            (old.saturating_sub(new) as f64) * 100.0 / old as f64
        }
    };
    eprintln!(
        "BENCH iterations={ITERATIONS} page_messages={page_limit} records_old={old_records} chunks_new={new_chunks}"
    );
    eprintln!(
        "BENCH_OLD wall_us={old_us} cpu_us={} rss_bytes={} peak_rss_bytes={} alloc_bytes={} disk_read_bytes={} zstd_decompress_bytes={} envelope_rebuilds={} hex_bytes={} wire_bytes={}",
        old_metrics.cpu_ns / 1000,
        old_metrics.rss_bytes,
        old_metrics.peak_rss_bytes,
        old_metrics.allocations,
        old_metrics.disk_read_bytes,
        old_metrics.zstd_decompress_bytes,
        old_metrics.envelope_rebuilds,
        old_metrics.hex_bytes,
        old_wire_bytes
    );
    eprintln!(
        "BENCH_NEW wall_us={new_us} cpu_us={} rss_bytes={} peak_rss_bytes={} alloc_bytes={} disk_read_bytes={} zstd_decompress_bytes={} envelope_rebuilds={} hex_bytes={} wire_bytes={}",
        new_metrics.cpu_ns / 1000,
        new_metrics.rss_bytes,
        new_metrics.peak_rss_bytes,
        new_metrics.allocations,
        new_metrics.disk_read_bytes,
        new_metrics.zstd_decompress_bytes,
        new_metrics.envelope_rebuilds,
        new_metrics.hex_bytes,
        new_wire_bytes
    );
    eprintln!(
        "BENCH_IMPROVEMENT wall_pct={:.2} cpu_pct={:.2} alloc_pct={:.2} disk_pct={:.2} wire_pct={:.2} zstd_decompress_pct={:.2}",
        pct(old_us, new_us),
        pct(old_metrics.cpu_ns, new_metrics.cpu_ns),
        pct(old_metrics.allocations, new_metrics.allocations),
        pct(old_metrics.disk_read_bytes, new_metrics.disk_read_bytes),
        pct(old_wire_bytes, new_wire_bytes),
        pct(
            old_metrics.zstd_decompress_bytes,
            new_metrics.zstd_decompress_bytes
        )
    );
    assert!(old_us > 0 && new_us > 0);
    assert!(old_metrics.zstd_decompress_bytes > 0);
    assert_eq!(new_metrics.zstd_decompress_bytes, 0);
    assert_eq!(new_metrics.envelope_rebuilds, 0);
    assert_eq!(new_metrics.hex_bytes, 0);
    assert!(old_wire_bytes > new_wire_bytes);
    drop(relay);
    let _ = std::fs::remove_dir_all(&dir);
}

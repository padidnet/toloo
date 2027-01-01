use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use toloo::client::store::LocalStore;
use toloo::protocol::bundle::Bundle;
use toloo::protocol::envelope::{EventHeader, build_depth1_envelope};
use toloo::protocol::primitives::ATTACH_KIND_NONE;
use toloo::protocol::types::TYPE_MESSAGE;
use toloo::transport::optical::{
    MAX_OPTICAL_FRAMES, OpticalError, OpticalPreset, OpticalReassembler, base45_decode,
    base45_encode, base45_encoded_len, five_pass_schedule, max_bytes_for_base45_chars, parse_frame,
    playback_schedule, render_pdf, render_svg, slice_bundle,
};

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn message_envelope(author: &SigningKey, room_id: [u8; 32], text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut payload = Vec::with_capacity(4 + bytes.len());
    payload.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    payload.extend_from_slice(bytes);
    payload.push(0);
    payload.push(ATTACH_KIND_NONE);
    let mut header = EventHeader {
        event_type: TYPE_MESSAGE,
        timestamp_ms: 1_800_000_000_000,
        room_or_tag: room_id,
        ..Default::default()
    };
    build_depth1_envelope(&mut header, &payload, author, 0).unwrap()
}

fn sample_bundle_bytes() -> Vec<u8> {
    let owner = key(31);
    let room_id = [0x61; 32];
    let thread_id = [0x62; 32];
    let room = Bundle::room_identity_envelope(room_id, &owner, 1_800_000_000_000).unwrap();
    let thread = Bundle::thread_envelope(room_id, thread_id, &owner, 1_800_000_000_000).unwrap();
    let events = (0..12)
        .map(|index| {
            message_envelope(
                &key(32),
                if index % 2 == 0 { room_id } else { thread_id },
                &format!("offline optical message {index}"),
            )
        })
        .collect::<Vec<_>>();
    Bundle::new(room, vec![thread], events).encode().unwrap()
}

#[test]
fn base45_is_uppercase_rfc9285_and_roundtrips() {
    assert_eq!(base45_encode(b"AB"), "BB8");
    assert_eq!(base45_encode(b"Hello!!"), "%69 VD92EX0");
    assert_eq!(base45_decode("BB8").unwrap(), b"AB");
    assert_eq!(base45_decode("%69 VD92EX0").unwrap(), b"Hello!!");
    assert!(base45_decode("bb8").is_err());
    assert!(base45_decode("A").is_err());
    for length in 0..80usize {
        let bytes = (0..length)
            .map(|index| (index as u8).wrapping_mul(37))
            .collect::<Vec<_>>();
        let encoded = base45_encode(&bytes);
        assert_eq!(encoded, encoded.to_ascii_uppercase());
        assert_eq!(encoded.len(), base45_encoded_len(bytes.len()));
        assert_eq!(base45_decode(&encoded).unwrap(), bytes);
    }
}

#[test]
fn optical_presets_and_capacity_calculations_are_exact() {
    assert_eq!(OpticalPreset::default(), OpticalPreset::Phone);
    assert_eq!(OpticalPreset::Phone.qr_version(), 11);
    assert_eq!(OpticalPreset::Phone.qr_width_modules(), 61);
    assert_eq!(OpticalPreset::Phone.ecc_name(), "M");
    assert_eq!(OpticalPreset::Phone.raw_bytes_per_frame(), 231);
    assert_eq!(OpticalPreset::Phone.fps(), 10);
    assert_eq!(OpticalPreset::Phone.frame_duration_ms(), 100);
    assert_eq!(OpticalPreset::Phone.dark_color(), "#000000");
    assert_eq!(OpticalPreset::Phone.light_color(), "#FFFFFF");
    assert_eq!(OpticalPreset::Phone.quiet_zone_modules(), 4);

    assert_eq!(OpticalPreset::TvBroadcast.qr_version(), 8);
    assert_eq!(OpticalPreset::TvBroadcast.qr_width_modules(), 49);
    assert_eq!(OpticalPreset::TvBroadcast.ecc_name(), "Q");
    assert_eq!(OpticalPreset::TvBroadcast.raw_bytes_per_frame(), 111);
    assert_eq!(OpticalPreset::TvBroadcast.fps(), 5);
    assert_eq!(OpticalPreset::TvBroadcast.frame_duration_ms(), 200);
    assert_eq!(OpticalPreset::TvBroadcast.dark_color(), "#101010");
    assert_eq!(OpticalPreset::TvBroadcast.light_color(), "#EBEBEB");
    assert!(
        OpticalPreset::TvBroadcast
            .placement_hint()
            .unwrap()
            .contains("25%–35%")
    );

    assert_eq!(OpticalPreset::Webcam.qr_version(), 9);
    assert_eq!(OpticalPreset::Webcam.qr_width_modules(), 53);
    assert_eq!(OpticalPreset::Webcam.ecc_name(), "M");
    assert_eq!(OpticalPreset::Webcam.raw_bytes_per_frame(), 161);
    assert_eq!(OpticalPreset::Webcam.fps(), 6);
    assert_eq!(OpticalPreset::Webcam.frame_duration_ms(), 166);

    for preset in OpticalPreset::all() {
        assert_eq!(preset.max_payload_chars() + 20, preset.max_uri_chars());
        let capacity = preset.max_payload_bytes();
        assert_eq!(
            capacity,
            max_bytes_for_base45_chars(preset.max_payload_chars())
        );
        assert!(base45_encoded_len(capacity) <= preset.max_payload_chars());
        assert!(base45_encoded_len(capacity + 1) > preset.max_payload_chars());
    }
}

#[test]
fn slicing_frames_respects_bounds_and_rejects_bad_frames() {
    let bytes = sample_bundle_bytes();
    for preset in OpticalPreset::all() {
        let frames = slice_bundle(&bytes, preset).unwrap();
        assert!(!frames.is_empty());
        assert!(frames.len() <= MAX_OPTICAL_FRAMES as usize);
        for (index, frame) in frames.iter().enumerate() {
            assert!(frame.starts_with("FANAK://B/"));
            assert_eq!(frame, &frame.to_ascii_uppercase());
            let parsed = parse_frame(frame).unwrap();
            assert_eq!(parsed.index as usize, index + 1);
            assert_eq!(parsed.total as usize, frames.len());
            assert!(!parsed.payload.is_empty());
        }
        let mut reassembler = OpticalReassembler::new();
        for frame in frames.iter().rev() {
            reassembler.ingest_uri(frame).unwrap();
        }
        assert!(reassembler.is_complete());
        assert_eq!(reassembler.finish().unwrap(), bytes);
    }
    assert!(matches!(
        slice_bundle(&[], OpticalPreset::Phone),
        Err(OpticalError::EmptyPayload)
    ));
    assert!(matches!(
        parse_frame("FANAK://B/0:2/BB8"),
        Err(OpticalError::MalformedFrame)
    ));
    assert!(matches!(
        parse_frame("FANAK://B/3:2/BB8"),
        Err(OpticalError::MalformedFrame)
    ));
    assert!(matches!(
        parse_frame("FANAK://B/1:0/BB8"),
        Err(OpticalError::MalformedFrame)
    ));
    assert!(matches!(
        parse_frame("FANAK://B/1:4096/BB8"),
        Err(OpticalError::MalformedFrame)
    ));
    assert!(matches!(
        parse_frame("FANAK://B/1:2/bb8"),
        Err(OpticalError::Uri(_))
    ));
}

#[test]
fn five_pass_schedule_is_hybrid_and_deduplicates_boundaries() {
    let total = 32u16;
    let schedule = five_pass_schedule(total).unwrap();
    assert_eq!(schedule.len(), total as usize * 5);
    assert_eq!(
        &schedule[..total as usize],
        &(1..=total).collect::<Vec<_>>()[..]
    );
    assert_ne!(schedule.last().copied(), Some(1));
    assert_ne!(schedule[0], *schedule.last().unwrap());
    for pass in 1..5usize {
        let start = pass * total as usize;
        let end = start + total as usize;
        let slice = &schedule[start..end];
        assert_ne!(slice[0], schedule[start - 1]);
        let mut sorted = slice.to_vec();
        sorted.sort_unstable();
        assert_eq!(sorted, (1..=total).collect::<Vec<_>>());
    }
    for pair in schedule.windows(2) {
        if pair[0] == pair[1] {
            panic!("adjacent duplicate frame {}", pair[0]);
        }
    }
    let dynamic = playback_schedule(400, OpticalPreset::TvBroadcast).unwrap();
    assert!(dynamic.len() >= 400 * 3);
    assert_eq!(dynamic.len() % 400, 0);
}

#[test]
fn reassembler_supports_mid_stream_entry_duplicates_and_mismatch() {
    let bytes = sample_bundle_bytes();
    let frames = slice_bundle(&bytes, OpticalPreset::Phone).unwrap();
    let total = frames.len() as u16;
    assert!(total >= 2);
    let mut scanner = OpticalReassembler::new();
    // Start mid-stream at frame 15:32 equivalent: use a synthetic 32 frame set.
    let synthetic = sample_bundle_bytes();
    let chunk = &synthetic[..1];
    let expected_total = 32u16;
    let mid_uri = format!("FANAK://B/15:{expected_total}/{}", base45_encode(chunk));
    let progress = scanner.ingest_uri(&mid_uri).unwrap();
    assert_eq!(progress.collected, 1);
    assert_eq!(progress.total, 32);
    assert!((progress.percent - 3.125).abs() < 0.001);
    assert!(!progress.complete);
    let duplicate = scanner.ingest_uri(&mid_uri).unwrap();
    assert_eq!(duplicate.collected, 1);
    let mismatch = format!("FANAK://B/16:31/{}", base45_encode(chunk));
    assert_eq!(
        scanner.ingest_uri(&mismatch),
        Err(OpticalError::BundleMismatch)
    );

    let mut full = OpticalReassembler::new();
    let first = full.ingest_uri(&frames[0]).unwrap();
    assert_eq!(first.collected, 1);
    let dup = full.ingest_uri(&frames[0]).unwrap();
    assert_eq!(dup.collected, 1);
    let last = full.ingest_uri(frames.last().unwrap()).unwrap();
    assert_eq!(last.collected, 2);
    for frame in frames.iter().cycle().take(frames.len()) {
        full.ingest_uri(frame).unwrap();
    }
    assert!(full.is_complete());
    assert_eq!(full.finish().unwrap(), bytes);
}

#[test]
fn optical_and_bundle_import_cold_into_empty_local_store() {
    let bytes = sample_bundle_bytes();
    let frames = slice_bundle(&bytes, OpticalPreset::Webcam).unwrap();
    let mut scanner = OpticalReassembler::new();
    for frame in frames.iter().rev() {
        scanner.ingest_uri(frame).unwrap();
    }
    let assembled = scanner.finish().unwrap();
    assert_eq!(assembled, bytes);
    let bundle = Bundle::decode(&assembled).unwrap();
    let info = bundle.verify().unwrap();

    let path: PathBuf = std::env::temp_dir().join(format!(
        "toloo-fanak-optical-{}-{}.redb",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let store = LocalStore::open(&path).unwrap();
    let summary = store.import_bundle(&bundle).unwrap();
    assert_eq!(summary.room_id, info.room_id);
    assert_eq!(summary.threads_imported, 1);
    assert_eq!(summary.events_imported, 12);
    assert_eq!(summary.events_deduplicated, 0);
    assert!(store.bundle_room(&info.room_id).unwrap().is_some());
    assert_eq!(store.bundle_threads(&info.room_id).unwrap().len(), 1);
    assert_eq!(store.bundle_events(&info.room_id).unwrap().len(), 12);
    let room_rows = store.room_messages(&info.room_id).unwrap();
    assert_eq!(room_rows.len(), 6);
    let thread_rows = store.room_messages(&info.thread_ids[0]).unwrap();
    assert_eq!(thread_rows.len(), 6);

    let again = store.import_bundle(&bundle).unwrap();
    assert_eq!(again.events_imported, 0);
    assert_eq!(again.events_deduplicated, 12);
    assert_eq!(store.bundle_events(&info.room_id).unwrap().len(), 12);

    let svg = render_svg(&frames[0], OpticalPreset::Phone, Some("1 / N")).unwrap();
    assert!(svg.starts_with("<svg"));
    assert!(svg.contains("1 / N"));
    let pdf = render_pdf(&frames, OpticalPreset::Phone).unwrap();
    assert!(pdf.starts_with(b"%PDF-1.4"));
    let _ = fs::remove_file(path);
}

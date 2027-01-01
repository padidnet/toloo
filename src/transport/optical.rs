//! Sans-IO FANAK://B/ optical transport.
//!
//! This module slices verified `.fanak` bundle bytes into RFC 9285 Base45
//! uppercase optical frames, computes preset capacities, schedules hybrid
//! five-pass playback, renders QR matrix/SVG/PDF artifacts, and reassembles
//! out-of-order frames. It has no OS, GUI, network, or storage dependencies.

use std::collections::BTreeMap;
use std::fmt;

use qrcodegen::{QrCode, QrCodeEcc, QrSegment, Version};

/// Maximum optical frame index/total (12-bit ceiling).
pub const MAX_OPTICAL_FRAMES: u16 = 4095;
/// Reserved header characters for `FANAK://B/4095:4095/`.
pub const OPTICAL_HEADER_RESERVED_CHARS: usize = 20;
/// Optical frame URI prefix (uppercase for QR Alphanumeric mode).
pub const OPTICAL_URI_PREFIX: &str = "FANAK://B/";

/// RFC 9285 Base45 alphabet.
pub const BASE45_ALPHABET: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// Mandatory TV broadcast placement guidance.
pub const TV_BROADCAST_PLACEMENT_HINT: &str = "Dedicate at least 25%–35% of screen height to the QR overlay with a solid quiet border so viewers on smaller 24\"–32\" store TVs can scan reliably from 2–3 meters away.";

/// Errors returned by optical transport operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpticalError {
    MalformedFrame,
    BundleMismatch,
    Incomplete { collected: usize, total: u16 },
    EmptyPayload,
    TooManyFrames,
    Base45(&'static str),
    Uri(&'static str),
    Qr(&'static str),
    InvalidPreset,
}

impl fmt::Display for OpticalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedFrame => f.write_str("malformed optical frame"),
            Self::BundleMismatch => f.write_str("optical frame bundle total mismatch"),
            Self::Incomplete { collected, total } => {
                write!(f, "optical bundle incomplete: {collected}/{total} frames")
            }
            Self::EmptyPayload => f.write_str("cannot slice an empty optical payload"),
            Self::TooManyFrames => write!(f, "optical bundle exceeds 4095 frames"),
            Self::Base45(reason) => write!(f, "invalid Base45 payload: {reason}"),
            Self::Uri(reason) => write!(f, "invalid optical frame URI: {reason}"),
            Self::Qr(reason) => write!(f, "QR encoding failed: {reason}"),
            Self::InvalidPreset => f.write_str("invalid optical preset"),
        }
    }
}

impl std::error::Error for OpticalError {}

/// Sender export preset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum OpticalPreset {
    /// QR Version 11-M, 61x61 modules, 10 FPS, black on white.
    #[default]
    Phone,
    /// QR Version 8-Q, 49x49 modules, 5 FPS, broadcast-safe luma.
    TvBroadcast,
    /// QR Version 9-M, 53x53 modules, 6 FPS.
    Webcam,
}

impl OpticalPreset {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Phone => "phone",
            Self::TvBroadcast => "tv",
            Self::Webcam => "webcam",
        }
    }

    pub fn parse(value: &str) -> Result<Self, OpticalError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "phone" => Ok(Self::Phone),
            "tv" | "tvbroadcast" | "tv_broadcast" | "broadcast" => Ok(Self::TvBroadcast),
            "webcam" => Ok(Self::Webcam),
            _ => Err(OpticalError::InvalidPreset),
        }
    }

    pub const fn all() -> [Self; 3] {
        [Self::Phone, Self::TvBroadcast, Self::Webcam]
    }

    pub const fn qr_version(self) -> u8 {
        match self {
            Self::Phone => 11,
            Self::TvBroadcast => 8,
            Self::Webcam => 9,
        }
    }

    pub const fn qr_width_modules(self) -> u16 {
        match self {
            Self::Phone => 61,
            Self::TvBroadcast => 49,
            Self::Webcam => 53,
        }
    }

    pub const fn ecc_name(self) -> &'static str {
        match self {
            Self::Phone => "M",
            Self::TvBroadcast => "Q",
            Self::Webcam => "M",
        }
    }

    pub const fn qr_ecc(self) -> QrCodeEcc {
        match self {
            Self::Phone => QrCodeEcc::Medium,
            Self::TvBroadcast => QrCodeEcc::Quartile,
            Self::Webcam => QrCodeEcc::Medium,
        }
    }

    /// Raw QR frame capacity (bytes) used for URI character budgeting.
    pub const fn raw_bytes_per_frame(self) -> usize {
        match self {
            Self::Phone => 231,
            Self::TvBroadcast => 111,
            Self::Webcam => 161,
        }
    }

    pub const fn fps(self) -> u8 {
        match self {
            Self::Phone => 10,
            Self::TvBroadcast => 5,
            Self::Webcam => 6,
        }
    }

    pub const fn frame_duration_ms(self) -> u64 {
        match self {
            Self::Phone => 100,
            Self::TvBroadcast => 200,
            Self::Webcam => 166,
        }
    }

    pub const fn dark_color(self) -> &'static str {
        match self {
            Self::Phone => "#000000",
            Self::TvBroadcast => "#101010",
            Self::Webcam => "#000000",
        }
    }

    pub const fn light_color(self) -> &'static str {
        match self {
            Self::Phone => "#FFFFFF",
            Self::TvBroadcast => "#EBEBEB",
            Self::Webcam => "#FFFFFF",
        }
    }

    pub const fn quiet_zone_modules(self) -> u8 {
        4
    }

    pub const fn placement_hint(self) -> Option<&'static str> {
        match self {
            Self::TvBroadcast => Some(TV_BROADCAST_PLACEMENT_HINT),
            _ => None,
        }
    }

    /// Maximum URI character budget for one frame after reserving the largest
    /// possible header (`FANAK://B/4095:4095/` has 20 characters).
    pub const fn max_uri_chars(self) -> usize {
        self.raw_bytes_per_frame()
    }

    /// Maximum Base45 characters available to each frame payload.
    pub const fn max_payload_chars(self) -> usize {
        self.raw_bytes_per_frame()
            .saturating_sub(OPTICAL_HEADER_RESERVED_CHARS)
    }

    /// Maximum raw bundle bytes carried per frame.
    pub fn max_payload_bytes(self) -> usize {
        max_bytes_for_base45_chars(self.max_payload_chars())
    }

    /// Alias for [`Self::max_payload_bytes`].
    pub fn max_chunk_bytes(self) -> usize {
        self.max_payload_bytes()
    }
}

/// Compute the maximum decoded bytes that fit in `chars` Base45 characters.
pub const fn max_bytes_for_base45_chars(chars: usize) -> usize {
    let pairs = chars / 3;
    let remainder = chars % 3;
    pairs * 2 + if remainder >= 2 { 1 } else { 0 }
}

/// Number of Base45 characters needed for `bytes` input bytes.
pub const fn base45_encoded_len(bytes: usize) -> usize {
    (bytes / 2) * 3 + if bytes % 2 == 1 { 2 } else { 0 }
}

/// RFC 9285 Base45 encode (uppercase alphabet).
pub fn base45_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(base45_encoded_len(bytes.len()));
    let mut chunks = bytes.chunks_exact(2);
    for pair in &mut chunks {
        let value = u32::from(pair[0]) * 256 + u32::from(pair[1]);
        out.push(BASE45_ALPHABET[(value % 45) as usize] as char);
        out.push(BASE45_ALPHABET[((value / 45) % 45) as usize] as char);
        out.push(BASE45_ALPHABET[(value / (45 * 45)) as usize] as char);
    }
    let remainder = chunks.remainder();
    if let Some(&byte) = remainder.first() {
        let value = u32::from(byte);
        out.push(BASE45_ALPHABET[(value % 45) as usize] as char);
        out.push(BASE45_ALPHABET[(value / 45) as usize] as char);
    }
    out
}

/// RFC 9285 Base45 decode (strict uppercase alphabet).
pub fn base45_decode(input: &str) -> Result<Vec<u8>, OpticalError> {
    if input.is_empty() {
        return Err(OpticalError::Base45("empty input"));
    }
    if !input.is_ascii() {
        return Err(OpticalError::Base45("non-ASCII character"));
    }
    let mut values = Vec::with_capacity(input.len());
    for byte in input.bytes() {
        let Some(value) = BASE45_ALPHABET.iter().position(|entry| *entry == byte) else {
            return Err(OpticalError::Base45("character outside Base45 alphabet"));
        };
        values.push(value as u32);
    }
    let mut out = Vec::with_capacity(values.len() / 3 * 2 + 1);
    let mut chunks = values.chunks(3);
    for chunk in &mut chunks {
        match chunk.len() {
            3 => {
                let value = chunk[0] + chunk[1] * 45 + chunk[2] * 45 * 45;
                if value > 65_535 {
                    return Err(OpticalError::Base45("triplet overflow"));
                }
                out.push((value / 256) as u8);
                out.push((value % 256) as u8);
            }
            2 => {
                let value = chunk[0] + chunk[1] * 45;
                if value > 255 {
                    return Err(OpticalError::Base45("pair overflow"));
                }
                out.push(value as u8);
            }
            _ => return Err(OpticalError::Base45("truncated chunk")),
        }
    }
    Ok(out)
}

/// One parsed optical frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpticalFrame {
    pub index: u16,
    pub total: u16,
    pub payload: Vec<u8>,
    pub base45: String,
}

/// Split bundle bytes across optical frames for `preset`.
pub fn slice_bundle(bytes: &[u8], preset: OpticalPreset) -> Result<Vec<String>, OpticalError> {
    if bytes.is_empty() {
        return Err(OpticalError::EmptyPayload);
    }
    let capacity = preset.max_payload_bytes();
    if capacity == 0 {
        return Err(OpticalError::InvalidPreset);
    }
    let total_frames = bytes.len().div_ceil(capacity);
    if total_frames > MAX_OPTICAL_FRAMES as usize {
        return Err(OpticalError::TooManyFrames);
    }
    let total = total_frames as u16;
    let mut frames = Vec::with_capacity(total_frames);
    for (index, chunk) in bytes.chunks(capacity).enumerate() {
        let encoded = base45_encode(chunk);
        let uri = format!("{OPTICAL_URI_PREFIX}{}:{total}/{encoded}", index as u16 + 1);
        frames.push(uri);
    }
    Ok(frames)
}

/// Parse and validate one uppercase `FANAK://B/{I}:{N}/{BASE45}` frame.
pub fn parse_frame(uri: &str) -> Result<OpticalFrame, OpticalError> {
    let rest = uri
        .strip_prefix(OPTICAL_URI_PREFIX)
        .ok_or(OpticalError::Uri("missing uppercase FANAK://B/ prefix"))?;
    if uri.chars().any(|ch| ch.is_ascii_lowercase()) {
        return Err(OpticalError::Uri("frame URI must be uppercase"));
    }
    let (header, base45) = rest
        .split_once('/')
        .ok_or(OpticalError::Uri("missing header separator"))?;
    let (index_text, total_text) = header
        .split_once(':')
        .ok_or(OpticalError::Uri("missing I:N header"))?;
    if index_text.is_empty()
        || total_text.is_empty()
        || !index_text.bytes().all(|byte| byte.is_ascii_digit())
        || !total_text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(OpticalError::MalformedFrame);
    }
    let index: u16 = index_text
        .parse()
        .map_err(|_| OpticalError::MalformedFrame)?;
    let total: u16 = total_text
        .parse()
        .map_err(|_| OpticalError::MalformedFrame)?;
    if total == 0 || total > MAX_OPTICAL_FRAMES || index == 0 || index > total {
        return Err(OpticalError::MalformedFrame);
    }
    if base45.is_empty() {
        return Err(OpticalError::MalformedFrame);
    }
    let payload = base45_decode(base45)?;
    Ok(OpticalFrame {
        index,
        total,
        payload,
        base45: base45.to_owned(),
    })
}

/// Progress snapshot for out-of-order optical reassembly.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ScanProgress {
    pub frame_index: u16,
    pub collected: usize,
    pub total: u16,
    pub percent: f32,
    pub complete: bool,
}

/// Out-of-order optical frame reassembler with mid-stream entry support.
#[derive(Clone, Debug, Default)]
pub struct OpticalReassembler {
    expected_total: Option<u16>,
    chunks: BTreeMap<u16, Vec<u8>>,
}

impl OpticalReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn expected_total(&self) -> Option<u16> {
        self.expected_total
    }

    pub fn collected(&self) -> usize {
        self.chunks.len()
    }

    pub fn is_complete(&self) -> bool {
        self.expected_total
            .is_some_and(|total| self.chunks.len() == total as usize)
    }

    /// Ingest one frame URI. Duplicates are silently accepted.
    pub fn ingest_uri(&mut self, uri: &str) -> Result<ScanProgress, OpticalError> {
        let frame = parse_frame(uri)?;
        self.ingest_frame(&frame)
    }

    /// Ingest one parsed optical frame.
    pub fn ingest_frame(&mut self, frame: &OpticalFrame) -> Result<ScanProgress, OpticalError> {
        if frame.total == 0
            || frame.total > MAX_OPTICAL_FRAMES
            || frame.index == 0
            || frame.index > frame.total
        {
            return Err(OpticalError::MalformedFrame);
        }
        match self.expected_total {
            Some(expected) if expected != frame.total => {
                return Err(OpticalError::BundleMismatch);
            }
            None => self.expected_total = Some(frame.total),
            _ => {}
        }
        let total = self.expected_total.unwrap_or(frame.total);
        self.chunks
            .entry(frame.index)
            .or_insert_with(|| frame.payload.clone());
        let collected = self.chunks.len();
        Ok(ScanProgress {
            frame_index: frame.index,
            collected,
            total,
            percent: (collected as f32 / f32::from(total)) * 100.0,
            complete: collected == total as usize,
        })
    }

    /// Concatenate all frames in index order; errors if any frame is missing.
    pub fn finish(&self) -> Result<Vec<u8>, OpticalError> {
        let Some(total) = self.expected_total else {
            return Err(OpticalError::Incomplete {
                collected: 0,
                total: 0,
            });
        };
        if !self.is_complete() {
            return Err(OpticalError::Incomplete {
                collected: self.chunks.len(),
                total,
            });
        }
        let mut out = Vec::new();
        for index in 1..=total {
            let chunk = self.chunks.get(&index).ok_or(OpticalError::Incomplete {
                collected: self.chunks.len(),
                total,
            })?;
            out.extend_from_slice(chunk);
        }
        Ok(out)
    }
}

/// Pass 1 sequential + 4 deterministic Fisher-Yates passes with boundary
/// deduplication (including wrap-around back to frame 1).
pub fn five_pass_schedule(total: u16) -> Result<Vec<u16>, OpticalError> {
    playback_schedule_with_passes(total, 5)
}

/// Build a `passes`-pass (default export 5) hybrid schedule.
pub fn playback_schedule_with_passes(total: u16, passes: usize) -> Result<Vec<u16>, OpticalError> {
    if total == 0 || total > MAX_OPTICAL_FRAMES {
        return Err(OpticalError::MalformedFrame);
    }
    let passes = passes.clamp(1, 5);
    let mut schedule = Vec::with_capacity(total as usize * passes);
    // Pass 1: sequential 1..N.
    for index in 1..=total {
        schedule.push(index);
    }
    let mut previous_last = total;
    let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ u64::from(total);
    for _ in 1..passes {
        let mut permutation: Vec<u16> = (1..=total).collect();
        fisher_yates(&mut permutation, &mut state);
        if total > 1 && permutation.first().copied() == Some(previous_last) {
            permutation.swap(0, 1);
        }
        previous_last = *permutation.last().unwrap_or(&1);
        schedule.extend_from_slice(&permutation);
    }
    // Wrap-around from the final pass back to frame 1.
    if schedule.len() > 1 && schedule.last().copied() == Some(1) {
        let len = schedule.len();
        schedule.swap(len - 2, len - 1);
    }
    Ok(schedule)
}

/// Build the default animation schedule using the preset FPS and dynamic cap
/// for large bundles (`max(3, min(5, 180000 / pass_duration_ms))`).
pub fn playback_schedule(total: u16, preset: OpticalPreset) -> Result<Vec<u16>, OpticalError> {
    let pass_duration_ms = u64::from(total) * preset.frame_duration_ms();
    let passes = if total <= 200 || pass_duration_ms == 0 {
        5
    } else {
        (180_000 / pass_duration_ms).clamp(3, 5) as usize
    };
    playback_schedule_with_passes(total, passes)
}

fn fisher_yates(values: &mut [u16], state: &mut u64) {
    let mut next = || {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    for index in (1..values.len()).rev() {
        let swap_index = (next() % (index as u64 + 1)) as usize;
        values.swap(index, swap_index);
    }
}

/// Render the binary module matrix for `uri` with `preset`'s exact QR version
/// and ECC level. The returned matrix excludes the quiet zone.
pub fn qr_matrix(uri: &str, preset: OpticalPreset) -> Result<Vec<Vec<bool>>, OpticalError> {
    if uri.is_empty() {
        return Err(OpticalError::Qr("empty URI"));
    }
    let segments = QrSegment::make_segments(uri);
    let version = Version::new(preset.qr_version());
    let qr =
        QrCode::encode_segments_advanced(&segments, preset.qr_ecc(), version, version, None, false)
            .map_err(|_| OpticalError::Qr("frame exceeds QR capacity"))?;
    let size = qr.size();
    let mut matrix = Vec::with_capacity(size as usize);
    for y in 0..size {
        let mut row = Vec::with_capacity(size as usize);
        for x in 0..size {
            row.push(qr.get_module(x, y));
        }
        matrix.push(row);
    }
    Ok(matrix)
}

/// Render one optical frame as a standalone SVG with a 4-module quiet zone.
/// Any label is rendered outside the quiet zone; no logo is placed inside QR.
pub fn render_svg(
    uri: &str,
    preset: OpticalPreset,
    label: Option<&str>,
) -> Result<String, OpticalError> {
    let matrix = qr_matrix(uri, preset)?;
    let modules = matrix.len();
    let quiet = usize::from(preset.quiet_zone_modules());
    let total = modules + quiet * 2;
    let cell = 8u32;
    let px = total as u32 * cell;
    let label_height = if label.is_some() { 48u32 } else { 0 };
    let mut svg = String::with_capacity(px as usize * 2);
    svg.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{px}\" height=\"{}\" viewBox=\"0 0 {px} {}\" shape-rendering=\"crispEdges\">",
        px + label_height,
        px + label_height
    ));
    svg.push_str(&format!(
        "<rect width=\"100%\" height=\"100%\" fill=\"{}\"/>",
        preset.light_color()
    ));
    svg.push_str(&format!("<g fill=\"{}\">", preset.dark_color()));
    for (row, modules_row) in matrix.iter().enumerate() {
        for (col, dark) in modules_row.iter().enumerate() {
            if *dark {
                let x = (col + quiet) as u32 * cell;
                let y = (row + quiet) as u32 * cell;
                svg.push_str(&format!(
                    "<rect x=\"{x}\" y=\"{y}\" width=\"{cell}\" height=\"{cell}\"/>"
                ));
            }
        }
    }
    svg.push_str("</g>");
    if let Some(label) = label {
        svg.push_str(&format!(
            "<text x=\"{}\" y=\"{}\" text-anchor=\"middle\" font-family=\"monospace\" font-size=\"20\" fill=\"{}\">{}</text>",
            px / 2,
            px + 30,
            preset.dark_color(),
            escape_xml(label)
        ));
    }
    svg.push_str("</svg>");
    Ok(svg)
}

fn escape_xml(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Minimal multi-page printable PDF with a 2x2 grid of vector QR frames per
/// page. Labels are printed below each frame outside its quiet zone.
pub fn render_pdf(frames: &[String], preset: OpticalPreset) -> Result<Vec<u8>, OpticalError> {
    if frames.is_empty() {
        return Err(OpticalError::EmptyPayload);
    }
    let matrices = frames
        .iter()
        .enumerate()
        .map(|(index, uri)| qr_matrix(uri, preset).map(|matrix| (index + 1, frames.len(), matrix)))
        .collect::<Result<Vec<_>, _>>()?;
    let page_w = 595.0f32;
    let page_h = 842.0f32;
    let slot = 260.0f32;
    let margin_x = 30.0f32;
    let margin_y = 45.0f32;
    let pages = matrices.chunks(4).collect::<Vec<_>>();
    let mut objects: Vec<Vec<u8>> = Vec::new();
    // 1: catalog, 2: pages, then page/content pairs.
    let page_count = pages.len();
    let mut page_ids = Vec::with_capacity(page_count);
    let first_page_id = 4u32;
    for index in 0..page_count {
        page_ids.push(first_page_id + (index as u32) * 2);
    }
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    let kids = page_ids
        .iter()
        .map(|id| format!("{id} 0 R"))
        .collect::<Vec<_>>()
        .join(" ");
    objects.push(format!("<< /Type /Pages /Kids [{kids}] /Count {page_count} >>").into_bytes());
    objects.push(b"<< /Producer (Fanak Bundles) >>".to_vec());
    for (page_index, page_frames) in pages.iter().enumerate() {
        let content_id = page_ids[page_index] + 1;
        let mut content = String::new();
        for (slot_index, (frame_number, total, matrix)) in page_frames.iter().enumerate() {
            let col = slot_index % 2;
            let row = slot_index / 2;
            let x0 = margin_x + col as f32 * slot;
            let y_top = page_h - margin_y - row as f32 * slot;
            let quiet = usize::from(preset.quiet_zone_modules()) as f32;
            let modules = matrix.len() as f32;
            let cell = (slot - 24.0) / (modules + quiet * 2.0);
            let qr = modules * cell;
            let start_x = x0 + (slot - qr) / 2.0;
            let start_y = y_top - qr - 12.0;
            let path = match preset.dark_color() {
                "#101010" => "0.0627 0.0627 0.0627 rg",
                _ => "0 0 0 rg",
            };
            content.push_str(path);
            content.push('\n');
            for (my, row_modules) in matrix.iter().enumerate() {
                for (mx, dark) in row_modules.iter().enumerate() {
                    if *dark {
                        let x = start_x + (mx as f32 + quiet) * cell;
                        let y = start_y + qr - (my as f32 + 1.0 + quiet) * cell;
                        content.push_str(&format!(
                            "{:.2} {:.2} {:.2} {:.2} re f\n",
                            x,
                            y,
                            cell + 0.05,
                            cell + 0.05
                        ));
                    }
                }
            }
            content.push_str("0 0 0 rg\n");
            content.push_str(&format!(
                "BT /F1 10 Tf {:.1} {:.1} Td (FANAK {}/{} - {}) Tj ET\n",
                x0 + 8.0,
                start_y - 14.0,
                frame_number,
                total,
                preset.name()
            ));
        }
        let page_obj = format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_w} {page_h}] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
        );
        objects.push(page_obj.into_bytes());
        let content_bytes = content.into_bytes();
        let mut stream = format!("<< /Length {} >>\nstream\n", content_bytes.len()).into_bytes();
        stream.extend_from_slice(&content_bytes);
        stream.extend_from_slice(b"\nendstream");
        objects.push(stream);
    }
    // Add the font object last (object id 3 is reserved; we need correct ids).
    // Rebuild with a stable object layout instead: font becomes id 3 and pages
    // shift by one when no pages? Simpler: append font as last object and use
    // its real id in page resources by patching placeholders.
    let font_id = objects.len() as u32 + 1;
    // Patch font resource references `3 0 R` in page objects (ids >= 4).
    for object in objects.iter_mut().skip(3) {
        if object.starts_with(b"<< /Type /Page ") {
            let text =
                String::from_utf8_lossy(object).replace("/F1 3 0 R", &format!("/F1 {font_id} 0 R"));
            *object = text.into_bytes();
        }
    }
    objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>".to_vec());
    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets = Vec::with_capacity(objects.len());
    for (index, object) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
        pdf.extend_from_slice(object);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref_offset = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for offset in offsets {
        pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    Ok(pdf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base45_roundtrips_rfc_vectors() {
        assert_eq!(base45_encode(b"AB"), "BB8");
        assert_eq!(base45_encode(b"Hello!!"), "%69 VD92EX0");
        assert_eq!(base45_decode("BB8").unwrap(), b"AB");
        assert!(base45_decode("bb8").is_err());
    }
}

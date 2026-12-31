//! Byte-level WebP and Telegram TGS media validation.

use core::fmt;
use std::io::Read;

/// Media validation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaError {
    TooLarge,
    InvalidContainer,
    InvalidDimensions,
    TooManyFrames,
    InvalidFps,
    InvalidDuration,
    InvalidLottie,
    UnsupportedFeature,
}

impl fmt::Display for MediaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "media file exceeds size limit",
            Self::InvalidContainer => "invalid media container",
            Self::InvalidDimensions => "invalid media dimensions",
            Self::TooManyFrames => "media exceeds frame limit",
            Self::InvalidFps => "TGS must be exactly 60 FPS",
            Self::InvalidDuration => "TGS duration must be <= 3.0 seconds",
            Self::InvalidLottie => "invalid Lottie JSON",
            Self::UnsupportedFeature => "unsupported Telegram TGS feature",
        })
    }
}
impl std::error::Error for MediaError {}

/// Validation limits for one media profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MediaLimits {
    pub max_width: u16,
    pub max_height: u16,
    pub max_bytes: u64,
    pub max_frames: u32,
}

/// Sticker/animated WebP profile: 512x512, 512 KiB, <= 90 frames.
pub const STICKER_LIMITS: MediaLimits = MediaLimits {
    max_width: 512,
    max_height: 512,
    max_bytes: 512 * 1024,
    max_frames: 90,
};
/// Photo/video WebP profile: 512x512, 512 KiB, <= 90 frames.
pub const PHOTO_LIMITS: MediaLimits = STICKER_LIMITS;
/// Avatar/icon WebP profile: 256x256, 256 KiB, static or 1 frame.
pub const AVATAR_LIMITS: MediaLimits = MediaLimits {
    max_width: 256,
    max_height: 256,
    max_bytes: 256 * 1024,
    max_frames: 1,
};
/// Icon profile alias.
pub const ICON_LIMITS: MediaLimits = AVATAR_LIMITS;
/// Custom emoji WebP profile: 100x100, 512 KiB, <= 90 frames.
pub const CUSTOM_EMOJI_LIMITS: MediaLimits = MediaLimits {
    max_width: 100,
    max_height: 100,
    max_bytes: 512 * 1024,
    max_frames: 90,
};
/// Telegram TGS profile: exact 512x512, 60 FPS, <= 3s / 180 frames, <= 64 KiB.
pub const TGS_LIMITS: MediaLimits = MediaLimits {
    max_width: 512,
    max_height: 512,
    max_bytes: 64 * 1024,
    max_frames: 180,
};

/// Parsed WebP metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WebpInfo {
    pub width: u16,
    pub height: u16,
    pub frames: u32,
    pub animated: bool,
}

/// Parsed TGS metadata.
#[derive(Clone, Debug, PartialEq)]
pub struct TgsInfo {
    pub width: u16,
    pub height: u16,
    pub fps: u16,
    pub frames: u32,
    pub duration_sec: f64,
}

/// Validate a static or animated WebP file against `limits`.
pub fn validate_webp(data: &[u8], limits: &MediaLimits) -> Result<WebpInfo, MediaError> {
    if data.len() as u64 > limits.max_bytes {
        return Err(MediaError::TooLarge);
    }
    if data.len() < 12 || &data[..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return Err(MediaError::InvalidContainer);
    }
    let riff_len = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
    if riff_len + 8 != data.len() {
        return Err(MediaError::InvalidContainer);
    }
    let mut pos = 12usize;
    let mut width = 0u16;
    let mut height = 0u16;
    let mut frames = 0u32;
    let mut animated = false;
    let mut saw_image = false;
    while pos + 8 <= data.len() {
        let fourcc = &data[pos..pos + 4];
        let size = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
        pos += 8;
        let end = pos
            .checked_add(size)
            .filter(|end| *end <= data.len())
            .ok_or(MediaError::InvalidContainer)?;
        let payload = &data[pos..end];
        match fourcc {
            b"VP8X" => {
                if payload.len() < 10 {
                    return Err(MediaError::InvalidContainer);
                }
                let flags = payload[0];
                animated |= flags & 0x02 != 0;
                let raw_width = 1
                    + u32::from(payload[4])
                    + (u32::from(payload[5]) << 8)
                    + (u32::from(payload[6]) << 16);
                let raw_height = 1
                    + u32::from(payload[7])
                    + (u32::from(payload[8]) << 8)
                    + (u32::from(payload[9]) << 16);
                width = raw_width.min(u32::from(u16::MAX)) as u16;
                height = raw_height.min(u32::from(u16::MAX)) as u16;
            }
            b"VP8 " => {
                saw_image = true;
                if payload.len() < 10 || payload[3..6] != [0x9d, 0x01, 0x2a] {
                    return Err(MediaError::InvalidContainer);
                }
                if width == 0 || height == 0 {
                    width = (u16::from_le_bytes([payload[6], payload[7]]) & 0x3fff).max(1);
                    height = (u16::from_le_bytes([payload[8], payload[9]]) & 0x3fff).max(1);
                }
            }
            b"VP8L" => {
                saw_image = true;
                if payload.len() < 5 || payload[0] != 0x2f {
                    return Err(MediaError::InvalidContainer);
                }
                let bits = u32::from_le_bytes(payload[1..5].try_into().unwrap());
                if width == 0 || height == 0 {
                    width = ((bits & 0x3fff) as u16) + 1;
                    height = (((bits >> 14) & 0x3fff) as u16) + 1;
                }
            }
            b"ANIM" => {
                animated = true;
            }
            b"ANMF" => {
                if payload.len() < 16 {
                    return Err(MediaError::InvalidContainer);
                }
                animated = true;
                frames = frames.saturating_add(1);
            }
            b"ALPH" | b"ICCP" | b"EXIF" | b"XMP " => {}
            _ => {}
        }
        pos = end + (size & 1);
    }
    if width == 0 || height == 0 || (!saw_image && !animated) {
        return Err(MediaError::InvalidContainer);
    }
    if frames == 0 {
        frames = 1;
    }
    if width > limits.max_width || height > limits.max_height {
        return Err(MediaError::InvalidDimensions);
    }
    if frames > limits.max_frames {
        return Err(MediaError::TooManyFrames);
    }
    Ok(WebpInfo {
        width,
        height,
        frames,
        animated,
    })
}

/// Validate a Telegram TGS (gzip Lottie JSON) file.
pub fn validate_tgs(data: &[u8], limits: &MediaLimits) -> Result<TgsInfo, MediaError> {
    if data.len() as u64 > limits.max_bytes {
        return Err(MediaError::TooLarge);
    }
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return Err(MediaError::InvalidContainer);
    }
    if data[3] & 0xe0 != 0 {
        return Err(MediaError::InvalidContainer);
    }
    let mut decoder = flate2::read::GzDecoder::new(data);
    let mut json = Vec::new();
    let mut limited = (&mut decoder).take(512 * 1024 + 1);
    limited
        .read_to_end(&mut json)
        .map_err(|_| MediaError::InvalidContainer)?;
    if json.len() > 512 * 1024 {
        return Err(MediaError::TooLarge);
    }
    let value: serde_json::Value =
        serde_json::from_slice(&json).map_err(|_| MediaError::InvalidLottie)?;
    let object = value.as_object().ok_or(MediaError::InvalidLottie)?;
    let width = object
        .get("w")
        .and_then(serde_json::Value::as_u64)
        .ok_or(MediaError::InvalidLottie)? as u16;
    let height = object
        .get("h")
        .and_then(serde_json::Value::as_u64)
        .ok_or(MediaError::InvalidLottie)? as u16;
    let fps = object
        .get("fr")
        .and_then(serde_json::Value::as_u64)
        .ok_or(MediaError::InvalidLottie)? as u16;
    let in_point = object
        .get("ip")
        .and_then(serde_json::Value::as_f64)
        .ok_or(MediaError::InvalidLottie)?;
    let out_point = object
        .get("op")
        .and_then(serde_json::Value::as_f64)
        .ok_or(MediaError::InvalidLottie)?;
    let layers = object
        .get("layers")
        .and_then(serde_json::Value::as_array)
        .ok_or(MediaError::InvalidLottie)?;
    if width != limits.max_width || height != limits.max_height {
        return Err(MediaError::InvalidDimensions);
    }
    if fps != 60 {
        return Err(MediaError::InvalidFps);
    }
    if out_point <= in_point || fps == 0 {
        return Err(MediaError::InvalidDuration);
    }
    let duration = (out_point - in_point) / f64::from(fps);
    let frames = (out_point - in_point).ceil() as u32;
    if duration > 3.0 + f64::EPSILON || frames > limits.max_frames {
        return Err(MediaError::InvalidDuration);
    }
    // Strict Telegram subset: no text layers (type 5), no image assets, no
    // fonts/chars, and no unsupported expressions.
    if object.contains_key("chars") || object.contains_key("fonts") {
        return Err(MediaError::UnsupportedFeature);
    }
    if let Some(assets) = object.get("assets").and_then(serde_json::Value::as_array) {
        for asset in assets {
            if asset.get("p").is_some() || asset.get("u").is_some() {
                return Err(MediaError::UnsupportedFeature);
            }
        }
    }
    for layer in layers {
        let layer_type = layer
            .get("ty")
            .and_then(serde_json::Value::as_u64)
            .ok_or(MediaError::InvalidLottie)?;
        if !matches!(layer_type, 0 | 1 | 2 | 4) {
            return Err(MediaError::UnsupportedFeature);
        }
        if layer.get("tm").is_some() {
            return Err(MediaError::UnsupportedFeature);
        }
    }
    Ok(TgsInfo {
        width,
        height,
        fps,
        frames,
        duration_sec: duration,
    })
}

/// Pick the standard profile for a media kind/asset format pairing.
pub const fn default_media_limits(media_kind: u8) -> MediaLimits {
    if media_kind == 5 {
        STICKER_LIMITS
    } else {
        PHOTO_LIMITS
    }
}

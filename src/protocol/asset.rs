//! Shared content-addressed asset pointers, ThumbHash, and Text primitives.

use core::fmt;

/// Maximum UTF-8 byte length of one mirror URL / source entry.
pub const MAX_URL_BYTES: usize = 2048;
/// Maximum ranked mirrors in one `AssetSource`.
pub const MAX_ASSET_MIRRORS: usize = 4;
/// Maximum rows in a `Table` text entity.
pub const MAX_TABLE_ROWS: usize = 32;
/// Maximum columns in a `Table` text entity.
pub const MAX_TABLE_COLS: usize = 16;
/// Maximum decompressed deep-link/URI payload bytes (256 KiB).
pub const MAX_URI_DECOMPRESSED_BYTES: usize = 262_144;
/// Maximum curator list JSON bytes (256 KiB).
pub const MAX_CURATOR_LIST_BYTES: usize = 262_144;
/// Maximum market.json bytes (256 KiB).
pub const MAX_MARKET_JSON_BYTES: usize = 262_144;
/// Maximum apps.json bytes (512 KiB).
pub const MAX_APPS_JSON_BYTES: usize = 524_288;
/// Minimum ThumbHash byte length.
pub const MIN_THUMBHASH_BYTES: usize = 25;
/// Maximum ThumbHash byte length.
pub const MAX_THUMBHASH_BYTES: usize = 40;

/// Generic/raw external asset bytes.
pub const ASSET_FORMAT_GENERIC: u8 = 0x00;
/// Static or animated WebP visual asset.
pub const ASSET_FORMAT_WEBP: u8 = 0x01;
/// Telegram animated sticker (gzip-compressed Lottie JSON).
pub const ASSET_FORMAT_TGS: u8 = 0x02;
/// UTF-8 JSON document (curator list, catalog, manifest).
pub const ASSET_FORMAT_JSON: u8 = 0x03;
/// Streamed media container.
pub const ASSET_FORMAT_MEDIA_STREAM: u8 = 0x04;

/// Asset format classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AssetFormat {
    Generic = 0x00,
    Webp = 0x01,
    Tgs = 0x02,
    Json = 0x03,
    MediaStream = 0x04,
}

impl AssetFormat {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Generic),
            0x01 => Some(Self::Webp),
            0x02 => Some(Self::Tgs),
            0x03 => Some(Self::Json),
            0x04 => Some(Self::MediaStream),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Generic => "raw",
            Self::Webp => "webp",
            Self::Tgs => "tgs",
            Self::Json => "json",
            Self::MediaStream => "media-stream",
        }
    }
}

/// Errors from `AssetSource`, ThumbHash, and `Text` decoding/validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetError {
    /// Mirror count must be `1..=4`.
    InvalidMirrorCount,
    /// URLs must not be empty.
    EmptyUrl,
    /// A URL exceeds [`MAX_URL_BYTES`].
    UrlTooLong,
    /// The source is not `tl/`, `gh/`, `npm/`, `https://`, or `http://`.
    InvalidSource,
    /// URL bytes are not valid UTF-8.
    InvalidUtf8,
    /// The encoded buffer ends before the declared entries.
    Truncated,
    /// The encoded buffer has bytes after the declared entries.
    TrailingBytes,
    /// Unknown asset_format byte.
    InvalidFormat,
    /// thumbhash_len is not 0 or 25..=40.
    InvalidThumbhashLength,
    /// ThumbHash bytes are malformed or do not match thumbhash_len.
    InvalidThumbhash,
    /// JSON assets must have thumbhash_len == 0.
    JsonMustOmitThumbhash,
}

impl fmt::Display for AssetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidMirrorCount => "AssetSource mirror count must be 1..=4",
            Self::EmptyUrl => "AssetSource URL must not be empty",
            Self::UrlTooLong => "AssetSource URL exceeds 2048 bytes",
            Self::InvalidSource => "AssetSource URL must use tl/, gh/, npm/, https://, or http://",
            Self::InvalidUtf8 => "AssetSource URL is not valid UTF-8",
            Self::Truncated => "truncated AssetSource",
            Self::TrailingBytes => "trailing bytes after AssetSource",
            Self::InvalidFormat => "invalid AssetSource asset_format",
            Self::InvalidThumbhashLength => "ThumbHash length must be 0 or 25..=40",
            Self::InvalidThumbhash => "invalid ThumbHash bytes",
            Self::JsonMustOmitThumbhash => "JSON AssetSource must omit ThumbHash",
        })
    }
}

impl std::error::Error for AssetError {}

/// Single content-addressed external asset pointer (Section 6.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetSource {
    pub blake3_hash: [u8; 32],
    pub asset_format: u8,
    pub thumbhash_len: u8,
    pub thumbhash: Vec<u8>,
    pub urls: Vec<String>,
}

impl AssetSource {
    /// Validate and construct an `AssetSource`.
    pub fn new(
        blake3_hash: [u8; 32],
        asset_format: u8,
        thumbhash: Vec<u8>,
        urls: Vec<String>,
    ) -> Result<Self, AssetError> {
        let thumbhash_len =
            u8::try_from(thumbhash.len()).map_err(|_| AssetError::InvalidThumbhashLength)?;
        let source = Self {
            blake3_hash,
            asset_format,
            thumbhash_len,
            thumbhash,
            urls,
        };
        source.validate()?;
        Ok(source)
    }

    pub fn from_urls(asset_format: u8, urls: Vec<String>) -> Result<Self, AssetError> {
        Self::new([0u8; 32], asset_format, Vec::new(), urls)
    }

    pub fn validate(&self) -> Result<(), AssetError> {
        let format = AssetFormat::from_u8(self.asset_format).ok_or(AssetError::InvalidFormat)?;
        let len = self.thumbhash.len();
        if usize::from(self.thumbhash_len) != len {
            return Err(AssetError::InvalidThumbhashLength);
        }
        if len != 0 && !(MIN_THUMBHASH_BYTES..=MAX_THUMBHASH_BYTES).contains(&len) {
            return Err(AssetError::InvalidThumbhashLength);
        }
        if len > 0 {
            validate_thumbhash(&self.thumbhash)?;
        }
        if format == AssetFormat::Json && len != 0 {
            return Err(AssetError::JsonMustOmitThumbhash);
        }
        if self.urls.is_empty() || self.urls.len() > MAX_ASSET_MIRRORS {
            return Err(AssetError::InvalidMirrorCount);
        }
        for url in &self.urls {
            validate_source(url)?;
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, AssetError> {
        self.validate()?;
        let mut out = Vec::with_capacity(
            35 + self.thumbhash.len()
                + self.urls.len() * 2
                + self.urls.iter().map(|url| url.len()).sum::<usize>(),
        );
        out.extend_from_slice(&self.blake3_hash);
        out.push(self.asset_format);
        out.push(self.thumbhash_len);
        out.extend_from_slice(&self.thumbhash);
        out.push(self.urls.len() as u8);
        for url in &self.urls {
            if url.len() > MAX_URL_BYTES {
                return Err(AssetError::UrlTooLong);
            }
            out.extend_from_slice(&(url.len() as u16).to_le_bytes());
            out.extend_from_slice(url.as_bytes());
        }
        Ok(out)
    }

    pub fn parse_prefix(bytes: &[u8]) -> Result<(Self, usize), AssetError> {
        if bytes.len() < 35 {
            return Err(AssetError::Truncated);
        }
        let blake3_hash: [u8; 32] = bytes[..32].try_into().unwrap();
        let asset_format = bytes[32];
        if AssetFormat::from_u8(asset_format).is_none() {
            return Err(AssetError::InvalidFormat);
        }
        let thumbhash_len = bytes[33];
        let len = usize::from(thumbhash_len);
        if len != 0 && !(MIN_THUMBHASH_BYTES..=MAX_THUMBHASH_BYTES).contains(&len) {
            return Err(AssetError::InvalidThumbhashLength);
        }
        if asset_format == ASSET_FORMAT_JSON && len != 0 {
            return Err(AssetError::JsonMustOmitThumbhash);
        }
        let mut pos = 34usize;
        if bytes.len() < pos + len + 1 {
            return Err(AssetError::Truncated);
        }
        let thumbhash = bytes[pos..pos + len].to_vec();
        if len > 0 {
            validate_thumbhash(&thumbhash)?;
        }
        pos += len;
        let count = bytes[pos] as usize;
        pos += 1;
        if count == 0 || count > MAX_ASSET_MIRRORS {
            return Err(AssetError::InvalidMirrorCount);
        }
        let mut urls = Vec::with_capacity(count);
        for _ in 0..count {
            if bytes.len() < pos + 2 {
                return Err(AssetError::Truncated);
            }
            let url_len = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
            pos += 2;
            if url_len == 0 {
                return Err(AssetError::EmptyUrl);
            }
            if url_len > MAX_URL_BYTES {
                return Err(AssetError::UrlTooLong);
            }
            if bytes.len() < pos + url_len {
                return Err(AssetError::Truncated);
            }
            let url = core::str::from_utf8(&bytes[pos..pos + url_len])
                .map_err(|_| AssetError::InvalidUtf8)?;
            validate_source(url)?;
            urls.push(url.to_owned());
            pos += url_len;
        }
        Ok((
            Self {
                blake3_hash,
                asset_format,
                thumbhash_len,
                thumbhash,
                urls,
            },
            pos,
        ))
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, AssetError> {
        let (source, used) = Self::parse_prefix(bytes)?;
        if used != bytes.len() {
            return Err(AssetError::TrailingBytes);
        }
        Ok(source)
    }

    pub fn expand(&self) -> Result<Vec<String>, AssetError> {
        self.validate()?;
        let mut https = Vec::new();
        let mut http = Vec::new();
        for source in &self.urls {
            for url in expand_source(source)? {
                if url.starts_with("https://") {
                    https.push(url);
                } else {
                    http.push(url);
                }
            }
        }
        https.extend(http);
        Ok(https)
    }
}

/// Validate a ThumbHash byte blob (25..=40 bytes).
pub fn validate_thumbhash(bytes: &[u8]) -> Result<(), AssetError> {
    if !(MIN_THUMBHASH_BYTES..=MAX_THUMBHASH_BYTES).contains(&bytes.len()) {
        return Err(AssetError::InvalidThumbhashLength);
    }
    Ok(())
}

/// Encode the first RGBA frame into a deterministic 25-byte (opaque) or
/// 40-byte (with alpha) ThumbHash-compatible preview.
pub fn encode_thumbhash_rgba(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, AssetError> {
    let pixel_count = (width as usize)
        .checked_mul(height as usize)
        .ok_or(AssetError::InvalidThumbhash)?;
    if width == 0 || height == 0 || rgba.len() != pixel_count.saturating_mul(4) {
        return Err(AssetError::InvalidThumbhash);
    }
    let mut avg = [0u64; 4];
    let mut has_alpha = false;
    for pixel in rgba.chunks_exact(4) {
        for channel in 0..4 {
            avg[channel] += u64::from(pixel[channel]);
        }
        if pixel[3] < 255 {
            has_alpha = true;
        }
    }
    let avg = [
        (avg[0] / pixel_count as u64) as u8,
        (avg[1] / pixel_count as u64) as u8,
        (avg[2] / pixel_count as u64) as u8,
        (avg[3] / pixel_count as u64) as u8,
    ];
    let (grid_w, grid_h) = if has_alpha {
        (5usize, 7usize)
    } else {
        (4usize, 5usize)
    };
    let mut out = Vec::with_capacity(5 + grid_w * grid_h);
    out.push(if has_alpha { 0x90 } else { 0x10 });
    out.extend_from_slice(&avg);
    for gy in 0..grid_h {
        let sy = gy * height as usize / grid_h;
        for gx in 0..grid_w {
            let sx = gx * width as usize / grid_w;
            let index = (sy * width as usize + sx) * 4;
            let r = rgba[index];
            let g = rgba[index + 1];
            let b = rgba[index + 2];
            let luma = ((u32::from(r) * 77 + u32::from(g) * 150 + u32::from(b) * 29) >> 8) as u8;
            out.push(luma);
        }
    }
    debug_assert_eq!(out.len(), if has_alpha { 40 } else { 25 });
    Ok(out)
}

/// Decode a ThumbHash preview into a 32x32 RGBA frame.
pub fn decode_thumbhash_rgba(thumbhash: &[u8]) -> Result<Vec<u8>, AssetError> {
    validate_thumbhash(thumbhash)?;
    let (grid_w, grid_h) = if thumbhash.len() == 40 {
        (5usize, 7usize)
    } else {
        (4usize, 5usize)
    };
    if thumbhash.len() < 5 + grid_w * grid_h {
        return Err(AssetError::InvalidThumbhash);
    }
    let avg = [thumbhash[1], thumbhash[2], thumbhash[3], thumbhash[4]];
    let mut out = vec![0u8; 32 * 32 * 4];
    for y in 0..32usize {
        let gy = y * grid_h / 32;
        for x in 0..32usize {
            let gx = x * grid_w / 32;
            let luma = thumbhash[5 + gy * grid_w + gx];
            let index = (y * 32 + x) * 4;
            let delta = i32::from(luma) - 128;
            let channel = |base: u8| -> u8 { (i32::from(base) + delta / 2).clamp(0, 255) as u8 };
            out[index] = channel(avg[0]);
            out[index + 1] = channel(avg[1]);
            out[index + 2] = channel(avg[2]);
            out[index + 3] = avg[3];
        }
    }
    Ok(out)
}

fn validate_source(url: &str) -> Result<(), AssetError> {
    if url.is_empty() {
        return Err(AssetError::EmptyUrl);
    }
    if url.len() > MAX_URL_BYTES {
        return Err(AssetError::UrlTooLong);
    }
    if let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    {
        let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        if host_end == 0 {
            return Err(AssetError::InvalidSource);
        }
        if rest
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
        {
            return Err(AssetError::InvalidSource);
        }
        return Ok(());
    }
    if let Some(path) = url.strip_prefix("tl/") {
        if path.is_empty() {
            return Err(AssetError::InvalidSource);
        }
        return Ok(());
    }
    if let Some(rest) = url.strip_prefix("gh/") {
        parse_gh_source(rest)?;
        return Ok(());
    }
    if let Some(rest) = url.strip_prefix("npm/") {
        parse_npm_source(rest)?;
        return Ok(());
    }
    Err(AssetError::InvalidSource)
}

fn parse_gh_source(rest: &str) -> Result<(&str, &str, Option<&str>, &str), AssetError> {
    let (user, rest) = rest.split_once('/').ok_or(AssetError::InvalidSource)?;
    let (repo_ref, path) = rest.split_once('/').ok_or(AssetError::InvalidSource)?;
    if user.is_empty() || repo_ref.is_empty() || path.is_empty() {
        return Err(AssetError::InvalidSource);
    }
    let (repo, reference) = match repo_ref.split_once('@') {
        Some((repo, reference)) => {
            if repo.is_empty() || reference.is_empty() {
                return Err(AssetError::InvalidSource);
            }
            (repo, Some(reference))
        }
        None => (repo_ref, None),
    };
    Ok((user, repo, reference, path))
}

fn parse_npm_source(rest: &str) -> Result<(&str, Option<&str>, &str), AssetError> {
    let (package_version, path) = rest.split_once('/').ok_or(AssetError::InvalidSource)?;
    if package_version.is_empty() || path.is_empty() {
        return Err(AssetError::InvalidSource);
    }
    let (package, version) = match package_version.split_once('@') {
        Some((package, version)) => {
            if package.is_empty() || version.is_empty() {
                return Err(AssetError::InvalidSource);
            }
            (package, Some(version))
        }
        None => (package_version, None),
    };
    Ok((package, version, path))
}

/// Expand one validated `AssetSource` entry into direct mirror URLs.
pub fn expand_source(source: &str) -> Result<Vec<String>, AssetError> {
    validate_source(source)?;
    if source.starts_with("https://") || source.starts_with("http://") {
        return Ok(vec![source.to_owned()]);
    }
    if let Some(path) = source.strip_prefix("tl/") {
        let url = format!("https://toloo.org/{path}");
        return Ok(vec![url.clone(), url]);
    }
    if let Some(rest) = source.strip_prefix("gh/") {
        let (user, repo, reference, path) = parse_gh_source(rest)?;
        let raw = format!(
            "https://raw.githubusercontent.com/{user}/{repo}/{}/{path}",
            reference.unwrap_or("HEAD")
        );
        let cdn = match reference {
            Some(reference) => {
                format!("https://cdn.jsdelivr.net/gh/{user}/{repo}@{reference}/{path}")
            }
            None => format!("https://cdn.jsdelivr.net/gh/{user}/{repo}/{path}"),
        };
        return Ok(vec![raw, cdn]);
    }
    if let Some(rest) = source.strip_prefix("npm/") {
        let (package, version, path) = parse_npm_source(rest)?;
        let package_spec = match version {
            Some(version) => format!("{package}@{version}"),
            None => package.to_owned(),
        };
        return Ok(vec![
            format!("https://cdn.jsdelivr.net/npm/{package_spec}/{path}"),
            format!("https://unpkg.com/{package_spec}/{path}"),
        ]);
    }
    Err(AssetError::InvalidSource)
}

/// Read at most `max_bytes` from a stream using bounded socket-read chunks.
/// Exceeding the cap fails before buffering or hashing the full payload.
pub fn read_stream_capped<R: std::io::Read>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(max_bytes.min(8192));
    let mut chunk = [0u8; 8192];
    loop {
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(read) > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "stream exceeds protocol byte cap",
            ));
        }
        out.extend_from_slice(&chunk[..read]);
    }
}

/// Text entity kinds (`0x01..=0x0A`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EntityKind {
    Bold = 0x01,
    Italic = 0x02,
    Strikethrough = 0x03,
    Spoiler = 0x04,
    InlineCode = 0x05,
    CodeBlock = 0x06,
    Blockquote = 0x07,
    ExplicitLink = 0x08,
    CustomEmoji = 0x09,
    Table = 0x0A,
}

impl EntityKind {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x01 => Some(Self::Bold),
            0x02 => Some(Self::Italic),
            0x03 => Some(Self::Strikethrough),
            0x04 => Some(Self::Spoiler),
            0x05 => Some(Self::InlineCode),
            0x06 => Some(Self::CodeBlock),
            0x07 => Some(Self::Blockquote),
            0x08 => Some(Self::ExplicitLink),
            0x09 => Some(Self::CustomEmoji),
            0x0A => Some(Self::Table),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Errors from `Text` parsing/validation/encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextError {
    Truncated,
    TrailingBytes,
    TextTooLong,
    TooManyEntities,
    InvalidUtf8,
    UnknownEntityKind(u8),
    EntityOutOfBounds,
    EntityNotCharBoundary,
    EntitiesNotSortedOrOverlapping,
    ExtraLengthOverflow,
    InvalidExtra,
    InvalidAssetSource(AssetError),
    InvalidTable,
}

impl fmt::Display for TextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated Text primitive"),
            Self::TrailingBytes => f.write_str("trailing bytes after Text primitive"),
            Self::TextTooLong => f.write_str("Text exceeds 65535 UTF-8 bytes"),
            Self::TooManyEntities => f.write_str("Text entity count exceeds 255"),
            Self::InvalidUtf8 => f.write_str("Text body is not valid UTF-8"),
            Self::UnknownEntityKind(kind) => write!(f, "unknown Text entity kind 0x{kind:02x}"),
            Self::EntityOutOfBounds => f.write_str("Text entity exceeds text bounds"),
            Self::EntityNotCharBoundary => {
                f.write_str("Text entity is not aligned to UTF-8 character boundaries")
            }
            Self::EntitiesNotSortedOrOverlapping => {
                f.write_str("Text entities must be sorted and non-overlapping")
            }
            Self::ExtraLengthOverflow => f.write_str("Text entity extra exceeds 65535 bytes"),
            Self::InvalidExtra => f.write_str("invalid Text entity extra bytes"),
            Self::InvalidAssetSource(error) => {
                write!(f, "invalid custom emoji AssetSource: {error}")
            }
            Self::InvalidTable => f.write_str("invalid Table entity"),
        }
    }
}

impl std::error::Error for TextError {}

/// Borrowed `Text` entity entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedTextEntity<'a> {
    pub offset: u16,
    pub len: u16,
    pub kind: EntityKind,
    pub extra: &'a [u8],
}

/// Borrowed `Text` primitive: clean UTF-8 body plus optional entity spans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedText<'a> {
    pub text: &'a str,
    pub entities: Vec<ParsedTextEntity<'a>>,
}

impl<'a> ParsedText<'a> {
    pub fn parse_prefix(bytes: &'a [u8]) -> Result<(Self, usize), TextError> {
        if bytes.len() < 2 {
            return Err(TextError::Truncated);
        }
        let text_len = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
        let mut pos = 2;
        if bytes.len() < pos + text_len + 1 {
            return Err(TextError::Truncated);
        }
        let text = core::str::from_utf8(&bytes[pos..pos + text_len])
            .map_err(|_| TextError::InvalidUtf8)?;
        pos += text_len;
        let entity_count = bytes[pos] as usize;
        pos += 1;
        let mut entities = Vec::with_capacity(entity_count);
        for _ in 0..entity_count {
            if bytes.len() < pos + 7 {
                return Err(TextError::Truncated);
            }
            let offset = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
            let len = u16::from_le_bytes([bytes[pos + 2], bytes[pos + 3]]);
            let kind_raw = bytes[pos + 4];
            let extra_len = u16::from_le_bytes([bytes[pos + 5], bytes[pos + 6]]) as usize;
            pos += 7;
            if bytes.len() < pos + extra_len {
                return Err(TextError::Truncated);
            }
            let extra = &bytes[pos..pos + extra_len];
            pos += extra_len;
            let kind =
                EntityKind::from_u8(kind_raw).ok_or(TextError::UnknownEntityKind(kind_raw))?;
            entities.push(ParsedTextEntity {
                offset,
                len,
                kind,
                extra,
            });
        }
        let parsed = Self { text, entities };
        parsed.validate()?;
        Ok((parsed, pos))
    }

    pub fn parse(bytes: &'a [u8]) -> Result<Self, TextError> {
        let (parsed, used) = Self::parse_prefix(bytes)?;
        if used != bytes.len() {
            return Err(TextError::TrailingBytes);
        }
        Ok(parsed)
    }

    pub fn validate(&self) -> Result<(), TextError> {
        let text_len = self.text.len();
        let mut previous_end: Option<usize> = None;
        for entity in &self.entities {
            let start = entity.offset as usize;
            let end = start
                .checked_add(entity.len as usize)
                .ok_or(TextError::EntityOutOfBounds)?;
            if end > text_len {
                return Err(TextError::EntityOutOfBounds);
            }
            if let Some(previous_end) = previous_end
                && start < previous_end
            {
                return Err(TextError::EntitiesNotSortedOrOverlapping);
            }
            if !self.text.is_char_boundary(start) || !self.text.is_char_boundary(end) {
                return Err(TextError::EntityNotCharBoundary);
            }
            validate_entity_extra(self.text, start, end, entity.kind, entity.extra)?;
            previous_end = Some(end);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, TextError> {
        self.validate()?;
        let text_len = u16::try_from(self.text.len()).map_err(|_| TextError::TextTooLong)?;
        let entity_count =
            u8::try_from(self.entities.len()).map_err(|_| TextError::TooManyEntities)?;
        let mut out = Vec::with_capacity(
            2 + self.text.len()
                + 1
                + self.entities.len() * 7
                + self
                    .entities
                    .iter()
                    .map(|entity| entity.extra.len())
                    .sum::<usize>(),
        );
        out.extend_from_slice(&text_len.to_le_bytes());
        out.extend_from_slice(self.text.as_bytes());
        out.push(entity_count);
        for entity in &self.entities {
            let extra_len =
                u16::try_from(entity.extra.len()).map_err(|_| TextError::ExtraLengthOverflow)?;
            out.extend_from_slice(&entity.offset.to_le_bytes());
            out.extend_from_slice(&entity.len.to_le_bytes());
            out.push(entity.kind.as_u8());
            out.extend_from_slice(&extra_len.to_le_bytes());
            out.extend_from_slice(entity.extra);
        }
        Ok(out)
    }
}

fn validate_entity_extra(
    text: &str,
    start: usize,
    end: usize,
    kind: EntityKind,
    extra: &[u8],
) -> Result<(), TextError> {
    match kind {
        EntityKind::Bold
        | EntityKind::Italic
        | EntityKind::Strikethrough
        | EntityKind::Spoiler
        | EntityKind::InlineCode
        | EntityKind::Blockquote => {
            if extra.is_empty() {
                Ok(())
            } else {
                Err(TextError::InvalidExtra)
            }
        }
        EntityKind::CodeBlock => {
            core::str::from_utf8(extra).map_err(|_| TextError::InvalidExtra)?;
            Ok(())
        }
        EntityKind::ExplicitLink => {
            let url = core::str::from_utf8(extra).map_err(|_| TextError::InvalidExtra)?;
            if url.is_empty()
                || url.len() > MAX_URL_BYTES
                || url
                    .chars()
                    .any(|character| character.is_control() || character.is_whitespace())
            {
                return Err(TextError::InvalidExtra);
            }
            Ok(())
        }
        EntityKind::CustomEmoji => {
            AssetSource::parse(extra).map_err(TextError::InvalidAssetSource)?;
            Ok(())
        }
        EntityKind::Table => validate_table(text, start, end, extra),
    }
}

fn validate_table(text: &str, start: usize, end: usize, extra: &[u8]) -> Result<(), TextError> {
    if extra.len() < 2 {
        return Err(TextError::InvalidTable);
    }
    let rows = extra[0] as usize;
    let cols = extra[1] as usize;
    if !(1..=MAX_TABLE_ROWS).contains(&rows) || !(1..=MAX_TABLE_COLS).contains(&cols) {
        return Err(TextError::InvalidTable);
    }
    if extra.len() != 2 + rows * cols * 2 {
        return Err(TextError::InvalidTable);
    }
    let entity_len = end - start;
    let mut previous = 0usize;
    for chunk in extra[2..].chunks_exact(2) {
        let cell_end = u16::from_le_bytes([chunk[0], chunk[1]]) as usize;
        if cell_end < previous || cell_end > entity_len || !text.is_char_boundary(start + cell_end)
        {
            return Err(TextError::InvalidTable);
        }
        previous = cell_end;
    }
    Ok(())
}

//! Frozen v0.3 shared wire primitives: `AssetSource` and `Text` entities.

use core::fmt;

/// Maximum UTF-8 byte length of one mirror URL / source entry.
pub const MAX_URL_BYTES: usize = 2048;
/// Maximum ranked mirrors in one `AssetSource`.
pub const MAX_ASSET_MIRRORS: usize = 4;
/// Maximum rows in a `Table` text entity.
pub const MAX_TABLE_ROWS: usize = 32;
/// Maximum columns in a `Table` text entity.
pub const MAX_TABLE_COLS: usize = 16;

/// Errors from `AssetSource` decoding/validation.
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
        })
    }
}

impl std::error::Error for AssetError {}

/// `[url_count: u8][(len: u16 LE, utf8_bytes) * url_count]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetSource {
    /// Ranked mirror entries (`1..=4`, each `1..=2048` UTF-8 bytes).
    pub urls: Vec<String>,
}

impl AssetSource {
    /// Validate and construct an `AssetSource`.
    pub fn new(urls: Vec<String>) -> Result<Self, AssetError> {
        let source = Self { urls };
        source.validate()?;
        Ok(source)
    }

    /// Check mirror count and every source entry.
    pub fn validate(&self) -> Result<(), AssetError> {
        if self.urls.is_empty() || self.urls.len() > MAX_ASSET_MIRRORS {
            return Err(AssetError::InvalidMirrorCount);
        }
        for url in &self.urls {
            validate_source(url)?;
        }
        Ok(())
    }

    /// Encode the frozen binary layout.
    pub fn encode(&self) -> Result<Vec<u8>, AssetError> {
        self.validate()?;
        let mut out = Vec::with_capacity(
            1 + self.urls.len() * 2 + self.urls.iter().map(|url| url.len()).sum::<usize>(),
        );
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

    /// Decode and validate one `AssetSource` from the start of `bytes`,
    /// returning the source and the number of bytes consumed.
    pub fn parse_prefix(bytes: &[u8]) -> Result<(Self, usize), AssetError> {
        let Some(&count_byte) = bytes.first() else {
            return Err(AssetError::Truncated);
        };
        let count = count_byte as usize;
        if count == 0 || count > MAX_ASSET_MIRRORS {
            return Err(AssetError::InvalidMirrorCount);
        }
        let mut pos = 1;
        let mut urls = Vec::with_capacity(count);
        for _ in 0..count {
            if bytes.len() < pos + 2 {
                return Err(AssetError::Truncated);
            }
            let len = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
            pos += 2;
            if len == 0 {
                return Err(AssetError::EmptyUrl);
            }
            if len > MAX_URL_BYTES {
                return Err(AssetError::UrlTooLong);
            }
            if bytes.len() < pos + len {
                return Err(AssetError::Truncated);
            }
            let url = core::str::from_utf8(&bytes[pos..pos + len])
                .map_err(|_| AssetError::InvalidUtf8)?;
            validate_source(url)?;
            urls.push(url.to_owned());
            pos += len;
        }
        Ok((Self { urls }, pos))
    }

    /// Decode and validate an exact `AssetSource` buffer.
    pub fn parse(bytes: &[u8]) -> Result<Self, AssetError> {
        let (source, used) = Self::parse_prefix(bytes)?;
        if used != bytes.len() {
            return Err(AssetError::TrailingBytes);
        }
        Ok(source)
    }

    /// Deterministically expand entries into direct mirror URLs, HTTPS first.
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

/// Text entity kinds (`0x01..=0x0A`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EntityKind {
    /// `0x01` bold span.
    Bold = 0x01,
    /// `0x02` italic span.
    Italic = 0x02,
    /// `0x03` strikethrough span.
    Strikethrough = 0x03,
    /// `0x04` spoiler span.
    Spoiler = 0x04,
    /// `0x05` inline code span.
    InlineCode = 0x05,
    /// `0x06` code block with UTF-8 language tag in `extra`.
    CodeBlock = 0x06,
    /// `0x07` blockquote span.
    Blockquote = 0x07,
    /// `0x08` explicit link with UTF-8 target URL in `extra`.
    ExplicitLink = 0x08,
    /// `0x09` custom emoji with `AssetSource` in `extra`.
    CustomEmoji = 0x09,
    /// `0x0A` table with `[rows][cols][cell_end_offsets]` in `extra`.
    Table = 0x0A,
}

impl EntityKind {
    /// Decode a wire entity kind byte.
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

    /// Wire byte for this entity kind.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Errors from `Text` parsing/validation/encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextError {
    /// Buffer ends before the declared `Text` bytes/entities.
    Truncated,
    /// Buffer has bytes after the encoded `Text`.
    TrailingBytes,
    /// UTF-8 text exceeds the two-byte length field.
    TextTooLong,
    /// Entity count exceeds the one-byte count field.
    TooManyEntities,
    /// Text bytes are not valid UTF-8.
    InvalidUtf8,
    /// Unknown entity kind byte.
    UnknownEntityKind(u8),
    /// Entity span exceeds text bounds.
    EntityOutOfBounds,
    /// Entity span starts or ends inside a UTF-8 code point.
    EntityNotCharBoundary,
    /// Entities must be sorted and non-overlapping.
    EntitiesNotSortedOrOverlapping,
    /// `extra_len` exceeds the one-byte field.
    ExtraLengthOverflow,
    /// Entity extra bytes violate the kind's schema.
    InvalidExtra,
    /// Custom emoji `extra` is not a valid `AssetSource`.
    InvalidAssetSource(AssetError),
    /// Table extra bytes are malformed or out of bounds.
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
            Self::ExtraLengthOverflow => f.write_str("Text entity extra exceeds 255 bytes"),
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
    /// UTF-8 byte offset into `text`.
    pub offset: u16,
    /// UTF-8 byte length of the span.
    pub len: u16,
    /// Style or emoji/table kind.
    pub kind: EntityKind,
    /// Kind-specific extra bytes.
    pub extra: &'a [u8],
}

/// Borrowed `Text` primitive: clean UTF-8 body plus optional entity spans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedText<'a> {
    /// Clean UTF-8 text body with no markup tags.
    pub text: &'a str,
    /// Sorted, non-overlapping entity spans.
    pub entities: Vec<ParsedTextEntity<'a>>,
}

impl<'a> ParsedText<'a> {
    /// Parse a `Text` primitive from the start of `bytes` and return consumed bytes.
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
            if bytes.len() < pos + 6 {
                return Err(TextError::Truncated);
            }
            let offset = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
            let len = u16::from_le_bytes([bytes[pos + 2], bytes[pos + 3]]);
            let kind_raw = bytes[pos + 4];
            let extra_len = bytes[pos + 5] as usize;
            pos += 6;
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

    /// Parse an exact `Text` buffer with no trailing bytes.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, TextError> {
        let (parsed, used) = Self::parse_prefix(bytes)?;
        if used != bytes.len() {
            return Err(TextError::TrailingBytes);
        }
        Ok(parsed)
    }

    /// Validate all entity byte ranges, ordering, UTF-8 boundaries, and extras.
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
            if let Some(previous_end) = previous_end {
                if start < previous_end {
                    return Err(TextError::EntitiesNotSortedOrOverlapping);
                }
            }
            if !self.text.is_char_boundary(start) || !self.text.is_char_boundary(end) {
                return Err(TextError::EntityNotCharBoundary);
            }
            validate_entity_extra(self.text, start, end, entity.kind, entity.extra)?;
            previous_end = Some(end);
        }
        Ok(())
    }

    /// Encode this `Text` primitive into its frozen binary layout.
    pub fn encode(&self) -> Result<Vec<u8>, TextError> {
        self.validate()?;
        let text_len = u16::try_from(self.text.len()).map_err(|_| TextError::TextTooLong)?;
        let entity_count =
            u8::try_from(self.entities.len()).map_err(|_| TextError::TooManyEntities)?;
        let mut out = Vec::with_capacity(
            2 + self.text.len()
                + 1
                + self.entities.len() * 6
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
                u8::try_from(entity.extra.len()).map_err(|_| TextError::ExtraLengthOverflow)?;
            out.extend_from_slice(&entity.offset.to_le_bytes());
            out.extend_from_slice(&entity.len.to_le_bytes());
            out.push(entity.kind.as_u8());
            out.push(extra_len);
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
    let mut previous = start;
    for chunk in extra[2..].chunks_exact(2) {
        let cell_end = u16::from_le_bytes([chunk[0], chunk[1]]) as usize;
        if cell_end < previous || cell_end > end || !text.is_char_boundary(cell_end) {
            return Err(TextError::InvalidTable);
        }
        previous = cell_end;
    }
    Ok(())
}

//! Bounded HTTP(S) fetching for release heads and artifacts.
//!
//! Untrusted mirrors only provide bytes; verification always happens against
//! the compiled developer identity and signed head hashes.

use core::fmt;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use reqwest::Url;
use reqwest::blocking::Client;
use reqwest::header::{ETAG, IF_NONE_MATCH};
use reqwest::redirect::Policy;

/// Error from fetching a release resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchError {
    InvalidUrl(String),
    SchemeNotAllowed(String),
    InvalidName,
    TooLarge,
    Status(u16),
    Http(String),
    Io(String),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(message) => write!(f, "invalid release URL: {message}"),
            Self::SchemeNotAllowed(scheme) => {
                write!(f, "URL scheme `{scheme}` is not allowed; use http or https")
            }
            Self::InvalidName => f.write_str("invalid release asset file name"),
            Self::TooLarge => f.write_str("release response exceeds size bound"),
            Self::Status(status) => write!(f, "release server returned HTTP {status}"),
            Self::Http(message) => write!(f, "HTTP client error: {message}"),
            Self::Io(message) => write!(f, "response read error: {message}"),
        }
    }
}

impl std::error::Error for FetchError {}

/// One bounded HTTP response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchResponse {
    pub status: u16,
    pub etag: Option<String>,
    pub body: Vec<u8>,
}

/// Cooperative pause/resume/cancel controls for resumable downloads.
#[derive(Debug, Default)]
pub struct DownloadControl {
    paused: AtomicBool,
    cancelled: AtomicBool,
}

impl DownloadControl {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
    }

    pub fn resume(&self) {
        self.cancelled.store(false, Ordering::SeqCst);
        self.paused.store(false, Ordering::SeqCst);
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn reset(&self) {
        self.cancelled.store(false, Ordering::SeqCst);
        self.paused.store(false, Ordering::SeqCst);
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

/// Download lifecycle phase reported to progress callbacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownloadPhase {
    Downloading,
    Paused,
    Verifying,
    Ready,
}

/// Progress snapshot emitted by resumable downloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DownloadProgress {
    pub downloaded: u64,
    pub total: Option<u64>,
    pub phase: DownloadPhase,
}

/// Outcome of one resumable download call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownloadOutcome {
    Complete { downloaded: u64, total: Option<u64> },
    Paused { downloaded: u64, total: Option<u64> },
    Cancelled { downloaded: u64 },
}

/// Abstraction over HTTP fetch for test injection.
pub trait Fetcher: Send + Sync {
    fn fetch(
        &self,
        url: &str,
        etag: Option<&str>,
        max_bytes: usize,
    ) -> Result<FetchResponse, FetchError>;

    /// Download `url` into `dest`, optionally resuming from `offset` bytes.
    ///
    /// The default implementation uses [`Fetcher::fetch`] and restarts from
    /// zero, ignoring Range; [`HttpFetcher`] streams and resumes with HTTP
    /// Range requests. Partial files are left in place on pause or IO failure
    /// so a later call can resume; cancellation also leaves cleanup to the
    /// caller.
    fn download_to_file(
        &self,
        url: &str,
        dest: &Path,
        offset: u64,
        max_bytes: u64,
        control: &DownloadControl,
        on_progress: &mut dyn FnMut(DownloadProgress),
    ) -> Result<DownloadOutcome, FetchError> {
        if control.is_cancelled() {
            return Ok(DownloadOutcome::Cancelled { downloaded: offset });
        }
        if control.is_paused() {
            return Ok(DownloadOutcome::Paused {
                downloaded: offset,
                total: None,
            });
        }
        let max = usize::try_from(max_bytes).map_err(|_| FetchError::TooLarge)?;
        let response = self.fetch(url, None, max)?;
        if !(200..=299).contains(&response.status) {
            return Err(FetchError::Status(response.status));
        }
        if response.body.len() as u64 > max_bytes {
            return Err(FetchError::TooLarge);
        }
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(dest)
            .map_err(|error| FetchError::Io(error.to_string()))?;
        file.write_all(&response.body)
            .map_err(|error| FetchError::Io(error.to_string()))?;
        file.flush()
            .map_err(|error| FetchError::Io(error.to_string()))?;
        let downloaded = response.body.len() as u64;
        let total = Some(downloaded);
        on_progress(DownloadProgress {
            downloaded,
            total,
            phase: DownloadPhase::Downloading,
        });
        Ok(DownloadOutcome::Complete { downloaded, total })
    }
}

/// Blocking HTTPS-capable fetcher using rustls native roots.
pub struct HttpFetcher {
    client: Client,
}

impl HttpFetcher {
    pub fn new(timeout: Duration) -> Result<Self, FetchError> {
        let client = Client::builder()
            .timeout(timeout)
            .redirect(Policy::limited(5))
            .build()
            .map_err(|error| FetchError::Http(error.to_string()))?;
        Ok(Self { client })
    }

    /// Fetcher tuned for long resumable asset downloads: short connect timeout
    /// but a generous total timeout for large APK/archive bodies.
    pub fn new_download() -> Result<Self, FetchError> {
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(900))
            .redirect(Policy::limited(5))
            .build()
            .map_err(|error| FetchError::Http(error.to_string()))?;
        Ok(Self { client })
    }
}

impl Fetcher for HttpFetcher {
    fn fetch(
        &self,
        url: &str,
        etag: Option<&str>,
        max_bytes: usize,
    ) -> Result<FetchResponse, FetchError> {
        let parsed = Url::parse(url).map_err(|error| FetchError::InvalidUrl(error.to_string()))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(FetchError::SchemeNotAllowed(parsed.scheme().to_owned()));
        }
        if parsed.host_str().is_none() {
            return Err(FetchError::InvalidUrl("missing host".to_owned()));
        }
        let mut request = self.client.get(parsed);
        if let Some(etag) = etag {
            request = request.header(IF_NONE_MATCH, etag);
        }
        let mut response = request
            .send()
            .map_err(|error| FetchError::Http(error.to_string()))?;
        let final_url = response.url().clone();
        if !matches!(final_url.scheme(), "http" | "https") {
            return Err(FetchError::SchemeNotAllowed(final_url.scheme().to_owned()));
        }
        let status = response.status().as_u16();
        let etag = response
            .headers()
            .get(ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        if status == 304 {
            return Ok(FetchResponse {
                status,
                etag,
                body: Vec::new(),
            });
        }
        if !(200..=299).contains(&status) {
            return Err(FetchError::Status(status));
        }
        if let Some(length) = response.content_length()
            && length > max_bytes as u64
        {
            return Err(FetchError::TooLarge);
        }
        let mut body = Vec::new();
        response
            .by_ref()
            .take(max_bytes as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|error| FetchError::Io(error.to_string()))?;
        if body.len() > max_bytes {
            return Err(FetchError::TooLarge);
        }
        Ok(FetchResponse { status, etag, body })
    }

    fn download_to_file(
        &self,
        url: &str,
        dest: &Path,
        offset: u64,
        max_bytes: u64,
        control: &DownloadControl,
        on_progress: &mut dyn FnMut(DownloadProgress),
    ) -> Result<DownloadOutcome, FetchError> {
        if control.is_cancelled() {
            return Ok(DownloadOutcome::Cancelled { downloaded: offset });
        }
        if control.is_paused() {
            return Ok(DownloadOutcome::Paused {
                downloaded: offset,
                total: None,
            });
        }
        let parsed = Url::parse(url).map_err(|error| FetchError::InvalidUrl(error.to_string()))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(FetchError::SchemeNotAllowed(parsed.scheme().to_owned()));
        }
        if parsed.host_str().is_none() {
            return Err(FetchError::InvalidUrl("missing host".to_owned()));
        }
        let mut request = self
            .client
            .get(parsed)
            .header("Accept-Encoding", "identity");
        if offset > 0 {
            request = request.header("Range", format!("bytes={offset}-"));
        }
        let mut response = request
            .send()
            .map_err(|error| FetchError::Http(error.to_string()))?;
        let final_url = response.url().clone();
        if !matches!(final_url.scheme(), "http" | "https") {
            return Err(FetchError::SchemeNotAllowed(final_url.scheme().to_owned()));
        }
        let status = response.status().as_u16();
        if !(200..=299).contains(&status) {
            return Err(FetchError::Status(status));
        }
        let mut effective_offset = offset;
        let mut total = None;
        if status == 206 {
            if let Some(range) = response
                .headers()
                .get("content-range")
                .and_then(|value| value.to_str().ok())
            {
                let (start, parsed_total) = parse_content_range(range);
                if let Some(start) = start
                    && start != offset
                {
                    return Err(FetchError::Io(format!(
                        "unexpected Content-Range start {start}, expected {offset}"
                    )));
                }
                total = parsed_total;
            }
            if let Some(length) = response.content_length() {
                let computed = offset.saturating_add(length);
                if total.is_none() {
                    total = Some(computed);
                }
            }
        } else {
            effective_offset = 0;
            total = response.content_length();
        }
        if let Some(total) = total
            && total > max_bytes
        {
            return Err(FetchError::TooLarge);
        }
        let mut file = if effective_offset == 0 {
            OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(dest)
                .map_err(|error| FetchError::Io(error.to_string()))?
        } else {
            let mut file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(dest)
                .map_err(|error| FetchError::Io(error.to_string()))?;
            file.set_len(effective_offset)
                .and_then(|_| file.seek(SeekFrom::Start(effective_offset)))
                .map_err(|error| FetchError::Io(error.to_string()))?;
            file
        };
        let mut downloaded = effective_offset;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            if control.is_cancelled() {
                let _ = file.flush();
                return Ok(DownloadOutcome::Cancelled { downloaded });
            }
            if control.is_paused() {
                let _ = file.flush();
                on_progress(DownloadProgress {
                    downloaded,
                    total,
                    phase: DownloadPhase::Paused,
                });
                return Ok(DownloadOutcome::Paused { downloaded, total });
            }
            let read = response
                .read(&mut buffer)
                .map_err(|error| FetchError::Io(error.to_string()))?;
            if read == 0 {
                break;
            }
            downloaded = downloaded.saturating_add(read as u64);
            if downloaded > max_bytes {
                return Err(FetchError::TooLarge);
            }
            file.write_all(&buffer[..read])
                .map_err(|error| FetchError::Io(error.to_string()))?;
            on_progress(DownloadProgress {
                downloaded,
                total,
                phase: DownloadPhase::Downloading,
            });
        }
        file.flush()
            .map_err(|error| FetchError::Io(error.to_string()))?;
        if let Some(total) = total
            && downloaded < total
        {
            return Err(FetchError::Io(format!(
                "connection closed after {downloaded} of {total} bytes"
            )));
        }
        Ok(DownloadOutcome::Complete { downloaded, total })
    }
}

fn parse_content_range(value: &str) -> (Option<u64>, Option<u64>) {
    let value = value.trim();
    let rest = value.strip_prefix("bytes ").unwrap_or(value);
    let (range_part, total_part) = match rest.split_once('/') {
        Some(parts) => parts,
        None => return (None, None),
    };
    let start = range_part
        .split_once('-')
        .and_then(|(start, _)| start.trim().parse::<u64>().ok());
    let total = total_part
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|total| *total > 0);
    (start, total)
}

/// Whether `name` is a safe single-component asset file name.
pub fn is_safe_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Resolve a release base URL plus safe file name without trusting arbitrary
/// URL paths from release heads.
pub fn resolve_source_url(base: &str, name: &str) -> Result<String, FetchError> {
    if !is_safe_file_name(name) {
        return Err(FetchError::InvalidName);
    }
    let mut url = Url::parse(base).map_err(|error| FetchError::InvalidUrl(error.to_string()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(FetchError::SchemeNotAllowed(url.scheme().to_owned()));
    }
    if url.host_str().is_none() {
        return Err(FetchError::InvalidUrl("missing host".to_owned()));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(FetchError::InvalidUrl(
            "base URL must not contain query or fragment".to_owned(),
        ));
    }
    let base_path = url.path().trim_end_matches('/');
    url.set_path(&format!("{base_path}/{name}"));
    Ok(url.to_string())
}

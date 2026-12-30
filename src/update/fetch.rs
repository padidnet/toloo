//! Bounded HTTP(S) fetching for release heads and artifacts.
//!
//! Untrusted mirrors only provide bytes; verification always happens against
//! the compiled developer identity and signed head hashes.

use core::fmt;
use std::io::Read;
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

/// Abstraction over HTTP fetch for test injection.
pub trait Fetcher: Send + Sync {
    fn fetch(
        &self,
        url: &str,
        etag: Option<&str>,
        max_bytes: usize,
    ) -> Result<FetchResponse, FetchError>;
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

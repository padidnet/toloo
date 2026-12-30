//! Multi-proxy endpoint parsing and dialing support.
//!
//! Supported proxy list schemes: direct, `socks5://`, `socks5h://` (remote DNS
//! resolution), and `http://` (HTTP CONNECT). Proxy IDs are deterministic
//! 16-byte BLAKE3 digests used as the first half of persisted path-score keys.

use core::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Parsed proxy transport scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProxyScheme {
    Direct,
    Socks5,
    Socks5h,
    HttpConnect,
}

impl ProxyScheme {
    /// Whether hostnames are resolved by the proxy rather than locally.
    pub const fn remote_dns(self) -> bool {
        matches!(self, Self::Socks5h)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Socks5 => "socks5",
            Self::Socks5h => "socks5h",
            Self::HttpConnect => "http",
        }
    }
}

/// One parsed proxy endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProxyEndpoint {
    pub scheme: ProxyScheme,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

/// Proxy parsing/dialing errors.
#[derive(Debug)]
pub enum ProxyError {
    InvalidUri(&'static str),
    Io(std::io::Error),
    HandshakeRejected(&'static str),
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUri(message) => write!(f, "invalid proxy URI: {message}"),
            Self::Io(error) => write!(f, "proxy I/O error: {error}"),
            Self::HandshakeRejected(message) => write!(f, "proxy rejected connection: {message}"),
        }
    }
}

impl std::error::Error for ProxyError {}

impl From<std::io::Error> for ProxyError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl ProxyEndpoint {
    /// Direct connection sentinel.
    pub fn direct() -> Self {
        Self {
            scheme: ProxyScheme::Direct,
            host: String::new(),
            port: 0,
            username: None,
            password: None,
        }
    }

    /// Parse `direct`, `socks5://[user:pass@]host:port`, `socks5h://...`,
    /// or `http://...` (HTTP CONNECT).
    pub fn parse(value: &str) -> Result<Self, ProxyError> {
        let value = value.trim();
        if value.eq_ignore_ascii_case("direct") || value.eq_ignore_ascii_case("direct://") {
            return Ok(Self::direct());
        }
        let (scheme_text, remainder) = value
            .split_once("://")
            .ok_or(ProxyError::InvalidUri("missing scheme://"))?;
        let scheme = match scheme_text.to_ascii_lowercase().as_str() {
            "socks5" => ProxyScheme::Socks5,
            "socks5h" => ProxyScheme::Socks5h,
            "http" => ProxyScheme::HttpConnect,
            _ => return Err(ProxyError::InvalidUri("unsupported proxy scheme")),
        };
        let authority = remainder
            .split(['/', '?', '#'])
            .next()
            .ok_or(ProxyError::InvalidUri("missing proxy host"))?;
        if authority.is_empty() {
            return Err(ProxyError::InvalidUri("missing proxy host"));
        }
        let (userinfo, host_port) = match authority.rsplit_once('@') {
            Some((userinfo, host_port)) => (Some(userinfo), host_port),
            None => (None, authority),
        };
        let (username, password) = match userinfo {
            Some(userinfo) => {
                if userinfo.is_empty() {
                    return Err(ProxyError::InvalidUri("empty proxy credentials"));
                }
                let (user, pass) = match userinfo.split_once(':') {
                    Some((user, pass)) => (user, Some(pass)),
                    None => (userinfo, None),
                };
                if user.is_empty()
                    || user.bytes().any(|byte| byte.is_ascii_control())
                    || pass.is_some_and(|pass| pass.bytes().any(|byte| byte.is_ascii_control()))
                {
                    return Err(ProxyError::InvalidUri("invalid proxy credentials"));
                }
                (Some(user.to_owned()), pass.map(str::to_owned))
            }
            None => (None, None),
        };
        let (host, port_text) = if let Some(rest) = host_port.strip_prefix('[') {
            let end = rest
                .find(']')
                .ok_or(ProxyError::InvalidUri("unclosed IPv6 bracket"))?;
            let host = &rest[..end];
            let port = rest[end + 1..]
                .strip_prefix(':')
                .ok_or(ProxyError::InvalidUri("missing proxy port"))?;
            (host, port)
        } else if let Some((host, port)) = host_port.rsplit_once(':') {
            (host, port)
        } else {
            let default_port = match scheme {
                ProxyScheme::HttpConnect => "8080",
                _ => "1080",
            };
            (host_port, default_port)
        };
        if host.is_empty()
            || host
                .bytes()
                .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        {
            return Err(ProxyError::InvalidUri("invalid proxy host"));
        }
        let port: u16 = port_text
            .parse()
            .map_err(|_| ProxyError::InvalidUri("invalid proxy port"))?;
        if port == 0 {
            return Err(ProxyError::InvalidUri("invalid proxy port"));
        }
        Ok(Self {
            scheme,
            host: host.to_owned(),
            port,
            username,
            password,
        })
    }

    /// Deterministic 16-byte proxy identifier.
    pub fn proxy_id(&self) -> [u8; 16] {
        let canonical = self.canonical_uri();
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"toloo-proxy-id-v1:");
        hasher.update(canonical.as_bytes());
        let digest = hasher.finalize();
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest.as_bytes()[..16]);
        id
    }

    /// Whether this proxy resolves target hostnames remotely.
    pub const fn resolves_dns_remotely(&self) -> bool {
        self.scheme.remote_dns()
    }

    pub fn canonical_uri(&self) -> String {
        if self.scheme == ProxyScheme::Direct {
            return "direct".to_owned();
        }
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let credentials = match &self.username {
            Some(user) => match &self.password {
                Some(pass) => format!("{user}:{pass}@"),
                None => format!("{user}@"),
            },
            None => String::new(),
        };
        format!("{}://{credentials}{host}:{}", self.scheme.name(), self.port)
    }

    /// Dial `(host, port)` through this proxy with a bounded timeout.
    pub fn connect(&self, host: &str, port: u16, timeout_ms: u64) -> Result<TcpStream, ProxyError> {
        if host.is_empty() || port == 0 {
            return Err(ProxyError::InvalidUri("invalid target"));
        }
        if self.scheme == ProxyScheme::Direct {
            return connect_tcp(host, port, timeout_ms);
        }
        let mut stream = connect_tcp(&self.host, self.port, timeout_ms)?;
        match self.scheme {
            ProxyScheme::Direct => unreachable!(),
            ProxyScheme::Socks5 | ProxyScheme::Socks5h => {
                self.socks5_handshake(&mut stream, host, port)?;
            }
            ProxyScheme::HttpConnect => {
                let request = encode_http_connect_request(host, port);
                stream.write_all(&request)?;
                let response = read_http_headers(&mut stream)?;
                let status_line = response.lines().next().unwrap_or_default();
                if !status_line.contains(" 200") {
                    return Err(ProxyError::HandshakeRejected("HTTP CONNECT failed"));
                }
            }
        }
        Ok(stream)
    }

    fn socks5_handshake(
        &self,
        stream: &mut TcpStream,
        host: &str,
        port: u16,
    ) -> Result<(), ProxyError> {
        // RFC 1928 greeting: version 5, one method (no-auth or user/pass).
        let use_auth = self.username.is_some();
        let method = if use_auth { 0x02 } else { 0x00 };
        stream.write_all(&[0x05, 0x01, method])?;
        let mut choice = [0u8; 2];
        stream.read_exact(&mut choice)?;
        if choice[0] != 0x05 || choice[1] == 0xff {
            return Err(ProxyError::HandshakeRejected("SOCKS5 method rejected"));
        }
        if choice[1] == 0x02 {
            let user = self.username.as_deref().unwrap_or_default().as_bytes();
            let pass = self.password.as_deref().unwrap_or_default().as_bytes();
            if user.is_empty() || user.len() > 255 || pass.len() > 255 {
                return Err(ProxyError::HandshakeRejected("invalid SOCKS5 credentials"));
            }
            let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
            auth.extend_from_slice(&[0x01, user.len() as u8]);
            auth.extend_from_slice(user);
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass);
            stream.write_all(&auth)?;
            let mut status = [0u8; 2];
            stream.read_exact(&mut status)?;
            if status[1] != 0x00 {
                return Err(ProxyError::HandshakeRejected("SOCKS5 auth failed"));
            }
        } else if choice[1] != 0x00 {
            return Err(ProxyError::HandshakeRejected("unsupported SOCKS5 method"));
        }

        let request = if self.scheme == ProxyScheme::Socks5h || host.parse::<IpAddr>().is_err() {
            epoch_socks5_remote_request(host, port)?
        } else {
            encode_socks5_ip_request(host, port)?
        };
        stream.write_all(&request)?;
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply)?;
        if reply[0] != 0x05 || reply[1] != 0x00 {
            return Err(ProxyError::HandshakeRejected("SOCKS5 connect failed"));
        }
        let skip = match reply[3] {
            0x01 => 4 + 2,
            0x04 => 16 + 2,
            0x03 => {
                let mut length = [0u8; 1];
                stream.read_exact(&mut length)?;
                usize::from(length[0]) + 2
            }
            _ => return Err(ProxyError::HandshakeRejected("SOCKS5 reply address type")),
        };
        let mut discard = vec![0u8; skip];
        stream.read_exact(&mut discard)?;
        Ok(())
    }
}

/// A parsed proxy list file (`--proxy-list <path>`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProxyList {
    pub endpoints: Vec<ProxyEndpoint>,
}

impl ProxyList {
    pub fn parse_text(input: &str) -> Result<Self, ProxyError> {
        let mut endpoints = Vec::new();
        for line in input.lines() {
            let line = line.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            endpoints.push(ProxyEndpoint::parse(line)?);
        }
        Ok(Self { endpoints })
    }

    pub fn load(path: impl AsRef<std::path::Path>) -> Result<Self, ProxyError> {
        let text = std::fs::read_to_string(path).map_err(ProxyError::Io)?;
        Self::parse_text(&text)
    }

    pub fn with_direct(mut self) -> Self {
        if !self
            .endpoints
            .iter()
            .any(|endpoint| endpoint.scheme == ProxyScheme::Direct)
        {
            self.endpoints.insert(0, ProxyEndpoint::direct());
        }
        self
    }

    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    pub fn endpoint_by_id(&self, proxy_id: &[u8; 16]) -> Option<&ProxyEndpoint> {
        self.endpoints
            .iter()
            .find(|endpoint| endpoint.proxy_id() == *proxy_id)
    }

    pub fn socks5h_remote_dns_count(&self) -> usize {
        self.endpoints
            .iter()
            .filter(|endpoint| endpoint.resolves_dns_remotely())
            .count()
    }
}

/// Encode an HTTP CONNECT request for an HTTP proxy.
pub fn encode_http_connect_request(host: &str, port: u16) -> Vec<u8> {
    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\n\r\n")
        .into_bytes()
}

/// Encode a SOCKS5 CONNECT request with ATYP=DOMAINNAME (remote DNS).
pub fn encode_socks5_remote_request(host: &str, port: u16) -> Result<Vec<u8>, ProxyError> {
    let host_bytes = host.as_bytes();
    if host_bytes.is_empty() || host_bytes.len() > 255 {
        return Err(ProxyError::InvalidUri("proxy target host length"));
    }
    let mut request = Vec::with_capacity(7 + host_bytes.len());
    request.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    request.extend_from_slice(host_bytes);
    request.extend_from_slice(&port.to_be_bytes());
    Ok(request)
}

/// Encode a SOCKS5 CONNECT request for a locally resolved numeric IP.
pub fn encode_socks5_ip_request(host: &str, port: u16) -> Result<Vec<u8>, ProxyError> {
    let addresses = (host, port)
        .to_socket_addrs()
        .map_err(ProxyError::Io)?
        .collect::<Vec<_>>();
    let address = addresses
        .first()
        .ok_or(ProxyError::InvalidUri("proxy target resolution failed"))?;
    let mut request = Vec::with_capacity(22);
    request.extend_from_slice(&[0x05, 0x01, 0x00]);
    match address.ip() {
        IpAddr::V4(ip) => {
            request.push(0x01);
            request.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            request.push(0x04);
            request.extend_from_slice(&ip.octets());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    Ok(request)
}

fn epoch_socks5_remote_request(host: &str, port: u16) -> Result<Vec<u8>, ProxyError> {
    encode_socks5_remote_request(host, port)
}

fn connect_tcp(host: &str, port: u16, timeout_ms: u64) -> Result<TcpStream, ProxyError> {
    let timeout = Duration::from_millis(timeout_ms.max(1));
    let mut last_error = None;
    for address in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(ProxyError::Io(last_error.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "proxy target did not resolve")
    })))
}

fn read_http_headers(stream: &mut TcpStream) -> Result<String, ProxyError> {
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while response.len() < 8192 {
        stream.read_exact(&mut byte)?;
        response.push(byte[0]);
        if response.ends_with(b"\r\n\r\n") {
            return Ok(String::from_utf8_lossy(&response).into_owned());
        }
    }
    Err(ProxyError::HandshakeRejected("oversized HTTP response"))
}

/// Convenience helper for typed socket address targets.
pub fn connect_proxy_target(
    endpoint: &ProxyEndpoint,
    address: SocketAddr,
    timeout_ms: u64,
) -> Result<TcpStream, ProxyError> {
    endpoint.connect(&address.ip().to_string(), address.port(), timeout_ms)
}

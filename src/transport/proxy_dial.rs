//! 0-RTT Noise_Npsk0 ProxyDial first flight and anti-SSRF validation.
//!
//! The client packs `[ProxyDial header][inner Noise_IKpsk2 flight 1]` into one
//! single-shot Noise_Npsk0 message encrypted with the proxy's X25519 key and
//! pre-shared proxy key. For native stealth it is wrapped as
//! `H1_proxy + S1_proxy + Noise_Npsk0`; for WebSocket it is one binary frame.

use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

use crate::transport::stealth::{MAGIC_HANDSHAKE_INIT, ReplayFilter, StealthConfig, StealthError};

/// Single-shot proxy dial Noise pattern using ppsk at psk0.
pub const PROXY_NOISE_PATTERN: &str = "Noise_Npsk0_25519_ChaChaPoly_BLAKE2s";
/// ProxyDial wire version.
pub const PROXY_DIAL_VERSION: u8 = 1;
/// Maximum timestamp skew accepted by the proxy.
pub const PROXY_CLOCK_SKEW_MS: u64 = 30_000;
/// Replay window for ProxyDial nonces.
pub const PROXY_REPLAY_SECS: u64 = 60;
/// Maximum inner first-flight bytes carried inside ProxyDial.
pub const MAX_PROXY_DIAL_INNER_BYTES: usize = 64 * 1024;
/// Maximum random padding bytes in the ProxyDial header.
pub const MAX_PROXY_DIAL_PAD_BYTES: usize = 1024;

/// Proxy target protocol: Native Stealth UDP.
pub const PROXY_TARGET_STEALTH_UDP: u8 = 0;
/// Proxy target protocol: Native Stealth TCP.
pub const PROXY_TARGET_STEALTH_TCP: u8 = 1;
/// Proxy target protocol: Noise_IKpsk2 over WebSocket.
pub const PROXY_TARGET_WEBSOCKET: u8 = 2;

/// Address type IPv4 literal.
pub const PROXY_ADDR_IPV4: u8 = 1;
/// Address type IPv6 literal.
pub const PROXY_ADDR_IPV6: u8 = 2;
/// Address type DNS hostname.
pub const PROXY_ADDR_DOMAIN: u8 = 3;

/// ProxyDial errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyDialError {
    Noise(String),
    Stealth(StealthError),
    Io(String),
    InvalidHeader(&'static str),
    TimestampSkew,
    Replay,
    PrivateTarget,
    TargetResolution,
    Handshake(&'static str),
}

impl fmt::Display for ProxyDialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Noise(message) => write!(f, "proxy Noise error: {message}"),
            Self::Stealth(error) => write!(f, "proxy stealth error: {error}"),
            Self::Io(message) => write!(f, "proxy I/O error: {message}"),
            Self::InvalidHeader(reason) => write!(f, "invalid ProxyDial header: {reason}"),
            Self::TimestampSkew => f.write_str("ProxyDial timestamp outside ±30s window"),
            Self::Replay => f.write_str("ProxyDial nonce replayed within 60s"),
            Self::PrivateTarget => {
                f.write_str("ProxyDial target resolves to a private/non-global address")
            }
            Self::TargetResolution => f.write_str("ProxyDial target resolution failed"),
            Self::Handshake(reason) => write!(f, "ProxyDial handshake error: {reason}"),
        }
    }
}

impl std::error::Error for ProxyDialError {}

impl From<std::io::Error> for ProxyDialError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<crate::transport::noise::TransportError> for ProxyDialError {
    fn from(error: crate::transport::noise::TransportError) -> Self {
        Self::Noise(error.to_string())
    }
}

impl From<snow::Error> for ProxyDialError {
    fn from(error: snow::Error) -> Self {
        Self::Noise(error.to_string())
    }
}

impl From<StealthError> for ProxyDialError {
    fn from(error: StealthError) -> Self {
        Self::Stealth(error)
    }
}

/// Decoded ProxyDial header fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyDialHeader {
    pub version: u8,
    pub target_proto: u8,
    pub timestamp_ms: u64,
    pub nonce: [u8; 16],
    pub target_pk: [u8; 32],
    pub target_port: u16,
    pub addr_type: u8,
    pub target_addr: String,
    pub inner_len: u32,
    pub random_pad: Vec<u8>,
}

impl Default for ProxyDialHeader {
    fn default() -> Self {
        Self {
            version: PROXY_DIAL_VERSION,
            target_proto: PROXY_TARGET_WEBSOCKET,
            timestamp_ms: 0,
            nonce: [0u8; 16],
            target_pk: [0u8; 32],
            target_port: 0,
            addr_type: PROXY_ADDR_DOMAIN,
            target_addr: String::new(),
            inner_len: 0,
            random_pad: Vec::new(),
        }
    }
}

impl ProxyDialHeader {
    /// Build a header for `target_addr`, deriving `addr_type` from the
    /// literal, with a fresh random nonce.
    pub fn new(
        target_proto: u8,
        target_pk: [u8; 32],
        target_port: u16,
        target_addr: impl Into<String>,
        timestamp_ms: u64,
    ) -> Self {
        let target_addr = target_addr.into();
        let addr_type = if target_addr.parse::<Ipv4Addr>().is_ok() {
            PROXY_ADDR_IPV4
        } else if target_addr.parse::<Ipv6Addr>().is_ok() {
            PROXY_ADDR_IPV6
        } else {
            PROXY_ADDR_DOMAIN
        };
        let mut nonce = [0u8; 16];
        let _ = getrandom::getrandom(&mut nonce);
        Self {
            version: PROXY_DIAL_VERSION,
            target_proto,
            timestamp_ms,
            nonce,
            target_pk,
            target_port,
            addr_type,
            target_addr,
            inner_len: 0,
            random_pad: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), ProxyDialError> {
        if self.version != PROXY_DIAL_VERSION {
            return Err(ProxyDialError::InvalidHeader("version"));
        }
        if self.target_proto > PROXY_TARGET_WEBSOCKET {
            return Err(ProxyDialError::InvalidHeader("target_proto"));
        }
        if self.timestamp_ms == 0 || self.nonce == [0u8; 16] || self.target_pk == [0u8; 32] {
            return Err(ProxyDialError::InvalidHeader("dial ids"));
        }
        if self.target_port == 0 || self.target_addr.is_empty() || self.target_addr.len() > 255 {
            return Err(ProxyDialError::InvalidHeader("target"));
        }
        if self
            .target_addr
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        {
            return Err(ProxyDialError::InvalidHeader("target_addr"));
        }
        match self.addr_type {
            PROXY_ADDR_IPV4 => {
                self.target_addr
                    .parse::<Ipv4Addr>()
                    .map_err(|_| ProxyDialError::InvalidHeader("ipv4"))?;
            }
            PROXY_ADDR_IPV6 => {
                self.target_addr
                    .parse::<Ipv6Addr>()
                    .map_err(|_| ProxyDialError::InvalidHeader("ipv6"))?;
            }
            PROXY_ADDR_DOMAIN => {
                if self.target_addr.parse::<IpAddr>().is_ok() {
                    return Err(ProxyDialError::InvalidHeader("domain"));
                }
            }
            _ => return Err(ProxyDialError::InvalidHeader("addr_type")),
        }
        if self.inner_len as usize > MAX_PROXY_DIAL_INNER_BYTES {
            return Err(ProxyDialError::InvalidHeader("inner_len"));
        }
        if self.random_pad.len() > MAX_PROXY_DIAL_PAD_BYTES {
            return Err(ProxyDialError::InvalidHeader("random_pad"));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProxyDialError> {
        self.validate()?;
        let addr = self.target_addr.as_bytes();
        let mut out = Vec::with_capacity(63 + addr.len() + 4 + 2 + self.random_pad.len());
        out.push(self.version);
        out.push(self.target_proto);
        out.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.target_pk);
        out.extend_from_slice(&self.target_port.to_le_bytes());
        out.push(self.addr_type);
        out.extend_from_slice(&(addr.len() as u16).to_le_bytes());
        out.extend_from_slice(addr);
        out.extend_from_slice(&self.inner_len.to_le_bytes());
        out.extend_from_slice(&(self.random_pad.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.random_pad);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), ProxyDialError> {
        if bytes.len() < 63 {
            return Err(ProxyDialError::InvalidHeader("short header"));
        }
        let version = bytes[0];
        let target_proto = bytes[1];
        let timestamp_ms = u64::from_le_bytes(bytes[2..10].try_into().unwrap());
        let nonce: [u8; 16] = bytes[10..26].try_into().unwrap();
        let target_pk: [u8; 32] = bytes[26..58].try_into().unwrap();
        let target_port = u16::from_le_bytes(bytes[58..60].try_into().unwrap());
        let addr_type = bytes[60];
        let addr_len = u16::from_le_bytes(bytes[61..63].try_into().unwrap()) as usize;
        let addr_end = 63usize
            .checked_add(addr_len)
            .filter(|end| end.checked_add(6).is_some_and(|end2| end2 <= bytes.len()))
            .ok_or(ProxyDialError::InvalidHeader("short header"))?;
        let target_addr = std::str::from_utf8(&bytes[63..addr_end])
            .map_err(|_| ProxyDialError::InvalidHeader("target utf8"))?
            .to_owned();
        let inner_len = u32::from_le_bytes(bytes[addr_end..addr_end + 4].try_into().unwrap());
        let pad_len =
            u16::from_le_bytes(bytes[addr_end + 4..addr_end + 6].try_into().unwrap()) as usize;
        let pad_end = addr_end
            .checked_add(6)
            .and_then(|pos| pos.checked_add(pad_len))
            .filter(|end| *end <= bytes.len())
            .ok_or(ProxyDialError::InvalidHeader("short padding"))?;
        let random_pad = bytes[addr_end + 6..pad_end].to_vec();
        let header = Self {
            version,
            target_proto,
            timestamp_ms,
            nonce,
            target_pk,
            target_port,
            addr_type,
            target_addr,
            inner_len,
            random_pad,
        };
        header.validate()?;
        Ok((header, pad_end))
    }
}

/// 60-second Bloom replay guard for ProxyDial nonces.
pub struct ProxyReplayGuard {
    filter: ReplayFilter,
}

impl Default for ProxyReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyReplayGuard {
    pub fn new() -> Self {
        Self {
            filter: ReplayFilter::new(),
        }
    }

    /// Returns `true` when `nonce` is fresh and recorded for the 60s window.
    pub fn check_and_insert(&mut self, nonce: &[u8; 16], now_ms: u64) -> bool {
        let digest = blake3::hash(nonce);
        self.filter
            .check_and_insert(digest.as_bytes(), now_ms / 1000)
    }

    /// Record a Noise_IKpsk2 Flight-1 ephemeral public key in the same 60s
    /// Bloom window used for ProxyDial nonces.
    pub fn check_ephemeral_key(&mut self, ephemeral: &[u8; 32], now_ms: u64) -> bool {
        self.filter.check_and_insert(ephemeral, now_ms / 1000)
    }
}

/// Whether an IP address is globally routable (anti-SSRF predicate).
pub fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_global_ipv4(ip),
        IpAddr::V6(ip) => is_global_ipv6(ip),
    }
}

fn is_global_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
    {
        return false;
    }
    if octets[0] == 0 || octets[0] >= 240 {
        return false;
    }
    // 100.64.0.0/10 carrier-grade NAT.
    if octets[0] == 100 && (octets[1] & 0xc0) == 64 {
        return false;
    }
    // 192.0.0.0/24 IETF protocol assignments.
    if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
        return false;
    }
    // 198.18.0.0/15 benchmark networks.
    if octets[0] == 198 && (octets[1] & 0xfe) == 18 {
        return false;
    }
    true
}

fn is_global_ipv6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    if let Some(embedded) = ip.to_ipv4_mapped() {
        return is_global_ipv4(embedded);
    }
    // fc00::/7 unique local.
    if (segments[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // fe80::/10 link local.
    if (segments[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // 2001:db8::/32 documentation and 100::/64 discard-only.
    if segments[0] == 0x2001 && segments[1] == 0x0db8 {
        return false;
    }
    if segments[0] == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0 {
        return false;
    }
    true
}

/// Resolve and validate a ProxyDial target under anti-SSRF policy.
pub fn resolve_proxy_target(
    header: &ProxyDialHeader,
    allow_private_targets: bool,
) -> Result<SocketAddr, ProxyDialError> {
    header.validate()?;
    resolve_target_spec(
        header.addr_type,
        &header.target_addr,
        header.target_port,
        allow_private_targets,
    )
}

/// Resolve one explicit (addr_type, addr, port) target under anti-SSRF policy.
pub fn resolve_target_spec(
    addr_type: u8,
    target_addr: &str,
    target_port: u16,
    allow_private_targets: bool,
) -> Result<SocketAddr, ProxyDialError> {
    if target_port == 0 || target_addr.is_empty() || target_addr.len() > 255 {
        return Err(ProxyDialError::InvalidHeader("target"));
    }
    match addr_type {
        PROXY_ADDR_IPV4 => {
            let ip = target_addr
                .parse::<Ipv4Addr>()
                .map_err(|_| ProxyDialError::InvalidHeader("ipv4"))?;
            let ip = IpAddr::V4(ip);
            if !allow_private_targets && !is_global_ip(ip) {
                return Err(ProxyDialError::PrivateTarget);
            }
            Ok(SocketAddr::new(ip, target_port))
        }
        PROXY_ADDR_IPV6 => {
            let ip = target_addr
                .parse::<Ipv6Addr>()
                .map_err(|_| ProxyDialError::InvalidHeader("ipv6"))?;
            let ip = IpAddr::V6(ip);
            if !allow_private_targets && !is_global_ip(ip) {
                return Err(ProxyDialError::PrivateTarget);
            }
            Ok(SocketAddr::new(ip, target_port))
        }
        PROXY_ADDR_DOMAIN => {
            if target_addr.parse::<IpAddr>().is_ok() {
                return Err(ProxyDialError::InvalidHeader("domain"));
            }
            let addresses: Vec<SocketAddr> = (target_addr, target_port)
                .to_socket_addrs()
                .map_err(|_| ProxyDialError::TargetResolution)?
                .collect();
            if addresses.is_empty() {
                return Err(ProxyDialError::TargetResolution);
            }
            if !allow_private_targets && addresses.iter().any(|address| !is_global_ip(address.ip()))
            {
                return Err(ProxyDialError::PrivateTarget);
            }
            Ok(addresses[0])
        }
        _ => Err(ProxyDialError::InvalidHeader("addr_type")),
    }
}

/// Validate timestamp, replay, SSRF, and resolve the target address.
pub fn validate_proxy_header(
    header: &ProxyDialHeader,
    now_ms: u64,
    replay: &mut ProxyReplayGuard,
    allow_private_targets: bool,
) -> Result<SocketAddr, ProxyDialError> {
    header.validate()?;
    if now_ms.abs_diff(header.timestamp_ms) > PROXY_CLOCK_SKEW_MS {
        return Err(ProxyDialError::TimestampSkew);
    }
    let address = resolve_proxy_target(header, allow_private_targets)?;
    if !replay.check_and_insert(&header.nonce, now_ms) {
        return Err(ProxyDialError::Replay);
    }
    Ok(address)
}

fn encode_dial_plaintext(
    header: &ProxyDialHeader,
    inner_flight_1: &[u8],
) -> Result<Vec<u8>, ProxyDialError> {
    if inner_flight_1.is_empty() || inner_flight_1.len() > MAX_PROXY_DIAL_INNER_BYTES {
        return Err(ProxyDialError::InvalidHeader("inner_len"));
    }
    let mut header = header.clone();
    header.inner_len = inner_flight_1.len() as u32;
    let mut plain = header.encode()?;
    plain.extend_from_slice(inner_flight_1);
    Ok(plain)
}

fn decode_dial_plaintext(plain: &[u8]) -> Result<(ProxyDialHeader, Vec<u8>), ProxyDialError> {
    let (header, consumed) = ProxyDialHeader::decode(plain)?;
    if header.inner_len == 0 {
        return Err(ProxyDialError::InvalidHeader("inner_len"));
    }
    let end = consumed
        .checked_add(header.inner_len as usize)
        .filter(|end| *end == plain.len())
        .ok_or(ProxyDialError::InvalidHeader("inner length mismatch"))?;
    Ok((header, plain[consumed..end].to_vec()))
}

/// Encrypt `[header][inner flight 1]` in one single-shot Noise_Npsk0 message.
pub fn build_proxy_dial_message(
    proxy_public_key: &[u8; 32],
    ppsk: &[u8; 32],
    header: &ProxyDialHeader,
    inner_flight_1: &[u8],
) -> Result<Vec<u8>, ProxyDialError> {
    let plain = encode_dial_plaintext(header, inner_flight_1)?;
    let params = PROXY_NOISE_PATTERN
        .parse()
        .map_err(|error| ProxyDialError::Noise(format!("{error:?}")))?;
    let mut handshake = snow::Builder::new(params)
        .remote_public_key(proxy_public_key)
        .psk(0, ppsk)
        .build_initiator()?;
    let mut message = vec![0u8; plain.len() + 128];
    let len = handshake.write_message(&plain, &mut message)?;
    message.truncate(len);
    Ok(message)
}

/// Decrypt and parse a single-shot Noise_Npsk0 ProxyDial message.
pub fn open_proxy_dial_message(
    proxy_private_key: &[u8; 32],
    ppsk: &[u8; 32],
    message: &[u8],
) -> Result<(ProxyDialHeader, Vec<u8>), ProxyDialError> {
    if message.len() < 48 || message.len() > MAX_PROXY_DIAL_INNER_BYTES + 4096 {
        return Err(ProxyDialError::InvalidHeader("message length"));
    }
    let params = PROXY_NOISE_PATTERN
        .parse()
        .map_err(|error| ProxyDialError::Noise(format!("{error:?}")))?;
    let mut handshake = snow::Builder::new(params)
        .local_private_key(proxy_private_key)
        .psk(0, ppsk)
        .build_responder()?;
    let mut plain = vec![0u8; MAX_PROXY_DIAL_INNER_BYTES + 2048];
    let len = handshake.read_message(message, &mut plain)?;
    plain.truncate(len);
    decode_dial_plaintext(&plain)
}

/// Native Stealth first flight: `H1_proxy + S1_proxy junk + Noise_Npsk0`.
pub fn build_native_first_flight(
    proxy_stealth: &StealthConfig,
    proxy_public_key: &[u8; 32],
    ppsk: &[u8; 32],
    header: &ProxyDialHeader,
    inner_flight_1: &[u8],
) -> Result<Vec<u8>, ProxyDialError> {
    let message = build_proxy_dial_message(proxy_public_key, ppsk, header, inner_flight_1)?;
    let junk = proxy_stealth.random_junk(proxy_stealth.s1 as usize)?;
    let mut packet = Vec::with_capacity(4 + junk.len() + message.len());
    packet.extend_from_slice(&proxy_stealth.magic[MAGIC_HANDSHAKE_INIT].to_le_bytes());
    packet.extend_from_slice(&junk);
    packet.extend_from_slice(&message);
    Ok(packet)
}

/// Strip native proxy H1/S1 and decrypt the Noise_Npsk0 ProxyDial message.
pub fn open_native_first_flight(
    proxy_stealth: &StealthConfig,
    proxy_private_key: &[u8; 32],
    ppsk: &[u8; 32],
    packet: &[u8],
) -> Result<(ProxyDialHeader, Vec<u8>), ProxyDialError> {
    if packet.len() < 4 + proxy_stealth.s1 as usize {
        return Err(ProxyDialError::InvalidHeader("short native first flight"));
    }
    if packet[..4] != proxy_stealth.magic[MAGIC_HANDSHAKE_INIT].to_le_bytes() {
        return Err(ProxyDialError::InvalidHeader("proxy magic"));
    }
    let body = &packet[4 + proxy_stealth.s1 as usize..];
    open_proxy_dial_message(proxy_private_key, ppsk, body)
}

/// WebSocket first flight is the raw single-shot Noise_Npsk0 message.
pub fn build_websocket_first_flight(
    proxy_public_key: &[u8; 32],
    ppsk: &[u8; 32],
    header: &ProxyDialHeader,
    inner_flight_1: &[u8],
) -> Result<Vec<u8>, ProxyDialError> {
    build_proxy_dial_message(proxy_public_key, ppsk, header, inner_flight_1)
}

/// Decrypt a WebSocket ProxyDial first-flight binary frame.
pub fn open_websocket_first_flight(
    proxy_private_key: &[u8; 32],
    ppsk: &[u8; 32],
    message: &[u8],
) -> Result<(ProxyDialHeader, Vec<u8>), ProxyDialError> {
    open_proxy_dial_message(proxy_private_key, ppsk, message)
}

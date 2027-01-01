//! AmneziaWG-grade per-relay DPI stealth parameters, invite URI, and framing.
//!
//! The relay URI embeds randomized magic headers, handshake padding lengths,
//! pre-handshake junk packet parameters, and a benign mimic template so no two
//! volunteer relays share the same wire signature.

use core::fmt;

/// Handshake-init magic header index.
pub const MAGIC_HANDSHAKE_INIT: usize = 0;
/// Handshake-response magic header index.
pub const MAGIC_HANDSHAKE_RESPONSE: usize = 1;
/// 0-RTT resume magic header index.
pub const MAGIC_RESUME: usize = 2;
/// Multiplexed data magic header index.
pub const MAGIC_DATA: usize = 3;

pub const MIN_PADDING: u16 = 15;
pub const MAX_PADDING: u16 = 150;
pub const MIN_JUNK_COUNT: u8 = 2;
pub const MAX_JUNK_COUNT: u8 = 5;
pub const MIN_JUNK_LEN: u16 = 64;
pub const MAX_JUNK_LEN: u16 = 512;
pub const FRAME_HEADER_LEN: usize = 8;
pub const RESUME_BODY_LEN: usize = 24;
pub const RESUME_PACKET_LEN: usize = 28;
pub const SYNC_SLICE_LEN: usize = 40;

pub const FRAME_TYPE_DATA: u8 = 0x01;
pub const FRAME_TYPE_SYNC_SLICE: u8 = 0x02;
pub const FRAME_TYPE_RESUME: u8 = 0x03;
/// Raw immutable archive chunk fragment (does not go through JSON/hex APIs).
pub const FRAME_TYPE_ARCHIVE_CHUNK: u8 = 0x04;
pub const FRAME_FLAG_MASKED_LENGTH: u8 = 0x01;

/// Benign first-packet template names accepted in `i1=`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MimicTemplate {
    Quic,
    Stun,
    Dns,
}

impl MimicTemplate {
    pub fn name(self) -> &'static str {
        match self {
            Self::Quic => "quic",
            Self::Stun => "stun",
            Self::Dns => "dns",
        }
    }

    pub fn parse(name: &str) -> Result<Self, StealthError> {
        match name.to_ascii_lowercase().as_str() {
            "quic" | "quic_initial" => Ok(Self::Quic),
            "stun" => Ok(Self::Stun),
            "dns" => Ok(Self::Dns),
            _ => Err(StealthError::InvalidUri("unknown mimic template")),
        }
    }

    pub fn prefix(self) -> &'static [u8] {
        match self {
            // Long-header QUIC Initial, fixed bit set.
            Self::Quic => &[0xc3, 0x00, 0x00, 0x00, 0x01, 0x08],
            // STUN Binding Request with magic cookie.
            Self::Stun => &[0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42],
            // DNS standard query header.
            Self::Dns => &[0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00],
        }
    }
}

/// Per-listener steady-state transport cipher mode.
///
/// `ChaChaPoly` is the default full Noise transport encryption. `None` is
/// auth-only: handshake Flights 1/2 are still full Noise_IKpsk2 (bound by the
/// prologue cipher byte) but steady-state frames are raw binary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CipherMode {
    None,
    #[default]
    ChaChaPoly,
}

impl CipherMode {
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::None => 0x00,
            Self::ChaChaPoly => 0x01,
        }
    }

    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::None),
            0x01 => Some(Self::ChaChaPoly),
            _ => None,
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "none" | "0" | "c0" | "auth" | "auth-only" => Some(Self::None),
            "chachapoly" | "chacha" | "1" | "c1" | "full" => Some(Self::ChaChaPoly),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ChaChaPoly => "chachapoly",
        }
    }

    pub const fn uri_value(self) -> &'static str {
        match self {
            Self::None => "0",
            Self::ChaChaPoly => "1",
        }
    }

    pub const fn is_default(self) -> bool {
        matches!(self, Self::ChaChaPoly)
    }
}

/// Per-relay randomized stealth configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthConfig {
    /// H1, H2, H3, H4 random u32 magic identifiers.
    pub magic: [u32; 4],
    /// S1: random junk bytes prepended to handshake Init.
    pub s1: u16,
    /// S2: random junk bytes prepended to handshake Response.
    pub s2: u16,
    /// Jc: number of pre-handshake junk packets.
    pub junk_count: u8,
    /// Jmin: minimum junk packet length.
    pub junk_min: u16,
    /// Jmax: maximum junk packet length.
    pub junk_max: u16,
    /// I1: benign protocol template for junk packets.
    pub mimic: MimicTemplate,
}

impl StealthConfig {
    /// Generate fresh randomized stealth parameters.
    pub fn generate() -> Result<Self, StealthError> {
        let mut random = [0u8; 32];
        getrandom::getrandom(&mut random).map_err(|_| StealthError::Random)?;
        let mut words = [0u32; 8];
        for (word, chunk) in words.iter_mut().zip(random.chunks_exact(4)) {
            *word = u32::from_le_bytes(chunk.try_into().unwrap());
        }
        if words.contains(&0) {
            words[0] |= 1;
        }
        let s1 = MIN_PADDING + (words[4] % (MAX_PADDING - MIN_PADDING + 1) as u32) as u16;
        let s2 = MIN_PADDING + (words[5] % (MAX_PADDING - MIN_PADDING + 1) as u32) as u16;
        let junk_count =
            MIN_JUNK_COUNT + (words[6] % (MAX_JUNK_COUNT - MIN_JUNK_COUNT + 1) as u32) as u8;
        let junk_min = MIN_JUNK_LEN + (words[7] % 64) as u16;
        let junk_max = junk_min + 64 + ((words[7] >> 16) % 128) as u16;
        let mimic = [MimicTemplate::Quic, MimicTemplate::Stun, MimicTemplate::Dns]
            [(words[4] >> 8) as usize % 3];
        Ok(Self {
            magic: [words[0], words[1], words[2], words[3]],
            s1,
            s2,
            junk_count,
            junk_min,
            junk_max,
            mimic,
        })
    }

    pub fn random_junk(&self, len: usize) -> Result<Vec<u8>, StealthError> {
        let mut bytes = vec![0u8; len];
        getrandom::getrandom(&mut bytes).map_err(|_| StealthError::Random)?;
        let prefix = self.mimic.prefix();
        let copy_len = pristine_prefix_len(prefix, len);
        bytes[..copy_len].copy_from_slice(&prefix[..copy_len]);
        Ok(bytes)
    }

    /// Build the Jc pre-handshake junk packets.
    pub fn pre_handshake_junk(&self) -> Result<Vec<Vec<u8>>, StealthError> {
        let mut packets = Vec::with_capacity(self.junk_count as usize);
        for index in 0..self.junk_count {
            let span = (self.junk_max - self.junk_min + 1) as usize;
            let len = self.junk_min as usize + index as usize % span;
            packets.push(self.random_junk(len)?);
        }
        Ok(packets)
    }

    pub fn uri_component(&self) -> String {
        format!(
            "h={:x},{:x},{:x},{:x}&s={},{}&j={},{},{}&i1={}",
            self.magic[0],
            self.magic[1],
            self.magic[2],
            self.magic[3],
            self.s1,
            self.s2,
            self.junk_count,
            self.junk_min,
            self.junk_max,
            self.mimic.name()
        )
    }

    pub fn parse_query(query: &str) -> Result<(Self, Option<[u8; 32]>), StealthError> {
        let mut psk = None;
        let mut magic = [None; 4];
        let mut s = None;
        let mut j = None;
        let mut mimic = None;
        for pair in query.split('&') {
            let (key, value) = pair
                .split_once('=')
                .ok_or(StealthError::InvalidUri("malformed query parameter"))?;
            match key {
                "pk" => {
                    let _ = decode_b64url_32(value)?;
                }
                "psk" => psk = Some(decode_b64url_32(value)?),
                "h" => {
                    let parts: Vec<&str> = value.split(',').collect();
                    if parts.len() != 4 {
                        return Err(StealthError::InvalidUri("h must have four values"));
                    }
                    for (slot, part) in magic.iter_mut().zip(parts) {
                        let cleaned = part.trim_start_matches("0x");
                        *slot = Some(
                            u32::from_str_radix(cleaned, 16)
                                .ok()
                                .filter(|value| *value != 0)
                                .ok_or(StealthError::InvalidUri("invalid magic header"))?,
                        );
                    }
                }
                "s" => {
                    let parts: Vec<&str> = value.split(',').collect();
                    if parts.len() != 2 {
                        return Err(StealthError::InvalidUri("s must have two values"));
                    }
                    s = Some((
                        parts[0]
                            .parse()
                            .map_err(|_| StealthError::InvalidUri("invalid s1"))?,
                        parts[1]
                            .parse()
                            .map_err(|_| StealthError::InvalidUri("invalid s2"))?,
                    ));
                }
                "j" => {
                    let parts: Vec<&str> = value.split(',').collect();
                    if parts.len() != 3 {
                        return Err(StealthError::InvalidUri("j must have three values"));
                    }
                    j = Some((
                        parts[0]
                            .parse()
                            .map_err(|_| StealthError::InvalidUri("invalid jc"))?,
                        parts[1]
                            .parse()
                            .map_err(|_| StealthError::InvalidUri("invalid jmin"))?,
                        parts[2]
                            .parse()
                            .map_err(|_| StealthError::InvalidUri("invalid jmax"))?,
                    ));
                }
                "i1" => mimic = Some(MimicTemplate::parse(value)?),
                _ => {}
            }
        }
        let magic = [
            magic[0].ok_or(StealthError::InvalidUri("missing h1"))?,
            magic[1].ok_or(StealthError::InvalidUri("missing h2"))?,
            magic[2].ok_or(StealthError::InvalidUri("missing h3"))?,
            magic[3].ok_or(StealthError::InvalidUri("missing h4"))?,
        ];
        let (s1, s2) = s.ok_or(StealthError::InvalidUri("missing s"))?;
        let (junk_count, junk_min, junk_max) = j.ok_or(StealthError::InvalidUri("missing j"))?;
        if !(MIN_PADDING..=MAX_PADDING).contains(&s1)
            || !(MIN_PADDING..=MAX_PADDING).contains(&s2)
            || !(MIN_JUNK_COUNT..=MAX_JUNK_COUNT).contains(&junk_count)
            || junk_min > junk_max
        {
            return Err(StealthError::InvalidUri("stealth parameter out of range"));
        }
        Ok((
            Self {
                magic,
                s1,
                s2,
                junk_count,
                junk_min,
                junk_max,
                mimic: mimic.unwrap_or(MimicTemplate::Quic),
            },
            psk,
        ))
    }
}

fn pristine_prefix_len(prefix: &[u8], len: usize) -> usize {
    prefix.len().min(len)
}

/// Relay configuration generated by `toloo-server keygen`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayConfig {
    pub host: String,
    pub port: u16,
    pub private_key: [u8; 32],
    pub public_key: [u8; 32],
    pub psk: [u8; 32],
    pub stealth: StealthConfig,
}

impl RelayConfig {
    pub fn generate(host: impl Into<String>, port: u16) -> Result<Self, StealthError> {
        let mut private_key = [0u8; 32];
        let mut psk = [0u8; 32];
        getrandom::getrandom(&mut private_key).map_err(|_| StealthError::Random)?;
        getrandom::getrandom(&mut psk).map_err(|_| StealthError::Random)?;
        let public_key = x25519_dalek::x25519(private_key, x25519_dalek::X25519_BASEPOINT_BYTES);
        Ok(Self {
            host: host.into(),
            port,
            private_key,
            public_key,
            psk,
            stealth: StealthConfig::generate()?,
        })
    }

    pub fn invite_uri(&self) -> String {
        self.invite_uri_with_cipher(CipherMode::ChaChaPoly)
    }

    pub fn invite_uri_with_cipher(&self, cipher: CipherMode) -> String {
        let cipher_tag = if cipher.is_default() {
            String::new()
        } else {
            format!("&c={}", cipher.uri_value())
        };
        format!(
            "fanak://relay/{}:{}?pk={}&psk={}&{}{}",
            format_host(&self.host),
            self.port,
            encode_b64url(&self.public_key),
            encode_b64url(&self.psk),
            self.stealth.uri_component(),
            cipher_tag
        )
    }

    /// Invite URI for the same key material when serving the proxy role.
    pub fn proxy_invite_uri(&self, transport: UriTransport) -> String {
        self.proxy_invite_uri_with_cipher(transport, CipherMode::ChaChaPoly)
    }

    pub fn proxy_invite_uri_with_cipher(
        &self,
        transport: UriTransport,
        cipher: CipherMode,
    ) -> String {
        ProxyUri {
            host: self.host.clone(),
            port: self.port,
            public_key: self.public_key,
            ppsk: self.psk,
            stealth: self.stealth.clone(),
            transport,
            cipher,
        }
        .invite_uri()
    }

    pub fn to_key_file(&self) -> String {
        format!(
            "version=1\nhost={}\nport={}\nprivate_key={}\npsk={}\n{}\n",
            self.host,
            self.port,
            encode_b64url(&self.private_key),
            encode_b64url(&self.psk),
            self.stealth.uri_component()
        )
    }

    pub fn from_key_file(input: &str) -> Result<Self, StealthError> {
        let mut host = None;
        let mut port = None;
        let mut private_key = None;
        let mut psk = None;
        let mut stealth_query = String::new();
        for line in input.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or(StealthError::InvalidUri("invalid key file line"))?;
            match key {
                "host" => host = Some(value.to_string()),
                "port" => {
                    port = Some(
                        value
                            .parse()
                            .map_err(|_| StealthError::InvalidUri("invalid port"))?,
                    )
                }
                "private_key" => private_key = Some(decode_b64url_32(value)?),
                "psk" => psk = Some(decode_b64url_32(value)?),
                "h" | "s" | "j" | "i1" => {
                    if !stealth_query.is_empty() {
                        stealth_query.push('&');
                    }
                    stealth_query.push_str(line);
                }
                _ => {}
            }
        }
        let private_key = private_key.ok_or(StealthError::InvalidUri("missing private_key"))?;
        let psk = psk.ok_or(StealthError::InvalidUri("missing psk"))?;
        let (stealth, _) = StealthConfig::parse_query(&stealth_query)?;
        let public_key = x25519_dalek::x25519(private_key, x25519_dalek::X25519_BASEPOINT_BYTES);
        Ok(Self {
            host: host.ok_or(StealthError::InvalidUri("missing host"))?,
            port: port.ok_or(StealthError::InvalidUri("missing port"))?,
            private_key,
            public_key,
            psk,
            stealth,
        })
    }
}

/// Parsed client-side relay invite URI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayUri {
    pub host: String,
    pub port: u16,
    pub public_key: [u8; 32],
    pub psk: [u8; 32],
    pub stealth: StealthConfig,
    pub cipher: CipherMode,
}

impl RelayUri {
    pub fn parse(uri: &str) -> Result<Self, StealthError> {
        let rest = uri
            .strip_prefix("fanak://relay/")
            .or_else(|| uri.strip_prefix("toloo://relay/"))
            .ok_or(StealthError::InvalidUri(
                "URI must start with fanak://relay/",
            ))?;
        let (authority, query) = rest
            .split_once('?')
            .ok_or(StealthError::InvalidUri("missing URI query"))?;
        let (host, port) = split_host_port(authority)?;
        let (stealth, psk) = StealthConfig::parse_query(query)?;
        let psk = psk.ok_or(StealthError::InvalidUri("missing psk"))?;
        // Parse pk again: StealthConfig ignores it, so read it here.
        let public_key = query
            .split('&')
            .find_map(|pair| pair.strip_prefix("pk="))
            .ok_or(StealthError::InvalidUri("missing pk"))?;
        let public_key = decode_b64url_32(public_key)?;
        let cipher = parse_cipher_query(query)?;
        Ok(Self {
            host,
            port,
            public_key,
            psk,
            stealth,
            cipher,
        })
    }

    pub fn invite_uri(&self) -> String {
        let cipher_tag = if self.cipher.is_default() {
            String::new()
        } else {
            format!("&c={}", self.cipher.uri_value())
        };
        format!(
            "fanak://relay/{}:{}?pk={}&psk={}&{}{}",
            format_host(&self.host),
            self.port,
            encode_b64url(&self.public_key),
            encode_b64url(&self.psk),
            self.stealth.uri_component(),
            cipher_tag
        )
    }
}

/// Transport scheme selected by a unified `fanak://` URI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UriTransport {
    StealthUdp,
    StealthTcp,
    WebSocket,
}

impl UriTransport {
    pub fn parse(value: &str) -> Result<Self, StealthError> {
        match value.to_ascii_lowercase().as_str() {
            "udp" | "stealth-udp" | "stealth_udp" => Ok(Self::StealthUdp),
            "tcp" | "stealth" | "stealth-tcp" | "stealth_tcp" => Ok(Self::StealthTcp),
            "ws" | "wss" | "websocket" => Ok(Self::WebSocket),
            _ => Err(StealthError::InvalidUri("unknown transport scheme")),
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::StealthUdp => "udp",
            Self::StealthTcp => "tcp",
            Self::WebSocket => "ws",
        }
    }
}

/// Parsed client-side proxy invite URI (`fanak://proxy/...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyUri {
    pub host: String,
    pub port: u16,
    pub public_key: [u8; 32],
    pub ppsk: [u8; 32],
    pub stealth: StealthConfig,
    pub transport: UriTransport,
    pub cipher: CipherMode,
}

impl ProxyUri {
    pub fn parse(uri: &str) -> Result<Self, StealthError> {
        let rest = uri
            .strip_prefix("fanak://proxy/")
            .or_else(|| uri.strip_prefix("toloo://proxy/"))
            .ok_or(StealthError::InvalidUri(
                "URI must start with fanak://proxy/",
            ))?;
        let (authority, query) = rest
            .split_once('?')
            .ok_or(StealthError::InvalidUri("missing URI query"))?;
        let (host, port) = split_host_port(authority)?;
        let mut public_key = None;
        let mut ppsk = None;
        let mut transport = UriTransport::StealthTcp;
        let mut cipher = CipherMode::ChaChaPoly;
        let mut has_stealth = false;
        let mut stealth_query = Vec::new();
        for pair in query.split('&') {
            let (key, value) = pair
                .split_once('=')
                .ok_or(StealthError::InvalidUri("malformed query parameter"))?;
            match key {
                "pk" => public_key = Some(decode_b64url_32(value)?),
                "ppsk" | "psk" => ppsk = Some(decode_b64url_32(value)?),
                "t" | "transport" | "proto" => transport = UriTransport::parse(value)?,
                "c" | "cipher" => {
                    cipher = CipherMode::parse(value)
                        .ok_or(StealthError::InvalidUri("unknown cipher mode"))?;
                }
                "h" | "s" | "j" | "i1" => {
                    has_stealth = true;
                    stealth_query.push(pair);
                }
                _ => {}
            }
        }
        let public_key = public_key.ok_or(StealthError::InvalidUri("missing pk"))?;
        let ppsk = ppsk.ok_or(StealthError::InvalidUri("missing ppsk"))?;
        let stealth = if has_stealth {
            let joined = stealth_query.join("&");
            StealthConfig::parse_query(&joined)?.0
        } else if transport == UriTransport::WebSocket {
            StealthConfig::generate()?
        } else {
            return Err(StealthError::InvalidUri("missing stealth parameters"));
        };
        Ok(Self {
            host,
            port,
            public_key,
            ppsk,
            stealth,
            transport,
            cipher,
        })
    }

    pub fn invite_uri(&self) -> String {
        let cipher_tag = if self.cipher.is_default() {
            String::new()
        } else {
            format!("&c={}", self.cipher.uri_value())
        };
        format!(
            "fanak://proxy/{}:{}?pk={}&ppsk={}&t={}&{}{}",
            format_host(&self.host),
            self.port,
            encode_b64url(&self.public_key),
            encode_b64url(&self.ppsk),
            self.transport.name(),
            self.stealth.uri_component(),
            cipher_tag
        )
    }
}

/// Unified `fanak://relay/...` and `fanak://proxy/...` URI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TolooUri {
    Relay(RelayUri),
    Proxy(ProxyUri),
}

impl TolooUri {
    pub fn parse(uri: &str) -> Result<Self, StealthError> {
        if uri.starts_with("fanak://relay/") || uri.starts_with("toloo://relay/") {
            Ok(Self::Relay(RelayUri::parse(uri)?))
        } else if uri.starts_with("fanak://proxy/") || uri.starts_with("toloo://proxy/") {
            Ok(Self::Proxy(ProxyUri::parse(uri)?))
        } else {
            Err(StealthError::InvalidUri(
                "URI must start with fanak://relay/ or fanak://proxy/",
            ))
        }
    }

    pub fn invite_uri(&self) -> String {
        match self {
            Self::Relay(uri) => uri.invite_uri(),
            Self::Proxy(uri) => uri.invite_uri(),
        }
    }
}

fn parse_cipher_query(query: &str) -> Result<CipherMode, StealthError> {
    for pair in query.split('&') {
        if let Some(value) = pair
            .strip_prefix("c=")
            .or_else(|| pair.strip_prefix("cipher="))
        {
            return CipherMode::parse(value).ok_or(StealthError::InvalidUri("unknown cipher mode"));
        }
    }
    Ok(CipherMode::ChaChaPoly)
}

fn format_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn split_host_port(authority: &str) -> Result<(String, u16), StealthError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or(StealthError::InvalidUri("unclosed IPv6 bracket"))?;
        let host = rest[..end].to_string();
        let port = rest[end + 1..]
            .strip_prefix(':')
            .ok_or(StealthError::InvalidUri("missing port"))?
            .parse()
            .map_err(|_| StealthError::InvalidUri("invalid port"))?;
        return Ok((host, port));
    }
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or(StealthError::InvalidUri("missing port"))?;
    Ok((
        host.to_string(),
        port.parse()
            .map_err(|_| StealthError::InvalidUri("invalid port"))?,
    ))
}

/// 8-byte multiplexed frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub frame_type: u8,
    pub stream_id: u16,
    pub payload_len: u16,
    pub flags: u8,
    pub reserved: u16,
}

impl FrameHeader {
    pub fn encode(&self) -> [u8; FRAME_HEADER_LEN] {
        let mut bytes = [0u8; FRAME_HEADER_LEN];
        bytes[0] = self.frame_type;
        bytes[1..3].copy_from_slice(&self.stream_id.to_le_bytes());
        bytes[3..5].copy_from_slice(&self.payload_len.to_le_bytes());
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.reserved.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, StealthError> {
        if bytes.len() < FRAME_HEADER_LEN {
            return Err(StealthError::InvalidFrame("short frame header"));
        }
        Ok(Self {
            frame_type: bytes[0],
            stream_id: u16::from_le_bytes([bytes[1], bytes[2]]),
            payload_len: u16::from_le_bytes([bytes[3], bytes[4]]),
            flags: bytes[5],
            reserved: u16::from_le_bytes([bytes[6], bytes[7]]),
        })
    }

    pub fn mask_length(length: u16, stream_id: u16) -> u16 {
        length ^ stream_id.rotate_left(5) ^ 0x5a3c
    }

    pub fn encode_tcp_masked(&self) -> [u8; FRAME_HEADER_LEN] {
        let mut copy = *self;
        copy.flags |= FRAME_FLAG_MASKED_LENGTH;
        copy.payload_len = Self::mask_length(self.payload_len, self.stream_id);
        copy.encode()
    }

    pub fn decode_tcp_masked(bytes: &[u8]) -> Result<Self, StealthError> {
        let mut header = Self::decode(bytes)?;
        if header.flags & FRAME_FLAG_MASKED_LENGTH != 0 {
            header.payload_len = Self::mask_length(header.payload_len, header.stream_id);
            header.flags &= !FRAME_FLAG_MASKED_LENGTH;
        }
        Ok(header)
    }
}

/// 24-byte RESUME body (`session_id`, `last_acked_seq`, 8-byte MAC).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResumeBody {
    pub session_id: u64,
    pub last_acked_seq: u64,
    pub mac: [u8; 8],
}

impl ResumeBody {
    pub fn encode(&self) -> [u8; RESUME_BODY_LEN] {
        let mut bytes = [0u8; RESUME_BODY_LEN];
        bytes[0..8].copy_from_slice(&self.session_id.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.last_acked_seq.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.mac);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, StealthError> {
        if bytes.len() < RESUME_BODY_LEN {
            return Err(StealthError::InvalidFrame("short RESUME body"));
        }
        Ok(Self {
            session_id: u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            last_acked_seq: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            mac: bytes[16..24].try_into().unwrap(),
        })
    }

    pub fn encode_packet(&self, magic_h3: u32) -> [u8; RESUME_PACKET_LEN] {
        let mut packet = [0u8; RESUME_PACKET_LEN];
        packet[..4].copy_from_slice(&magic_h3.to_le_bytes());
        packet[4..].copy_from_slice(&self.encode());
        packet
    }

    pub fn decode_packet(bytes: &[u8], magic_h3: u32) -> Result<Self, StealthError> {
        if bytes.len() < RESUME_PACKET_LEN {
            return Err(StealthError::InvalidFrame("short RESUME packet"));
        }
        if u32::from_le_bytes(bytes[..4].try_into().unwrap()) != magic_h3 {
            return Err(StealthError::InvalidMagic);
        }
        Self::decode(&bytes[4..RESUME_PACKET_LEN])
    }
}

/// SYNC_SLICE partial-envelope resume cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncSlice {
    pub eid: [u8; 32],
    pub byte_offset: u64,
}

impl SyncSlice {
    pub fn encode(&self) -> [u8; SYNC_SLICE_LEN] {
        let mut bytes = [0u8; SYNC_SLICE_LEN];
        bytes[..32].copy_from_slice(&self.eid);
        bytes[32..].copy_from_slice(&self.byte_offset.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, StealthError> {
        if bytes.len() < SYNC_SLICE_LEN {
            return Err(StealthError::InvalidFrame("short SYNC_SLICE"));
        }
        Ok(Self {
            eid: bytes[..32].try_into().unwrap(),
            byte_offset: u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
        })
    }
}

/// 60-second anti-replay Bloom filter for handshake ephemeral keys.
///
/// Uses 60 one-second Bloom buckets so a key is rejected for a full minute
/// without retaining raw ephemeral keys.
pub struct ReplayFilter {
    buckets: Box<[[u64; 128]; 60]>,
    bucket_ids: [u64; 60],
}

impl Clone for ReplayFilter {
    fn clone(&self) -> Self {
        Self {
            buckets: self.buckets.clone(),
            bucket_ids: self.bucket_ids,
        }
    }
}

impl fmt::Debug for ReplayFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplayFilter")
            .field("bucket_ids", &self.bucket_ids)
            .finish()
    }
}

impl Default for ReplayFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayFilter {
    pub fn new() -> Self {
        Self {
            buckets: Box::new([[0u64; 128]; 60]),
            bucket_ids: [u64::MAX; 60],
        }
    }

    fn indices(key: &[u8; 32]) -> [usize; 4] {
        let digest = blake3::hash(key);
        let bytes = digest.as_bytes();
        [
            u16::from_le_bytes([bytes[0], bytes[1]]) as usize & 0x1fff,
            u16::from_le_bytes([bytes[2], bytes[3]]) as usize & 0x1fff,
            u16::from_le_bytes([bytes[4], bytes[5]]) as usize & 0x1fff,
            u16::from_le_bytes([bytes[6], bytes[7]]) as usize & 0x1fff,
        ]
    }

    fn slot_for(now_secs: u64) -> usize {
        (now_secs % 60) as usize
    }

    fn prepare(&mut self, now_secs: u64) -> usize {
        let slot = Self::slot_for(now_secs);
        if self.bucket_ids[slot] != now_secs {
            self.buckets[slot] = [0; 128];
            self.bucket_ids[slot] = now_secs;
        }
        slot
    }

    fn contains(&self, key: &[u8; 32], now_secs: u64) -> bool {
        let indices = Self::indices(key);
        for (bucket_id, bits) in self.bucket_ids.iter().zip(self.buckets.iter()) {
            if *bucket_id == u64::MAX || now_secs.saturating_sub(*bucket_id) >= 60 {
                continue;
            }
            if indices
                .iter()
                .all(|index| bits[index / 64] & (1u64 << (index % 64)) != 0)
            {
                return true;
            }
        }
        false
    }

    fn insert(&mut self, slot: usize, key: &[u8; 32]) {
        for index in Self::indices(key) {
            self.buckets[slot][index / 64] |= 1u64 << (index % 64);
        }
    }

    /// Returns `true` if this ephemeral key is fresh and was recorded.
    pub fn check_and_insert(&mut self, key: &[u8; 32], now_secs: u64) -> bool {
        if self.contains(key, now_secs) {
            return false;
        }
        let slot = self.prepare(now_secs);
        self.insert(slot, key);
        true
    }
}

/// Stealth/URI/framing errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StealthError {
    Random,
    InvalidUri(&'static str),
    InvalidFrame(&'static str),
    InvalidMagic,
}

impl fmt::Display for StealthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Random => f.write_str("operating system random source failed"),
            Self::InvalidUri(message) => write!(f, "invalid relay URI: {message}"),
            Self::InvalidFrame(message) => write!(f, "invalid wire frame: {message}"),
            Self::InvalidMagic => f.write_str("wire packet magic did not match relay magic"),
        }
    }
}

impl std::error::Error for StealthError {}

pub fn encode_b64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let value = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((value >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((value >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((value >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(value & 63) as usize] as char);
        }
    }
    out
}

pub fn decode_b64url_32(input: &str) -> Result<[u8; 32], StealthError> {
    let bytes = decode_b64url(input)?;
    bytes
        .try_into()
        .map_err(|_| StealthError::InvalidUri("expected 32-byte base64url value"))
}

pub fn decode_b64url(input: &str) -> Result<Vec<u8>, StealthError> {
    let mut values = Vec::with_capacity(input.len());
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return Err(StealthError::InvalidUri("invalid base64url character")),
        };
        values.push(value);
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    for chunk in values.chunks(4) {
        if chunk.len() < 2 {
            return Err(StealthError::InvalidUri("truncated base64url value"));
        }
        out.push((chunk[0] << 2) | (chunk[1] >> 4));
        if chunk.len() > 2 {
            out.push((chunk[1] << 4) | (chunk[2] >> 2));
        }
        if chunk.len() > 3 {
            out.push((chunk[2] << 6) | chunk[3]);
        }
    }
    Ok(out)
}

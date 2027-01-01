//! Multi-role `toloo-server` TOML configuration and role parsing.
//!
//! Only the small TOML subset needed by operator configs is supported:
//! `[node]` / `[proxy]` tables, quoted strings, integers, booleans, and `#`
//! comments. Keeping this parser dependency-free preserves the bare-metal /
//! OpenWrt build.

use core::fmt;
use std::path::PathBuf;

use crate::transport::stealth::CipherMode;

/// Invalid multi-role config error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    pub line: usize,
    pub message: String,
}

impl ConfigError {
    fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "config line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for ConfigError {}

/// `[node]` relay worker section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSection {
    pub enabled: bool,
    pub listen_udp: Option<String>,
    pub listen_tcp: Option<String>,
    pub listen_ws: Option<String>,
    pub listen_ssh: Option<String>,
    pub workers: usize,
    pub pool_path: Option<PathBuf>,
    /// Default listener cipher (`chachapoly` unless overridden).
    pub cipher: CipherMode,
    pub udp_cipher: CipherMode,
    pub tcp_cipher: CipherMode,
    pub ws_cipher: CipherMode,
    pub ssh_cipher: CipherMode,
    pub max_pool_bytes: Option<u64>,
}

impl Default for NodeSection {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_udp: None,
            listen_tcp: None,
            listen_ws: None,
            listen_ssh: None,
            workers: 4,
            pool_path: None,
            cipher: CipherMode::ChaChaPoly,
            udp_cipher: CipherMode::ChaChaPoly,
            tcp_cipher: CipherMode::ChaChaPoly,
            ws_cipher: CipherMode::ChaChaPoly,
            ssh_cipher: CipherMode::ChaChaPoly,
            max_pool_bytes: None,
        }
    }
}

/// `[proxy]` 0-RTT splicing proxy worker section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxySection {
    pub enabled: bool,
    pub listen_udp: Option<String>,
    pub listen_tcp: Option<String>,
    pub listen_ws: Option<String>,
    pub workers: usize,
    pub max_rate_kbps: u32,
    pub allow_private_targets: bool,
    pub cipher: CipherMode,
    pub udp_cipher: CipherMode,
    pub tcp_cipher: CipherMode,
    pub ws_cipher: CipherMode,
    pub max_streams_per_conn: usize,
    pub max_pool_bytes: Option<u64>,
}

impl Default for ProxySection {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_udp: None,
            listen_tcp: None,
            listen_ws: None,
            workers: 4,
            max_rate_kbps: 0,
            allow_private_targets: false,
            cipher: CipherMode::ChaChaPoly,
            udp_cipher: CipherMode::ChaChaPoly,
            tcp_cipher: CipherMode::ChaChaPoly,
            ws_cipher: CipherMode::ChaChaPoly,
            max_streams_per_conn: 128,
            max_pool_bytes: None,
        }
    }
}

/// Parsed multi-role TOML config.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayTomlConfig {
    pub node: Option<NodeSection>,
    pub proxy: Option<ProxySection>,
}

impl RelayTomlConfig {
    /// Heuristic distinguishing TOML role config from a key=value relay key file.
    pub fn looks_like_toml(input: &str) -> bool {
        input.lines().any(|line| {
            let line = line.trim();
            line.starts_with('[') && line.ends_with(']')
        })
    }

    pub fn parse(input: &str) -> Result<Self, ConfigError> {
        let mut config = Self::default();
        let mut section: Option<&str> = None;
        for (index, raw_line) in input.lines().enumerate() {
            let line_number = index + 1;
            let line = strip_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
                match name.as_str() {
                    "node" => {
                        if config.node.is_none() {
                            config.node = Some(NodeSection::default());
                        }
                        section = Some("node");
                    }
                    "proxy" => {
                        if config.proxy.is_none() {
                            config.proxy = Some(ProxySection::default());
                        }
                        section = Some("proxy");
                    }
                    other => {
                        return Err(ConfigError::new(
                            line_number,
                            format!("unknown table [{other}]"),
                        ));
                    }
                }
                continue;
            }
            let Some(current) = section else {
                return Err(ConfigError::new(
                    line_number,
                    "key outside [node] or [proxy] table",
                ));
            };
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| ConfigError::new(line_number, "expected key = value"))?;
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();
            match current {
                "node" => {
                    let node = config.node.as_mut().expect("node section present");
                    match key.as_str() {
                        "enabled" => {
                            node.enabled = parse_bool(value, line_number)?;
                        }
                        "listen_udp" => {
                            node.listen_udp = Some(parse_string(value, line_number)?);
                        }
                        "listen_tcp" => {
                            node.listen_tcp = Some(parse_string(value, line_number)?);
                        }
                        "listen_ws" => {
                            node.listen_ws = Some(parse_string(value, line_number)?);
                        }
                        "listen_ssh" => {
                            node.listen_ssh = Some(parse_string(value, line_number)?);
                        }
                        "workers" => {
                            node.workers = parse_usize(value, line_number)?;
                        }
                        "pool_path" => {
                            node.pool_path = Some(PathBuf::from(parse_string(value, line_number)?));
                        }
                        "cipher" => {
                            let cipher = parse_cipher(value, line_number)?;
                            node.cipher = cipher;
                            node.udp_cipher = cipher;
                            node.tcp_cipher = cipher;
                            node.ws_cipher = cipher;
                            node.ssh_cipher = cipher;
                        }
                        "listen_udp_cipher" | "udp_cipher" | "cipher_udp" => {
                            node.udp_cipher = parse_cipher(value, line_number)?;
                        }
                        "listen_tcp_cipher" | "tcp_cipher" | "cipher_tcp" => {
                            node.tcp_cipher = parse_cipher(value, line_number)?;
                        }
                        "listen_ws_cipher" | "ws_cipher" | "cipher_ws" => {
                            node.ws_cipher = parse_cipher(value, line_number)?;
                        }
                        "listen_ssh_cipher" | "ssh_cipher" | "cipher_ssh" => {
                            node.ssh_cipher = parse_cipher(value, line_number)?;
                        }
                        "max_pool_bytes" | "max_disk_bytes" => {
                            node.max_pool_bytes = Some(parse_u64(value, line_number)?);
                        }
                        other => {
                            return Err(ConfigError::new(
                                line_number,
                                format!("unknown [node] key `{other}`"),
                            ));
                        }
                    }
                }
                "proxy" => {
                    let proxy = config.proxy.as_mut().expect("proxy section present");
                    match key.as_str() {
                        "enabled" => {
                            proxy.enabled = parse_bool(value, line_number)?;
                        }
                        "listen_udp" => {
                            proxy.listen_udp = Some(parse_string(value, line_number)?);
                        }
                        "listen_tcp" => {
                            proxy.listen_tcp = Some(parse_string(value, line_number)?);
                        }
                        "listen_ws" => {
                            proxy.listen_ws = Some(parse_string(value, line_number)?);
                        }
                        "workers" => {
                            proxy.workers = parse_usize(value, line_number)?;
                        }
                        "max_rate_kbps" => {
                            proxy.max_rate_kbps = parse_u64(value, line_number)? as u32;
                        }
                        "allow_private_targets" => {
                            proxy.allow_private_targets = parse_bool(value, line_number)?;
                        }
                        "cipher" => {
                            let cipher = parse_cipher(value, line_number)?;
                            proxy.cipher = cipher;
                            proxy.udp_cipher = cipher;
                            proxy.tcp_cipher = cipher;
                            proxy.ws_cipher = cipher;
                        }
                        "listen_udp_cipher" | "udp_cipher" | "cipher_udp" => {
                            proxy.udp_cipher = parse_cipher(value, line_number)?;
                        }
                        "listen_tcp_cipher" | "tcp_cipher" | "cipher_tcp" => {
                            proxy.tcp_cipher = parse_cipher(value, line_number)?;
                        }
                        "listen_ws_cipher" | "ws_cipher" | "cipher_ws" => {
                            proxy.ws_cipher = parse_cipher(value, line_number)?;
                        }
                        "max_streams_per_conn" => {
                            proxy.max_streams_per_conn = parse_usize(value, line_number)?.max(1);
                        }
                        "max_pool_bytes" | "max_disk_bytes" => {
                            proxy.max_pool_bytes = Some(parse_u64(value, line_number)?);
                        }
                        other => {
                            return Err(ConfigError::new(
                                line_number,
                                format!("unknown [proxy] key `{other}`"),
                            ));
                        }
                    }
                }
                _ => unreachable!(),
            }
        }
        if config.node.is_none() && config.proxy.is_none() {
            return Err(ConfigError::new(0, "missing [node] or [proxy] table"));
        }
        Ok(config)
    }

    pub fn load(path: impl AsRef<std::path::Path>) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| ConfigError::new(0, format!("cannot read config: {error}")))?;
        Self::parse(&text)
    }
}

/// Daemon role selection (`--role`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerRole {
    Node,
    Edge,
    Proxy,
    Hybrid,
}

impl ServerRole {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "node" => Some(Self::Node),
            "edge" => Some(Self::Edge),
            "proxy" => Some(Self::Proxy),
            "hybrid" => Some(Self::Hybrid),
            _ => None,
        }
    }

    pub fn from_sections(config: &RelayTomlConfig) -> Self {
        let node = config.node.as_ref().is_some_and(|section| section.enabled);
        let proxy = config.proxy.as_ref().is_some_and(|section| section.enabled);
        match (node, proxy) {
            (true, true) => Self::Hybrid,
            (false, true) => Self::Proxy,
            _ => Self::Node,
        }
    }

    pub const fn serves_node(self) -> bool {
        matches!(self, Self::Node | Self::Edge | Self::Hybrid)
    }

    pub const fn serves_proxy(self) -> bool {
        matches!(self, Self::Edge | Self::Proxy | Self::Hybrid)
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (index, character) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..index],
            _ => {}
        }
    }
    line
}

fn parse_string(value: &str, line: usize) -> Result<String, ConfigError> {
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        let inner = &value[1..value.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(character) = chars.next() {
            if character == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => out.push(other),
                    None => return Err(ConfigError::new(line, "unterminated escape")),
                }
            } else {
                out.push(character);
            }
        }
        return Ok(out);
    }
    if value.len() >= 2 && value.starts_with('\'') && value.ends_with('\'') {
        return Ok(value[1..value.len() - 1].to_owned());
    }
    Err(ConfigError::new(line, "expected quoted string value"))
}

fn parse_cipher(value: &str, line: usize) -> Result<CipherMode, ConfigError> {
    let raw = if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        &value[1..value.len() - 1]
    } else {
        value
    };
    CipherMode::parse(raw).ok_or_else(|| ConfigError::new(line, "unknown cipher mode"))
}

fn parse_bool(value: &str, line: usize) -> Result<bool, ConfigError> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(ConfigError::new(line, "expected true or false")),
    }
}

fn parse_u64(value: &str, line: usize) -> Result<u64, ConfigError> {
    value
        .replace('_', "")
        .parse::<u64>()
        .map_err(|_| ConfigError::new(line, "expected unsigned integer"))
}

fn parse_usize(value: &str, line: usize) -> Result<usize, ConfigError> {
    let parsed = parse_u64(value, line)?;
    usize::try_from(parsed).map_err(|_| ConfigError::new(line, "integer out of range"))
}

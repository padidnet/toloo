//! Minimal semantic version parsing/ordering for release heads.

use core::fmt;

/// Parsed `major.minor.patch` release version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReleaseVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl fmt::Display for ReleaseVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl ReleaseVersion {
    /// Parse an exact `major.minor.patch` numeric version.
    pub fn parse(value: &str) -> Result<Self, VersionError> {
        let mut parts = value.split('.');
        let major = parse_component(parts.next())?;
        let minor = parse_component(parts.next())?;
        let patch = parse_component(parts.next())?;
        if parts.next().is_some() {
            return Err(VersionError::InvalidFormat);
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }
}

fn parse_component(part: Option<&str>) -> Result<u64, VersionError> {
    let part = part.ok_or(VersionError::InvalidFormat)?;
    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(VersionError::InvalidFormat);
    }
    part.parse::<u64>().map_err(|_| VersionError::InvalidFormat)
}

/// Error parsing a release version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionError {
    InvalidFormat,
}

impl fmt::Display for VersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid release version; expected numeric major.minor.patch")
    }
}

impl std::error::Error for VersionError {}

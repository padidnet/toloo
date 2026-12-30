//! DirectoryCurator-signed directory listings and Sponsored placements.

use core::fmt;

use crate::protocol::authority::{AuthorityError, AuthorityRole, AuthoritySet};
use crate::protocol::envelope::StatementEnvelope;
use crate::protocol::identity::IdentityKind;
use crate::protocol::types::{TYPE_DIRECTORY_LISTING, TYPE_MODERATION_ACTION};

/// Directory listing kinds; only DirectoryCurator may issue Sponsored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ListingKind {
    Relay = 0x00,
    OfficialRoom = 0x01,
    FeaturedRoom = 0x02,
    StickerCatalog = 0x03,
    AppCatalog = 0x04,
    Sponsored = 0x05,
}

impl ListingKind {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Relay),
            0x01 => Some(Self::OfficialRoom),
            0x02 => Some(Self::FeaturedRoom),
            0x03 => Some(Self::StickerCatalog),
            0x04 => Some(Self::AppCatalog),
            0x05 => Some(Self::Sponsored),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Relay => "Relay",
            Self::OfficialRoom => "OfficialRoom",
            Self::FeaturedRoom => "FeaturedRoom",
            Self::StickerCatalog => "StickerCatalog",
            Self::AppCatalog => "AppCatalog",
            Self::Sponsored => "Sponsored",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryListing {
    pub listing_kind: ListingKind,
    pub target: [u8; 32],
    pub title: String,
    /// Optional BLAKE3 asset hash; zero means none.
    pub asset_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectoryError {
    InvalidLength,
    InvalidKind(u8),
    InvalidUtf8,
    InvalidField(&'static str),
    Unauthorized,
    Authority(AuthorityError),
}

impl fmt::Display for DirectoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("invalid DirectoryListing payload length"),
            Self::InvalidKind(value) => write!(f, "invalid listing kind 0x{value:02x}"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in DirectoryListing"),
            Self::InvalidField(field) => write!(f, "invalid DirectoryListing field: {field}"),
            Self::Unauthorized => f.write_str("listing must be signed by DirectoryCurator"),
            Self::Authority(error) => write!(f, "authority error: {error}"),
        }
    }
}

impl std::error::Error for DirectoryError {}

impl From<AuthorityError> for DirectoryError {
    fn from(error: AuthorityError) -> Self {
        Self::Authority(error)
    }
}

impl DirectoryListing {
    pub fn encode(&self) -> Result<Vec<u8>, DirectoryError> {
        let title = self.title.as_bytes();
        if title.is_empty() || title.len() > 256 || self.title.chars().any(char::is_control) {
            return Err(DirectoryError::InvalidField("title"));
        }
        let mut out = Vec::with_capacity(1 + 32 + 2 + title.len() + 32);
        out.push(self.listing_kind.as_u8());
        out.extend_from_slice(&self.target);
        out.extend_from_slice(&(title.len() as u16).to_le_bytes());
        out.extend_from_slice(title);
        out.extend_from_slice(&self.asset_hash);
        Ok(out)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, DirectoryError> {
        if bytes.len() < 1 + 32 + 2 + 32 {
            return Err(DirectoryError::InvalidLength);
        }
        let listing_kind =
            ListingKind::from_u8(bytes[0]).ok_or(DirectoryError::InvalidKind(bytes[0]))?;
        let target: [u8; 32] = bytes[1..33].try_into().unwrap();
        let title_len = u16::from_le_bytes([bytes[33], bytes[34]]) as usize;
        if title_len == 0 || title_len > 256 || bytes.len() != 35 + title_len + 32 {
            return Err(DirectoryError::InvalidField("title"));
        }
        let title = core::str::from_utf8(&bytes[35..35 + title_len])
            .map_err(|_| DirectoryError::InvalidUtf8)?
            .to_owned();
        if title.chars().any(char::is_control) {
            return Err(DirectoryError::InvalidField("title"));
        }
        let asset_hash: [u8; 32] = bytes[35 + title_len..].try_into().unwrap();
        Ok(Self {
            listing_kind,
            target,
            title,
            asset_hash,
        })
    }
}

/// Verify a DirectoryListing statement against a role-scoped AuthoritySet.
/// Sponsored listings never come from relay/room self-issuance: only a trusted
/// DirectoryCurator signature is accepted.
pub fn verify_directory_listing(
    statement: &StatementEnvelope<'_>,
    authorities: &AuthoritySet,
) -> Result<DirectoryListing, DirectoryError> {
    if statement.type_id != TYPE_DIRECTORY_LISTING {
        return Err(DirectoryError::InvalidField("type"));
    }
    statement
        .verify()
        .map_err(|_| DirectoryError::Unauthorized)?;
    authorities.verify_role(AuthorityRole::DirectoryCurator, &statement.header.signer_pk)?;
    let listing = DirectoryListing::parse(statement.payload)?;
    if listing.listing_kind == ListingKind::Sponsored
        && !authorities.is_trusted(AuthorityRole::DirectoryCurator, &statement.header.signer_pk)
    {
        return Err(DirectoryError::Unauthorized);
    }
    Ok(listing)
}

/// Moderation actions are kept out of this layer's type helper.
pub const _DIRECTORY_LISTING_TYPE: u16 = TYPE_DIRECTORY_LISTING;
const _: () = assert!(TYPE_DIRECTORY_LISTING != TYPE_MODERATION_ACTION);

/// Only Standard (0x00) and Unofficial (0x05) profiles may see Sponsored
/// DirectoryCurator placements; verified identities never see ads.
pub const fn can_display_sponsored(kind: IdentityKind) -> bool {
    matches!(kind, IdentityKind::Standard | IdentityKind::Unofficial)
}

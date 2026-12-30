//! Configurable four-role authority trust sets.
//!
//! Built-in HQ keys are seeded into each role; users may add or remove custom
//! third-party keys only behind explicit role-scoped warnings.

use core::fmt;
use serde::{Deserialize, Serialize};

use crate::config::{DIRECTORY_CURATOR, IDENTITY_ISSUER, MODERATOR, RELEASE_PUBLISHER};

/// The four orthogonal Toloo authority roles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityRole {
    IdentityIssuer,
    ReleasePublisher,
    Moderator,
    DirectoryCurator,
}

impl AuthorityRole {
    pub const ALL: [Self; 4] = [
        Self::IdentityIssuer,
        Self::ReleasePublisher,
        Self::Moderator,
        Self::DirectoryCurator,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::IdentityIssuer => "IdentityIssuer",
            Self::ReleasePublisher => "ReleasePublisher",
            Self::Moderator => "Moderator",
            Self::DirectoryCurator => "DirectoryCurator",
        }
    }

    pub const fn builtin_key(self) -> [u8; 32] {
        match self {
            Self::IdentityIssuer => IDENTITY_ISSUER,
            Self::ReleasePublisher => RELEASE_PUBLISHER,
            Self::Moderator => MODERATOR,
            Self::DirectoryCurator => DIRECTORY_CURATOR,
        }
    }

    pub fn security_warning(self, custom_key_hex: &str) -> String {
        format!(
            "Adding custom {} key {} expands trust beyond built-in Toloo HQ authority for this role only; verify the key fingerprint out of band.",
            self.name(),
            custom_key_hex
        )
    }
}

/// One trusted authority key tagged with its role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    pub role: AuthorityRole,
    pub public_key: [u8; 32],
    pub built_in: bool,
}

/// Role-scoped trusted key sets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritySet {
    pub keys: Vec<TrustedKey>,
}

/// Authority configuration error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorityError {
    Duplicate,
    BuiltinCannotBeRemoved,
    NotFound,
    WrongRole(&'static str),
}

impl fmt::Display for AuthorityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Duplicate => f.write_str("authority key already configured for this role"),
            Self::BuiltinCannotBeRemoved => f.write_str("built-in HQ authority cannot be removed"),
            Self::NotFound => f.write_str("authority key not found"),
            Self::WrongRole(role) => write!(f, "key is not trusted for role {role}"),
        }
    }
}

impl std::error::Error for AuthorityError {}

impl Default for AuthoritySet {
    fn default() -> Self {
        Self::with_builtin_hq()
    }
}

impl AuthoritySet {
    /// Seed the four built-in HQ defaults.
    pub fn with_builtin_hq() -> Self {
        let keys = AuthorityRole::ALL
            .into_iter()
            .map(|role| TrustedKey {
                role,
                public_key: role.builtin_key(),
                built_in: true,
            })
            .collect();
        Self { keys }
    }

    pub fn keys_for(&self, role: AuthorityRole) -> impl Iterator<Item = &TrustedKey> {
        self.keys.iter().filter(move |key| key.role == role)
    }

    pub fn is_trusted(&self, role: AuthorityRole, public_key: &[u8; 32]) -> bool {
        self.keys
            .iter()
            .any(|key| key.role == role && key.public_key == *public_key)
    }

    pub fn verify_role(
        &self,
        role: AuthorityRole,
        public_key: &[u8; 32],
    ) -> Result<(), AuthorityError> {
        if self.is_trusted(role, public_key) {
            Ok(())
        } else {
            Err(AuthorityError::WrongRole(role.name()))
        }
    }

    /// Add a custom key for one role, returning the explicit security warning.
    pub fn add_custom(
        &mut self,
        role: AuthorityRole,
        public_key: [u8; 32],
        key_hex: &str,
    ) -> Result<String, AuthorityError> {
        if self.is_trusted(role, &public_key) {
            return Err(AuthorityError::Duplicate);
        }
        let warning = role.security_warning(key_hex);
        self.keys.push(TrustedKey {
            role,
            public_key,
            built_in: false,
        });
        Ok(warning)
    }

    /// Normalize persisted key sets so the four built-in HQ keys are always
    /// present and cannot be mislabeled as custom.
    pub fn normalize_builtins(&mut self) {
        let mut normalized = Vec::with_capacity(self.keys.len() + AuthorityRole::ALL.len());
        for key in self.keys.drain(..) {
            let built_in = key.role.builtin_key() == key.public_key;
            let normalized_key = TrustedKey {
                role: key.role,
                public_key: key.public_key,
                built_in,
            };
            if normalized.iter().any(|existing: &TrustedKey| {
                existing.role == normalized_key.role
                    && existing.public_key == normalized_key.public_key
            }) {
                continue;
            }
            normalized.push(normalized_key);
        }
        for role in AuthorityRole::ALL {
            let builtin = role.builtin_key();
            if !normalized
                .iter()
                .any(|key| key.role == role && key.public_key == builtin)
            {
                normalized.push(TrustedKey {
                    role,
                    public_key: builtin,
                    built_in: true,
                });
            }
        }
        self.keys = normalized;
    }

    /// Remove a custom key; built-in HQ keys are protected.
    pub fn remove(
        &mut self,
        role: AuthorityRole,
        public_key: &[u8; 32],
    ) -> Result<(), AuthorityError> {
        let position = self
            .keys
            .iter()
            .position(|key| key.role == role && key.public_key == *public_key)
            .ok_or(AuthorityError::NotFound)?;
        if self.keys[position].built_in {
            return Err(AuthorityError::BuiltinCannotBeRemoved);
        }
        self.keys.remove(position);
        Ok(())
    }
}

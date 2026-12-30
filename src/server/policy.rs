//! Private/allowlisted relay envelope policy.
//!
//! With `--allowed-pks`, relays keep only envelopes whose signer/author key is
//! in the allowlist and reject ad-bearing events with one bit test
//! (`flags & FLAG_AD_SPONSORED != 0`) instead of parsing payloads or adding an
//! event type.

use std::collections::BTreeSet;

use crate::protocol::envelope::FLAG_AD_SPONSORED;
use crate::protocol::types::EnvelopeClass;

/// Relay-side allowlist and ad-filter policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrivateRelayPolicy {
    allowed_pks: Option<BTreeSet<[u8; 32]>>,
}

impl PrivateRelayPolicy {
    /// Open relay policy (all valid envelopes accepted).
    pub fn public() -> Self {
        Self { allowed_pks: None }
    }

    /// Build a policy from an already-parsed allowlist.
    pub fn with_allowed(allowed_pks: BTreeSet<[u8; 32]>) -> Self {
        Self {
            allowed_pks: Some(allowed_pks),
        }
    }

    /// Parse comma-separated 64-hex public keys for `--allowed-pks`.
    pub fn parse_allowed(value: &str) -> Result<BTreeSet<[u8; 32]>, String> {
        let mut keys = BTreeSet::new();
        for raw in value.split(',') {
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            keys.insert(parse_pk_hex(raw)?);
        }
        if keys.is_empty() {
            return Err("--allowed-pks requires at least one public key".to_owned());
        }
        Ok(keys)
    }

    /// Whether the relay is configured as a private/allowlisted relay.
    pub fn is_private(&self) -> bool {
        self.allowed_pks.is_some()
    }

    /// Whether an envelope is accepted by this relay policy.
    pub fn admits(&self, envelope: &[u8]) -> bool {
        if envelope.len() < 2 {
            return false;
        }
        let type_id = u16::from_le_bytes([envelope[0], envelope[1]]);
        let class = EnvelopeClass::from_type_id(type_id);
        let Some(allowed) = &self.allowed_pks else {
            return true;
        };
        if class == Some(EnvelopeClass::Event) {
            if envelope.len() < 4 {
                return false;
            }
            let flags = u16::from_le_bytes([envelope[2], envelope[3]]);
            if flags & FLAG_AD_SPONSORED != 0 {
                return false;
            }
        }
        let signer = match class {
            Some(EnvelopeClass::Event) => {
                envelope.get(EVENT_SENDER_OFFSET..EVENT_SENDER_OFFSET + 32)
            }
            Some(_) => envelope.get(NON_EVENT_SIGNER_OFFSET..NON_EVENT_SIGNER_OFFSET + 32),
            None => None,
        };
        let Some(signer) = signer else {
            return false;
        };
        allowed.iter().any(|pk| pk.as_slice() == signer)
    }
}

fn parse_pk_hex(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 {
        return Err(format!(
            "invalid public key `{value}`: expected 64 hex chars"
        ));
    }
    let mut out = [0u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = nibble(pair[0]).ok_or_else(|| format!("invalid public key `{value}`"))?;
        let low = nibble(pair[1]).ok_or_else(|| format!("invalid public key `{value}`"))?;
        out[index] = (high << 4) | low;
    }
    Ok(out)
}

fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Non-EVENT signer/subject public key offset after the shell.
pub const NON_EVENT_SIGNER_OFFSET: usize = 2;
/// EVENT author public key offset in the EVENT header.
pub const EVENT_SENDER_OFFSET: usize = 54;

use std::collections::BTreeMap;

use crate::protocol::identity::IdentityKind;

/// Default global cap for actively seeded rooms across all creators.
pub const DEFAULT_MAX_TOTAL_SEEDED_ROOMS: usize = 100_000;

/// Per-IdentityKind active room seeding quota on default public servers.
pub const fn room_seeding_quota(kind: IdentityKind) -> usize {
    match kind {
        IdentityKind::Standard => 0,
        IdentityKind::Personal => 5,
        IdentityKind::Unofficial => 5,
        IdentityKind::Community => 20,
        IdentityKind::Organization => 30,
        IdentityKind::Government => 50,
    }
}

/// Room seeding quota errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomSeedingError {
    CreatorQuotaExceeded { kind: IdentityKind, quota: usize },
    TotalCapReached { cap: usize },
    InvalidRoom,
    InvalidCreator,
}

impl core::fmt::Display for RoomSeedingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::CreatorQuotaExceeded { kind, quota } => write!(
                f,
                "RoomGenesis rejected: {} creator quota is {quota} active rooms",
                kind.name()
            ),
            Self::TotalCapReached { cap } => {
                write!(
                    f,
                    "RoomGenesis rejected: global seeded room cap {cap} reached"
                )
            }
            Self::InvalidRoom => f.write_str("RoomGenesis rejected: room_id is zero"),
            Self::InvalidCreator => f.write_str("RoomGenesis rejected: creator pubkey is zero"),
        }
    }
}

impl std::error::Error for RoomSeedingError {}

/// Server-side RoomGenesis active room quota policy.
///
/// Stores only `(room_id, creator_pubkey)` metadata; room owner private keys
/// are never stored on `toloo-server`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomSeedingPolicy {
    pub max_total_seeded_rooms: usize,
    rooms: BTreeMap<[u8; 32], [u8; 32]>,
    per_creator: BTreeMap<[u8; 32], usize>,
}

impl Default for RoomSeedingPolicy {
    fn default() -> Self {
        Self::with_total_cap(DEFAULT_MAX_TOTAL_SEEDED_ROOMS)
    }
}

impl RoomSeedingPolicy {
    pub fn with_total_cap(max_total_seeded_rooms: usize) -> Self {
        Self {
            max_total_seeded_rooms,
            rooms: BTreeMap::new(),
            per_creator: BTreeMap::new(),
        }
    }

    pub fn total_seeded_rooms(&self) -> usize {
        self.rooms.len()
    }

    pub fn active_rooms_for(&self, creator_pk: &[u8; 32]) -> usize {
        self.per_creator.get(creator_pk).copied().unwrap_or(0)
    }

    pub fn room_creator(&self, room_id: &[u8; 32]) -> Option<[u8; 32]> {
        self.rooms.get(room_id).copied()
    }

    pub fn check_can_seed(
        &self,
        creator_pk: &[u8; 32],
        kind: IdentityKind,
    ) -> Result<(), RoomSeedingError> {
        if *creator_pk == [0u8; 32] {
            return Err(RoomSeedingError::InvalidCreator);
        }
        let quota = room_seeding_quota(kind);
        if self.active_rooms_for(creator_pk) >= quota {
            return Err(RoomSeedingError::CreatorQuotaExceeded { kind, quota });
        }
        if self.rooms.len() >= self.max_total_seeded_rooms {
            return Err(RoomSeedingError::TotalCapReached {
                cap: self.max_total_seeded_rooms,
            });
        }
        Ok(())
    }

    /// Register a RoomGenesis, enforcing creator kind quota and global cap.
    pub fn try_seed_room(
        &mut self,
        room_id: [u8; 32],
        creator_pk: [u8; 32],
        kind: IdentityKind,
    ) -> Result<(), RoomSeedingError> {
        if room_id == [0u8; 32] {
            return Err(RoomSeedingError::InvalidRoom);
        }
        if let Some(existing_creator) = self.rooms.get(&room_id).copied() {
            if existing_creator == creator_pk {
                return Ok(());
            }
            return Err(RoomSeedingError::CreatorQuotaExceeded {
                kind,
                quota: room_seeding_quota(kind),
            });
        }
        self.check_can_seed(&creator_pk, kind)?;
        self.rooms.insert(room_id, creator_pk);
        *self.per_creator.entry(creator_pk).or_insert(0) += 1;
        Ok(())
    }

    /// Free an active room quota slot when a room is archived/deleted.
    pub fn archive_room(&mut self, room_id: &[u8; 32]) -> bool {
        let Some(creator_pk) = self.rooms.remove(room_id) else {
            return false;
        };
        if let Some(count) = self.per_creator.get_mut(&creator_pk) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_creator.remove(&creator_pk);
            }
        }
        true
    }
}

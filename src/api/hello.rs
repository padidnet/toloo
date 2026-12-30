//! API `Hello` message and capability/version negotiation.

use serde::{Deserialize, Serialize};

use crate::api::transfer::validate_hash32;
use crate::api::{ApiError, TOLOO_API_VERSION};

/// Peer advertises a bounded opaque sync cache (unknown types stay quarantined).
pub const CAP_OPAQUE_SYNC_CACHE: u64 = 1 << 0;
/// Peer supports signed registry fetch and apply APIs.
pub const CAP_REGISTRY_FETCH_APPLY: u64 = 1 << 1;
/// Peer supports signed release-head and proof exchange.
pub const CAP_SIGNED_HEAD_EXCHANGE: u64 = 1 << 2;
/// Peer supports call signaling events.
pub const CAP_PEER_SIGNALING: u64 = 1 << 3;
/// Peer supports direct P2P media transport.
pub const CAP_P2P_DIRECT: u64 = 1 << 4;
/// Peer can provide/use premium TURN relay service.
pub const CAP_TURN_RELAY: u64 = 1 << 5;
/// Peer supports dictionary-compressed envelope payloads.
pub const CAP_COMPRESSION: u64 = 1 << 6;
/// Peer exposes the report ingestion endpoint.
pub const CAP_REPORT_ENDPOINT: u64 = 1 << 7;
/// Peer can sync raw envelope bytes without parsing payload semantics.
pub const CAP_RAW_ENVELOPE_SYNC: u64 = 1 << 8;
/// Peer supports signed release artifact chunk fetch/offer.
pub const CAP_ARTIFACT_CHUNKS: u64 = 1 << 9;
/// Peer supports tail-first SYNC_SLICE, range/eid fetch, and GapReset.
pub const CAP_SYNC_SLICE: u64 = 1 << 10;
/// Peer supports zstd-compressed RefillBatch healing.
pub const CAP_REFILL_BATCH: u64 = 1 << 12;
/// Peer supports co-Home ServerMesh epidemic replication.
pub const CAP_SERVER_MESH: u64 = 1 << 13;
/// Peer supports stateless wake-up push registrations and cursor acks.
pub const CAP_PUSH_WAKEUP: u64 = 1 << 14;
/// Peer supports tiered hot/archive RoomHistory random-date pagination.
pub const CAP_ROOM_HISTORY: u64 = 1 << 15;
/// Mask of all capability bits defined by API version 1.
pub const CAP_KNOWN_MASK: u64 = CAP_OPAQUE_SYNC_CACHE
    | CAP_REGISTRY_FETCH_APPLY
    | CAP_SIGNED_HEAD_EXCHANGE
    | CAP_PEER_SIGNALING
    | CAP_P2P_DIRECT
    | CAP_TURN_RELAY
    | CAP_COMPRESSION
    | CAP_REPORT_ENDPOINT
    | CAP_RAW_ENVELOPE_SYNC
    | CAP_ARTIFACT_CHUNKS
    | CAP_SYNC_SLICE
    | CAP_REFILL_BATCH
    | CAP_SERVER_MESH
    | CAP_PUSH_WAKEUP
    | CAP_ROOM_HISTORY;

/// Capability bitset exchanged in [`Hello`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Capabilities(u64);

impl Capabilities {
    /// Empty capability set.
    pub const NONE: Self = Self(0);

    /// Wrap raw bits. Unknown future bits are preserved for diagnostics but
    /// ignored by named capability checks.
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// Raw bitset.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Whether every bit in `capability` is present.
    pub const fn contains(self, capability: u64) -> bool {
        self.0 & capability == capability
    }

    /// Capability intersection of two peers.
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Capability union.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Capabilities implemented by this build at API version 1.
    ///
    /// Peer signaling, direct P2P, and TURN relay are intentionally absent:
    /// they are future transport/service features and must not be advertised
    /// until implemented.
    pub const fn local_supported() -> Self {
        Self(
            CAP_OPAQUE_SYNC_CACHE
                | CAP_REGISTRY_FETCH_APPLY
                | CAP_SIGNED_HEAD_EXCHANGE
                | CAP_COMPRESSION
                | CAP_REPORT_ENDPOINT
                | CAP_RAW_ENVELOPE_SYNC
                | CAP_ARTIFACT_CHUNKS
                | CAP_SYNC_SLICE
                | CAP_REFILL_BATCH
                | CAP_SERVER_MESH
                | CAP_PUSH_WAKEUP
                | CAP_ROOM_HISTORY,
        )
    }
}

/// Session hello exchanged immediately after transport establishment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub api_version: u16,
    pub data_protocol_version: u16,
    pub type_registry_epoch: u64,
    pub type_registry_hash: String,
    pub schema_engine_version: u16,
    pub transport_version: u16,
    pub capabilities: u64,
    pub software_version: String,
}

impl Hello {
    /// Validate version counters, registry digest, and software label.
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.api_version == 0
            || self.data_protocol_version == 0
            || self.schema_engine_version == 0
            || self.transport_version == 0
            || self.type_registry_epoch == 0
        {
            return Err(ApiError::InvalidField("hello version counters"));
        }
        validate_hash32(&self.type_registry_hash, "type_registry_hash")?;
        validate_software_version(&self.software_version)?;
        Ok(())
    }
}

fn validate_software_version(value: &str) -> Result<(), ApiError> {
    if value.is_empty()
        || value.len() > 64
        || value.trim() != value
        || value
            .bytes()
            .any(|byte| !byte.is_ascii_graphic() && byte != b' ')
    {
        return Err(ApiError::InvalidField("software_version"));
    }
    Ok(())
}

/// Build this build's local `Hello` for the accepted registry state.
pub fn local_hello(
    type_registry_epoch: u64,
    type_registry_hash: &[u8; 32],
    software_version: impl Into<String>,
) -> Result<Hello, ApiError> {
    let hello = Hello {
        api_version: TOLOO_API_VERSION,
        data_protocol_version: crate::protocol::PROTOCOL_VERSION,
        type_registry_epoch,
        type_registry_hash: crate::api::transfer::encode_hex(type_registry_hash),
        schema_engine_version: crate::protocol::registry::SCHEMA_ENGINE_VERSION,
        transport_version: crate::transport::TOLOO_TRANSPORT_VERSION,
        capabilities: Capabilities::local_supported().bits(),
        software_version: software_version.into(),
    };
    hello.validate()?;
    Ok(hello)
}

/// Result of comparing local and peer `Hello` messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NegotiatedSession {
    pub local: Hello,
    pub peer: Hello,
    pub api_version: u16,
    pub capabilities: Capabilities,
    pub data_protocol_compatible: bool,
    pub transport_compatible: bool,
    pub registry_compatible: bool,
}

impl NegotiatedSession {
    /// Whether both peers advertised the capability bit.
    pub fn supports(&self, capability: u64) -> bool {
        self.capabilities.contains(capability)
    }

    /// Relay/client both support bounded opaque sync caching.
    pub fn can_use_opaque_sync(&self) -> bool {
        self.supports(CAP_OPAQUE_SYNC_CACHE)
    }

    /// Both peers support raw envelope sync independent of payload semantics.
    pub fn can_sync_raw_envelopes(&self) -> bool {
        self.supports(CAP_RAW_ENVELOPE_SYNC)
    }

    /// Both peers support signed registry fetch/apply messages.
    pub fn can_exchange_registry(&self) -> bool {
        self.supports(CAP_REGISTRY_FETCH_APPLY)
    }

    /// Registry application requires both exchange capability and compatible
    /// data protocol version.
    pub fn can_apply_registry(&self) -> bool {
        self.data_protocol_compatible && self.can_exchange_registry()
    }

    /// Both peers support signed release head/proof exchange.
    pub fn can_exchange_signed_heads(&self) -> bool {
        self.supports(CAP_SIGNED_HEAD_EXCHANGE)
    }

    /// Both peers support signed head and artifact chunk propagation.
    pub fn can_exchange_artifacts(&self) -> bool {
        self.can_exchange_signed_heads() && self.supports(CAP_ARTIFACT_CHUNKS)
    }

    /// Clients must not attempt P2P media unless both signaling and direct P2P
    /// bits are present in the intersection.
    pub fn can_attempt_p2p(&self) -> bool {
        self.supports(CAP_PEER_SIGNALING) && self.supports(CAP_P2P_DIRECT)
    }

    /// Whether a TURN relay capability was mutually advertised.
    pub fn can_use_turn(&self) -> bool {
        self.supports(CAP_TURN_RELAY)
    }

    /// Both peers support dictionary-compressed payloads.
    pub fn can_use_compression(&self) -> bool {
        self.supports(CAP_COMPRESSION)
    }

    /// Whether this session is safe for authoritative room/user state checks.
    pub fn can_enforce_room_rules(&self) -> bool {
        self.data_protocol_compatible && self.registry_compatible
    }

    /// Whether the peer can validate the same dynamic type set.
    pub fn shares_registry(&self) -> bool {
        self.registry_compatible
    }
}

/// Validate two `Hello` messages and compute their capability intersection.
pub fn negotiate(local: Hello, peer: Hello) -> Result<NegotiatedSession, ApiError> {
    local.validate()?;
    peer.validate()?;
    if local.api_version != TOLOO_API_VERSION || peer.api_version != local.api_version {
        return Err(ApiError::UnsupportedApiVersion);
    }
    let capabilities = Capabilities::from_bits(local.capabilities)
        .intersection(Capabilities::from_bits(peer.capabilities));
    let data_protocol_compatible = local.data_protocol_version == peer.data_protocol_version;
    let transport_compatible = local.transport_version == peer.transport_version;
    let registry_compatible = local.type_registry_epoch == peer.type_registry_epoch
        && local.type_registry_hash == peer.type_registry_hash;
    Ok(NegotiatedSession {
        api_version: local.api_version,
        capabilities,
        data_protocol_compatible,
        transport_compatible,
        registry_compatible,
        local,
        peer,
    })
}

//! Partition-tolerant room sequencing, private acknowledgements, and
//! partition-healing merge envelopes.
//!
//! Room owners authorize a Home Server sequencer with a dual-signed
//! [`RoomSequencerCert`] (180–365 day lease) carrying a monotonic
//! `sequencer_epoch`. Room messages carry [`RoomSequence`] `(room_seq, prev_eid)`
//! or an unsequenced branch tip during a blackout. Private (`0x0001`) messages
//! carry [`PrivateSequenceMeta`] `(sender_seq, prev_eid, ack_peer_seq)`.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::protocol::identity::IdentityKind;

/// Minimum RoomSequencerCert lease (180 days).
pub const ROOM_SEQUENCER_MIN_LEASE_MS: u64 = 180 * 24 * 60 * 60 * 1000;
/// Maximum RoomSequencerCert lease (365 days).
pub const ROOM_SEQUENCER_MAX_LEASE_MS: u64 = 365 * 24 * 60 * 60 * 1000;
/// Maximum Home Server hints embedded in RoomGenesis.
pub const MAX_ROOM_GENESIS_HOME_SERVERS: usize = 16;
/// Serialized `RoomSequencerCert` length.
pub const ROOM_SEQUENCER_CERT_LEN: usize = 248;
/// Serialized `MergeEnvelope` length.
pub const MERGE_ENVELOPE_LEN: usize = 216;
/// Serialized `RoomSequence` length.
pub const ROOM_SEQUENCE_LEN: usize = 41;
/// Serialized `PrivateSequenceMeta` length.
pub const PRIVATE_SEQUENCE_META_LEN: usize = 48;

const DOMAIN_ROOM_GENESIS: &[u8] = b"toloo-room-genesis-v1";
const DOMAIN_ROOM_SEQUENCER: &[u8] = b"toloo-room-sequencer-cert-v1";
const DOMAIN_ROOM_MERGE: &[u8] = b"toloo-room-merge-v1";

/// Sequencing and room-genesis validation errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SequenceError {
    InvalidLength,
    InvalidField(&'static str),
    InvalidLease,
    InvalidKind(u8),
    InvalidSignature,
    Expired,
    NotAuthorized,
    EpochNotMonotonic,
    InvalidPrevEid,
}

impl fmt::Display for SequenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("invalid sequencing payload length"),
            Self::InvalidField(field) => write!(f, "invalid sequencing field: {field}"),
            Self::InvalidLease => {
                f.write_str("RoomSequencerCert lease must be between 180 and 365 days")
            }
            Self::InvalidKind(value) => write!(f, "invalid IdentityKind byte 0x{value:02x}"),
            Self::InvalidSignature => f.write_str("invalid sequencing Ed25519 signature"),
            Self::Expired => f.write_str("RoomSequencerCert is expired"),
            Self::NotAuthorized => f.write_str("no active RoomSequencerCert installed"),
            Self::EpochNotMonotonic => f.write_str("sequencer_epoch must increase monotonically"),
            Self::InvalidPrevEid => f.write_str("prev_eid must be non-zero for causal links"),
        }
    }
}

impl std::error::Error for SequenceError {}

mod sig64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(value)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::Error as _;
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| D::Error::custom("expected 64-byte signature"))
    }
}

/// Inclusive sequence range `from_seq..=to_seq`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeqRange {
    pub from_seq: u64,
    pub to_seq: u64,
}

impl SeqRange {
    pub fn new(from_seq: u64, to_seq: u64) -> Result<Self, SequenceError> {
        if from_seq > to_seq {
            return Err(SequenceError::InvalidField("seq range"));
        }
        Ok(Self { from_seq, to_seq })
    }

    pub const fn len(self) -> u64 {
        self.to_seq.saturating_sub(self.from_seq).saturating_add(1)
    }

    pub const fn is_empty(self) -> bool {
        self.from_seq > self.to_seq
    }

    pub const fn contains(self, seq: u64) -> bool {
        seq >= self.from_seq && seq <= self.to_seq
    }
}

/// RoomGenesis signed statement payload: owner key, creator kind, and explicit
/// Home Server hints used by rendezvous assignment and seeding quotas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomGenesis {
    pub room_id: [u8; 32],
    pub owner_pk: [u8; 32],
    pub creator_kind: IdentityKind,
    pub created_at_ms: u64,
    pub home_server_hints: Vec<[u8; 32]>,
    pub owner_sig: [u8; 64],
}

impl RoomGenesis {
    fn unsigned_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(74 + self.home_server_hints.len() * 32);
        out.extend_from_slice(&self.room_id);
        out.extend_from_slice(&self.owner_pk);
        out.push(self.creator_kind.as_u8());
        out.extend_from_slice(&self.created_at_ms.to_le_bytes());
        out.push(self.home_server_hints.len() as u8);
        for hint in &self.home_server_hints {
            out.extend_from_slice(hint);
        }
        out
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_ROOM_GENESIS);
        hasher.update(&self.unsigned_bytes());
        *hasher.finalize().as_bytes()
    }

    pub fn new_signed(
        room_id: [u8; 32],
        owner_key: &SigningKey,
        creator_kind: IdentityKind,
        created_at_ms: u64,
        home_server_hints: Vec<[u8; 32]>,
    ) -> Result<Self, SequenceError> {
        if room_id == [0u8; 32] {
            return Err(SequenceError::InvalidField("room_id"));
        }
        if created_at_ms == 0 {
            return Err(SequenceError::InvalidField("created_at_ms"));
        }
        if home_server_hints.len() > MAX_ROOM_GENESIS_HOME_SERVERS {
            return Err(SequenceError::InvalidField("home_server_hints"));
        }
        if home_server_hints.contains(&[0u8; 32]) {
            return Err(SequenceError::InvalidField("home_server_hints"));
        }
        let mut genesis = Self {
            room_id,
            owner_pk: owner_key.verifying_key().to_bytes(),
            creator_kind,
            created_at_ms,
            home_server_hints,
            owner_sig: [0u8; 64],
        };
        genesis.sign(owner_key);
        Ok(genesis)
    }

    pub fn sign(&mut self, owner_key: &SigningKey) {
        self.owner_sig = owner_key.sign(&self.signing_digest()).to_bytes();
    }

    pub fn verify(&self) -> Result<(), SequenceError> {
        let key = VerifyingKey::from_bytes(&self.owner_pk)
            .map_err(|_| SequenceError::InvalidSignature)?;
        key.verify_strict(
            &self.signing_digest(),
            &Signature::from_bytes(&self.owner_sig),
        )
        .map_err(|_| SequenceError::InvalidSignature)
    }

    pub fn encode(&self) -> Result<Vec<u8>, SequenceError> {
        if self.home_server_hints.len() > MAX_ROOM_GENESIS_HOME_SERVERS {
            return Err(SequenceError::InvalidField("home_server_hints"));
        }
        let mut out = self.unsigned_bytes();
        out.extend_from_slice(&self.owner_sig);
        Ok(out)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, SequenceError> {
        if bytes.len() < 74 + 64 {
            return Err(SequenceError::InvalidLength);
        }
        let room_id: [u8; 32] = bytes[..32].try_into().unwrap();
        let owner_pk: [u8; 32] = bytes[32..64].try_into().unwrap();
        let creator_kind =
            IdentityKind::from_u8(bytes[64]).ok_or(SequenceError::InvalidKind(bytes[64]))?;
        let created_at_ms = u64::from_le_bytes(bytes[65..73].try_into().unwrap());
        let hint_count = bytes[73] as usize;
        if hint_count > MAX_ROOM_GENESIS_HOME_SERVERS {
            return Err(SequenceError::InvalidField("home_server_hints"));
        }
        let expected = 74 + hint_count * 32 + 64;
        if bytes.len() != expected {
            return Err(SequenceError::InvalidLength);
        }
        let mut home_server_hints = Vec::with_capacity(hint_count);
        for index in 0..hint_count {
            let start = 74 + index * 32;
            let hint: [u8; 32] = bytes[start..start + 32].try_into().unwrap();
            if hint == [0u8; 32] {
                return Err(SequenceError::InvalidField("home_server_hints"));
            }
            home_server_hints.push(hint);
        }
        let sig_start = 74 + hint_count * 32;
        let owner_sig: [u8; 64] = bytes[sig_start..sig_start + 64].try_into().unwrap();
        let genesis = Self {
            room_id,
            owner_pk,
            creator_kind,
            created_at_ms,
            home_server_hints,
            owner_sig,
        };
        if genesis.room_id == [0u8; 32] {
            return Err(SequenceError::InvalidField("room_id"));
        }
        genesis.verify()?;
        Ok(genesis)
    }
}

/// Dual-signed Home Server sequencer lease with a monotonic epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomSequencerCert {
    pub room_id: [u8; 32],
    pub owner_pk: [u8; 32],
    pub sequencer_pk: [u8; 32],
    pub sequencer_epoch: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub owner_sig: [u8; 64],
    pub server_sig: [u8; 64],
}

impl RoomSequencerCert {
    fn unsigned_bytes(&self) -> [u8; 120] {
        let mut bytes = [0u8; 120];
        bytes[..32].copy_from_slice(&self.room_id);
        bytes[32..64].copy_from_slice(&self.owner_pk);
        bytes[64..96].copy_from_slice(&self.sequencer_pk);
        bytes[96..104].copy_from_slice(&self.sequencer_epoch.to_le_bytes());
        bytes[104..112].copy_from_slice(&self.issued_at_ms.to_le_bytes());
        bytes[112..120].copy_from_slice(&self.expires_at_ms.to_le_bytes());
        bytes
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_ROOM_SEQUENCER);
        hasher.update(&self.unsigned_bytes());
        *hasher.finalize().as_bytes()
    }

    pub fn sign_owner(&mut self, owner_key: &SigningKey) -> Result<(), SequenceError> {
        if owner_key.verifying_key().to_bytes() != self.owner_pk {
            return Err(SequenceError::InvalidSignature);
        }
        self.owner_sig = owner_key.sign(&self.signing_digest()).to_bytes();
        Ok(())
    }

    pub fn sign_server(&mut self, server_key: &SigningKey) -> Result<(), SequenceError> {
        if server_key.verifying_key().to_bytes() != self.sequencer_pk {
            return Err(SequenceError::InvalidSignature);
        }
        self.server_sig = server_key.sign(&self.signing_digest()).to_bytes();
        Ok(())
    }

    pub fn sign_both(
        &mut self,
        owner_key: &SigningKey,
        server_key: &SigningKey,
    ) -> Result<(), SequenceError> {
        self.sign_owner(owner_key)?;
        self.sign_server(server_key)
    }

    pub fn new_unsigned(
        room_id: [u8; 32],
        owner_key: &SigningKey,
        sequencer_pk: [u8; 32],
        sequencer_epoch: u64,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, SequenceError> {
        if room_id == [0u8; 32] || sequencer_pk == [0u8; 32] {
            return Err(SequenceError::InvalidField("cert key/room"));
        }
        if sequencer_epoch == 0 {
            return Err(SequenceError::InvalidField("sequencer_epoch"));
        }
        let lease = expires_at_ms.saturating_sub(issued_at_ms);
        if !(ROOM_SEQUENCER_MIN_LEASE_MS..=ROOM_SEQUENCER_MAX_LEASE_MS).contains(&lease) {
            return Err(SequenceError::InvalidLease);
        }
        Ok(Self {
            room_id,
            owner_pk: owner_key.verifying_key().to_bytes(),
            sequencer_pk,
            sequencer_epoch,
            issued_at_ms,
            expires_at_ms,
            owner_sig: [0u8; 64],
            server_sig: [0u8; 64],
        })
    }

    pub fn new_signed(
        room_id: [u8; 32],
        owner_key: &SigningKey,
        server_key: &SigningKey,
        sequencer_epoch: u64,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, SequenceError> {
        let mut cert = Self::new_unsigned(
            room_id,
            owner_key,
            server_key.verifying_key().to_bytes(),
            sequencer_epoch,
            issued_at_ms,
            expires_at_ms,
        )?;
        cert.sign_both(owner_key, server_key)?;
        Ok(cert)
    }

    pub fn verify_at(
        &self,
        now_ms: u64,
        expected_owner: Option<[u8; 32]>,
        expected_server: Option<[u8; 32]>,
    ) -> Result<(), SequenceError> {
        if self.room_id == [0u8; 32]
            || self.owner_pk == [0u8; 32]
            || self.sequencer_pk == [0u8; 32]
            || self.sequencer_epoch == 0
        {
            return Err(SequenceError::InvalidField("cert fields"));
        }
        let lease = self.expires_at_ms.saturating_sub(self.issued_at_ms);
        if !(ROOM_SEQUENCER_MIN_LEASE_MS..=ROOM_SEQUENCER_MAX_LEASE_MS).contains(&lease) {
            return Err(SequenceError::InvalidLease);
        }
        if now_ms >= self.expires_at_ms || now_ms < self.issued_at_ms {
            return Err(SequenceError::Expired);
        }
        if expected_owner.is_some_and(|owner| owner != self.owner_pk) {
            return Err(SequenceError::InvalidSignature);
        }
        if expected_server.is_some_and(|server| server != self.sequencer_pk) {
            return Err(SequenceError::InvalidSignature);
        }
        let digest = self.signing_digest();
        let owner = VerifyingKey::from_bytes(&self.owner_pk)
            .map_err(|_| SequenceError::InvalidSignature)?;
        owner
            .verify_strict(&digest, &Signature::from_bytes(&self.owner_sig))
            .map_err(|_| SequenceError::InvalidSignature)?;
        let server = VerifyingKey::from_bytes(&self.sequencer_pk)
            .map_err(|_| SequenceError::InvalidSignature)?;
        server
            .verify_strict(&digest, &Signature::from_bytes(&self.server_sig))
            .map_err(|_| SequenceError::InvalidSignature)?;
        Ok(())
    }

    pub fn encode(&self) -> [u8; ROOM_SEQUENCER_CERT_LEN] {
        let mut out = [0u8; ROOM_SEQUENCER_CERT_LEN];
        out[..120].copy_from_slice(&self.unsigned_bytes());
        out[120..184].copy_from_slice(&self.owner_sig);
        out[184..248].copy_from_slice(&self.server_sig);
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, SequenceError> {
        if bytes.len() != ROOM_SEQUENCER_CERT_LEN {
            return Err(SequenceError::InvalidLength);
        }
        Ok(Self {
            room_id: bytes[..32].try_into().unwrap(),
            owner_pk: bytes[32..64].try_into().unwrap(),
            sequencer_pk: bytes[64..96].try_into().unwrap(),
            sequencer_epoch: u64::from_le_bytes(bytes[96..104].try_into().unwrap()),
            issued_at_ms: u64::from_le_bytes(bytes[104..112].try_into().unwrap()),
            expires_at_ms: u64::from_le_bytes(bytes[112..120].try_into().unwrap()),
            owner_sig: bytes[120..184].try_into().unwrap(),
            server_sig: bytes[184..248].try_into().unwrap(),
        })
    }

    /// Validate instant emergency superseding: the new epoch must be strictly
    /// greater and the new cert dual-signed, even if the old cert has not
    /// reached `expires_at_ms`.
    pub fn verify_supersession(
        old: &Self,
        new: &Self,
        now_ms: u64,
        expected_owner: Option<[u8; 32]>,
        expected_server: Option<[u8; 32]>,
    ) -> Result<(), SequenceError> {
        if new.room_id != old.room_id {
            return Err(SequenceError::InvalidField("room_id"));
        }
        if new.sequencer_epoch <= old.sequencer_epoch {
            return Err(SequenceError::EpochNotMonotonic);
        }
        new.verify_at(now_ms, expected_owner, expected_server)
    }
}

/// Installed sequencer state producing monotonic `(room_seq, prev_eid)` stamps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SequencerState {
    pub room_id: [u8; 32],
    cert: Option<RoomSequencerCert>,
    next_room_seq: u64,
    last_eid: [u8; 32],
}

impl SequencerState {
    pub fn new(room_id: [u8; 32]) -> Self {
        Self {
            room_id,
            cert: None,
            next_room_seq: 0,
            last_eid: [0u8; 32],
        }
    }

    pub fn cert(&self) -> Option<&RoomSequencerCert> {
        self.cert.as_ref()
    }

    pub fn install_cert(
        &mut self,
        cert: RoomSequencerCert,
        now_ms: u64,
        expected_owner: Option<[u8; 32]>,
        expected_server: Option<[u8; 32]>,
    ) -> Result<(), SequenceError> {
        cert.verify_at(now_ms, expected_owner, expected_server)?;
        if cert.room_id != self.room_id {
            return Err(SequenceError::InvalidField("room_id"));
        }
        if let Some(old) = &self.cert {
            Self::validate_supersession(old, &cert, now_ms, expected_owner, expected_server)?;
        }
        self.cert = Some(cert);
        Ok(())
    }

    fn validate_supersession(
        old: &RoomSequencerCert,
        new: &RoomSequencerCert,
        now_ms: u64,
        expected_owner: Option<[u8; 32]>,
        expected_server: Option<[u8; 32]>,
    ) -> Result<(), SequenceError> {
        RoomSequencerCert::verify_supersession(old, new, now_ms, expected_owner, expected_server)
    }

    /// Stamp the next monotonic room sequence referencing `prev_eid`.
    pub fn stamp(&mut self, eid: [u8; 32]) -> Result<RoomSequence, SequenceError> {
        if self.cert.is_none() {
            return Err(SequenceError::NotAuthorized);
        }
        let sequence = RoomSequence {
            room_seq: Some(self.next_room_seq),
            prev_eid: self.last_eid,
        };
        self.next_room_seq = self.next_room_seq.saturating_add(1);
        self.last_eid = eid;
        Ok(sequence)
    }

    /// Build an unsequenced domestic-blackout branch tip referencing current head.
    pub fn unsequenced_branch_tip(&self) -> RoomSequence {
        RoomSequence {
            room_seq: None,
            prev_eid: self.last_eid,
        }
    }

    pub fn next_room_seq(&self) -> u64 {
        self.next_room_seq
    }

    pub fn head_eid(&self) -> [u8; 32] {
        self.last_eid
    }
}

/// Per-message room sequencing metadata: either sequenced `(room_seq, prev_eid)`
/// or an unsequenced branch tip (`room_seq = None`) during domestic blackout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomSequence {
    pub room_seq: Option<u64>,
    pub prev_eid: [u8; 32],
}

impl RoomSequence {
    pub const fn sequenced(room_seq: u64, prev_eid: [u8; 32]) -> Self {
        Self {
            room_seq: Some(room_seq),
            prev_eid,
        }
    }

    pub const fn unsequenced(prev_eid: [u8; 32]) -> Self {
        Self {
            room_seq: None,
            prev_eid,
        }
    }

    pub const fn is_sequenced(self) -> bool {
        self.room_seq.is_some()
    }

    pub fn encode(&self) -> [u8; ROOM_SEQUENCE_LEN] {
        let mut out = [0u8; ROOM_SEQUENCE_LEN];
        out[0] = u8::from(self.room_seq.is_some());
        out[1..9].copy_from_slice(&self.room_seq.unwrap_or(0).to_le_bytes());
        out[9..41].copy_from_slice(&self.prev_eid);
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, SequenceError> {
        if bytes.len() != ROOM_SEQUENCE_LEN {
            return Err(SequenceError::InvalidLength);
        }
        let flag = bytes[0];
        if flag > 1 {
            return Err(SequenceError::InvalidField("room_seq flag"));
        }
        let raw_seq = u64::from_le_bytes(bytes[1..9].try_into().unwrap());
        if flag == 0 && raw_seq != 0 {
            return Err(SequenceError::InvalidField("unsequenced room_seq"));
        }
        Ok(Self {
            room_seq: (flag == 1).then_some(raw_seq),
            prev_eid: bytes[9..41].try_into().unwrap(),
        })
    }
}

/// Private (`0x0001`) causal delivery metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateSequenceMeta {
    pub sender_seq: u64,
    pub prev_eid: [u8; 32],
    pub ack_peer_seq: u64,
}

impl PrivateSequenceMeta {
    pub fn encode(&self) -> [u8; PRIVATE_SEQUENCE_META_LEN] {
        let mut out = [0u8; PRIVATE_SEQUENCE_META_LEN];
        out[..8].copy_from_slice(&self.sender_seq.to_le_bytes());
        out[8..40].copy_from_slice(&self.prev_eid);
        out[40..48].copy_from_slice(&self.ack_peer_seq.to_le_bytes());
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, SequenceError> {
        if bytes.len() != PRIVATE_SEQUENCE_META_LEN {
            return Err(SequenceError::InvalidLength);
        }
        Ok(Self {
            sender_seq: u64::from_le_bytes(bytes[..8].try_into().unwrap()),
            prev_eid: bytes[8..40].try_into().unwrap(),
            ack_peer_seq: u64::from_le_bytes(bytes[40..48].try_into().unwrap()),
        })
    }

    pub const fn acked_through(&self, peer_seq: u64) -> bool {
        self.ack_peer_seq >= self.sender_seq && peer_seq <= self.ack_peer_seq
    }
}

/// Observation outcome from causal gap tracking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SequenceObservation {
    Accepted,
    Duplicate,
    Filled,
    Gap(SeqRange),
    UnsequencedBranch([u8; 32]),
}

/// Causal gap detector for room messages and Private sender sequences.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SequenceTracker {
    contiguous_next: u64,
    max_seen: Option<u64>,
    seq_by_eid: BTreeMap<u64, [u8; 32]>,
    seen_eids: BTreeSet<[u8; 32]>,
    branch_tips: BTreeSet<[u8; 32]>,
    missing_seqs: BTreeSet<u64>,
    private_next: u64,
    private_missing: BTreeSet<u64>,
    private_seen: BTreeMap<u64, [u8; 32]>,
    private_acks: BTreeMap<u64, u64>,
}

impl SequenceTracker {
    pub fn expected_room_seq(&self) -> u64 {
        self.contiguous_next
    }

    pub fn max_room_seq(&self) -> Option<u64> {
        self.max_seen
    }

    pub fn branch_tips(&self) -> &BTreeSet<[u8; 32]> {
        &self.branch_tips
    }

    /// Observe room sequencing metadata and its event ID.
    pub fn observe_room(
        &mut self,
        sequence: RoomSequence,
        eid: [u8; 32],
    ) -> Result<SequenceObservation, SequenceError> {
        if eid == [0u8; 32] {
            return Err(SequenceError::InvalidField("eid"));
        }
        let Some(seq) = sequence.room_seq else {
            self.branch_tips.insert(sequence.prev_eid);
            return Ok(SequenceObservation::UnsequencedBranch(sequence.prev_eid));
        };
        if self.seen_eids.contains(&eid) || self.seq_by_eid.contains_key(&seq) {
            return Ok(SequenceObservation::Duplicate);
        }
        let was_gap_fill = self.missing_seqs.remove(&seq);
        let gap = if seq > self.contiguous_next {
            let gap = SeqRange::new(self.contiguous_next, seq - 1)?;
            for missing in gap.from_seq..=gap.to_seq {
                self.missing_seqs.insert(missing);
            }
            Some(gap)
        } else if seq < self.contiguous_next {
            None
        } else if seq > 0
            && sequence.prev_eid != [0u8; 32]
            && !self
                .seq_by_eid
                .values()
                .any(|known_eid| *known_eid == sequence.prev_eid)
            && self.contiguous_next > 0
        {
            // Causal link references an unknown predecessor: treat the
            // expected sequence as a gap until refilled.
            Some(SeqRange::new(seq, seq)?)
        } else {
            None
        };
        let was_late = seq < self.contiguous_next;
        self.seen_eids.insert(eid);
        self.seq_by_eid.insert(seq, eid);
        while self.seq_by_eid.contains_key(&self.contiguous_next) {
            self.missing_seqs.remove(&self.contiguous_next);
            self.contiguous_next += 1;
        }
        self.max_seen = Some(self.max_seen.map_or(seq, |current| current.max(seq)));
        if let Some(gap) = gap {
            return Ok(SequenceObservation::Gap(gap));
        }
        if was_late || was_gap_fill {
            Ok(SequenceObservation::Filled)
        } else {
            Ok(SequenceObservation::Accepted)
        }
    }

    /// Pending missing ranges between the contiguous next seq and highest seen.
    pub fn pending_gaps(&self) -> Vec<SeqRange> {
        let Some(max_seen) = self.max_seen else {
            return Vec::new();
        };
        let mut gaps = Vec::new();
        let mut seq = self.contiguous_next;
        while seq <= max_seen {
            if self.seq_by_eid.contains_key(&seq) {
                seq += 1;
                continue;
            }
            let start = seq;
            while seq <= max_seen && !self.seq_by_eid.contains_key(&seq) {
                seq += 1;
            }
            if let Ok(range) = SeqRange::new(start, seq - 1) {
                gaps.push(range);
            }
        }
        gaps
    }

    pub fn expected_private_seq(&self) -> u64 {
        self.private_next
    }

    /// Observe a Private message and detect missing sender ranges.
    pub fn observe_private(
        &mut self,
        meta: &PrivateSequenceMeta,
        eid: [u8; 32],
    ) -> Result<SequenceObservation, SequenceError> {
        if eid == [0u8; 32] {
            return Err(SequenceError::InvalidField("eid"));
        }
        if self.seen_eids.contains(&eid) || self.private_seen.contains_key(&meta.sender_seq) {
            return Ok(SequenceObservation::Duplicate);
        }
        let was_gap_fill = self.private_missing.remove(&meta.sender_seq);
        let gap = if meta.sender_seq > self.private_next {
            let gap = SeqRange::new(self.private_next, meta.sender_seq - 1).expect("ordered range");
            for missing in gap.from_seq..=gap.to_seq {
                self.private_missing.insert(missing);
            }
            Some(gap)
        } else {
            None
        };
        let was_late = meta.sender_seq < self.private_next;
        self.seen_eids.insert(eid);
        self.private_seen.insert(meta.sender_seq, eid);
        self.private_acks.insert(meta.sender_seq, meta.ack_peer_seq);
        while self.private_seen.contains_key(&self.private_next) {
            self.private_missing.remove(&self.private_next);
            self.private_next += 1;
        }
        if let Some(gap) = gap {
            return Ok(SequenceObservation::Gap(gap));
        }
        if was_late || was_gap_fill {
            Ok(SequenceObservation::Filled)
        } else {
            Ok(SequenceObservation::Accepted)
        }
    }

    pub fn peer_ack_for(&self, sender_seq: u64) -> Option<u64> {
        self.private_acks.get(&sender_seq).copied()
    }

    pub fn outbox_delivered(&self, sender_seq: u64, ack_peer_seq: u64) -> bool {
        ack_peer_seq >= sender_seq
            || self
                .peer_ack_for(sender_seq)
                .is_some_and(|ack| ack >= sender_seq)
    }
}

/// Partition-healing merge envelope referencing both global and domestic
/// branch tips before concatenating/merging causal room streams.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeEnvelope {
    pub room_id: [u8; 32],
    pub global_tip: [u8; 32],
    pub domestic_tip: [u8; 32],
    pub global_seq: u64,
    pub domestic_seq: u64,
    pub merged_at_ms: u64,
    pub author_pk: [u8; 32],
    #[serde(with = "sig64")]
    pub signature: [u8; 64],
}

impl MergeEnvelope {
    fn unsigned_bytes(&self) -> [u8; 152] {
        let mut bytes = [0u8; 152];
        bytes[..32].copy_from_slice(&self.room_id);
        bytes[32..64].copy_from_slice(&self.global_tip);
        bytes[64..96].copy_from_slice(&self.domestic_tip);
        bytes[96..104].copy_from_slice(&self.global_seq.to_le_bytes());
        bytes[104..112].copy_from_slice(&self.domestic_seq.to_le_bytes());
        bytes[112..120].copy_from_slice(&self.merged_at_ms.to_le_bytes());
        bytes[120..152].copy_from_slice(&self.author_pk);
        bytes
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_ROOM_MERGE);
        hasher.update(&self.unsigned_bytes());
        *hasher.finalize().as_bytes()
    }

    pub fn new_signed(
        room_id: [u8; 32],
        global_tip: [u8; 32],
        domestic_tip: [u8; 32],
        global_seq: u64,
        domestic_seq: u64,
        merged_at_ms: u64,
        author_key: &SigningKey,
    ) -> Result<Self, SequenceError> {
        if room_id == [0u8; 32] || global_tip == [0u8; 32] || domestic_tip == [0u8; 32] {
            return Err(SequenceError::InvalidField("merge tips"));
        }
        let mut merge = Self {
            room_id,
            global_tip,
            domestic_tip,
            global_seq,
            domestic_seq,
            merged_at_ms,
            author_pk: author_key.verifying_key().to_bytes(),
            signature: [0u8; 64],
        };
        merge.signature = author_key.sign(&merge.signing_digest()).to_bytes();
        Ok(merge)
    }

    pub fn verify(&self) -> Result<(), SequenceError> {
        if self.room_id == [0u8; 32]
            || self.global_tip == [0u8; 32]
            || self.domestic_tip == [0u8; 32]
            || self.merged_at_ms == 0
        {
            return Err(SequenceError::InvalidField("merge fields"));
        }
        let key = VerifyingKey::from_bytes(&self.author_pk)
            .map_err(|_| SequenceError::InvalidSignature)?;
        key.verify_strict(
            &self.signing_digest(),
            &Signature::from_bytes(&self.signature),
        )
        .map_err(|_| SequenceError::InvalidSignature)
    }

    pub fn references_tips(&self, global_tip: [u8; 32], domestic_tip: [u8; 32]) -> bool {
        self.global_tip == global_tip && self.domestic_tip == domestic_tip
    }

    pub fn encode(&self) -> [u8; MERGE_ENVELOPE_LEN] {
        let mut out = [0u8; MERGE_ENVELOPE_LEN];
        out[..152].copy_from_slice(&self.unsigned_bytes());
        out[152..216].copy_from_slice(&self.signature);
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, SequenceError> {
        if bytes.len() != MERGE_ENVELOPE_LEN {
            return Err(SequenceError::InvalidLength);
        }
        let merge = Self {
            room_id: bytes[..32].try_into().unwrap(),
            global_tip: bytes[32..64].try_into().unwrap(),
            domestic_tip: bytes[64..96].try_into().unwrap(),
            global_seq: u64::from_le_bytes(bytes[96..104].try_into().unwrap()),
            domestic_seq: u64::from_le_bytes(bytes[104..112].try_into().unwrap()),
            merged_at_ms: u64::from_le_bytes(bytes[112..120].try_into().unwrap()),
            author_pk: bytes[120..152].try_into().unwrap(),
            signature: bytes[152..216].try_into().unwrap(),
        };
        merge.verify()?;
        Ok(merge)
    }
}

/// Compute tail-first SYNC_SLICE bounds for a ring buffer.
///
/// `before_seq` is an exclusive upper bound (`None` starts at latest). Returns
/// `Err(GapReset)`-style bounds `(oldest_available, latest, requested)` when the
/// requested cursor has fallen behind the ring buffer.
pub fn tail_first_slice(
    oldest_available_seq: u64,
    latest_seq: u64,
    before_seq: Option<u64>,
    limit: u16,
) -> Result<SeqRange, (u64, u64, Option<u64>)> {
    if limit == 0 || latest_seq < oldest_available_seq {
        return Err((oldest_available_seq, latest_seq, before_seq));
    }
    let end_exclusive = before_seq.unwrap_or_else(|| latest_seq.saturating_add(1));
    if end_exclusive <= oldest_available_seq {
        return Err((oldest_available_seq, latest_seq, before_seq));
    }
    let end = end_exclusive.min(latest_seq.saturating_add(1));
    let width = u64::from(limit.max(1));
    let start = end.saturating_sub(width).max(oldest_available_seq);
    match SeqRange::new(start, end.saturating_sub(1)) {
        Ok(range) => Ok(range),
        Err(_) => Err((oldest_available_seq, latest_seq, before_seq)),
    }
}

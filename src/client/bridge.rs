//! Volunteer BridgeMode: bandwidth-budgeted cold-envelope refill batching.
//!
//! A `toloo` client that bridges partitioned domestic and global servers
//! batches missing cold envelopes into zstd-compressed `RefillBatch` messages.
//! Priority ordering is fixed: (1) Private DMs and Moderator/Identity updates,
//! (2) attested accounts, (3) newest tail messages first.

use core::fmt;

use crate::api::ApiError;
use crate::api::sync::{
    BRIDGE_LOW_BUDGET_FANOUT, BRIDGE_MAX_FANOUT, MAX_REFILL_BATCH_COMPRESSED_BYTES, RefillBatch,
    encode_refill_entries,
};
use crate::protocol::identity::IdentityKind;
use crate::protocol::types::{TYPE_IDENTITY, TYPE_MODERATION_ACTION, TYPE_PRIVATE};

/// Default configurable bridge bandwidth cap (1 GiB).
pub const DEFAULT_BRIDGE_DATA_CAP_BYTES: u64 = 1024 * 1024 * 1024;
/// Remaining budget below which bridge mode switches to low-budget fan-out K=1.
pub const BRIDGE_LOW_BUDGET_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum entries packed into one refill batch.
pub const BRIDGE_MAX_ENTRIES_PER_BATCH: usize = 8;

/// Priority class for bridge traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum BridgePriority {
    Critical = 1,
    Attested = 2,
    Tail = 3,
}

impl BridgePriority {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// One cold envelope candidate offered to BridgeMode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeCandidate {
    pub room_or_stream: [u8; 32],
    pub eid: [u8; 32],
    pub envelope: Vec<u8>,
    pub type_id: u16,
    pub identity_kind: IdentityKind,
    pub timestamp_ms: u64,
}

impl BridgeCandidate {
    pub fn priority(&self) -> BridgePriority {
        if matches!(
            self.type_id,
            TYPE_PRIVATE | TYPE_MODERATION_ACTION | TYPE_IDENTITY
        ) {
            BridgePriority::Critical
        } else if self.identity_kind != IdentityKind::Standard {
            BridgePriority::Attested
        } else {
            BridgePriority::Tail
        }
    }
}

/// BridgeMode errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BridgeError {
    Api(ApiError),
    Disabled,
}

impl fmt::Display for BridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api(error) => write!(f, "bridge refill error: {error}"),
            Self::Disabled => f.write_str("bridge mode is disabled"),
        }
    }
}

impl std::error::Error for BridgeError {}

impl From<ApiError> for BridgeError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

/// Result of one bandwidth-budgeted bridge refill plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgePlan {
    pub batches: Vec<(RefillBatch, u8)>,
    pub selected_eids: Vec<[u8; 32]>,
    pub skipped_eids: Vec<[u8; 32]>,
    pub bytes_used: u64,
}

/// Bandwidth-budgeted volunteer bridge planner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeMode {
    pub enabled: bool,
    pub data_cap_bytes: u64,
    pub bytes_used: u64,
    pub low_budget_mode: bool,
}

impl Default for BridgeMode {
    fn default() -> Self {
        Self::new(DEFAULT_BRIDGE_DATA_CAP_BYTES)
    }
}

impl BridgeMode {
    pub fn new(data_cap_bytes: u64) -> Self {
        Self {
            enabled: true,
            data_cap_bytes,
            bytes_used: 0,
            low_budget_mode: false,
        }
    }

    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::new(DEFAULT_BRIDGE_DATA_CAP_BYTES)
        }
    }

    pub fn set_cap(&mut self, data_cap_bytes: u64) {
        self.data_cap_bytes = data_cap_bytes;
    }

    pub fn remaining(&self) -> u64 {
        self.data_cap_bytes.saturating_sub(self.bytes_used)
    }

    pub fn set_low_budget_mode(&mut self, low_budget_mode: bool) {
        self.low_budget_mode = low_budget_mode;
    }

    pub fn is_low_budget(&self) -> bool {
        let relative_threshold = BRIDGE_LOW_BUDGET_THRESHOLD_BYTES.min(self.data_cap_bytes / 10);
        self.low_budget_mode || (self.data_cap_bytes > 0 && self.remaining() <= relative_threshold)
    }

    /// Fan-out K=1 in low-budget mode, otherwise K=2..3.
    pub fn fanout(&self) -> u8 {
        if self.is_low_budget() {
            BRIDGE_LOW_BUDGET_FANOUT
        } else if self.data_cap_bytes > 0 && self.remaining() > self.data_cap_bytes / 2 {
            BRIDGE_MAX_FANOUT
        } else {
            2
        }
    }

    /// Priority ordering: critical first, attested second, then newest tail
    /// messages first, with deterministic eid tie-breaking.
    pub fn sorted_candidates<'a>(
        &self,
        candidates: &'a [BridgeCandidate],
    ) -> Vec<&'a BridgeCandidate> {
        let mut sorted: Vec<&BridgeCandidate> = candidates.iter().collect();
        sorted.sort_by_key(|candidate| {
            (
                candidate.priority(),
                std::cmp::Reverse(candidate.timestamp_ms),
                candidate.eid,
            )
        });
        sorted
    }

    /// Plan zstd-compressed RefillBatch messages within the remaining cap.
    pub fn plan_refill(
        &mut self,
        batch_id_seed: [u8; 32],
        candidates: &[BridgeCandidate],
    ) -> Result<BridgePlan, BridgeError> {
        if !self.enabled {
            return Err(BridgeError::Disabled);
        }
        let sorted = self.sorted_candidates(candidates);
        let mut plan = BridgePlan {
            batches: Vec::new(),
            selected_eids: Vec::new(),
            skipped_eids: Vec::new(),
            bytes_used: 0,
        };
        let mut current_room: Option<[u8; 32]> = None;
        let mut current_entries: Vec<Vec<u8>> = Vec::new();
        let mut current_eids: Vec<[u8; 32]> = Vec::new();
        let mut request_id = 1u32;

        let flush = |bridge: &mut BridgeMode,
                     plan: &mut BridgePlan,
                     request_id: &mut u32,
                     room: &mut Option<[u8; 32]>,
                     entries: &mut Vec<Vec<u8>>,
                     eids: &mut Vec<[u8; 32]>|
         -> Result<(), BridgeError> {
            if entries.is_empty() {
                return Ok(());
            }
            let Some(room_id) = *room else {
                return Ok(());
            };
            let fanout = bridge.fanout();
            let mut batch_id_hash = blake3::Hasher::new();
            batch_id_hash.update(b"toloo-bridge-batch-v1:");
            batch_id_hash.update(&batch_id_seed);
            batch_id_hash.update(&(*request_id).to_le_bytes());
            batch_id_hash.update(&room_id);
            batch_id_hash.update(&eids[0][..]);
            let batch_id = *batch_id_hash.finalize().as_bytes();
            let batch = RefillBatch::from_entries(*request_id, batch_id, room_id, entries, fanout)?;
            let cost = batch.compressed_bytes()?.len() as u64;
            let after = bridge.bytes_used.saturating_add(cost);
            if after > bridge.data_cap_bytes {
                plan.skipped_eids.extend(eids.iter().copied());
            } else {
                bridge.bytes_used = after;
                plan.bytes_used = plan.bytes_used.saturating_add(cost);
                plan.selected_eids.extend(eids.iter().copied());
                plan.batches.push((batch, fanout));
                *request_id = (*request_id).saturating_add(1);
            }
            entries.clear();
            eids.clear();
            *room = None;
            Ok(())
        };

        for candidate in sorted {
            if candidate.envelope.is_empty() {
                plan.skipped_eids.push(candidate.eid);
                continue;
            }
            let room_changed = current_room.is_some_and(|room| room != candidate.room_or_stream);
            let room_full = current_entries.len() >= BRIDGE_MAX_ENTRIES_PER_BATCH;
            let mut needs_flush = room_changed || room_full;
            if !needs_flush && current_room.is_some() {
                let mut tentative = current_entries.clone();
                tentative.push(candidate.envelope.clone());
                match encode_refill_entries(&tentative) {
                    Ok(compressed)
                        if compressed.len() <= MAX_REFILL_BATCH_COMPRESSED_BYTES
                            && compressed.len() as u64 <= self.remaining() => {}
                    _ => needs_flush = true,
                }
            }
            if needs_flush {
                flush(
                    self,
                    &mut plan,
                    &mut request_id,
                    &mut current_room,
                    &mut current_entries,
                    &mut current_eids,
                )?;
            }
            if current_entries.is_empty() {
                let single_ok = encode_refill_entries(std::slice::from_ref(&candidate.envelope))
                    .is_ok_and(|compressed| {
                        compressed.len() <= MAX_REFILL_BATCH_COMPRESSED_BYTES
                            && compressed.len() as u64 <= self.remaining()
                    });
                if !single_ok {
                    plan.skipped_eids.push(candidate.eid);
                    continue;
                }
            }
            if current_room.is_none() {
                current_room = Some(candidate.room_or_stream);
            }
            current_entries.push(candidate.envelope.clone());
            current_eids.push(candidate.eid);
        }
        flush(
            self,
            &mut plan,
            &mut request_id,
            &mut current_room,
            &mut current_entries,
            &mut current_eids,
        )?;
        Ok(plan)
    }
}

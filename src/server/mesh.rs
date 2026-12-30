//! Co-Home ServerMesh epidemic replication with bounded fan-out and
//! Bloom/SoA deduplication.

use std::collections::{BTreeMap, BTreeSet};

/// Minimum configured ServerMesh fan-out.
pub const MESH_FANOUT_MIN: usize = 3;
/// Maximum configured ServerMesh fan-out.
pub const MESH_FANOUT_MAX: usize = 4;
/// Default ServerMesh fan-out.
pub const MESH_FANOUT_DEFAULT: usize = 3;
/// Bloom filter bit width for EidDedupSet.
pub const MESH_BLOOM_BITS: usize = 4096;

/// Co-Home mesh participation mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeshMode {
    /// Active default co-Home mesh participant.
    Active,
    /// Stealth domestic server that only receives mesh traffic.
    ReceiveOnlyStealth,
}

/// Fixed Bloom filter for fast negative checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BloomEidSet {
    bits: Vec<u64>,
    elements: usize,
}

impl Default for BloomEidSet {
    fn default() -> Self {
        Self::new()
    }
}

impl BloomEidSet {
    pub fn new() -> Self {
        Self {
            bits: vec![0u64; MESH_BLOOM_BITS.div_ceil(64)],
            elements: 0,
        }
    }

    fn positions(eid: &[u8; 32]) -> [usize; 3] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"toloo-mesh-bloom-v1:");
        hasher.update(eid);
        let digest = hasher.finalize();
        let bytes = digest.as_bytes();
        let first = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
        let second = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
        let third = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
        [
            first % MESH_BLOOM_BITS,
            second % MESH_BLOOM_BITS,
            third % MESH_BLOOM_BITS,
        ]
    }

    pub fn insert(&mut self, eid: &[u8; 32]) -> bool {
        let mut changed = false;
        for position in Self::positions(eid) {
            let word = position / 64;
            let bit = 1u64 << (position % 64);
            if self.bits[word] & bit == 0 {
                self.bits[word] |= bit;
                changed = true;
            }
        }
        if changed {
            self.elements = self.elements.saturating_add(1);
        }
        changed
    }

    pub fn contains(&self, eid: &[u8; 32]) -> bool {
        Self::positions(eid).into_iter().all(|position| {
            let word = position / 64;
            let bit = 1u64 << (position % 64);
            self.bits[word] & bit != 0
        })
    }

    pub fn elements(&self) -> usize {
        self.elements
    }
}

/// Bloom + exact SoA/ordered-set deduplication.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EidDedupSet {
    bloom: BloomEidSet,
    exact: BTreeSet<[u8; 32]>,
}

impl EidDedupSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert an eid, returning true only for a newly seen value.
    pub fn insert(&mut self, eid: [u8; 32]) -> bool {
        if self.exact.contains(&eid) {
            return false;
        }
        self.bloom.insert(&eid);
        self.exact.insert(eid);
        true
    }

    pub fn contains(&self, eid: &[u8; 32]) -> bool {
        self.bloom.contains(eid) && self.exact.contains(eid)
    }

    pub fn len(&self) -> usize {
        self.exact.len()
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty()
    }

    pub fn bloom(&self) -> &BloomEidSet {
        &self.bloom
    }
}

/// Per-server co-Home mesh state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerMesh {
    local_server: [u8; 32],
    co_home_servers: Vec<[u8; 32]>,
    mode: MeshMode,
    max_fanout: usize,
    dedup: EidDedupSet,
    sent_to: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>,
    rounds: u64,
}

impl ServerMesh {
    /// Enabled by default among co-Home Servers from RoomGenesis/Cert.
    pub fn new(local_server: [u8; 32], co_home_servers: &[[u8; 32]], receive_only: bool) -> Self {
        let mut neighbors: Vec<[u8; 32]> = co_home_servers
            .iter()
            .copied()
            .filter(|server| *server != [0u8; 32] && *server != local_server)
            .collect();
        neighbors.sort_unstable();
        neighbors.dedup();
        Self {
            local_server,
            co_home_servers: neighbors,
            mode: if receive_only {
                MeshMode::ReceiveOnlyStealth
            } else {
                MeshMode::Active
            },
            max_fanout: MESH_FANOUT_DEFAULT,
            dedup: EidDedupSet::new(),
            sent_to: BTreeMap::new(),
            rounds: 0,
        }
    }

    pub fn with_fanout(
        local_server: [u8; 32],
        co_home_servers: &[[u8; 32]],
        max_fanout: usize,
        mode: MeshMode,
    ) -> Self {
        let mut mesh = Self::new(
            local_server,
            co_home_servers,
            mode == MeshMode::ReceiveOnlyStealth,
        );
        mesh.max_fanout = max_fanout.clamp(MESH_FANOUT_MIN, MESH_FANOUT_MAX);
        mesh
    }

    pub fn local_server(&self) -> [u8; 32] {
        self.local_server
    }

    pub fn neighbors(&self) -> &[[u8; 32]] {
        &self.co_home_servers
    }

    pub fn mode(&self) -> MeshMode {
        self.mode
    }

    pub fn max_fanout(&self) -> usize {
        self.max_fanout
    }

    pub fn known_eids(&self) -> usize {
        self.dedup.len()
    }

    pub fn has_eid(&self, eid: &[u8; 32]) -> bool {
        self.dedup.contains(eid)
    }

    /// Set-reconciliation: return offered eids that are missing locally.
    pub fn set_reconciliation_missing(&self, offered_eids: &[[u8; 32]]) -> Vec<[u8; 32]> {
        offered_eids
            .iter()
            .copied()
            .filter(|eid| *eid != [0u8; 32] && !self.dedup.contains(eid))
            .collect()
    }

    /// Alias for bounded SyncRange reconciliation.
    pub fn sync_range(&self, offered_eids: &[[u8; 32]]) -> Vec<[u8; 32]> {
        self.set_reconciliation_missing(offered_eids)
    }

    /// Ingest remote eids from a co-Home neighbor, returning newly learned ones.
    pub fn ingest_remote(&mut self, _from_neighbor: [u8; 32], eids: &[[u8; 32]]) -> Vec<[u8; 32]> {
        let mut learned = Vec::new();
        for eid in eids {
            if *eid != [0u8; 32] && self.dedup.insert(*eid) {
                learned.push(*eid);
            }
        }
        learned
    }

    /// Mark locally uploaded eids as known.
    pub fn note_local_upload(&mut self, eids: &[[u8; 32]]) -> Vec<[u8; 32]> {
        let mut added = Vec::new();
        for eid in eids {
            if *eid != [0u8; 32] && self.dedup.insert(*eid) {
                added.push(*eid);
            }
        }
        added
    }

    /// Plan bounded fan-out (3–4 neighbors) for newly known eids.
    ///
    /// Direct sorted-ring forwarding spreads a single upload across all
    /// co-Home servers over logarithmic waves while each round contacts at
    /// most `max_fanout` neighbors per eid.
    pub fn plan_fanout(&mut self, eids: &[[u8; 32]]) -> Vec<([u8; 32], Vec<[u8; 32]>)> {
        if self.mode == MeshMode::ReceiveOnlyStealth || self.co_home_servers.is_empty() {
            return Vec::new();
        }
        let mut all_servers = self.co_home_servers.clone();
        all_servers.push(self.local_server);
        all_servers.sort_unstable();
        all_servers.dedup();
        let Some(local_index) = all_servers
            .iter()
            .position(|server| *server == self.local_server)
        else {
            return Vec::new();
        };
        let mut planned: BTreeMap<[u8; 32], Vec<[u8; 32]>> = BTreeMap::new();
        let _ = self.note_local_upload(eids);
        for eid in eids {
            if *eid == [0u8; 32] {
                continue;
            }
            let mut targets = Vec::new();
            for offset in 1..all_servers.len() {
                let candidate = all_servers[(local_index + offset) % all_servers.len()];
                if candidate == self.local_server {
                    continue;
                }
                let sent = self.sent_to.entry(candidate).or_default();
                if sent.contains(eid) {
                    continue;
                }
                sent.insert(*eid);
                targets.push(candidate);
                if targets.len() >= self.max_fanout {
                    break;
                }
            }
            for target in targets {
                planned.entry(target).or_default().push(*eid);
            }
        }
        self.rounds = self.rounds.saturating_add(1);
        planned.into_iter().collect()
    }

    pub fn rounds(&self) -> u64 {
        self.rounds
    }

    pub fn set_receive_only(&mut self, receive_only: bool) {
        self.mode = if receive_only {
            MeshMode::ReceiveOnlyStealth
        } else {
            MeshMode::Active
        };
    }
}

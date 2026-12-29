//! Session router: bounded per-identity device slots, LRU eviction, replay
//! filtering, and a global u32 pubkey alias table.
//!
//! TODO(perf): replace the thread-per-connection fallback with Linux io_uring
//! registered 4 KiB buffers and SO_ZEROCOPY, keeping epoll + pread/pwrite for
//! OpenWrt kernels without io_uring.

use std::collections::HashMap;
use std::net::SocketAddr;

use crate::net::ReplayFilter;

/// Default server relay allows four devices per identity.
pub const SERVER_MAX_DEVICES_PER_IDENTITY: usize = 4;
/// Router profile defaults to two devices per identity.
pub const ROUTER_MAX_DEVICES_PER_IDENTITY: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouterProfile {
    Server,
    Router,
}

impl RouterProfile {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "server" | "relay" => Some(Self::Server),
            "router" => Some(Self::Router),
            _ => None,
        }
    }

    pub fn default_max_devices(self) -> usize {
        match self {
            Self::Server => SERVER_MAX_DEVICES_PER_IDENTITY,
            Self::Router => ROUTER_MAX_DEVICES_PER_IDENTITY,
        }
    }
}

/// Per-device session state. Kept compact: active slots are stored inline in a
/// small per-identity vector capped at `max_devices`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionState {
    pub sender_pk: [u8; 32],
    pub device_id: u64,
    pub session_id: u64,
    pub last_acked_seq: u64,
    pub last_seen_ms: u64,
    pub last_active_ms: u64,
    pub peer_addr: Option<SocketAddr>,
}

impl SessionState {
    pub fn new(
        sender_pk: [u8; 32],
        device_id: u64,
        session_id: u64,
        peer_addr: Option<SocketAddr>,
        now_ms: u64,
    ) -> Self {
        Self {
            sender_pk,
            device_id,
            session_id,
            last_acked_seq: 0,
            last_seen_ms: now_ms,
            last_active_ms: now_ms,
            peer_addr,
        }
    }
}

/// Result of registering/reconnecting a device slot.
#[derive(Clone, Debug)]
pub struct RegisterOutcome {
    pub session: SessionState,
    /// Old session for the same device_id that must have its socket closed.
    pub replaced: Option<SessionState>,
    /// Least-recently-used device evicted for a new device slot.
    pub evicted: Option<SessionState>,
}

/// Global room/peer pubkey alias table.
#[derive(Default, Debug)]
pub struct AliasTable {
    rooms: HashMap<[u8; 32], u32>,
    room_keys: Vec<[u8; 32]>,
    peers: HashMap<[u8; 32], u32>,
    peer_keys: Vec<[u8; 32]>,
}

impl AliasTable {
    pub fn room_alias(&mut self, room_pubkey: &[u8; 32]) -> u32 {
        if let Some(alias) = self.rooms.get(room_pubkey) {
            return *alias;
        }
        let alias = self.room_keys.len() as u32;
        self.room_keys.push(*room_pubkey);
        self.rooms.insert(*room_pubkey, alias);
        alias
    }

    pub fn peer_alias(&mut self, peer_pubkey: &[u8; 32]) -> u32 {
        if let Some(alias) = self.peers.get(peer_pubkey) {
            return *alias;
        }
        let alias = self.peer_keys.len() as u32;
        self.peer_keys.push(*peer_pubkey);
        self.peers.insert(*peer_pubkey, alias);
        alias
    }

    pub fn room_pubkey(&self, alias: u32) -> Option<&[u8; 32]> {
        self.room_keys.get(alias as usize)
    }

    pub fn peer_pubkey(&self, alias: u32) -> Option<&[u8; 32]> {
        self.peer_keys.get(alias as usize)
    }

    pub fn room_count(&self) -> usize {
        self.room_keys.len()
    }

    pub fn peer_count(&self) -> usize {
        self.peer_keys.len()
    }
}

/// Router state shared by the UDP and TCP listeners.
pub struct Router {
    max_devices_per_identity: usize,
    identities: HashMap<[u8; 32], Vec<SessionState>>,
    sessions_by_id: HashMap<u64, ([u8; 32], u64)>,
    pub aliases: AliasTable,
    pub replay: ReplayFilter,
    total_connects: u64,
    total_evictions: u64,
}

impl Router {
    pub fn new(max_devices_per_identity: usize) -> Self {
        Self {
            max_devices_per_identity: max_devices_per_identity.max(1),
            identities: HashMap::new(),
            sessions_by_id: HashMap::new(),
            aliases: AliasTable::default(),
            replay: ReplayFilter::new(),
            total_connects: 0,
            total_evictions: 0,
        }
    }

    pub fn for_profile(profile: RouterProfile, override_max: Option<usize>) -> Self {
        Self::new(
            override_max
                .filter(|value| *value > 0)
                .unwrap_or_else(|| profile.default_max_devices()),
        )
    }

    pub fn max_devices_per_identity(&self) -> usize {
        self.max_devices_per_identity
    }

    pub fn identity_count(&self) -> usize {
        self.identities.len()
    }

    pub fn active_sessions(&self) -> usize {
        self.identities.values().map(Vec::len).sum()
    }

    pub fn total_connects(&self) -> u64 {
        self.total_connects
    }

    pub fn total_evictions(&self) -> u64 {
        self.total_evictions
    }

    /// Register or reconnect a device under `sender_pk`.
    ///
    /// Reusing `device_id` replaces only that device's stale socket. A new
    /// device beyond the identity bound evicts the least-recently-used slot.
    pub fn register_device(
        &mut self,
        sender_pk: [u8; 32],
        device_id: u64,
        session_id: u64,
        peer_addr: Option<SocketAddr>,
        now_ms: u64,
    ) -> RegisterOutcome {
        self.total_connects += 1;
        let slots = self.identities.entry(sender_pk).or_default();
        let mut replaced = None;
        let mut evicted = None;
        if let Some(existing) = slots.iter().position(|slot| slot.device_id == device_id) {
            let old = slots.remove(existing);
            self.sessions_by_id.remove(&old.session_id);
            replaced = Some(old);
        } else if slots.len() >= self.max_devices_per_identity {
            if let Some((index, _)) = slots
                .iter()
                .enumerate()
                .min_by_key(|(index, slot)| (slot.last_active_ms, *index))
            {
                let old = slots.remove(index);
                self.sessions_by_id.remove(&old.session_id);
                evicted = Some(old);
                self.total_evictions += 1;
            }
        }

        let session = SessionState::new(sender_pk, device_id, session_id, peer_addr, now_ms);
        self.sessions_by_id
            .insert(session_id, (sender_pk, device_id));
        slots.push(session.clone());
        self.aliases.peer_alias(&sender_pk);
        RegisterOutcome {
            session,
            replaced,
            evicted,
        }
    }

    /// Look up an active device slot.
    pub fn session(&self, sender_pk: &[u8; 32], device_id: u64) -> Option<&SessionState> {
        self.identities
            .get(sender_pk)?
            .iter()
            .find(|slot| slot.device_id == device_id)
    }

    /// Look up a session by session id for 0-RTT resume packets.
    pub fn session_by_id(&self, session_id: u64) -> Option<&SessionState> {
        let (sender_pk, device_id) = self.sessions_by_id.get(&session_id)?;
        self.session(sender_pk, *device_id)
    }

    /// Update activity/ack state for an existing session.
    pub fn touch_session(
        &mut self,
        sender_pk: &[u8; 32],
        device_id: u64,
        last_acked_seq: u64,
        now_ms: u64,
    ) -> bool {
        let Some(slots) = self.identities.get_mut(sender_pk) else {
            return false;
        };
        let Some(session) = slots.iter_mut().find(|slot| slot.device_id == device_id) else {
            return false;
        };
        session.last_seen_ms = now_ms;
        session.last_active_ms = now_ms;
        session.last_acked_seq = session.last_acked_seq.max(last_acked_seq);
        true
    }

    pub fn remove_device(&mut self, sender_pk: &[u8; 32], device_id: u64) -> Option<SessionState> {
        let slots = self.identities.get_mut(sender_pk)?;
        let index = slots.iter().position(|slot| slot.device_id == device_id)?;
        let removed = slots.remove(index);
        self.sessions_by_id.remove(&removed.session_id);
        if slots.is_empty() {
            self.identities.remove(sender_pk);
        }
        Some(removed)
    }

    /// Check the 60-second Bloom filter for an ephemeral handshake key.
    pub fn accept_ephemeral_key(&mut self, ephemeral: &[u8; 32], now_secs: u64) -> bool {
        self.replay.check_and_insert(ephemeral, now_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_devices_per_profile_defaults_and_override() {
        assert_eq!(
            Router::for_profile(RouterProfile::Server, None).max_devices_per_identity(),
            4
        );
        assert_eq!(
            Router::for_profile(RouterProfile::Router, None).max_devices_per_identity(),
            2
        );
        assert_eq!(
            Router::for_profile(RouterProfile::Router, Some(3)).max_devices_per_identity(),
            3
        );
    }

    #[test]
    fn fifth_device_evicts_least_recently_used_slot() {
        let mut router = Router::new(4);
        let pk = [1u8; 32];
        for device in 1..=4u64 {
            router.register_device(pk, device, device * 10, None, device * 100);
        }
        assert_eq!(router.active_sessions(), 4);
        assert!(router.touch_session(&pk, 2, 5, 1000));

        let outcome = router.register_device(pk, 5, 50, None, 2000);
        assert_eq!(outcome.evicted.as_ref().unwrap().device_id, 1);
        assert!(router.session(&pk, 1).is_none());
        assert!(router.session(&pk, 2).is_some());
        assert!(router.session(&pk, 5).is_some());
        assert_eq!(router.active_sessions(), 4);
        assert_eq!(router.total_evictions(), 1);
    }

    #[test]
    fn reconnecting_same_device_replaces_only_that_socket() {
        let mut router = Router::new(4);
        let pk = [2u8; 32];
        router.register_device(pk, 1, 11, None, 10);
        router.register_device(pk, 2, 22, None, 20);
        let outcome = router.register_device(pk, 1, 111, None, 30);
        assert_eq!(outcome.replaced.as_ref().unwrap().session_id, 11);
        assert!(outcome.evicted.is_none());
        assert_eq!(router.session(&pk, 1).unwrap().session_id, 111);
        assert_eq!(router.session(&pk, 2).unwrap().session_id, 22);
        assert!(router.session_by_id(11).is_none());
        assert_eq!(router.session_by_id(111).unwrap().device_id, 1);
    }

    #[test]
    fn alias_table_is_global_and_stable() {
        let mut aliases = AliasTable::default();
        let room = [7u8; 32];
        let peer = [8u8; 32];
        assert_eq!(aliases.room_alias(&room), 0);
        assert_eq!(aliases.room_alias(&room), 0);
        assert_eq!(aliases.peer_alias(&peer), 0);
        assert_eq!(aliases.room_pubkey(0), Some(&room));
        assert_eq!(aliases.peer_pubkey(0), Some(&peer));
        assert_eq!(aliases.room_count(), 1);
        assert_eq!(aliases.peer_count(), 1);
    }
}

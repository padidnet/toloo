//! Deterministic rendezvous hashing and striped write targets for rooms/DMs.
//!
//! Every target ID (room ID or DM inbox subject pubkey) maps to the Top K=3
//! reachable servers using `BLAKE3(target_id || server_pubkey)`. Explicit Home
//! Server hints from `RoomGenesis`/identity metadata are prioritized when they
//! are reachable; writes are striped across at least two of the Top 3 servers.

use std::collections::BTreeSet;

/// Number of rendezvous servers selected per target.
pub const RENDEZVOUS_K: usize = 3;
/// Minimum write-striping width when at least two reachable servers exist.
pub const STRIPE_MIN_TARGETS: usize = 2;
/// Domain separator for rendezvous scores.
const RENDEZVOUS_DOMAIN: &[u8] = b"toloo-rendezvous-v1:";

/// Score a `(target_id, server_pubkey)` pair for rendezvous ordering.
pub fn rendezvous_score(target_id: &[u8; 32], server_pubkey: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(RENDEZVOUS_DOMAIN);
    hasher.update(target_id);
    hasher.update(server_pubkey);
    *hasher.finalize().as_bytes()
}

/// Deduplicate and sort reachable servers by descending rendezvous score.
fn ranked_servers(target_id: &[u8; 32], reachable: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut unique = BTreeSet::new();
    for server in reachable {
        if *server != [0u8; 32] {
            unique.insert(*server);
        }
    }
    let mut ranked: Vec<[u8; 32]> = unique.into_iter().collect();
    ranked.sort_by(|left, right| {
        let left_score = rendezvous_score(target_id, left);
        let right_score = rendezvous_score(target_id, right);
        right_score.cmp(&left_score).then_with(|| left.cmp(right))
    });
    ranked
}

/// Return the Top `k` reachable servers for `target_id`.
pub fn top_k_servers(target_id: &[u8; 32], reachable: &[[u8; 32]], k: usize) -> Vec<[u8; 32]> {
    ranked_servers(target_id, reachable)
        .into_iter()
        .take(k)
        .collect()
}

/// Return the Top `k` servers while prioritizing explicit reachable Home
/// Server hints from RoomGenesis / Identity metadata.
pub fn top_k_servers_with_homes(
    target_id: &[u8; 32],
    reachable: &[[u8; 32]],
    home_hints: &[[u8; 32]],
    k: usize,
) -> Vec<[u8; 32]> {
    let reachable_set: BTreeSet<[u8; 32]> = reachable
        .iter()
        .copied()
        .filter(|server| *server != [0u8; 32])
        .collect();
    let mut selected = Vec::with_capacity(k);
    for hint in home_hints {
        if reachable_set.contains(hint) && !selected.contains(hint) {
            selected.push(*hint);
            if selected.len() == k {
                return selected;
            }
        }
    }
    for server in ranked_servers(target_id, reachable) {
        if !selected.contains(&server) {
            selected.push(server);
            if selected.len() == k {
                break;
            }
        }
    }
    selected
}

/// Stripe write targets: Top K=3 servers, but always at least two when two or
/// more reachable servers exist so no single server nuke loses a message.
pub fn stripe_write_targets(
    target_id: &[u8; 32],
    reachable: &[[u8; 32]],
    home_hints: &[[u8; 32]],
) -> Vec<[u8; 32]> {
    let targets = top_k_servers_with_homes(target_id, reachable, home_hints, RENDEZVOUS_K);
    if targets.len() < STRIPE_MIN_TARGETS && reachable.len() >= STRIPE_MIN_TARGETS {
        let ranked = ranked_servers(target_id, reachable);
        let mut fallback = targets;
        for server in ranked {
            if !fallback.contains(&server) {
                fallback.push(server);
                if fallback.len() == STRIPE_MIN_TARGETS {
                    break;
                }
            }
        }
        return fallback;
    }
    targets
}

/// Rendezvous assignment for a DM inbox subject pubkey (same target function).
pub fn dm_inbox_servers(
    subject_pubkey: &[u8; 32],
    reachable: &[[u8; 32]],
    home_hints: &[[u8; 32]],
) -> Vec<[u8; 32]> {
    top_k_servers_with_homes(subject_pubkey, reachable, home_hints, RENDEZVOUS_K)
}

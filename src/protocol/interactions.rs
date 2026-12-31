//! Timeline interaction payloads and deterministic latest-wins aggregation for
//! reactions and poll votes, plus target scope helpers.

use core::fmt;
use std::collections::BTreeMap;

use crate::protocol::asset::AssetSource;
use crate::protocol::primitives::PrimitiveError;

/// Reaction action: retract/remove the reaction.
pub const REACTION_REMOVE: u8 = 0x00;
/// Reaction action: add the reaction.
pub const REACTION_ADD: u8 = 0x01;

/// Parsed `0x0003` Reaction payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReactionPayload {
    pub action: u8,
    pub target_eid: [u8; 32],
    pub fallback: String,
    pub custom: Option<AssetSource>,
}

impl ReactionPayload {
    pub fn validate(&self) -> Result<(), PrimitiveError> {
        if !matches!(self.action, REACTION_REMOVE | REACTION_ADD) {
            return Err(PrimitiveError::Invalid("reaction action"));
        }
        if self.fallback.len() > u8::MAX as usize {
            return Err(PrimitiveError::Invalid("reaction fallback"));
        }
        if let Some(custom) = &self.custom {
            custom
                .validate()
                .map_err(|_| PrimitiveError::InvalidAsset)?;
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        self.validate()?;
        let mut out = Vec::with_capacity(1 + 32 + 1 + self.fallback.len() + 1 + 80);
        out.push(self.action);
        out.extend_from_slice(&self.target_eid);
        out.push(self.fallback.len() as u8);
        out.extend_from_slice(self.fallback.as_bytes());
        match &self.custom {
            Some(source) => {
                out.push(1);
                out.extend_from_slice(&source.encode().map_err(|_| PrimitiveError::InvalidAsset)?);
            }
            None => out.push(0),
        }
        Ok(out)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, PrimitiveError> {
        if bytes.len() < 35 {
            return Err(PrimitiveError::Truncated);
        }
        let action = bytes[0];
        if !matches!(action, REACTION_REMOVE | REACTION_ADD) {
            return Err(PrimitiveError::Invalid("reaction action"));
        }
        let target_eid: [u8; 32] = bytes[1..33].try_into().unwrap();
        let fallback_len = bytes[33] as usize;
        let mut pos = 34usize;
        let end = pos
            .checked_add(fallback_len)
            .filter(|end| *end <= bytes.len())
            .ok_or(PrimitiveError::Truncated)?;
        let fallback = core::str::from_utf8(&bytes[pos..end])
            .map_err(|_| PrimitiveError::InvalidUtf8)?
            .to_owned();
        pos = end;
        if pos >= bytes.len() {
            return Err(PrimitiveError::Truncated);
        }
        let has_custom = match bytes[pos] {
            0 => false,
            1 => true,
            _ => return Err(PrimitiveError::Invalid("reaction custom flag")),
        };
        pos += 1;
        let custom = if has_custom {
            let (source, used) = AssetSource::parse_prefix(&bytes[pos..])
                .map_err(|_| PrimitiveError::InvalidAsset)?;
            pos += used;
            Some(source)
        } else {
            None
        };
        if pos != bytes.len() {
            return Err(PrimitiveError::TrailingBytes);
        }
        let payload = Self {
            action,
            target_eid,
            fallback,
            custom,
        };
        payload.validate()?;
        Ok(payload)
    }
}

/// Reaction key: `(target_eid, sender_pk, fallback, custom_hash)`.
pub type ReactionKey = ([u8; 32], [u8; 32], String, Option<[u8; 32]>);

/// One reaction observation used for deterministic aggregation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReactionRecord {
    pub target_eid: [u8; 32],
    pub sender_pk: [u8; 32],
    pub timestamp_ms: u64,
    pub eid: [u8; 32],
    pub action: u8,
    pub fallback: String,
    pub custom_hash: Option<[u8; 32]>,
}

/// Aggregate reactions latest-`(timestamp_ms, eid)`-wins per
/// `(target_eid, sender_pk, reaction_key)`. Entries with action `0` remain in
/// the result as retractions so callers can render/retract deterministically.
pub fn aggregate_reactions(records: &[ReactionRecord]) -> BTreeMap<ReactionKey, ReactionRecord> {
    let mut winners: BTreeMap<ReactionKey, ReactionRecord> = BTreeMap::new();
    for record in records {
        let key = (
            record.target_eid,
            record.sender_pk,
            record.fallback.clone(),
            record.custom_hash,
        );
        let replace = winners.get(&key).is_none_or(|current| {
            (record.timestamp_ms, record.eid) > (current.timestamp_ms, current.eid)
        });
        if replace {
            winners.insert(key, record.clone());
        }
    }
    winners
}

/// Parsed `0x0005` PollVote payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollVotePayload {
    pub target_eid: [u8; 32],
    pub option_mask: u16,
}

impl PollVotePayload {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(34);
        out.extend_from_slice(&self.target_eid);
        out.extend_from_slice(&self.option_mask.to_le_bytes());
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, PrimitiveError> {
        if bytes.len() != 34 {
            return Err(if bytes.len() < 34 {
                PrimitiveError::Truncated
            } else {
                PrimitiveError::TrailingBytes
            });
        }
        Ok(Self {
            target_eid: bytes[..32].try_into().unwrap(),
            option_mask: u16::from_le_bytes([bytes[32], bytes[33]]),
        })
    }
}

/// Validate a PollVote option bitmask against the target Poll semantics.
pub fn validate_poll_vote_mask(
    option_count: usize,
    allow_multiple: bool,
    option_mask: u16,
) -> Result<(), PrimitiveError> {
    if !(2..=10).contains(&option_count) {
        return Err(PrimitiveError::Invalid("poll option count"));
    }
    let valid_mask = (1u16 << option_count) - 1;
    if option_mask & !valid_mask != 0 {
        return Err(PrimitiveError::Invalid("poll option mask bits"));
    }
    if !allow_multiple && option_mask.count_ones() > 1 {
        return Err(PrimitiveError::Invalid("poll multiple choice not allowed"));
    }
    Ok(())
}

/// One poll vote observation for deterministic aggregation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollVoteRecord {
    pub target_eid: [u8; 32],
    pub sender_pk: [u8; 32],
    pub timestamp_ms: u64,
    pub eid: [u8; 32],
    pub option_mask: u16,
}

/// Deterministic poll tally result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PollTally {
    pub counts: Vec<u32>,
    pub voters: Vec<Vec<[u8; 32]>>,
}

/// Resolve poll votes latest-`(timestamp_ms, eid)`-wins per
/// `(target_eid, sender_pk)`, then tally selected options. `option_mask == 0`
/// retracts the sender's vote.
pub fn resolve_poll_votes(
    option_count: usize,
    allow_multiple: bool,
    records: &[PollVoteRecord],
) -> Result<PollTally, PrimitiveError> {
    let mut winners: BTreeMap<([u8; 32], [u8; 32]), &PollVoteRecord> = BTreeMap::new();
    for record in records {
        validate_poll_vote_mask(option_count, allow_multiple, record.option_mask)?;
        let key = (record.target_eid, record.sender_pk);
        let replace = winners.get(&key).is_none_or(|current| {
            (record.timestamp_ms, record.eid) > (current.timestamp_ms, current.eid)
        });
        if replace {
            winners.insert(key, record);
        }
    }
    let mut tally = PollTally {
        counts: vec![0; option_count],
        voters: vec![Vec::new(); option_count],
    };
    for ((_, sender_pk), record) in winners {
        for option in 0..option_count {
            if record.option_mask & (1u16 << option) != 0 {
                tally.counts[option] += 1;
                tally.voters[option].push(sender_pk);
            }
        }
    }
    Ok(tally)
}

/// Reaction/Tombstone/PollVote targets must share the exact same
/// `(room_or_tag, channel_id)` scope (or same DM pair tag).
pub fn same_event_scope(
    source_room_or_tag: &[u8; 32],
    source_channel_id: u16,
    target_room_or_tag: &[u8; 32],
    target_channel_id: u16,
) -> bool {
    source_room_or_tag == target_room_or_tag && source_channel_id == target_channel_id
}

impl fmt::Display for ReactionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "reaction action={} on {:02x?}",
            self.action, self.target_eid
        )
    }
}

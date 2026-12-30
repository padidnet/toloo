//! Bounded client-side quarantine layered on the redb [`LocalStore`].
//!
//! Quarantined envelopes are persisted across restarts, never mixed into
//! normal chat state, and are promoted through explicit UI/state handling only
//! after an accepted signed registry validates their payload schema.

use core::fmt;

use crate::client::store::LocalStore;
use crate::protocol::envelope::{EnvelopeError, FLAG_EPHEMERAL_NO_STORE, parse_event_envelope_any};
use crate::protocol::registry::{RegistryError, VerifiedRegistry};
use crate::protocol::types::TypeId;

/// Client quarantine bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientQuarantineConfig {
    pub max_bytes: usize,
    pub max_records: usize,
    pub max_per_sender_records: usize,
    pub max_per_sender_bytes: usize,
    pub ttl_ms: u64,
}

impl Default for ClientQuarantineConfig {
    fn default() -> Self {
        Self {
            max_bytes: 2 * 1024 * 1024,
            max_records: 2048,
            max_per_sender_records: 32,
            max_per_sender_bytes: 256 * 1024,
            ttl_ms: 7 * 24 * 60 * 60 * 1000,
        }
    }
}

/// Client quarantine errors.
#[derive(Debug)]
pub enum ClientQuarantineError {
    Store(Box<redb::Error>),
    Envelope(EnvelopeError),
    NotUnknownType,
    Ephemeral,
    TooLarge,
}

impl fmt::Display for ClientQuarantineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => {
                write!(f, "client quarantine store error: {}", error.as_ref())
            }
            Self::Envelope(error) => write!(f, "quarantine candidate rejected: {error}"),
            Self::NotUnknownType => f.write_str("core EVENT type does not belong in quarantine"),
            Self::Ephemeral => f.write_str("ephemeral EVENT must never be persisted"),
            Self::TooLarge => f.write_str("quarantined envelope exceeds configured bounds"),
        }
    }
}

impl std::error::Error for ClientQuarantineError {}

impl From<redb::Error> for ClientQuarantineError {
    fn from(error: redb::Error) -> Self {
        Self::Store(Box::new(error))
    }
}

impl From<EnvelopeError> for ClientQuarantineError {
    fn from(error: EnvelopeError) -> Self {
        Self::Envelope(error)
    }
}

/// Result of offering an envelope to the client quarantine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientQuarantineOutcome {
    Stored([u8; 32]),
    Duplicate([u8; 32]),
}

/// Client quarantine counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClientQuarantineStats {
    pub records: usize,
    pub bytes: usize,
}

/// One valid envelope promoted out of client quarantine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromotedEnvelope {
    pub id: [u8; 32],
    pub type_id: u16,
    pub bytes: Vec<u8>,
}

/// Result of a client registry promotion pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientPromotionReport {
    pub promoted: Vec<PromotedEnvelope>,
    pub discarded: usize,
    pub retained: usize,
}

/// Bounded quarantine facade over a redb local store.
pub struct ClientQuarantine<'a> {
    store: &'a LocalStore,
    config: ClientQuarantineConfig,
}

struct ExistingRecord {
    id: [u8; 32],
    received_at_ms: u64,
    len: usize,
    sender_pk: [u8; 32],
}

impl<'a> ClientQuarantine<'a> {
    /// Create a quarantine facade with explicit bounds.
    pub fn new(store: &'a LocalStore, config: ClientQuarantineConfig) -> Self {
        Self { store, config }
    }

    /// Current configuration.
    pub fn config(&self) -> ClientQuarantineConfig {
        self.config
    }

    /// Current record and byte counters.
    pub fn stats(&self) -> Result<ClientQuarantineStats, ClientQuarantineError> {
        let records = self.store.quarantine_records()?;
        Ok(ClientQuarantineStats {
            records: records.len(),
            bytes: records.iter().map(|(_, _, bytes)| bytes.len()).sum(),
        })
    }

    /// Remove expired records relative to `now_ms`.
    pub fn purge_expired(&self, now_ms: u64) -> Result<usize, ClientQuarantineError> {
        let records = self.store.quarantine_records()?;
        let expired: Vec<[u8; 32]> = records
            .iter()
            .filter(|(_, received_at_ms, _)| {
                received_at_ms.saturating_add(self.config.ttl_ms) <= now_ms
            })
            .map(|(id, _, _)| *id)
            .collect();
        let removed = self.store.quarantine_remove_many(&expired)?;
        Ok(removed)
    }

    /// Validate envelope-level rules and persist an unknown dynamic EVENT.
    pub fn offer(
        &self,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<ClientQuarantineOutcome, ClientQuarantineError> {
        self.purge_expired(now_ms)?;
        let (id, _type_id, sender_pk) = inspect_candidate(bytes, now_ms)?;
        if self.store.quarantine_get(&id)?.is_some() {
            return Ok(ClientQuarantineOutcome::Duplicate(id));
        }
        let len = bytes.len();
        let config = self.config;
        if config.max_bytes == 0
            || config.max_records == 0
            || config.max_per_sender_records == 0
            || config.max_per_sender_bytes == 0
            || len > config.max_bytes
            || len > config.max_per_sender_bytes
        {
            return Err(ClientQuarantineError::TooLarge);
        }

        let mut existing = self.existing_records()?;
        let mut total_bytes: usize = existing.iter().map(|record| record.len).sum();

        while existing.len() >= config.max_records {
            let Some(victim_len) = self.evict_global(&mut existing)? else {
                break;
            };
            total_bytes = total_bytes.saturating_sub(victim_len);
        }
        while total_bytes.saturating_add(len) > config.max_bytes {
            let Some(victim_len) = self.evict_global(&mut existing)? else {
                break;
            };
            total_bytes = total_bytes.saturating_sub(victim_len);
        }
        while existing
            .iter()
            .filter(|record| record.sender_pk == sender_pk)
            .count()
            >= config.max_per_sender_records
        {
            let Some(victim_len) = self.evict_sender(&mut existing, &sender_pk)? else {
                break;
            };
            total_bytes = total_bytes.saturating_sub(victim_len);
        }
        while existing
            .iter()
            .filter(|record| record.sender_pk == sender_pk)
            .map(|record| record.len)
            .sum::<usize>()
            .saturating_add(len)
            > config.max_per_sender_bytes
        {
            let Some(victim_len) = self.evict_sender(&mut existing, &sender_pk)? else {
                break;
            };
            total_bytes = total_bytes.saturating_sub(victim_len);
        }

        self.store.quarantine_put(&id, now_ms, bytes)?;
        Ok(ClientQuarantineOutcome::Stored(id))
    }

    /// Promote valid envelopes after a signed registry update. Unknown types
    /// remain quarantined; invalid payloads for now-known types are discarded.
    pub fn promote(
        &self,
        now_ms: u64,
        registry: &VerifiedRegistry,
    ) -> Result<ClientPromotionReport, ClientQuarantineError> {
        self.purge_expired(now_ms)?;
        let mut report = ClientPromotionReport::default();
        let records = self.store.quarantine_records()?;
        let mut remove_ids = Vec::new();
        for (id, _received_at_ms, bytes) in records {
            let Ok(envelope) = parse_event_envelope_any(&bytes) else {
                remove_ids.push(id);
                report.discarded += 1;
                continue;
            };
            let type_id = envelope.header.event_type;
            let Some(definition) = registry
                .payload
                .types
                .iter()
                .find(|definition| definition.id == type_id)
            else {
                report.retained += 1;
                continue;
            };
            if definition
                .schema
                .validate_payload(envelope.payload)
                .is_err()
            {
                remove_ids.push(id);
                report.discarded += 1;
                continue;
            }
            match registry.validate_payload(type_id, envelope.payload) {
                Ok(()) => {
                    remove_ids.push(id);
                    report
                        .promoted
                        .push(PromotedEnvelope { id, type_id, bytes });
                }
                Err(RegistryError::TypeDeprecated(_)) => {
                    report.retained += 1;
                }
                Err(_) => {
                    remove_ids.push(id);
                    report.discarded += 1;
                }
            }
        }
        self.store.quarantine_remove_many(&remove_ids)?;
        Ok(report)
    }

    fn evict_global(
        &self,
        existing: &mut Vec<ExistingRecord>,
    ) -> Result<Option<usize>, ClientQuarantineError> {
        let Some(index) = existing
            .iter()
            .enumerate()
            .min_by_key(|(_, record)| (record.received_at_ms, record.id))
            .map(|(index, _)| index)
        else {
            return Ok(None);
        };
        let record = existing.remove(index);
        self.store.quarantine_remove(&record.id)?;
        Ok(Some(record.len))
    }

    fn evict_sender(
        &self,
        existing: &mut Vec<ExistingRecord>,
        sender_pk: &[u8; 32],
    ) -> Result<Option<usize>, ClientQuarantineError> {
        let Some(index) = existing
            .iter()
            .enumerate()
            .filter(|(_, record)| &record.sender_pk == sender_pk)
            .min_by_key(|(_, record)| (record.received_at_ms, record.id))
            .map(|(index, _)| index)
        else {
            return Ok(None);
        };
        let record = existing.remove(index);
        self.store.quarantine_remove(&record.id)?;
        Ok(Some(record.len))
    }

    fn existing_records(&self) -> Result<Vec<ExistingRecord>, ClientQuarantineError> {
        let records = self.store.quarantine_records()?;
        let mut existing = Vec::with_capacity(records.len());
        for (id, received_at_ms, bytes) in records {
            let Ok(envelope) = parse_event_envelope_any(&bytes) else {
                continue;
            };
            existing.push(ExistingRecord {
                id,
                received_at_ms,
                len: bytes.len(),
                sender_pk: envelope.header.sender_pk,
            });
        }
        Ok(existing)
    }
}

fn inspect_candidate(
    bytes: &[u8],
    now_ms: u64,
) -> Result<([u8; 32], u16, [u8; 32]), ClientQuarantineError> {
    let envelope = parse_event_envelope_any(bytes)?;
    if TypeId::from_u16(envelope.header.event_type).is_some() {
        return Err(ClientQuarantineError::NotUnknownType);
    }
    if envelope.header.flags & FLAG_EPHEMERAL_NO_STORE != 0 {
        return Err(ClientQuarantineError::Ephemeral);
    }
    envelope.validate(now_ms)?;
    envelope.verify_depth1()?;
    if envelope.header.sig_depth2 != [0; 64] {
        envelope.verify_depth2()?;
    }
    Ok((
        envelope.eid(),
        envelope.header.event_type,
        envelope.header.sender_pk,
    ))
}

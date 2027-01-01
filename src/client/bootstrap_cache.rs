//! Local-first cache for bootstrap room history, profiles, and the outbox.
//!
//! Message payloads are stored as the original signed envelope hex alongside
//! profiles and outbox entries, so the client can render saved conversations
//! immediately on launch and retry or cancel failed sends after reconnecting.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::api::{decode_hash32, decode_hex, encode_hex};
use crate::client::bootstrap_state::state_dir;
use crate::client::bootstrap_wire::WireProfile;
use crate::protocol::identity::IdentityKind;

const CACHE_VERSION: u32 = 1;

/// Stable local id derived from an envelope id, shared by optimistic outbox
/// rows and their authoritative server rows.
pub fn outbox_message_id(eid: &[u8; 32]) -> u64 {
    u64::from_le_bytes(eid[..8].try_into().unwrap_or([0u8; 8]))
}

/// Delivery state for one outbox entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboxStatus {
    Pending,
    Failed,
}

impl OutboxStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Failed => "failed",
        }
    }

    fn parse(value: &str) -> Self {
        if value == "pending" {
            Self::Pending
        } else {
            Self::Failed
        }
    }
}

/// One locally persisted outbound message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxEntry {
    pub id: u64,
    pub stream_id: [u8; 32],
    pub eid: [u8; 32],
    pub text: String,
    pub timestamp_ms: u64,
    /// The exact signed envelope bytes; retries reuse the same envelope/eid so
    /// an already-delivered message can never be duplicated.
    pub envelope: Vec<u8>,
    pub status: OutboxStatus,
    pub attempts: u32,
    pub last_error: Option<String>,
    pub updated_at_ms: u64,
}

impl OutboxEntry {
    pub fn message_id(&self) -> u64 {
        outbox_message_id(&self.eid)
    }
}

/// Runtime snapshot of everything needed to paint the bootstrap UI offline.
#[derive(Clone, Debug, Default)]
pub struct BootstrapCache {
    pub envelopes: BTreeMap<[u8; 32], Vec<Vec<u8>>>,
    pub profiles: BTreeMap<[u8; 32], WireProfile>,
    pub outbox: Vec<OutboxEntry>,
    pub next_outbox_id: u64,
}

impl BootstrapCache {
    pub fn load(public_key_hex: &str) -> Self {
        let Ok(path) = cache_path(public_key_hex) else {
            return Self::default();
        };
        let Ok(text) = fs::read_to_string(path) else {
            return Self::default();
        };
        let Ok(file) = serde_json::from_str::<CachedFile>(&text) else {
            return Self::default();
        };
        file.into_runtime()
    }

    pub fn save(&self, public_key_hex: &str) -> Result<(), String> {
        let path = cache_path(public_key_hex)?;
        let Some(dir) = path.parent() else {
            return Err("bootstrap cache has no parent directory".to_owned());
        };
        fs::create_dir_all(dir)
            .map_err(|error| format!("cannot create bootstrap cache dir: {error}"))?;
        let file = CachedFile::from_runtime(self);
        let bytes = serde_json::to_vec(&file)
            .map_err(|error| format!("cannot encode bootstrap cache: {error}"))?;
        let temp = path.with_extension(format!("json.tmp.{}", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut handle = options
            .open(&temp)
            .map_err(|error| format!("cannot write bootstrap cache: {error}"))?;
        handle
            .write_all(&bytes)
            .and_then(|()| handle.sync_all())
            .map_err(|error| format!("cannot write bootstrap cache: {error}"))?;
        fs::rename(&temp, &path)
            .map_err(|error| format!("cannot replace bootstrap cache: {error}"))?;
        Ok(())
    }
}

fn cache_path(public_key_hex: &str) -> Result<PathBuf, String> {
    Ok(state_dir()?.join(format!("bootstrap_cache_{public_key_hex}.json")))
}

#[derive(Serialize, Deserialize, Default)]
struct CachedFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    envelopes: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    profiles: BTreeMap<String, CachedProfile>,
    #[serde(default)]
    outbox: Vec<CachedOutbox>,
    #[serde(default)]
    next_outbox_id: u64,
}

impl CachedFile {
    fn from_runtime(cache: &BootstrapCache) -> Self {
        Self {
            version: CACHE_VERSION,
            envelopes: cache
                .envelopes
                .iter()
                .map(|(stream, raws)| {
                    (
                        encode_hex(stream),
                        raws.iter().map(|raw| encode_hex(raw)).collect(),
                    )
                })
                .collect(),
            profiles: cache
                .profiles
                .values()
                .map(|profile| {
                    (
                        encode_hex(&profile.public_key),
                        CachedProfile::from(profile),
                    )
                })
                .collect(),
            outbox: cache.outbox.iter().map(CachedOutbox::from).collect(),
            next_outbox_id: cache.next_outbox_id,
        }
    }

    fn into_runtime(self) -> BootstrapCache {
        let envelopes = self
            .envelopes
            .into_iter()
            .filter_map(|(stream, raws)| {
                let stream = decode_hash32(&stream, "cache stream").ok()?;
                let raws = raws
                    .into_iter()
                    .filter_map(|raw| decode_hex(&raw, "cache envelope").ok())
                    .collect::<Vec<_>>();
                Some((stream, raws))
            })
            .collect();
        let profiles = self
            .profiles
            .into_values()
            .filter_map(|profile| {
                let profile = profile.into_runtime()?;
                Some((profile.public_key, profile))
            })
            .collect();
        let outbox = self
            .outbox
            .into_iter()
            .filter_map(CachedOutbox::into_runtime)
            .collect();
        BootstrapCache {
            envelopes,
            profiles,
            outbox,
            next_outbox_id: self.next_outbox_id,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct CachedProfile {
    public_key: String,
    handle: String,
    display_name: String,
    about: String,
    kind: u8,
    sequence: u64,
    issued_at_ms: u64,
    has_issuer: bool,
    has_org: bool,
    depth: u8,
}

impl CachedProfile {
    fn from(profile: &WireProfile) -> Self {
        Self {
            public_key: encode_hex(&profile.public_key),
            handle: profile.handle.clone(),
            display_name: profile.display_name.clone(),
            about: profile.about.clone(),
            kind: profile.kind.as_u8(),
            sequence: profile.sequence,
            issued_at_ms: profile.issued_at_ms,
            has_issuer: profile.has_issuer,
            has_org: profile.has_org,
            depth: profile.depth,
        }
    }

    fn into_runtime(self) -> Option<WireProfile> {
        let public_key = decode_hash32(&self.public_key, "cache profile key").ok()?;
        let kind = IdentityKind::from_u8(self.kind)?;
        Some(WireProfile {
            public_key,
            handle: self.handle,
            display_name: self.display_name,
            about: self.about,
            kind,
            sequence: self.sequence,
            issued_at_ms: self.issued_at_ms,
            has_issuer: self.has_issuer,
            has_org: self.has_org,
            depth: self.depth,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct CachedOutbox {
    id: u64,
    stream_id: String,
    eid: String,
    text: String,
    timestamp_ms: u64,
    envelope: String,
    status: String,
    attempts: u32,
    last_error: Option<String>,
    updated_at_ms: u64,
}

impl CachedOutbox {
    fn from(entry: &OutboxEntry) -> Self {
        Self {
            id: entry.id,
            stream_id: encode_hex(&entry.stream_id),
            eid: encode_hex(&entry.eid),
            text: entry.text.clone(),
            timestamp_ms: entry.timestamp_ms,
            envelope: encode_hex(&entry.envelope),
            status: entry.status.as_str().to_owned(),
            attempts: entry.attempts,
            last_error: entry.last_error.clone(),
            updated_at_ms: entry.updated_at_ms,
        }
    }

    fn into_runtime(self) -> Option<OutboxEntry> {
        let stream_id = decode_hash32(&self.stream_id, "cache outbox stream").ok()?;
        let eid = decode_hash32(&self.eid, "cache outbox eid").ok()?;
        let envelope = decode_hex(&self.envelope, "cache outbox envelope").ok()?;
        Some(OutboxEntry {
            id: self.id,
            stream_id,
            eid,
            text: self.text,
            timestamp_ms: self.timestamp_ms,
            envelope,
            status: OutboxStatus::parse(&self.status),
            attempts: self.attempts,
            last_error: self.last_error,
            updated_at_ms: self.updated_at_ms,
        })
    }
}

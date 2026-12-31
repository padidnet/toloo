//! Background worker connecting the bootstrap UI to the hard-coded DE relay.
//!
//! The worker keeps one native Stealth TCP session open, polls the active
//! room/thread (and private chats) for live messages, rotates through all
//! catalog threads to update previews/unread counts, and resolves author
//! Identity envelopes into profiles.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::bootstrap::{
    BOOTSTRAP_CHANNELS, BOOTSTRAP_RELAY_HOST, BOOTSTRAP_RELAY_PORT, BOOTSTRAP_RELAY_URI,
};
use crate::client::bootstrap_state::BootstrapState;
use crate::client::bootstrap_wire::{
    WireMessage, WireProfile, build_identity_envelope, build_message_envelope, parse_wire_message,
    parse_wire_profile,
};
use crate::client::node::NodeClient;
use crate::protocol::envelope::statement_stream_id;
use crate::protocol::types::TYPE_IDENTITY;

const ACTIVE_POLL_INTERVAL: Duration = Duration::from_millis(250);
const BACKGROUND_POLL_INTERVAL: Duration = Duration::from_millis(120);
const RECONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(1500);
const PROFILE_RETRY_INTERVAL: Duration = Duration::from_secs(30);
const COMMAND_WAIT: Duration = Duration::from_millis(80);
const HISTORY_ACTIVE_LIMIT: u16 = 64;
const HISTORY_BACKGROUND_LIMIT: u16 = 8;

type HistorySignature = ([u8; 32], u64, usize);

/// Commands sent from the GPUI view to the bootstrap network worker.
#[derive(Clone, Debug)]
pub enum BootstrapCommand {
    SetActive { stream_id: [u8; 32] },
    Subscribe { stream_id: [u8; 32] },
    SendMessage { stream_id: [u8; 32], text: String },
    FetchProfile { public_key: [u8; 32] },
}

/// Events sent from the bootstrap network worker back to the GPUI view.
#[derive(Clone, Debug)]
pub enum BootstrapEvent {
    Status {
        label: String,
        detail: String,
    },
    Identity {
        accepted: bool,
        eid: [u8; 32],
        profile: WireProfile,
    },
    Profile {
        profile: WireProfile,
    },
    History {
        stream_id: [u8; 32],
        messages: Vec<WireMessage>,
    },
    Sent {
        stream_id: [u8; 32],
        eid: [u8; 32],
        accepted: bool,
        messages: Vec<WireMessage>,
    },
    Error(String),
}

struct Worker {
    state: BootstrapState,
    events: Sender<BootstrapEvent>,
    client: Option<NodeClient>,
    active_stream: [u8; 32],
    streams: BTreeSet<[u8; 32]>,
    background_cursor: usize,
    history_signatures: BTreeMap<[u8; 32], HistorySignature>,
    seen_streams: BTreeSet<[u8; 32]>,
    profiles: BTreeMap<[u8; 32], WireProfile>,
    profile_attempts: BTreeMap<[u8; 32], Instant>,
    last_active_poll: Instant,
    last_background_poll: Instant,
    last_connect_attempt: Instant,
}

impl Worker {
    fn send(&self, event: BootstrapEvent) {
        let _ = self.events.send(event);
    }

    fn status(&self, label: impl Into<String>, detail: impl Into<String>) {
        self.send(BootstrapEvent::Status {
            label: label.into(),
            detail: detail.into(),
        });
    }

    fn error(&self, message: impl Into<String>) {
        let message = message.into();
        eprintln!("toloo bootstrap: {message}");
        self.send(BootstrapEvent::Error(message));
    }

    fn local_public_key(&self) -> [u8; 32] {
        self.state.identity().public_key
    }

    fn ensure_connected(&mut self) -> Result<(), String> {
        if self.client.is_some() {
            return Ok(());
        }
        self.status(
            "Connecting",
            format!("DE relay {BOOTSTRAP_RELAY_HOST}:{BOOTSTRAP_RELAY_PORT}"),
        );
        let mut client =
            NodeClient::connect(BOOTSTRAP_RELAY_URI, &self.state.seed, self.state.device_id)?;
        let peer = client.hello()?;
        self.status(
            "Online",
            format!(
                "Noise_IKpsk2 · API v{} · relay {}",
                peer.api_version, peer.software_version
            ),
        );

        let (identity_bytes, identity_eid, _handle) = build_identity_envelope(&self.state)?;
        client.send_envelope(&identity_bytes)?;
        let identity = self.state.identity();
        let stream = statement_stream_id(identity.public_key, TYPE_IDENTITY);
        let history = client.room_history(&stream, 1)?;
        let accepted = history.iter().any(|record| record.eid == identity_eid);
        let profile = WireProfile::from_state(&self.state);
        self.profiles.insert(profile.public_key, profile.clone());
        self.send(BootstrapEvent::Identity {
            accepted,
            eid: identity_eid,
            profile,
        });
        if !accepted {
            return Err("relay did not return the registered identity envelope".to_owned());
        }
        self.client = Some(client);
        // Re-hydrate UI histories after a reconnect.
        self.seen_streams.clear();
        self.history_signatures.clear();
        let now = Instant::now();
        self.last_active_poll = now - ACTIVE_POLL_INTERVAL;
        self.last_background_poll = now - BACKGROUND_POLL_INTERVAL;
        Ok(())
    }

    fn connection_lost(&mut self, message: impl Into<String>) {
        self.client = None;
        let message = message.into();
        eprintln!("toloo bootstrap: {message}");
        self.status("Reconnecting", format!("DE relay: {message}"));
    }

    fn history_messages(
        &mut self,
        stream_id: &[u8; 32],
        limit: u16,
    ) -> Result<(Vec<WireMessage>, Vec<[u8; 32]>), String> {
        let Some(client) = self.client.as_mut() else {
            return Err("not connected".to_owned());
        };
        let records = client.room_history(stream_id, limit)?;
        let mut messages = Vec::new();
        let mut eids = Vec::with_capacity(records.len());
        for record in records {
            eids.push(record.eid);
            match parse_wire_message(&record.bytes) {
                Ok(Some(message)) => messages.push(message),
                Ok(None) => {}
                Err(error) => {
                    eprintln!(
                        "toloo bootstrap: skipping malformed envelope {}: {error}",
                        crate::api::encode_hex(&record.eid)
                    );
                }
            }
        }
        messages.sort_by_key(|message| (message.timestamp_ms, message.eid));
        Ok((messages, eids))
    }

    fn known_or_recent_sender(&self, pk: &[u8; 32]) -> bool {
        if *pk == self.local_public_key() || self.profiles.contains_key(pk) {
            return true;
        }
        self.profile_attempts
            .get(pk)
            .is_some_and(|at| at.elapsed() < PROFILE_RETRY_INTERVAL)
    }

    fn collect_unknown_senders(&self, messages: &[WireMessage]) -> Vec<[u8; 32]> {
        let mut unknown = BTreeSet::new();
        for message in messages {
            if !self.known_or_recent_sender(&message.sender_pk) {
                unknown.insert(message.sender_pk);
            }
        }
        unknown.into_iter().collect()
    }

    fn fetch_profile(&mut self, public_key: [u8; 32]) -> Result<(), String> {
        if public_key == self.local_public_key() {
            return Ok(());
        }
        let stream = statement_stream_id(public_key, TYPE_IDENTITY);
        let records = {
            let Some(client) = self.client.as_mut() else {
                return Err("not connected".to_owned());
            };
            client.room_history(&stream, 1)?
        };
        self.profile_attempts.insert(public_key, Instant::now());
        for record in records.into_iter().rev() {
            match parse_wire_profile(&record.bytes) {
                Ok(Some(profile)) if profile.public_key == public_key => {
                    self.profiles.insert(public_key, profile.clone());
                    self.send(BootstrapEvent::Profile { profile });
                    break;
                }
                Ok(_) => {}
                Err(error) => {
                    eprintln!(
                        "toloo bootstrap: ignoring invalid identity {}: {error}",
                        crate::api::encode_hex(&record.eid)
                    );
                }
            }
        }
        Ok(())
    }

    fn fetch_profiles(&mut self, public_keys: Vec<[u8; 32]>) -> Result<(), String> {
        for public_key in public_keys {
            if self.client.is_none() {
                break;
            }
            self.fetch_profile(public_key)?;
        }
        Ok(())
    }

    fn signature(messages: &[WireMessage]) -> HistorySignature {
        match messages.last() {
            Some(last) => (last.eid, last.timestamp_ms, messages.len()),
            None => ([0u8; 32], 0, 0),
        }
    }

    fn poll_stream(&mut self, stream_id: [u8; 32], limit: u16) -> Result<(), String> {
        let (messages, _eids) = self.history_messages(&stream_id, limit)?;
        let signature = Self::signature(&messages);
        let changed = !self.seen_streams.contains(&stream_id)
            || self.history_signatures.get(&stream_id) != Some(&signature);
        if !changed {
            return Ok(());
        }
        self.seen_streams.insert(stream_id);
        self.history_signatures.insert(stream_id, signature);
        let unknown = self.collect_unknown_senders(&messages);
        self.send(BootstrapEvent::History {
            stream_id,
            messages,
        });
        self.fetch_profiles(unknown)
    }

    fn send_and_emit(&mut self, stream_id: [u8; 32], text: String) {
        if let Err(error) = self.ensure_connected() {
            self.error(format!("connect failed: {error}"));
            return;
        }
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let (envelope, eid) = match build_message_envelope(&self.state, stream_id, &text, now_ms) {
            Ok(value) => value,
            Err(error) => {
                self.error(format!("build message failed: {error}"));
                return;
            }
        };
        let send_result = {
            let Some(client) = self.client.as_mut() else {
                self.error("not connected");
                return;
            };
            client.send_envelope(&envelope)
        };
        if let Err(error) = send_result {
            self.connection_lost(format!("send failed: {error}"));
            return;
        }
        self.active_stream = stream_id;
        self.streams.insert(stream_id);
        self.status("Sending", "Waiting for relay history acknowledgement…");
        match self.history_messages(&stream_id, HISTORY_ACTIVE_LIMIT) {
            Ok((messages, eids)) => {
                let accepted = eids.contains(&eid);
                let signature = Self::signature(&messages);
                self.seen_streams.insert(stream_id);
                self.history_signatures.insert(stream_id, signature);
                let unknown = self.collect_unknown_senders(&messages);
                self.send(BootstrapEvent::Sent {
                    stream_id,
                    eid,
                    accepted,
                    messages,
                });
                if let Err(error) = self.fetch_profiles(unknown) {
                    self.connection_lost(error);
                }
            }
            Err(error) => self.connection_lost(format!("verify failed: {error}")),
        }
    }

    fn handle_command(&mut self, command: BootstrapCommand) {
        match command {
            BootstrapCommand::SetActive { stream_id } => {
                self.active_stream = stream_id;
                self.streams.insert(stream_id);
                if let Err(error) = self.ensure_connected() {
                    self.error(format!("connect failed: {error}"));
                    return;
                }
                self.last_active_poll = Instant::now();
                if let Err(error) = self.poll_stream(stream_id, HISTORY_ACTIVE_LIMIT) {
                    self.connection_lost(error);
                }
            }
            BootstrapCommand::Subscribe { stream_id } => {
                let newly_added = self.streams.insert(stream_id);
                if newly_added && self.client.is_some() {
                    self.last_background_poll = Instant::now() - BACKGROUND_POLL_INTERVAL;
                }
            }
            BootstrapCommand::SendMessage { stream_id, text } => {
                self.send_and_emit(stream_id, text);
            }
            BootstrapCommand::FetchProfile { public_key } => {
                if let Err(error) = self.ensure_connected() {
                    self.error(format!("connect failed: {error}"));
                    return;
                }
                if let Err(error) = self.fetch_profile(public_key) {
                    self.connection_lost(error);
                }
            }
        }
    }

    fn tick(&mut self) {
        let now = Instant::now();
        if self.client.is_none() {
            if now.duration_since(self.last_connect_attempt) >= RECONNECT_RETRY_INTERVAL {
                self.last_connect_attempt = now;
                if let Err(error) = self.ensure_connected() {
                    self.status("Offline", format!("Retrying DE relay: {error}"));
                }
            }
            return;
        }

        if now.duration_since(self.last_active_poll) >= ACTIVE_POLL_INTERVAL {
            self.last_active_poll = now;
            let stream_id = self.active_stream;
            if let Err(error) = self.poll_stream(stream_id, HISTORY_ACTIVE_LIMIT) {
                self.connection_lost(error);
                return;
            }
        }

        if now.duration_since(self.last_background_poll) >= BACKGROUND_POLL_INTERVAL {
            self.last_background_poll = now;
            let streams = self.streams.iter().copied().collect::<Vec<_>>();
            if streams.len() > 1 {
                let mut chosen = None;
                for _ in 0..streams.len() {
                    let index = self.background_cursor % streams.len();
                    self.background_cursor = self.background_cursor.wrapping_add(1);
                    let candidate = streams[index];
                    if candidate != self.active_stream {
                        chosen = Some(candidate);
                        break;
                    }
                }
                if let Some(stream_id) = chosen
                    && let Err(error) = self.poll_stream(stream_id, HISTORY_BACKGROUND_LIMIT)
                {
                    self.connection_lost(error);
                }
            }
        }
    }
}

/// Spawn the bootstrap network worker thread.
pub fn spawn_bootstrap_worker(
    initial_stream: [u8; 32],
) -> (Sender<BootstrapCommand>, Receiver<BootstrapEvent>) {
    let (command_tx, command_rx) = mpsc::channel();
    let (event_tx, event_rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("toloo-bootstrap".to_owned())
        .stack_size(512 * 1024)
        .spawn(move || {
            let state = match BootstrapState::load_or_create() {
                Ok(state) => state,
                Err(error) => {
                    let _ = event_tx.send(BootstrapEvent::Error(error));
                    return;
                }
            };
            let streams = BOOTSTRAP_CHANNELS
                .iter()
                .map(|channel| channel.room_id)
                .collect::<BTreeSet<_>>();
            let mut worker = Worker {
                state,
                events: event_tx,
                client: None,
                active_stream: initial_stream,
                streams,
                background_cursor: 0,
                history_signatures: BTreeMap::new(),
                seen_streams: BTreeSet::new(),
                profiles: BTreeMap::new(),
                profile_attempts: BTreeMap::new(),
                last_active_poll: Instant::now() - ACTIVE_POLL_INTERVAL,
                last_background_poll: Instant::now() - BACKGROUND_POLL_INTERVAL,
                last_connect_attempt: Instant::now() - RECONNECT_RETRY_INTERVAL,
            };
            worker.streams.insert(initial_stream);
            worker.tick();
            loop {
                match command_rx.recv_timeout(COMMAND_WAIT) {
                    Ok(command) => worker.handle_command(command),
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }
                worker.tick();
            }
        });
    (command_tx, event_rx)
}

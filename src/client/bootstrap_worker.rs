//! Background worker connecting the bootstrap UI to the hard-coded DE relay.

use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::bootstrap::{
    BOOTSTRAP_CHANNELS, BOOTSTRAP_RELAY_HOST, BOOTSTRAP_RELAY_PORT, BOOTSTRAP_RELAY_URI,
};
use crate::client::bootstrap_state::BootstrapState;
use crate::client::bootstrap_wire::{
    WireMessage, build_identity_envelope, build_message_envelope, parse_wire_message,
};
use crate::client::node::NodeClient;
use crate::protocol::envelope::statement_stream_id;
use crate::protocol::types::TYPE_IDENTITY;

/// Commands sent from the GPUI view to the bootstrap network worker.
#[derive(Clone, Debug)]
pub enum BootstrapCommand {
    FetchRoom {
        index: usize,
        room_id: [u8; 32],
    },
    SendMessage {
        index: usize,
        room_id: [u8; 32],
        text: String,
    },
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
        handle: String,
        public_key_hex: String,
    },
    History {
        index: usize,
        room_id: [u8; 32],
        messages: Vec<WireMessage>,
    },
    Sent {
        index: usize,
        room_id: [u8; 32],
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
    active_index: usize,
    active_room: [u8; 32],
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

        let (identity_bytes, identity_eid, handle) = build_identity_envelope(&self.state)?;
        client.send_envelope(&identity_bytes)?;
        let identity = self.state.identity();
        let stream = statement_stream_id(identity.public_key, TYPE_IDENTITY);
        let history = client.room_history(&stream, 1)?;
        let accepted = history.iter().any(|record| record.eid == identity_eid);
        self.send(BootstrapEvent::Identity {
            accepted,
            eid: identity_eid,
            handle: handle.clone(),
            public_key_hex: self.state.public_key_hex(),
        });
        if !accepted {
            return Err("relay did not return the registered identity envelope".to_owned());
        }
        self.client = Some(client);
        Ok(())
    }

    fn history_messages(
        &mut self,
        room_id: &[u8; 32],
    ) -> Result<(Vec<WireMessage>, Vec<[u8; 32]>), String> {
        let Some(client) = self.client.as_mut() else {
            return Err("not connected".to_owned());
        };
        let records = client.room_history(room_id, 64)?;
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

    fn fetch_and_emit(&mut self, index: usize, room_id: [u8; 32]) {
        match self.history_messages(&room_id) {
            Ok((messages, _)) => self.send(BootstrapEvent::History {
                index,
                room_id,
                messages,
            }),
            Err(error) => {
                self.client = None;
                self.error(format!("fetch room history failed: {error}"));
            }
        }
    }

    fn send_and_emit(&mut self, index: usize, room_id: [u8; 32], text: String) {
        if let Err(error) = self.ensure_connected() {
            self.error(format!("connect failed: {error}"));
            return;
        }
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let (envelope, eid) = match build_message_envelope(&self.state, room_id, &text, now_ms) {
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
            self.client = None;
            self.error(format!("send message failed: {error}"));
            return;
        }
        self.status("Sending", "Waiting for relay history acknowledgement…");
        match self.history_messages(&room_id) {
            Ok((messages, eids)) => {
                let accepted = eids.contains(&eid);
                self.send(BootstrapEvent::Sent {
                    index,
                    room_id,
                    eid,
                    accepted,
                    messages,
                });
            }
            Err(error) => {
                self.client = None;
                self.error(format!("verify message failed: {error}"));
            }
        }
        self.active_index = index;
        self.active_room = room_id;
    }
}

/// Spawn the bootstrap network worker thread.
pub fn spawn_bootstrap_worker() -> (Sender<BootstrapCommand>, Receiver<BootstrapEvent>) {
    let (command_tx, command_rx) = mpsc::channel();
    let (event_tx, event_rx) = mpsc::channel();
    let default_room = BOOTSTRAP_CHANNELS[0].room_id;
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
            let mut worker = Worker {
                state,
                events: event_tx,
                client: None,
                active_index: 0,
                active_room: default_room,
            };
            if worker.ensure_connected().is_ok() {
                let active_index = worker.active_index;
                let active_room = worker.active_room;
                worker.fetch_and_emit(active_index, active_room);
            } else {
                worker.status("Offline", "Will retry connecting to the DE test relay…");
            }
            loop {
                match command_rx.recv_timeout(Duration::from_secs(2)) {
                    Ok(BootstrapCommand::FetchRoom { index, room_id }) => {
                        worker.active_index = index;
                        worker.active_room = room_id;
                        if let Err(error) = worker.ensure_connected() {
                            worker.error(format!("connect failed: {error}"));
                            continue;
                        }
                        worker.fetch_and_emit(index, room_id);
                    }
                    Ok(BootstrapCommand::SendMessage {
                        index,
                        room_id,
                        text,
                    }) => {
                        worker.send_and_emit(index, room_id, text);
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        if worker.client.is_none() && worker.ensure_connected().is_ok() {
                            let active_index = worker.active_index;
                            let active_room = worker.active_room;
                            worker.fetch_and_emit(active_index, active_room);
                        }
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        });
    (command_tx, event_rx)
}

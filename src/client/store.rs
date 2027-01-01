//! In-memory chat state.
//!
//! `ChatStore` is a plain struct rather than a GPUI entity: it owns the mock
//! corpus, tracks the active room, and appends locally sent messages. The view
//! layer decides when a change needs a re-render.

#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use gpui_kit::SharedString;
use redb::{Database, ReadableTable, TableDefinition};

use crate::bootstrap::BOOTSTRAP_CHANNELS;
use crate::client::bidi::{first_strong_direction, is_single_emoji};
use crate::client::data::{Message, Room, RoomKind, generate_corpus, initial_of};
use crate::protocol::bundle::{Bundle, BundleError};
use crate::protocol::directory::can_display_sponsored;
use crate::protocol::envelope::{Envelope, parse_envelope};
use crate::protocol::identity::IdentityKind;
use crate::transport::path::{PathKey, PathScoreEntry, PathScoreTable};

/// Result of applying a live wire history update.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WireHistoryUpdate {
    pub changed: bool,
    pub old_len: usize,
    pub new_ids: Vec<u64>,
    pub incoming_new: usize,
    /// True when the previous messages remain an unchanged prefix and only
    /// new messages were appended at the end.
    pub appended_only: bool,
}

/// The complete client state for the mock milestone.
pub struct ChatStore {
    rooms: Vec<Room>,
    active: usize,
    next_message_id: u64,
    identity_kind: IdentityKind,
}

impl ChatStore {
    /// Build an empty store for a normal client launch without `--mock`.
    pub fn empty() -> Self {
        Self {
            rooms: Vec::new(),
            active: 0,
            next_message_id: 1,
            identity_kind: IdentityKind::Standard,
        }
    }

    /// Build a fresh store from the deterministic mock corpus.
    pub fn seeded() -> Self {
        let rooms = generate_corpus();
        let next_message_id = rooms
            .iter()
            .flat_map(|room| room.messages.iter())
            .map(|message| message.id)
            .max()
            .unwrap_or(0)
            + 1;

        Self {
            rooms,
            active: 0,
            next_message_id,
            identity_kind: IdentityKind::Standard,
        }
    }

    /// Build the hard-coded room/thread bootstrap catalog.
    pub fn bootstrap_catalog() -> Self {
        let rooms = BOOTSTRAP_CHANNELS
            .iter()
            .enumerate()
            .map(|(index, channel)| {
                let identity = channel.identity_hex();
                let short = &identity[..8];
                let title = channel.name;
                let avatar = initial_of(title);
                let header_meta = format!(
                    "{} / {} · identity {}",
                    channel.category_name, channel.subcategory_name, short
                );
                let row_meta = format!(
                    "{} · {} · id {}",
                    channel.category_name, channel.subcategory_name, short
                );
                Room {
                    id: index,
                    language_code: channel.category_id,
                    language_name: SharedString::from(channel.category_name),
                    language_badge: SharedString::from(short.to_uppercase()),
                    title: SharedString::from(title),
                    kind: RoomKind::Mixed,
                    direction: crate::client::bidi::Direction::Ltr,
                    members: 0,
                    avatar_tone: index % 6,
                    avatar: avatar.clone(),
                    you_label: SharedString::from("You"),
                    header_meta: SharedString::from(header_meta),
                    row_meta: SharedString::from(row_meta),
                    messages: Vec::new(),
                    preview: SharedString::from(channel.description),
                    time: SharedString::from("--"),
                    unread: 0,
                    sponsored: false,
                }
            })
            .collect();
        Self {
            rooms,
            active: 0,
            next_message_id: 1,
            identity_kind: IdentityKind::Standard,
        }
    }

    /// Apply the authoritative wire history for one room/thread/private chat.
    ///
    /// New incoming messages increment the unread counter unless the room is
    /// currently active. The returned update carries the new message IDs so
    /// the view can animate only fresh arrivals.
    pub fn apply_wire_messages(
        &mut self,
        room_index: usize,
        messages: Vec<Message>,
        active: bool,
    ) -> WireHistoryUpdate {
        let Some(room) = self.rooms.get_mut(room_index) else {
            return WireHistoryUpdate::default();
        };
        let old_len = room.messages.len();
        let old_ids = room
            .messages
            .iter()
            .map(|message| message.id)
            .collect::<BTreeSet<_>>();
        let mut new_ids = Vec::new();
        let mut incoming_new = 0usize;
        for message in &messages {
            if !old_ids.contains(&message.id) {
                new_ids.push(message.id);
                if !message.own {
                    incoming_new += 1;
                }
            }
        }
        let changed = room.messages.len() != messages.len()
            || room.messages.iter().zip(&messages).any(|(old, new)| {
                old.id != new.id
                    || old.text != new.text
                    || old.author != new.author
                    || old.time != new.time
                    || old.pending != new.pending
                    || old.failed != new.failed
            });
        let appended_only = old_len <= messages.len()
            && room.messages.iter().zip(&messages).all(|(old, new)| {
                old.id == new.id
                    && old.text == new.text
                    && old.time == new.time
                    && old.pending == new.pending
                    && old.failed == new.failed
            });
        if !changed {
            if active {
                room.unread = 0;
            }
            return WireHistoryUpdate {
                changed: false,
                old_len,
                new_ids: Vec::new(),
                incoming_new: 0,
                appended_only: false,
            };
        }
        room.messages = messages;
        if let Some(last) = room.messages.last() {
            room.preview = last.text.clone();
            room.time = last.time.clone();
        } else {
            room.preview = SharedString::from("No messages yet");
            room.time = SharedString::from("--");
        }
        if active {
            room.unread = 0;
        } else if incoming_new > 0 {
            room.unread = room.unread.saturating_add(incoming_new);
        }
        WireHistoryUpdate {
            changed: true,
            old_len,
            new_ids,
            incoming_new,
            appended_only,
        }
    }

    /// Replace one room's messages with wire history and mark it read.
    pub fn set_wire_messages(&mut self, room_index: usize, messages: Vec<Message>) -> bool {
        self.apply_wire_messages(room_index, messages, true).changed
    }

    /// Append a discovered peer private chat row and return its store index.
    pub fn add_private_room(
        &mut self,
        _peer_pk: [u8; 32],
        title: impl Into<SharedString>,
        meta: impl Into<SharedString>,
        avatar: SharedString,
        avatar_tone: usize,
    ) -> usize {
        let index = self.rooms.len();
        let title = title.into();
        let meta = meta.into();
        self.rooms.push(Room {
            id: index,
            language_code: "dm",
            language_name: SharedString::from("Private"),
            language_badge: SharedString::from("DM"),
            title,
            kind: RoomKind::Mixed,
            direction: crate::client::bidi::Direction::Ltr,
            members: 1,
            avatar_tone,
            avatar,
            you_label: SharedString::from("You"),
            header_meta: meta.clone(),
            row_meta: meta,
            messages: Vec::new(),
            preview: SharedString::from("Private chat"),
            time: SharedString::from("--"),
            unread: 0,
            sponsored: false,
        });
        index
    }

    /// Update a private chat row's display title and metadata after profile
    /// resolution.
    pub fn update_room_header(
        &mut self,
        room_index: usize,
        title: SharedString,
        meta: SharedString,
        avatar: SharedString,
    ) -> bool {
        let Some(room) = self.rooms.get_mut(room_index) else {
            return false;
        };
        let changed = room.title != title || room.header_meta != meta || room.avatar != avatar;
        room.title = title;
        room.header_meta = meta.clone();
        room.row_meta = meta;
        room.avatar = avatar;
        changed
    }

    /// All rooms in display order.
    pub fn rooms(&self) -> &[Room] {
        &self.rooms
    }

    /// Index of the currently selected room.
    pub fn active_index(&self) -> usize {
        self.active
    }

    /// The currently selected room.
    pub fn active_room(&self) -> &Room {
        &self.rooms[self.active]
    }

    /// The currently selected room, if any rooms exist.
    pub fn active_room_opt(&self) -> Option<&Room> {
        self.rooms.get(self.active)
    }

    /// Whether the store has no rooms.
    pub fn is_empty(&self) -> bool {
        self.rooms.is_empty()
    }

    /// Number of rooms in the store.
    pub fn room_count(&self) -> usize {
        self.rooms.len()
    }

    /// Current viewer identity kind used for Sponsored visibility rules.
    pub fn identity_kind(&self) -> IdentityKind {
        self.identity_kind
    }

    /// Switch viewer identity kind (mock/onboarding); returns whether changed.
    pub fn set_identity_kind(&mut self, kind: IdentityKind) -> bool {
        let changed = self.identity_kind != kind;
        self.identity_kind = kind;
        changed
    }

    /// Whether a room's Sponsored placement is visible to this viewer.
    pub fn sponsored_visible(&self, room_index: usize) -> bool {
        self.rooms
            .get(room_index)
            .is_some_and(|room| room.sponsored && can_display_sponsored(self.identity_kind))
    }

    /// Switch to `index` and clear its unread counter.
    ///
    /// Returns `true` when the active room changed. Out-of-range indices are
    /// ignored.
    pub fn select_room(&mut self, index: usize) -> bool {
        if index >= self.rooms.len() {
            return false;
        }
        let changed = self.active != index;
        self.active = index;
        self.rooms[index].unread = 0;
        changed
    }

    /// Normalize, validate, and append a message to the active room.
    ///
    /// Leading/trailing whitespace is removed and internal runs of whitespace
    /// collapse to single spaces. Empty messages return `None` and leave the
    /// room untouched.
    pub fn send_to_active(&mut self, raw: &str) -> Option<Message> {
        let normalized = normalize(raw);
        if normalized.is_empty() {
            return None;
        }

        if self.rooms.is_empty() {
            return None;
        }

        let id = self.next_message_id;
        self.next_message_id += 1;

        let active = self.active;
        let identity_kind = self.identity_kind;
        let room = &mut self.rooms[active];
        let direction = first_strong_direction(&normalized);
        let text = SharedString::from(normalized);
        let author = room.you_label.clone();
        let sender_initial = initial_of(&author);
        let message = Message {
            id,
            author,
            sender_initial,
            text: text.clone(),
            time: SharedString::from("now"),
            own: true,
            direction,
            single_emoji: is_single_emoji(&text),
            sender_kind: identity_kind,
            affiliate: false,
            media: None,
            sender_pk: None,
            timestamp_ms: None,
            pending: false,
            failed: false,
        };

        room.preview = text;
        room.time = SharedString::from("now");
        room.unread = 0;
        room.messages.push(message.clone());

        Some(message)
    }

    /// Immediately append a gray pending own-message bubble while the relay
    /// acknowledges the signed envelope. The authoritative RoomHistory update
    /// later replaces this optimistic row with the confirmed message.
    pub fn queue_pending_to_active(&mut self, raw: &str) -> Option<Message> {
        let normalized = normalize(raw);
        if normalized.is_empty() || self.rooms.is_empty() {
            return None;
        }
        let id = self.next_message_id;
        self.next_message_id += 1;
        let active = self.active;
        let identity_kind = self.identity_kind;
        let room = &mut self.rooms[active];
        let direction = first_strong_direction(&normalized);
        let text = SharedString::from(normalized);
        let author = room.you_label.clone();
        let sender_initial = initial_of(&author);
        let message = Message {
            id,
            author,
            sender_initial,
            text: text.clone(),
            time: SharedString::from("now"),
            own: true,
            direction,
            single_emoji: is_single_emoji(&text),
            sender_kind: identity_kind,
            affiliate: false,
            media: None,
            sender_pk: None,
            timestamp_ms: None,
            pending: true,
            failed: false,
        };
        room.preview = text;
        room.time = SharedString::from("now");
        room.unread = 0;
        room.messages.push(message.clone());
        Some(message)
    }

    /// Mark the newest optimistic pending bubble in `room_index` as failed so
    /// the UI can show a clear "Not delivered" state instead of silently
    /// dropping the message.
    pub fn mark_pending_failed(&mut self, room_index: usize) -> bool {
        let Some(room) = self.rooms.get_mut(room_index) else {
            return false;
        };
        for message in room.messages.iter_mut().rev() {
            if message.pending {
                message.pending = false;
                message.failed = true;
                return true;
            }
        }
        false
    }

    /// Replace the rendered caption/text of a stored message (protocol adapter/tests).
    pub fn set_message_text(&mut self, room_index: usize, message_id: u64, text: &str) -> bool {
        let Some(room) = self.rooms.get_mut(room_index) else {
            return false;
        };
        let Some(message) = room.messages.iter_mut().find(|m| m.id == message_id) else {
            return false;
        };
        message.text = SharedString::from(text.to_owned());
        message.direction = first_strong_direction(text);
        message.single_emoji = is_single_emoji(text);
        true
    }

    /// Attach or clear unified media preview metadata on a room message.
    pub fn set_message_media(
        &mut self,
        room_index: usize,
        message_id: u64,
        media: Option<crate::client::data::MessageMedia>,
    ) -> bool {
        let Some(room) = self.rooms.get_mut(room_index) else {
            return false;
        };
        let Some(message) = room.messages.iter_mut().find(|m| m.id == message_id) else {
            return false;
        };
        message.media = media;
        true
    }

    /// Remove messages with the given IDs from the active room.
    ///
    /// Returns the number of messages removed. The room preview and timestamp
    /// are updated to reflect the new last message.
    pub fn delete_messages_in_active(&mut self, ids: &BTreeSet<u64>) -> usize {
        if ids.is_empty() {
            return 0;
        }

        let active = self.active;
        let Some(room) = self.rooms.get_mut(active) else {
            return 0;
        };
        let before = room.messages.len();
        room.messages.retain(|message| !ids.contains(&message.id));
        let removed = before - room.messages.len();
        if removed == 0 {
            return 0;
        }

        if let Some(last) = room.messages.last() {
            room.preview = last.text.clone();
            room.time = last.time.clone();
        } else {
            room.preview = SharedString::default();
            room.time = SharedString::default();
        }
        room.unread = 0;
        removed
    }
}

const IDENTITY_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("identity_keys");
const PAIR_KEY_TABLE: TableDefinition<&[u8; 32], &[u8; 32]> =
    TableDefinition::new("x25519_pair_keys");
const TOFU_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("tofu_pins");
const ROOM_MESSAGE_TABLE: TableDefinition<[u8; 40], &[u8]> = TableDefinition::new("room_messages");
const SYNC_CURSOR_TABLE: TableDefinition<&[u8; 32], u64> = TableDefinition::new("sync_cursors");
const QUARANTINE_TABLE: TableDefinition<&[u8; 32], &[u8]> =
    TableDefinition::new("quarantine_records");
const SPARKS_WALLET_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("sparks_wallet");
const PATH_SCORE_TABLE: TableDefinition<&[u8; 48], &[u8]> = TableDefinition::new("path_scores");
const SERVER_POOL_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("server_pool");
const CHUNK_PARTS_TABLE: TableDefinition<[u8; 16], &[u8]> = TableDefinition::new("chunk_parts");
const BUNDLE_ROOM_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("bundle_rooms");
const BUNDLE_THREAD_TABLE: TableDefinition<&[u8; 64], &[u8]> =
    TableDefinition::new("bundle_threads");
const BUNDLE_EVENT_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("bundle_events");

/// One persisted quarantine row: `(envelope_id, received_at_ms, raw_bytes)`.
pub type QuarantineRow = ([u8; 32], u64, Vec<u8>);
/// One persisted ServerPool row: `(server_pubkey, encoded_server)`.
pub type ServerPoolRow = ([u8; 32], Vec<u8>);

/// Persisted `.part` resume state for one immutable compressed archive chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkPartRecord {
    pub segment_id: u64,
    pub chunk_offset: u64,
    pub stored_len: u32,
    pub stored_checksum: [u8; 32],
    pub received_offset: u32,
    pub partial_file_path: String,
}

impl ChunkPartRecord {
    pub fn key(&self) -> [u8; 16] {
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&self.segment_id.to_le_bytes());
        key[8..].copy_from_slice(&self.chunk_offset.to_le_bytes());
        key
    }

    pub fn encode(&self) -> Vec<u8> {
        let path = self.partial_file_path.as_bytes();
        let path_len = path.len().min(u16::MAX as usize);
        let mut out = Vec::with_capacity(8 + 8 + 4 + 32 + 4 + 2 + path_len);
        out.extend_from_slice(&self.segment_id.to_le_bytes());
        out.extend_from_slice(&self.chunk_offset.to_le_bytes());
        out.extend_from_slice(&self.stored_len.to_le_bytes());
        out.extend_from_slice(&self.stored_checksum);
        out.extend_from_slice(&self.received_offset.to_le_bytes());
        out.extend_from_slice(&(path_len as u16).to_le_bytes());
        out.extend_from_slice(&path[..path_len]);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 8 + 8 + 4 + 32 + 4 + 2 {
            return None;
        }
        let segment_id = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
        let chunk_offset = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
        let stored_len = u32::from_le_bytes(bytes[16..20].try_into().ok()?);
        let stored_checksum: [u8; 32] = bytes[20..52].try_into().ok()?;
        let received_offset = u32::from_le_bytes(bytes[52..56].try_into().ok()?);
        let path_len = u16::from_le_bytes(bytes[56..58].try_into().ok()?) as usize;
        if bytes.len() != 58 + path_len || path_len == 0 {
            return None;
        }
        let partial_file_path = std::str::from_utf8(&bytes[58..]).ok()?.to_owned();
        Some(Self {
            segment_id,
            chunk_offset,
            stored_len,
            stored_checksum,
            received_offset,
            partial_file_path,
        })
    }
}

/// Error from importing a Fanak bundle into `LocalStore`.
#[derive(Debug)]
pub enum BundleImportError {
    Bundle(BundleError),
    Store(String),
}

impl core::fmt::Display for BundleImportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Bundle(error) => write!(f, "bundle verification failed: {error}"),
            Self::Store(error) => write!(f, "bundle storage failed: {error}"),
        }
    }
}

impl std::error::Error for BundleImportError {}

impl From<BundleError> for BundleImportError {
    fn from(error: BundleError) -> Self {
        Self::Bundle(error)
    }
}

fn bundle_store_error<E: core::fmt::Display>(error: E) -> BundleImportError {
    BundleImportError::Store(error.to_string())
}

/// Result of an atomic bundle import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleImportSummary {
    pub room_id: [u8; 32],
    pub room_pk: [u8; 32],
    pub threads_imported: usize,
    pub events_imported: usize,
    pub events_deduplicated: usize,
}

/// Local redb persistence backend.
///
/// redb uses a 4 KiB page-aligned B-tree by default, matching the fixed 4 KiB
/// envelope page budget. The backend stores identity keys, cached X25519 pair
/// keys, TOFU pins, room message payloads keyed by `(room_pubkey, seq)`, and
/// byte-offset sync cursors. The live client can feed appended room rows into
/// `ChatStore` and splice them into the GPUI `ListState` incrementally.
pub struct LocalStore {
    db: Database,
}

impl LocalStore {
    /// Open or create a local redb database at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, redb::Error> {
        let db = Database::builder().create(path)?;
        let store = Self { db };
        store.init()?;
        Ok(store)
    }

    fn init(&self) -> Result<(), redb::Error> {
        let write = self.db.begin_write()?;
        {
            write.open_table(IDENTITY_TABLE)?;
            write.open_table(PAIR_KEY_TABLE)?;
            write.open_table(TOFU_TABLE)?;
            write.open_table(ROOM_MESSAGE_TABLE)?;
            write.open_table(SYNC_CURSOR_TABLE)?;
            write.open_table(QUARANTINE_TABLE)?;
            write.open_table(SPARKS_WALLET_TABLE)?;
            write.open_table(PATH_SCORE_TABLE)?;
            write.open_table(SERVER_POOL_TABLE)?;
            write.open_table(CHUNK_PARTS_TABLE)?;
            write.open_table(BUNDLE_ROOM_TABLE)?;
            write.open_table(BUNDLE_THREAD_TABLE)?;
            write.open_table(BUNDLE_EVENT_TABLE)?;
        }
        write.commit()?;
        Ok(())
    }

    /// Store an identity key blob under a logical name (e.g. `ed25519`).
    pub fn put_identity(&self, kind: &str, bytes: &[u8]) -> Result<(), redb::Error> {
        let write = self.db.begin_write()?;
        {
            let mut table = write.open_table(IDENTITY_TABLE)?;
            table.insert(kind, bytes)?;
        }
        write.commit()?;
        Ok(())
    }

    /// Load an identity key blob, if present.
    pub fn get_identity(&self, kind: &str) -> Result<Option<Vec<u8>>, redb::Error> {
        let read = self.db.begin_read()?;
        let table = read.open_table(IDENTITY_TABLE)?;
        Ok(table.get(kind)?.map(|value| value.value().to_vec()))
    }

    /// Cache a commutative X25519 pair key for a room/DM routing tag.
    pub fn put_pair_key(
        &self,
        room_or_tag: &[u8; 32],
        pair_key: &[u8; 32],
    ) -> Result<(), redb::Error> {
        let write = self.db.begin_write()?;
        {
            let mut table = write.open_table(PAIR_KEY_TABLE)?;
            table.insert(room_or_tag, pair_key)?;
        }
        write.commit()?;
        Ok(())
    }

    /// Load a cached X25519 pair key.
    pub fn get_pair_key(&self, room_or_tag: &[u8; 32]) -> Result<Option<[u8; 32]>, redb::Error> {
        let read = self.db.begin_read()?;
        let table = read.open_table(PAIR_KEY_TABLE)?;
        Ok(table.get(room_or_tag)?.map(|value| *value.value()))
    }

    /// Store a TOFU pin for a peer public key.
    pub fn put_tofu_pin(&self, peer_pub: &[u8; 32], pin: &[u8]) -> Result<(), redb::Error> {
        let write = self.db.begin_write()?;
        {
            let mut table = write.open_table(TOFU_TABLE)?;
            table.insert(peer_pub, pin)?;
        }
        write.commit()?;
        Ok(())
    }

    /// Load a TOFU pin for a peer public key.
    pub fn get_tofu_pin(&self, peer_pub: &[u8; 32]) -> Result<Option<Vec<u8>>, redb::Error> {
        let read = self.db.begin_read()?;
        let table = read.open_table(TOFU_TABLE)?;
        Ok(table.get(peer_pub)?.map(|value| value.value().to_vec()))
    }

    /// Append a stored message payload for `room_or_tag` at sequence `seq`.
    pub fn append_room_message(
        &self,
        room_or_tag: &[u8; 32],
        seq: u64,
        payload: &[u8],
    ) -> Result<(), redb::Error> {
        let mut key = [0u8; 40];
        key[..32].copy_from_slice(room_or_tag);
        key[32..].copy_from_slice(&seq.to_le_bytes());
        let write = self.db.begin_write()?;
        {
            let mut table = write.open_table(ROOM_MESSAGE_TABLE)?;
            table.insert(key, payload)?;
        }
        write.commit()?;
        Ok(())
    }

    /// Load all stored message payloads for a room in sequence order.
    pub fn room_messages(
        &self,
        room_or_tag: &[u8; 32],
    ) -> Result<Vec<(u64, Vec<u8>)>, redb::Error> {
        let read = self.db.begin_read()?;
        let table = read.open_table(ROOM_MESSAGE_TABLE)?;
        let mut rows = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            let key = key.value();
            if key[..32] == room_or_tag[..] {
                let mut seq_bytes = [0u8; 8];
                seq_bytes.copy_from_slice(&key[32..]);
                rows.push((u64::from_le_bytes(seq_bytes), value.value().to_vec()));
            }
        }
        rows.sort_by_key(|(seq, _)| *seq);
        Ok(rows)
    }

    /// Persist the latest synced byte offset for a room.
    pub fn set_sync_cursor(
        &self,
        room_or_tag: &[u8; 32],
        byte_offset: u64,
    ) -> Result<(), redb::Error> {
        let write = self.db.begin_write()?;
        {
            let mut table = write.open_table(SYNC_CURSOR_TABLE)?;
            table.insert(room_or_tag, byte_offset)?;
        }
        write.commit()?;
        Ok(())
    }

    /// Load the latest synced byte offset for a room.
    pub fn get_sync_cursor(&self, room_or_tag: &[u8; 32]) -> Result<Option<u64>, redb::Error> {
        let read = self.db.begin_read()?;
        let table = read.open_table(SYNC_CURSOR_TABLE)?;
        Ok(table.get(room_or_tag)?.map(|value| value.value()))
    }

    /// Persist one bounded quarantine record keyed by envelope ID.
    pub fn quarantine_put(
        &self,
        id: &[u8; 32],
        received_at_ms: u64,
        bytes: &[u8],
    ) -> Result<(), redb::Error> {
        let mut value = Vec::with_capacity(8 + bytes.len());
        value.extend_from_slice(&received_at_ms.to_le_bytes());
        value.extend_from_slice(bytes);
        let write = self.db.begin_write()?;
        {
            let mut table = write.open_table(QUARANTINE_TABLE)?;
            table.insert(id, value.as_slice())?;
        }
        write.commit()?;
        Ok(())
    }

    /// Load one quarantine record as `(received_at_ms, envelope_bytes)`.
    pub fn quarantine_get(&self, id: &[u8; 32]) -> Result<Option<(u64, Vec<u8>)>, redb::Error> {
        let read = self.db.begin_read()?;
        let table = read.open_table(QUARANTINE_TABLE)?;
        Ok(table.get(id)?.and_then(|value| {
            let bytes = value.value();
            if bytes.len() < 8 {
                return None;
            }
            let received_at_ms = u64::from_le_bytes(bytes[..8].try_into().ok()?);
            Some((received_at_ms, bytes[8..].to_vec()))
        }))
    }

    /// Remove one quarantine record, returning whether it existed.
    pub fn quarantine_remove(&self, id: &[u8; 32]) -> Result<bool, redb::Error> {
        let write = self.db.begin_write()?;
        let removed = {
            let mut table = write.open_table(QUARANTINE_TABLE)?;
            table.remove(id)?.is_some()
        };
        write.commit()?;
        Ok(removed)
    }

    /// Remove a batch of quarantine records in one transaction.
    pub fn quarantine_remove_many(&self, ids: &[[u8; 32]]) -> Result<usize, redb::Error> {
        if ids.is_empty() {
            return Ok(0);
        }
        let write = self.db.begin_write()?;
        let mut removed = 0usize;
        {
            let mut table = write.open_table(QUARANTINE_TABLE)?;
            for id in ids {
                if table.remove(id)?.is_some() {
                    removed += 1;
                }
            }
        }
        write.commit()?;
        Ok(removed)
    }

    /// Persist the cached Sparks wallet snapshot locally (never polled).
    pub fn put_sparks_wallet(&self, bytes: &[u8]) -> Result<(), redb::Error> {
        let write = self.db.begin_write()?;
        {
            let mut table = write.open_table(SPARKS_WALLET_TABLE)?;
            table.insert("wallet", bytes)?;
        }
        write.commit()?;
        Ok(())
    }

    /// Load the cached Sparks wallet snapshot, if any.
    pub fn get_sparks_wallet(&self) -> Result<Option<Vec<u8>>, redb::Error> {
        let read = self.db.begin_read()?;
        let table = read.open_table(SPARKS_WALLET_TABLE)?;
        Ok(table.get("wallet")?.map(|value| value.value().to_vec()))
    }

    /// Persist one pairwise `(Proxy, Server)` path score row.
    pub fn put_path_score(&self, key: &PathKey, entry: &PathScoreEntry) -> Result<(), redb::Error> {
        let encoded_key = key.encode();
        let encoded_entry = entry.encode();
        let write = self.db.begin_write()?;
        {
            let mut table = write.open_table(PATH_SCORE_TABLE)?;
            table.insert(&encoded_key, encoded_entry.as_slice())?;
        }
        write.commit()?;
        Ok(())
    }

    /// Load one persisted pairwise path score row.
    pub fn get_path_score(&self, key: &PathKey) -> Result<Option<PathScoreEntry>, redb::Error> {
        let encoded_key = key.encode();
        let read = self.db.begin_read()?;
        let table = read.open_table(PATH_SCORE_TABLE)?;
        Ok(table
            .get(&encoded_key)?
            .and_then(|value| PathScoreEntry::decode(value.value()).ok()))
    }

    /// Load the complete persisted path score table from `toloo.redb`.
    pub fn path_score_table(&self) -> Result<PathScoreTable, redb::Error> {
        let read = self.db.begin_read()?;
        let table = read.open_table(PATH_SCORE_TABLE)?;
        let mut scores = PathScoreTable::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            let Some(decoded_key) = PathKey::decode(key.value()) else {
                continue;
            };
            let Ok(decoded_entry) = PathScoreEntry::decode(value.value()) else {
                continue;
            };
            scores.insert(decoded_key, decoded_entry);
        }
        Ok(scores)
    }

    /// Replace the persisted path score table with `scores`.
    pub fn save_path_score_table(&self, scores: &PathScoreTable) -> Result<(), redb::Error> {
        let write = self.db.begin_write()?;
        {
            let mut table = write.open_table(PATH_SCORE_TABLE)?;
            let existing: Vec<[u8; 48]> = {
                let mut keys = Vec::new();
                for entry in table.iter()? {
                    let (key, _) = entry?;
                    keys.push(*key.value());
                }
                keys
            };
            for key in existing {
                table.remove(&key)?;
            }
            for (key, entry) in scores.entries() {
                let encoded_key = key.encode();
                let encoded_entry = entry.encode();
                table.insert(&encoded_key, encoded_entry.as_slice())?;
            }
        }
        write.commit()?;
        Ok(())
    }

    /// Persist one imported ServerPool row keyed by server public key.
    pub fn put_server_pool_row(
        &self,
        server_pubkey: &[u8; 32],
        bytes: &[u8],
    ) -> Result<(), redb::Error> {
        let write = self.db.begin_write()?;
        {
            let mut table = write.open_table(SERVER_POOL_TABLE)?;
            table.insert(server_pubkey, bytes)?;
        }
        write.commit()?;
        Ok(())
    }

    /// List all persisted ServerPool rows.
    pub fn server_pool_rows(&self) -> Result<Vec<ServerPoolRow>, redb::Error> {
        let read = self.db.begin_read()?;
        let table = read.open_table(SERVER_POOL_TABLE)?;
        let mut rows = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            rows.push((*key.value(), value.value().to_vec()));
        }
        rows.sort_by_key(|(key, _)| *key);
        Ok(rows)
    }

    /// Replace all persisted ServerPool rows in one transaction.
    pub fn replace_server_pool_rows(&self, rows: &[ServerPoolRow]) -> Result<(), redb::Error> {
        let write = self.db.begin_write()?;
        {
            let mut table = write.open_table(SERVER_POOL_TABLE)?;
            let existing: Vec<[u8; 32]> = {
                let mut keys = Vec::new();
                for entry in table.iter()? {
                    let (key, _) = entry?;
                    keys.push(*key.value());
                }
                keys
            };
            for key in existing {
                table.remove(&key)?;
            }
            for (key, bytes) in rows {
                table.insert(key, bytes.as_slice())?;
            }
        }
        write.commit()?;
        Ok(())
    }

    /// Atomically verify and import a Fanak bundle into local storage.
    ///
    /// Room identity, threads, events, and room-message rows are written in a
    /// single redb transaction. Events are deduplicated by envelope EID so
    /// overlapping bundle imports are idempotent.
    pub fn import_bundle(&self, bundle: &Bundle) -> Result<BundleImportSummary, BundleImportError> {
        let info = bundle.verify()?;
        let mut next_seq: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        {
            let read = self.db.begin_read().map_err(bundle_store_error)?;
            let table = read
                .open_table(ROOM_MESSAGE_TABLE)
                .map_err(bundle_store_error)?;
            for entry in table.iter().map_err(bundle_store_error)? {
                let (key, _) = entry.map_err(bundle_store_error)?;
                let key = key.value();
                let mut tag = [0u8; 32];
                tag.copy_from_slice(&key[..32]);
                let seq = u64::from_le_bytes(key[32..].try_into().unwrap());
                let slot = next_seq.entry(tag).or_insert(0);
                *slot = (*slot).max(seq.saturating_add(1));
            }
        }
        let write = self.db.begin_write().map_err(bundle_store_error)?;
        let mut threads_imported = 0usize;
        let mut events_imported = 0usize;
        let mut events_deduplicated = 0usize;
        {
            let mut room_table = write
                .open_table(BUNDLE_ROOM_TABLE)
                .map_err(bundle_store_error)?;
            room_table
                .insert(&info.room_id, bundle.room.as_slice())
                .map_err(bundle_store_error)?;
            let mut thread_table = write
                .open_table(BUNDLE_THREAD_TABLE)
                .map_err(bundle_store_error)?;
            for (index, thread) in bundle.threads.iter().enumerate() {
                let mut key = [0u8; 64];
                key[..32].copy_from_slice(&info.room_id);
                let thread_id = info.thread_ids.get(index).copied().unwrap_or([0u8; 32]);
                key[32..].copy_from_slice(&thread_id);
                let existed = thread_table
                    .get(&key)
                    .map_err(bundle_store_error)?
                    .is_some();
                thread_table
                    .insert(&key, thread.as_slice())
                    .map_err(bundle_store_error)?;
                if !existed {
                    threads_imported += 1;
                }
            }
            let mut event_table = write
                .open_table(BUNDLE_EVENT_TABLE)
                .map_err(bundle_store_error)?;
            let mut message_table = write
                .open_table(ROOM_MESSAGE_TABLE)
                .map_err(bundle_store_error)?;
            for raw in &bundle.events {
                let envelope = parse_envelope(raw).map_err(|error| {
                    BundleImportError::Bundle(BundleError::Envelope(error.to_string()))
                })?;
                let Envelope::Event(event) = envelope else {
                    return Err(BundleImportError::Bundle(BundleError::InvalidEvent(
                        "not an event envelope",
                    )));
                };
                let eid = event.eid();
                if event_table.get(&eid).map_err(bundle_store_error)?.is_some() {
                    events_deduplicated += 1;
                    continue;
                }
                event_table
                    .insert(&eid, raw.as_slice())
                    .map_err(bundle_store_error)?;
                let tag = event.header.room_or_tag;
                let seq = next_seq.entry(tag).or_insert(0);
                let mut key = [0u8; 40];
                key[..32].copy_from_slice(&tag);
                key[32..].copy_from_slice(&seq.to_le_bytes());
                *seq = (*seq).saturating_add(1);
                message_table
                    .insert(key, raw.as_slice())
                    .map_err(bundle_store_error)?;
                events_imported += 1;
            }
        }
        write.commit().map_err(bundle_store_error)?;
        Ok(BundleImportSummary {
            room_id: info.room_id,
            room_pk: info.room_pk,
            threads_imported,
            events_imported,
            events_deduplicated,
        })
    }

    /// Decode, verify, and atomically import a `.fanak` binary bundle.
    pub fn import_bundle_bytes(
        &self,
        bytes: &[u8],
    ) -> Result<BundleImportSummary, BundleImportError> {
        let bundle = Bundle::decode(bytes)?;
        self.import_bundle(&bundle)
    }

    /// Load the stored room identity envelope for `room_id`, if imported.
    pub fn bundle_room(&self, room_id: &[u8; 32]) -> Result<Option<Vec<u8>>, redb::Error> {
        let read = self.db.begin_read()?;
        let table = read.open_table(BUNDLE_ROOM_TABLE)?;
        Ok(table.get(room_id)?.map(|value| value.value().to_vec()))
    }

    /// List all imported room IDs.
    pub fn bundle_rooms(&self) -> Result<Vec<[u8; 32]>, redb::Error> {
        let read = self.db.begin_read()?;
        let table = read.open_table(BUNDLE_ROOM_TABLE)?;
        let mut rooms = Vec::new();
        for entry in table.iter()? {
            let (key, _) = entry?;
            rooms.push(*key.value());
        }
        rooms.sort();
        Ok(rooms)
    }

    /// Load stored thread envelopes for one room.
    pub fn bundle_threads(&self, room_id: &[u8; 32]) -> Result<Vec<Vec<u8>>, redb::Error> {
        let read = self.db.begin_read()?;
        let table = read.open_table(BUNDLE_THREAD_TABLE)?;
        let mut rows = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            let key = key.value();
            if &key[..32] == room_id {
                let mut thread_id = [0u8; 32];
                thread_id.copy_from_slice(&key[32..64]);
                rows.push((thread_id, value.value().to_vec()));
            }
        }
        rows.sort_by_key(|(key, _)| *key);
        Ok(rows.into_iter().map(|(_, bytes)| bytes).collect())
    }

    /// Load all stored bundle event envelopes for a room (including thread
    /// streams whose thread envelopes belong to that room).
    pub fn bundle_events(&self, room_id: &[u8; 32]) -> Result<Vec<Vec<u8>>, redb::Error> {
        let read = self.db.begin_read()?;
        let mut streams = BTreeSet::new();
        streams.insert(*room_id);
        let threads = {
            let table = read.open_table(BUNDLE_THREAD_TABLE)?;
            let mut ids = Vec::new();
            for entry in table.iter()? {
                let (key, value) = entry?;
                let key = key.value();
                if &key[..32] == room_id {
                    let bytes = value.value().to_vec();
                    if let Ok(envelope) = parse_envelope(&bytes)
                        && let Envelope::Statement(statement) = envelope
                        && statement.type_id == crate::protocol::types::TYPE_ROOM_GENESIS
                        && let Ok(genesis) =
                            crate::protocol::sequencing::RoomGenesis::parse(statement.payload)
                    {
                        ids.push(genesis.room_id);
                    }
                }
            }
            ids
        };
        streams.extend(threads);
        let table = read.open_table(BUNDLE_EVENT_TABLE)?;
        let mut events = Vec::new();
        for entry in table.iter()? {
            let (_, value) = entry?;
            let bytes = value.value().to_vec();
            if let Ok(envelope) = parse_envelope(&bytes)
                && let Envelope::Event(event) = envelope
                && streams.contains(&event.header.room_or_tag)
            {
                events.push((event.header.timestamp_ms, event.eid(), bytes));
            }
        }
        events.sort_by_key(|(timestamp, eid, _)| (*timestamp, *eid));
        Ok(events.into_iter().map(|(_, _, bytes)| bytes).collect())
    }

    /// Load stored events for a single stream identifier.
    pub fn stream_event_envelopes(
        &self,
        room_or_tag: &[u8; 32],
    ) -> Result<Vec<Vec<u8>>, redb::Error> {
        Ok(self
            .room_messages(room_or_tag)?
            .into_iter()
            .map(|(_, bytes)| bytes)
            .filter(|bytes| matches!(parse_envelope(bytes), Ok(Envelope::Event(_))))
            .collect())
    }

    /// Persist or update one `.part` chunk resume record.
    pub fn put_chunk_part(&self, part: &ChunkPartRecord) -> Result<(), redb::Error> {
        let key = part.key();
        let value = part.encode();
        let write = self.db.begin_write()?;
        {
            let mut table = write.open_table(CHUNK_PARTS_TABLE)?;
            table.insert(key, value.as_slice())?;
        }
        write.commit()?;
        Ok(())
    }

    /// Load one `.part` chunk resume record by chunk identity.
    pub fn get_chunk_part(
        &self,
        segment_id: u64,
        chunk_offset: u64,
    ) -> Result<Option<ChunkPartRecord>, redb::Error> {
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&segment_id.to_le_bytes());
        key[8..].copy_from_slice(&chunk_offset.to_le_bytes());
        let read = self.db.begin_read()?;
        let table = read.open_table(CHUNK_PARTS_TABLE)?;
        Ok(table
            .get(key)?
            .and_then(|value| ChunkPartRecord::decode(value.value())))
    }

    /// Delete one `.part` record, returning whether it existed.
    pub fn delete_chunk_part(
        &self,
        segment_id: u64,
        chunk_offset: u64,
    ) -> Result<bool, redb::Error> {
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&segment_id.to_le_bytes());
        key[8..].copy_from_slice(&chunk_offset.to_le_bytes());
        let write = self.db.begin_write()?;
        let removed = {
            let mut table = write.open_table(CHUNK_PARTS_TABLE)?;
            table.remove(key)?.is_some()
        };
        write.commit()?;
        Ok(removed)
    }

    /// Alias for [`LocalStore::delete_chunk_part`].
    pub fn remove_chunk_part(
        &self,
        segment_id: u64,
        chunk_offset: u64,
    ) -> Result<bool, redb::Error> {
        self.delete_chunk_part(segment_id, chunk_offset)
    }

    /// List all persisted `.part` chunk resume records.
    pub fn chunk_parts(&self) -> Result<Vec<ChunkPartRecord>, redb::Error> {
        let read = self.db.begin_read()?;
        let table = read.open_table(CHUNK_PARTS_TABLE)?;
        let mut parts = Vec::new();
        for entry in table.iter()? {
            let (_, value) = entry?;
            if let Some(part) = ChunkPartRecord::decode(value.value()) {
                parts.push(part);
            }
        }
        parts.sort_by_key(|part| (part.segment_id, part.chunk_offset));
        Ok(parts)
    }

    /// List all persisted quarantine records. Malformed local rows are skipped.
    pub fn quarantine_records(&self) -> Result<Vec<QuarantineRow>, redb::Error> {
        let read = self.db.begin_read()?;
        let table = read.open_table(QUARANTINE_TABLE)?;
        let mut records = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            let id = *key.value();
            let bytes = value.value();
            if bytes.len() < 8 {
                continue;
            }
            let received_at_ms = u64::from_le_bytes(bytes[..8].try_into().unwrap());
            records.push((id, received_at_ms, bytes[8..].to_vec()));
        }
        records.sort_by_key(|(id, received_at_ms, _)| (*received_at_ms, *id));
        Ok(records)
    }
}

impl Default for ChatStore {
    fn default() -> Self {
        Self::seeded()
    }
}

fn normalize(raw: &str) -> String {
    let unified = raw.replace("\r\n", "\n").replace('\r', "\n");
    unified
        .split('\n')
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join("\n")
        .trim_matches('\n')
        .to_owned()
}

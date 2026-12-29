//! In-memory chat state.
//!
//! `ChatStore` is a plain struct rather than a GPUI entity: it owns the mock
//! corpus, tracks the active room, and appends locally sent messages. The view
//! layer decides when a change needs a re-render.

#![allow(clippy::result_large_err)]

use std::collections::BTreeSet;
use std::path::Path;

use gpui_kit::SharedString;
use redb::{Database, ReadableTable, TableDefinition};

use crate::client::bidi::{first_strong_direction, is_single_emoji};
use crate::client::data::{Message, Room, generate_corpus, initial_of};

/// The complete client state for the mock milestone.
pub struct ChatStore {
    rooms: Vec<Room>,
    active: usize,
    next_message_id: u64,
}

impl ChatStore {
    /// Build an empty store for a normal client launch without `--mock`.
    pub fn empty() -> Self {
        Self {
            rooms: Vec::new(),
            active: 0,
            next_message_id: 1,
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
        }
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
        };

        room.preview = text;
        room.time = SharedString::from("now");
        room.unread = 0;
        room.messages.push(message.clone());

        Some(message)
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
}

impl Default for ChatStore {
    fn default() -> Self {
        Self::seeded()
    }
}

fn normalize(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::bidi::Direction;
    use crate::client::data::{ROOM_COUNT, RoomKind};

    #[test]
    fn seeded_store_has_full_corpus() {
        let store = ChatStore::seeded();
        assert_eq!(store.room_count(), ROOM_COUNT);
        assert_eq!(store.active_index(), 0);
        assert_eq!(store.active_room().id, 0);
        assert_eq!(store.rooms().len(), 150);
    }

    #[test]
    fn select_room_switches_and_clears_unread() {
        let mut store = ChatStore::seeded();
        let unread_room = store
            .rooms()
            .iter()
            .position(|room| room.unread > 0)
            .expect("corpus should include at least one unread room");

        assert!(store.select_room(unread_room));
        assert_eq!(store.active_index(), unread_room);
        assert_eq!(store.active_room().unread, 0);

        // Selecting the same room again is not a change, and invalid indices
        // leave state untouched.
        assert!(!store.select_room(unread_room));
        assert!(!store.select_room(usize::MAX));
        assert_eq!(store.active_index(), unread_room);
    }

    #[test]
    fn send_appends_message_and_updates_summary() {
        let mut store = ChatStore::seeded();
        let room_before = store.active_room().clone();
        let old_len = room_before.messages.len();
        let old_last_id = room_before.messages.last().unwrap().id;
        let you = room_before.you_label.clone();

        let sent = store
            .send_to_active("  Hello   world\n\tagain  ")
            .expect("non-empty message should send");

        assert_eq!(sent.text, "Hello world again");
        assert!(sent.own);
        assert_eq!(sent.author, you);
        assert_eq!(sent.sender_initial, crate::client::data::initial_of(&you));
        assert_eq!(sent.time, "now");
        assert_eq!(sent.direction, Direction::Ltr);
        assert!(!sent.single_emoji);
        assert!(sent.id > old_last_id);

        let room = store.active_room();
        assert_eq!(room.messages.len(), old_len + 1);
        assert_eq!(room.messages.last().unwrap().id, sent.id);
        assert_eq!(room.messages.last().unwrap().text, "Hello world again");
        assert_eq!(room.preview, "Hello world again");
        assert_eq!(room.time, "now");
        assert_eq!(room.unread, 0);
    }

    #[test]
    fn sending_rtl_and_single_emoji_sets_flags() {
        let mut store = ChatStore::seeded();
        let fa_index = store
            .rooms()
            .iter()
            .position(|room| room.language_code == "fa" && room.kind == RoomKind::Native)
            .unwrap();
        store.select_room(fa_index);

        let rtl = store.send_to_active("سلام   دنیا").unwrap();
        assert_eq!(rtl.text, "سلام دنیا");
        assert_eq!(rtl.direction, Direction::Rtl);
        assert_eq!(rtl.author, store.active_room().you_label);

        let emoji = store.send_to_active(" 🚀 ").unwrap();
        assert_eq!(emoji.text, "🚀");
        assert!(emoji.single_emoji);
        assert_eq!(emoji.direction, Direction::Ltr);
    }

    #[test]
    fn empty_and_whitespace_messages_are_rejected() {
        let mut store = ChatStore::seeded();
        let before_len = store.active_room().messages.len();
        let before_preview = store.active_room().preview.clone();
        let before_time = store.active_room().time.clone();

        assert!(store.send_to_active("").is_none());
        assert!(store.send_to_active("   \t\n  ").is_none());

        let room = store.active_room();
        assert_eq!(room.messages.len(), before_len);
        assert_eq!(room.preview, before_preview);
        assert_eq!(room.time, before_time);
    }

    #[test]
    fn sends_only_affect_the_active_room() {
        let mut store = ChatStore::seeded();
        let other_len = store.rooms()[1].messages.len();
        let other_preview = store.rooms()[1].preview.clone();
        store.select_room(2);

        let sent = store.send_to_active("Only in room two").unwrap();
        assert_eq!(store.active_room().messages.last().unwrap().id, sent.id);
        assert_eq!(store.rooms()[1].messages.len(), other_len);
        assert_eq!(store.rooms()[1].preview, other_preview);
        assert_eq!(
            store.rooms()[2].messages.last().unwrap().text,
            "Only in room two"
        );
    }

    #[test]
    fn deleting_messages_updates_preview_and_last_time() {
        let mut store = ChatStore::seeded();
        let room_before = store.active_room().clone();
        let len = room_before.messages.len();
        let ids: BTreeSet<u64> = room_before.messages[len - 2..]
            .iter()
            .map(|message| message.id)
            .collect();

        assert_eq!(store.delete_messages_in_active(&ids), 2);

        let room = store.active_room();
        assert_eq!(room.messages.len(), len - 2);
        assert!(
            room.messages
                .iter()
                .all(|message| !ids.contains(&message.id))
        );
        let last = room.messages.last().unwrap();
        assert_eq!(room.preview, last.text);
        assert_eq!(room.time, last.time);

        let unknown = BTreeSet::from([u64::MAX]);
        assert_eq!(store.delete_messages_in_active(&unknown), 0);
        let empty = BTreeSet::new();
        assert_eq!(store.delete_messages_in_active(&empty), 0);
    }

    #[test]
    fn sent_message_ids_stay_unique() {
        let mut store = ChatStore::seeded();
        let existing_last = store.active_room().messages.last().unwrap().id;

        let first = store.send_to_active("one").unwrap();
        let second = store.send_to_active("two").unwrap();

        assert!(first.id > existing_last);
        assert!(second.id > first.id);
        assert_ne!(first.id, second.id);
    }
    #[test]
    fn local_store_roundtrips_identity_messages_and_cursors() {
        let path = std::env::temp_dir().join(format!(
            "toloo-local-store-{}-{}.redb",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        {
            let store = LocalStore::open(&path).unwrap();
            store.put_identity("ed25519", &[7u8; 32]).unwrap();
            assert_eq!(store.get_identity("ed25519").unwrap(), Some(vec![7u8; 32]));
            let room = [9u8; 32];
            let pair = [3u8; 32];
            store.put_pair_key(&room, &pair).unwrap();
            assert_eq!(store.get_pair_key(&room).unwrap(), Some(pair));
            store.put_tofu_pin(&[1u8; 32], b"pin").unwrap();
            assert_eq!(
                store.get_tofu_pin(&[1u8; 32]).unwrap(),
                Some(b"pin".to_vec())
            );
            store.append_room_message(&room, 2, b"two").unwrap();
            store.append_room_message(&room, 1, b"one").unwrap();
            assert_eq!(
                store.room_messages(&room).unwrap(),
                vec![(1, b"one".to_vec()), (2, b"two".to_vec())]
            );
            store.set_sync_cursor(&room, 8192).unwrap();
            assert_eq!(store.get_sync_cursor(&room).unwrap(), Some(8192));
        }
        let _ = std::fs::remove_file(path);
    }
}

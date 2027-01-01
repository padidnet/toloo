//! GPUI view for the Toloo mock chat client.
//!
//! The view owns the `ChatStore` plus two virtualized list states: a fixed
//! height `uniform_list` for the 150-room sidebar, and a variable height
//! bottom-aligned `list` for the active room's messages. Typing only touches
//! the composer's `InputState`; the view subscribes to `PressEnter` and room
//! clicks, so keystrokes do not re-render the room or message lists.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::mpsc::{Sender, TryRecvError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gpui_kit::base::{
    SelectableText, TextSelection, TextSelectionLayer, h_resizable, resizable_panel,
};
use gpui_kit::component::input::{InputEvent, Textarea, TextareaState};
use gpui_kit::component::menu::{ContextMenuExt, PopupMenu, PopupMenuItem};
use gpui_kit::component::progress::ProgressCircle;
use gpui_kit::component::spinner::Spinner;
use gpui_kit::prelude::*;
use gpui_kit::{
    Animation, AnimationExt, AnyElement, App, ClickEvent, ClipboardItem, Context, Div, Entity,
    FollowMode, FontWeight, Hsla, ListAlignment, ListState, Modifiers, Render, SharedString,
    Subscription, TestSupportExt as _, TextAlign, TextStyleRefinement, WeakEntity, Window, div,
    ease_out_quint, list, px, relative, uniform_list,
};

use crate::api::sparks::{EARNED_HOLD_MS, SparksError, SparksWalletDelta, SparksWalletSnapshot};
use crate::bootstrap::{
    BOOTSTRAP_CHANNELS, BOOTSTRAP_RELAY_HOST, BOOTSTRAP_ROOMS, private_stream_id, room_for_thread,
    thread_pin_rank, thread_range_for_room,
};
use crate::client::avatar::{Identicon, identicon, identicon_key_for_label};
use crate::client::badges::{AFFILIATE_MINI_BADGE_SVG, badge_color, badge_svg};
use crate::client::bidi::{first_strong_direction, is_single_emoji};
use crate::client::bootstrap_cache::{BootstrapCache, OutboxEntry, OutboxStatus};
use crate::client::bootstrap_state::{BootstrapPrefs, BootstrapState, IdentitySummary};
use crate::client::bootstrap_wire::{
    WireMessage, WireProfile, build_message_envelope, normalize_text, parse_wire_message,
};
use crate::client::bootstrap_worker::{BootstrapCommand, BootstrapEvent, spawn_bootstrap_worker};
use crate::client::data::{Message, MessageMedia, initial_of};
use crate::client::media::ThumbhashCache;
use crate::client::paths::ClientPaths;
use crate::client::sparks::ClientSparks;
use crate::client::store::ChatStore;
use crate::client::store::LocalStore;
use crate::client::theme;
use crate::client::update::{UpdateCommand, UpdateEvent, UpdateStatus, spawn_update_worker};
use crate::protocol::authority::{AuthorityError, AuthorityRole, AuthoritySet};
use crate::protocol::bundle::Bundle;
use crate::protocol::identity::IdentityKind;
use crate::protocol::primitives::{EntityProfile, VerificationBadge};
use crate::protocol::{BudgetStatus, ChatMode, measure_message_budget};
use crate::transport::optical::{OpticalReassembler, ScanProgress};
use crate::update::fetch::DownloadControl;
use ed25519_dalek::SigningKey;

const SIDEBAR_WIDTH: f32 = 312.0;
const PROFILE_PANEL_WIDTH: f32 = 324.0;
const ROOM_ROW_HEIGHT: f32 = 78.0;
const MESSAGE_HEIGHT_HINT: f32 = 54.0;
const MESSAGE_GROUP_WINDOW_MS: u64 = 5 * 60 * 1000;
const COMPOSER_MAX_ROWS_DESKTOP: usize = 12;
const COMPOSER_MAX_ROWS_MOBILE: usize = 6;
const SEND_ICON_SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="1.5" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" d="M6 12 3.269 3.125A59.769 59.769 0 0 1 21.485 12 59.768 59.768 0 0 1 3.27 20.875L5.999 12Zm0 0h7.5"/></svg>"#;
const BACK_ICON_SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="1.8" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" d="M15.75 19.5 8.25 12l7.5-7.5"/></svg>"#;
const CHAT_ICON_SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="1.7" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" d="M8.625 12a.375.375 0 1 1-.75 0 .375.375 0 0 1 .75 0Zm3.75 0a.375.375 0 1 1-.75 0 .375.375 0 0 1 .75 0Zm3.75 0a.375.375 0 1 1-.75 0 .375.375 0 0 1 .75 0ZM21 12c0 4.556-4.03 8.25-9 8.25a9.764 9.764 0 0 1-2.555-.337A5.972 5.972 0 0 1 5.41 20.97a5.969 5.969 0 0 1-.474-.065 4.48 4.48 0 0 0 .978-2.025c.09-.457-.133-.901-.467-1.226C3.93 16.178 3 14.189 3 12c0-4.556 4.03-8.25 9-8.25s9 3.694 9 8.25Z"/></svg>"#;
const CONTACTS_ICON_SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="1.7" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" d="M15 19.128a9.38 9.38 0 0 0 2.625.372 9.337 9.337 0 0 0 4.121-.952 4.125 4.125 0 0 0-7.533-2.493M15 19.128v-.003c0-1.113-.285-2.16-.786-3.07M15 19.128v.106A12.318 12.318 0 0 1 8.624 21c-2.331 0-4.512-.645-6.374-1.766l-.001-.109a6.375 6.375 0 0 1 11.964-3.07M12 6.375a3.375 3.375 0 1 1-6.75 0 3.375 3.375 0 0 1 6.75 0Zm8.25 2.25a2.625 2.625 0 1 1-5.25 0 2.625 2.625 0 0 1 5.25 0Z"/></svg>"#;
const SETTINGS_ICON_SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="1.7" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" d="M10.5 6h9.75M10.5 6a1.5 1.5 0 1 1-3 0m3 0a1.5 1.5 0 1 0-3 0M3.75 6H7.5m3 12h9.75m-9.75 0a1.5 1.5 0 0 1-3 0m3 0a1.5 1.5 0 0 0-3 0m-3.75 0H7.5m3-6h9.75m-9.75 0a1.5 1.5 0 0 1-3 0m3 0a1.5 1.5 0 0 0-3 0m-3.75 0H7.5"/></svg>"#;
const PROFILE_ICON_SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="1.7" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" d="M15.75 6a3.75 3.75 0 1 1-7.5 0 3.75 3.75 0 0 1 7.5 0ZM4.501 20.118a7.5 7.5 0 0 1 14.998 0A17.933 17.933 0 0 1 12 21.75c-2.676 0-5.216-.584-7.499-1.632Z"/></svg>"#;
const MOCK_SPARKS_SUBJECT: [u8; 32] = [0x24; 32];
const MOCK_SERVER_TIME_MS: u64 = 1_800_000_000_000;
const MOCK_CUSTOM_AUTHORITY_KEY: [u8; 32] = [0x5A; 32];
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// Options for constructing the desktop client view.
#[derive(Clone, Copy, Debug, Default)]
pub struct ClientOptions {
    /// Launch with the deterministic offline mock corpus instead of an empty store.
    pub mock: bool,
    /// Launch the hard-coded DE bootstrap catalog and network worker.
    pub bootstrap: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProfileTarget {
    Room { room_index: usize },
    User { public_key: [u8; 32] },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BootstrapListPage {
    Root,
    RoomThreads(usize),
    Contacts,
    Settings,
    Profile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpdatePrimaryAction {
    None,
    Check,
    Download,
    Pause,
    Resume,
    Install,
    Retry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BootstrapRootEntry {
    Room(usize),
    Private([u8; 32]),
}

#[derive(Clone, Debug)]
struct BootstrapRoomSummary {
    thread_name: String,
    sender: String,
    preview: String,
    time: String,
    unread: usize,
    activity_ms: u64,
}

pub struct ChatView {
    store: ChatStore,
    input: Entity<TextareaState>,
    message_list: ListState,
    sidebar_summary: SharedString,
    selected_messages: BTreeSet<u64>,
    selection_anchor: Option<u64>,
    chat_mode: ChatMode,
    budget: BudgetStatus,
    wallet: ClientSparks,
    authorities: AuthoritySet,
    authority_warning: Option<String>,
    show_mock_status: bool,
    bootstrap_mode: bool,
    bootstrap_state: Option<BootstrapState>,
    bootstrap_commands: Option<Sender<BootstrapCommand>>,
    bootstrap_active_room: usize,
    bootstrap_active_stream: [u8; 32],
    bootstrap_prefs: BootstrapPrefs,
    bootstrap_streams: BTreeMap<[u8; 32], usize>,
    bootstrap_private_peers: BTreeMap<[u8; 32], usize>,
    bootstrap_profiles: BTreeMap<[u8; 32], WireProfile>,
    bootstrap_activity_ms: BTreeMap<usize, u64>,
    bootstrap_loaded_streams: BTreeSet<[u8; 32]>,
    wire_event_envelopes: BTreeMap<[u8; 32], Vec<Vec<u8>>>,
    bundle_scan_open: bool,
    bundle_scan_input: Entity<TextareaState>,
    bundle_scan_status: SharedString,
    bundle_scan_progress: Option<ScanProgress>,
    bundle_scanner: OpticalReassembler,
    bootstrap_list_page: BootstrapListPage,
    fresh_message_ids: BTreeSet<u64>,
    identicon_cache: RefCell<BTreeMap<[u8; 32], Identicon>>,
    profile_panel: Option<ProfileTarget>,
    relay_status: SharedString,
    relay_detail: SharedString,
    identity_label: SharedString,
    local_public_key: Option<[u8; 32]>,
    outbox: BTreeMap<u64, OutboxEntry>,
    next_outbox_id: u64,
    compact_layout: bool,
    mobile_sidebar_open: bool,
    menu_open: bool,
    identities: Vec<IdentitySummary>,
    update_commands: Option<Sender<UpdateCommand>>,
    update_control: Option<Arc<DownloadControl>>,
    update_status: UpdateStatus,
    update_log: SharedString,
    thumbhash_cache: RefCell<ThumbhashCache>,
    _subscriptions: Vec<Subscription>,
}

impl ChatView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        // Existing GPUI tests call `new`; the app entry point chooses `--mock`
        // explicitly through `new_with_options`.
        Self::new_with_options(
            window,
            cx,
            ClientOptions {
                mock: true,
                bootstrap: false,
            },
        )
    }

    pub fn new_with_options(
        window: &mut Window,
        cx: &mut Context<Self>,
        options: ClientOptions,
    ) -> Self {
        let bootstrap_mode = options.bootstrap && !options.mock;
        let bootstrap_state = if bootstrap_mode {
            BootstrapState::load_or_create().ok()
        } else {
            None
        };
        let bootstrap_cache = bootstrap_state
            .as_ref()
            .map(|state| BootstrapCache::load(&state.public_key_hex()))
            .unwrap_or_default();
        let bootstrap_local_public_key = bootstrap_state
            .as_ref()
            .map(|state| state.identity().public_key);
        let mut initial_outbox = BTreeMap::new();
        let mut next_outbox_id = bootstrap_cache.next_outbox_id.max(1);
        for entry in &bootstrap_cache.outbox {
            next_outbox_id = next_outbox_id.max(entry.id.saturating_add(1));
            initial_outbox.insert(entry.id, entry.clone());
        }
        let initial_identity_label = if bootstrap_mode {
            bootstrap_state
                .as_ref()
                .map(|state| format!("@{} · local identity", state.handle))
                .unwrap_or_else(|| "Preparing local identity…".to_owned())
        } else {
            String::new()
        };
        let initial_relay_detail = if bootstrap_mode {
            if bootstrap_cache
                .envelopes
                .values()
                .any(|raws| !raws.is_empty())
            {
                "Saved history loaded · connecting…".to_owned()
            } else {
                "Connecting to relay…".to_owned()
            }
        } else {
            String::new()
        };
        let mut bootstrap_prefs = BootstrapPrefs::default();
        let mut bootstrap_active_room = 0usize;
        let mut bootstrap_active_stream = [0u8; 32];
        let mut bootstrap_streams = BTreeMap::new();
        let store = if bootstrap_mode {
            let mut store = ChatStore::bootstrap_catalog();
            bootstrap_prefs = BootstrapPrefs::load();
            let initial_room = 0usize;
            let initial_thread = bootstrap_prefs
                .last_thread(initial_room)
                .unwrap_or_else(|| BOOTSTRAP_ROOMS[initial_room].first_thread);
            store.select_room(initial_thread);
            for (index, channel) in BOOTSTRAP_CHANNELS.iter().enumerate() {
                bootstrap_streams.insert(channel.room_id, index);
            }
            bootstrap_active_room = initial_room;
            bootstrap_active_stream = BOOTSTRAP_CHANNELS[initial_thread].room_id;
            store
        } else if options.mock {
            ChatStore::seeded()
        } else {
            ChatStore::empty()
        };
        let (bootstrap_commands, bootstrap_events) = if bootstrap_mode {
            let (commands, events) = spawn_bootstrap_worker(bootstrap_active_stream);
            (Some(commands), Some(events))
        } else {
            (None, None)
        };
        let initial_mobile_listing =
            bootstrap_mode && (gpui_kit::is_mobile() || window.viewport_size().width < px(768.));
        let chat_mode = ChatMode::PublicRoom;
        let budget = measure_message_budget("", chat_mode);
        let composer_max_rows = if gpui_kit::is_mobile() {
            COMPOSER_MAX_ROWS_MOBILE
        } else {
            COMPOSER_MAX_ROWS_DESKTOP
        };
        let input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .placeholder("Write a message…")
                .submit_on_enter(true)
                .auto_grow(1, composer_max_rows)
        });
        let bundle_scan_input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .placeholder("Paste fanak://b/... or FANAK://B/... optical frame")
                .auto_grow(1, 3)
        });

        let (wallet, authorities, authority_warning) = if options.mock {
            seed_mock_sparks_and_authorities()
        } else {
            (
                ClientSparks::new([0; 32]),
                AuthoritySet::with_builtin_hq(),
                None,
            )
        };

        let initial_message_count = store
            .active_room_opt()
            .map_or(0, |room| room.messages.len());
        let message_list = ListState::new(initial_message_count, ListAlignment::Bottom, px(80.));
        message_list.reset_with_uniform_height(initial_message_count, px(MESSAGE_HEIGHT_HINT));
        message_list.set_follow_mode(FollowMode::Tail);
        message_list.scroll_to_end();

        let subscription = cx.subscribe_in(
            &input,
            window,
            move |this: &mut ChatView, input, event: &InputEvent, window, cx| match event {
                InputEvent::Change => {
                    let value = input.read(cx).value();
                    this.update_budget(&value);
                    cx.notify();
                }
                InputEvent::PressEnter { secondary, shift } => {
                    if *secondary || *shift {
                        return;
                    }
                    let value = input.read(cx).value();
                    this.send_message(&value, window, cx);
                }
                _ => {}
            },
        );

        input.update(cx, |input, cx| input.focus(window, cx));
        let sidebar_summary = if bootstrap_mode {
            SharedString::from("Rooms + Privates")
        } else {
            SharedString::from(format!(
                "{} rooms · {} languages",
                store.room_count(),
                crate::client::data::LANGUAGE_COUNT
            ))
        };

        let weak = cx.weak_entity();
        let key_interceptor = cx.intercept_keystrokes(move |event, _window, cx| {
            let key = event.keystroke.key.as_str();
            let modifiers = event.keystroke.modifiers;
            let handled = weak
                .update(cx, |this, cx| {
                    this.handle_selection_key(key, &modifiers, cx)
                })
                .unwrap_or(false);
            if handled {
                cx.stop_propagation();
            }
        });

        let update_handle = if bootstrap_mode {
            Some(spawn_update_worker(true))
        } else {
            None
        };
        let (update_commands, update_control, update_events) = match update_handle {
            Some(handle) => (
                Some(handle.commands),
                Some(handle.control),
                Some(handle.events),
            ),
            None => (None, None, None),
        };
        let identities = if bootstrap_mode {
            BootstrapState::list_identities().unwrap_or_default()
        } else {
            Vec::new()
        };
        let initial_update_log = if bootstrap_mode {
            crate::client::update::take_last_install_result(None).unwrap_or_default()
        } else {
            String::new()
        };
        let mut view = Self {
            store,
            input,
            message_list,
            sidebar_summary,
            selected_messages: BTreeSet::new(),
            selection_anchor: None,
            chat_mode,
            budget,
            wallet,
            authorities,
            authority_warning,
            show_mock_status: options.mock,
            bootstrap_mode,
            bootstrap_state,
            bootstrap_commands,
            bootstrap_active_room,
            bootstrap_active_stream,
            bootstrap_prefs,
            bootstrap_streams,
            bootstrap_private_peers: BTreeMap::new(),
            bootstrap_profiles: if bootstrap_mode {
                bootstrap_cache.profiles.clone()
            } else {
                BTreeMap::new()
            },
            bootstrap_activity_ms: BTreeMap::new(),
            bootstrap_loaded_streams: BTreeSet::new(),
            wire_event_envelopes: BTreeMap::new(),
            bundle_scan_open: false,
            bundle_scan_input,
            bundle_scan_status: SharedString::from("Paste a bundle link or optical frame"),
            bundle_scan_progress: None,
            bundle_scanner: OpticalReassembler::new(),
            bootstrap_list_page: BootstrapListPage::Root,
            fresh_message_ids: BTreeSet::new(),
            identicon_cache: RefCell::new(BTreeMap::new()),
            profile_panel: None,
            relay_status: SharedString::from(if bootstrap_mode { "Connecting" } else { "" }),
            relay_detail: SharedString::from(initial_relay_detail),
            identity_label: SharedString::from(initial_identity_label),
            local_public_key: bootstrap_local_public_key,
            outbox: initial_outbox,
            next_outbox_id,
            compact_layout: false,
            mobile_sidebar_open: initial_mobile_listing,
            menu_open: false,
            identities,
            update_commands,
            update_control,
            update_status: UpdateStatus::Idle,
            update_log: SharedString::from(initial_update_log),
            thumbhash_cache: RefCell::new(ThumbhashCache::new()),
            _subscriptions: vec![subscription, key_interceptor],
        };
        if bootstrap_mode {
            view.hydrate_bootstrap_cache(bootstrap_cache, cx);
        }
        if let Some(events) = bootstrap_events {
            cx.spawn(async move |this, cx| {
                loop {
                    let mut disconnected = false;
                    loop {
                        match events.try_recv() {
                            Ok(event) => {
                                if this
                                    .update(cx, |view, cx| {
                                        view.handle_bootstrap_event(event, cx);
                                    })
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            Err(TryRecvError::Empty) => break,
                            Err(TryRecvError::Disconnected) => {
                                disconnected = true;
                                break;
                            }
                        }
                    }
                    if disconnected {
                        return;
                    }
                    cx.background_executor()
                        .timer(Duration::from_millis(80))
                        .await;
                }
            })
            .detach();
        }
        if let Some(events) = update_events {
            cx.spawn(async move |this, cx| {
                loop {
                    let mut disconnected = false;
                    loop {
                        match events.try_recv() {
                            Ok(event) => {
                                if this
                                    .update(cx, |view, cx| {
                                        view.handle_update_event(event, cx);
                                    })
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            Err(TryRecvError::Empty) => break,
                            Err(TryRecvError::Disconnected) => {
                                disconnected = true;
                                break;
                            }
                        }
                    }
                    if disconnected {
                        return;
                    }
                    cx.background_executor()
                        .timer(Duration::from_millis(80))
                        .await;
                }
            })
            .detach();
        }
        view
    }

    fn handle_update_event(&mut self, event: UpdateEvent, cx: &mut Context<Self>) {
        match event {
            UpdateEvent::Status(status) => {
                self.update_status = status;
            }
            UpdateEvent::Log(message) => {
                self.update_log = SharedString::from(message);
            }
        }
        cx.notify();
    }

    fn handle_bootstrap_event(&mut self, event: BootstrapEvent, cx: &mut Context<Self>) {
        match event {
            BootstrapEvent::Status { label, detail } => {
                self.relay_status = SharedString::from(label);
                self.relay_detail = SharedString::from(detail);
            }
            BootstrapEvent::Identity {
                accepted,
                eid,
                profile,
            } => {
                self.local_public_key = Some(profile.public_key);
                self.bootstrap_profiles
                    .insert(profile.public_key, profile.clone());
                let short = crate::api::encode_hex(&eid);
                let short = &short[..12];
                self.identity_label = SharedString::from(if accepted {
                    format!("@{} · registered ({short}…)", profile.handle)
                } else {
                    format!("@{} · unconfirmed ({short}…)", profile.handle)
                });
                self.identities = BootstrapState::list_identities().unwrap_or_default();
                let profiles = self
                    .bootstrap_profiles
                    .values()
                    .cloned()
                    .collect::<Vec<_>>();
                for profile in profiles {
                    self.add_or_update_private_chat(&profile);
                }
                self.persist_bootstrap_cache();
            }
            BootstrapEvent::Profile { profile } => {
                self.bootstrap_profiles
                    .insert(profile.public_key, profile.clone());
                self.add_or_update_private_chat(&profile);
                self.persist_bootstrap_cache();
            }
            BootstrapEvent::History {
                stream_id,
                messages,
            } => {
                self.apply_wire_history(stream_id, messages, cx);
            }
            BootstrapEvent::Sent {
                stream_id,
                eid,
                accepted,
                messages,
            } => {
                if !messages.is_empty() {
                    self.apply_wire_history(stream_id, messages, cx);
                }
                let short = crate::api::encode_hex(&eid);
                let short = &short[..12];
                if accepted {
                    self.relay_status = SharedString::from("Online");
                    self.relay_detail = SharedString::from(format!(
                        "Message {short}… accepted · refreshing history"
                    ));
                } else {
                    self.mark_outbox_failed(
                        eid,
                        "Relay history did not contain the message".to_owned(),
                        cx,
                    );
                    self.relay_status = SharedString::from("Send failed");
                    self.relay_detail = SharedString::from(format!(
                        "Message {short}… was not confirmed by the relay"
                    ));
                }
            }
            BootstrapEvent::SendFailed {
                stream_id: _,
                eid,
                error,
            } => {
                let short = crate::api::encode_hex(&eid);
                let short = &short[..12];
                self.mark_outbox_failed(eid, error.clone(), cx);
                self.relay_status = SharedString::from("Send failed");
                self.relay_detail =
                    SharedString::from(format!("Message {short}… not delivered: {error}"));
            }
            BootstrapEvent::Error(message) => {
                self.relay_status = SharedString::from("Error");
                self.relay_detail = SharedString::from(message);
            }
        }
        cx.notify();
    }

    fn share_offline_bundle(&mut self, cx: &mut Context<Self>) {
        let state = match BootstrapState::load_or_create() {
            Ok(state) => state,
            Err(error) => {
                self.relay_status = SharedString::from("Bundle error");
                self.relay_detail = SharedString::from(error);
                cx.notify();
                return;
            }
        };
        let signing = SigningKey::from_bytes(&state.seed);
        let room_id = self.bootstrap_active_stream;
        let created_at_ms = ui_now_ms().max(1);
        let room = match Bundle::room_identity_envelope(room_id, &signing, created_at_ms) {
            Ok(room) => room,
            Err(error) => {
                self.relay_status = SharedString::from("Bundle error");
                self.relay_detail = SharedString::from(error.to_string());
                cx.notify();
                return;
            }
        };
        let mut events = self
            .wire_event_envelopes
            .get(&room_id)
            .cloned()
            .unwrap_or_default();
        if events.len() > 100 {
            events = events.split_off(events.len() - 100);
        }
        let bundle = Bundle::new(room, Vec::new(), events);
        let result = (|| -> Result<(String, String), String> {
            let encoded = bundle
                .encode()
                .map_err(|error| format!("cannot encode bundle: {error}"))?;
            let uri = bundle
                .to_uri()
                .map_err(|error| format!("cannot build bundle URI: {error}"))?;
            let paths = ClientPaths::discover().map_err(|error| error.to_string())?;
            paths
                .ensure_directories()
                .map_err(|error| error.to_string())?;
            let short = crate::api::encode_hex(&room_id);
            let path = paths.data_dir.join(format!("fanak-{}.fanak", &short[..8]));
            std::fs::write(&path, encoded)
                .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
            Ok((path.display().to_string(), uri))
        })();
        match result {
            Ok((path, uri)) => {
                cx.write_to_clipboard(ClipboardItem::new_string(uri));
                self.relay_status = SharedString::from("Bundle shared");
                self.relay_detail = SharedString::from(format!(
                    "Saved {path} · copied fanak://b/… link to clipboard"
                ));
            }
            Err(error) => {
                self.relay_status = SharedString::from("Bundle error");
                self.relay_detail = SharedString::from(error);
            }
        }
        cx.notify();
    }

    fn scan_bundle_input(&mut self, cx: &mut Context<Self>) {
        let raw = self.bundle_scan_input.read(cx).value().trim().to_owned();
        if raw.is_empty() {
            self.bundle_scan_status = SharedString::from("Paste a bundle link or optical frame");
            cx.notify();
            return;
        }
        let bundle_result: Result<Bundle, String> = if raw.starts_with("fanak://b/") {
            Bundle::from_uri(&raw).map_err(|error| error.to_string())
        } else if raw.starts_with("FANAK://B/") {
            match self.bundle_scanner.ingest_uri(&raw) {
                Ok(progress) => {
                    self.bundle_scan_progress = Some(progress);
                    if progress.complete {
                        match self.bundle_scanner.finish() {
                            Ok(bytes) => match Bundle::decode(&bytes) {
                                Ok(bundle) => Ok(bundle),
                                Err(error) => Err(error.to_string()),
                            },
                            Err(error) => Err(error.to_string()),
                        }
                    } else {
                        self.bundle_scan_status = SharedString::from(format!(
                            "Frame {} collected · {}/{} ({:.1}%)",
                            progress.frame_index,
                            progress.collected,
                            progress.total,
                            progress.percent
                        ));
                        cx.notify();
                        return;
                    }
                }
                Err(error) => Err(error.to_string()),
            }
        } else {
            Err("Paste a fanak://b/… link or FANAK://B/… optical frame".to_owned())
        };
        let bundle = match bundle_result {
            Ok(bundle) => bundle,
            Err(error) => {
                self.bundle_scan_status = SharedString::from(format!("Bundle error: {error}"));
                cx.notify();
                return;
            }
        };
        let imported = (|| -> Result<String, String> {
            let paths = ClientPaths::discover().map_err(|error| error.to_string())?;
            paths
                .ensure_directories()
                .map_err(|error| error.to_string())?;
            let store = LocalStore::open(paths.database_path())
                .map_err(|error| format!("cannot open local store: {error}"))?;
            let summary = store
                .import_bundle(&bundle)
                .map_err(|error| error.to_string())?;
            let room = crate::api::encode_hex(&summary.room_id);
            Ok(format!(
                "Imported room {} · {} threads · {} events ({} duplicates skipped)",
                &room[..12],
                summary.threads_imported,
                summary.events_imported,
                summary.events_deduplicated
            ))
        })();
        match imported {
            Ok(message) => {
                self.bundle_scan_status = SharedString::from(message);
                self.bundle_scan_progress = Some(ScanProgress {
                    frame_index: 0,
                    collected: 1,
                    total: 1,
                    percent: 100.0,
                    complete: true,
                });
                self.bundle_scanner = OpticalReassembler::new();
            }
            Err(error) => {
                self.bundle_scan_status = SharedString::from(format!("Import failed: {error}"));
            }
        }
        cx.notify();
    }

    fn render_bundle_scan_bar(&self, cx: &mut Context<Self>) -> AnyElement {
        let progress = self.bundle_scan_progress;
        let progress_label = progress
            .map(|progress| {
                format!(
                    "{}/{} · {:.1}%",
                    progress.collected, progress.total, progress.percent
                )
            })
            .unwrap_or_else(|| "0/0 · 0.0%".to_owned());
        div()
            .id("bundle-scan-bar")
            .test_support()
            .flex()
            .items_center()
            .gap(px(10.))
            .flex_shrink_0()
            .px(px(16.))
            .py(px(8.))
            .bg(theme::pill_bg())
            .border_b_1()
            .border_color(theme::border())
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .px(px(8.))
                    .py(px(4.))
                    .rounded(px(10.))
                    .bg(theme::input_bg())
                    .child(
                        Textarea::new(&self.bundle_scan_input)
                            .w_full()
                            .appearance(false)
                            .bordered(false)
                            .text_color(theme::text_primary()),
                    ),
            )
            .when_some(progress, |bar, progress| {
                bar.child(
                    div()
                        .id("bundle-scan-ring")
                        .test_support()
                        .w(px(30.))
                        .h(px(30.))
                        .child(
                            ProgressCircle::new("bundle-scan-progress")
                                .value(progress.percent / 100.0)
                                .color(theme::accent())
                                .w(px(30.))
                                .h(px(30.))
                                .accessibility_label(progress_label.clone()),
                        ),
                )
            })
            .child(
                div()
                    .min_w_0()
                    .max_w(px(260.))
                    .flex()
                    .flex_col()
                    .gap(px(1.))
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_soft())
                            .child(progress_label),
                    )
                    .child(
                        div()
                            .truncate()
                            .text_xs()
                            .text_color(theme::text_muted())
                            .child(self.bundle_scan_status.clone()),
                    ),
            )
            .child(
                div()
                    .id("bundle-scan-import")
                    .test_support()
                    .px(px(10.))
                    .py(px(6.))
                    .rounded(px(8.))
                    .bg(theme::accent())
                    .text_color(theme::accent_ink())
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                        this.scan_bundle_input(cx);
                    }))
                    .child("Import"),
            )
            .child(
                div()
                    .id("bundle-scan-close")
                    .px(px(8.))
                    .py(px(6.))
                    .rounded(px(8.))
                    .bg(theme::pill_bg())
                    .text_color(theme::text_soft())
                    .text_xs()
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                        this.bundle_scan_open = false;
                        cx.notify();
                    }))
                    .child("Close"),
            )
            .into_any_element()
    }

    fn add_or_update_private_chat(&mut self, profile: &WireProfile) {
        let Some(local_pk) = self.local_public_key else {
            return;
        };
        if profile.public_key == local_pk {
            return;
        }
        let title = profile.label();
        let meta = format!("@{} · {}", profile.handle, profile.kind.name());
        let avatar = initial_of(&title);
        if let Some(&index) = self.bootstrap_private_peers.get(&profile.public_key) {
            self.store.update_room_header(
                index,
                SharedString::from(title),
                SharedString::from(meta),
                avatar,
            );
            return;
        }
        let tone = self.store.room_count() % 6;
        let index = self
            .store
            .add_private_room(profile.public_key, title, meta, avatar, tone);
        self.bootstrap_private_peers
            .insert(profile.public_key, index);
        let stream = private_stream_id(&local_pk, &profile.public_key);
        self.bootstrap_streams.insert(stream, index);
        if let Some(commands) = &self.bootstrap_commands {
            let _ = commands.send(BootstrapCommand::Subscribe { stream_id: stream });
        }
    }

    fn open_room_profile(&mut self, room_index: usize, cx: &mut Context<Self>) {
        if room_index >= BOOTSTRAP_ROOMS.len() {
            return;
        }
        self.profile_panel = Some(ProfileTarget::Room { room_index });
        cx.notify();
    }

    fn open_user_profile(&mut self, public_key: [u8; 32], cx: &mut Context<Self>) {
        self.profile_panel = Some(ProfileTarget::User { public_key });
        if !self.bootstrap_profiles.contains_key(&public_key)
            && let Some(commands) = &self.bootstrap_commands
        {
            let _ = commands.send(BootstrapCommand::FetchProfile { public_key });
        }
        cx.notify();
    }

    fn primary_update_action(&self) -> UpdatePrimaryAction {
        match &self.update_status {
            UpdateStatus::Available { .. } => UpdatePrimaryAction::Download,
            UpdateStatus::Downloading { .. } | UpdateStatus::Verifying { .. } => {
                UpdatePrimaryAction::Pause
            }
            UpdateStatus::Paused { .. } => UpdatePrimaryAction::Resume,
            UpdateStatus::Ready { .. } => UpdatePrimaryAction::Install,
            UpdateStatus::Failed { .. } => UpdatePrimaryAction::Retry,
            UpdateStatus::Checking | UpdateStatus::Installed { .. } => UpdatePrimaryAction::None,
            UpdateStatus::Idle | UpdateStatus::UpToDate => UpdatePrimaryAction::Check,
        }
    }

    fn perform_update_action(&mut self, action: UpdatePrimaryAction, cx: &mut Context<Self>) {
        match action {
            UpdatePrimaryAction::None => {}
            UpdatePrimaryAction::Check => {
                if let Some(commands) = &self.update_commands {
                    let _ = commands.send(UpdateCommand::Check { announce: true });
                }
            }
            UpdatePrimaryAction::Download | UpdatePrimaryAction::Retry => {
                if let Some(control) = &self.update_control {
                    control.reset();
                }
                if let Some(commands) = &self.update_commands {
                    let _ = commands.send(UpdateCommand::Download);
                }
            }
            UpdatePrimaryAction::Pause => {
                if let Some(control) = &self.update_control {
                    control.pause();
                }
                if let Some(commands) = &self.update_commands {
                    let _ = commands.send(UpdateCommand::Pause);
                }
            }
            UpdatePrimaryAction::Resume => {
                if let Some(control) = &self.update_control {
                    control.resume();
                }
                if let Some(commands) = &self.update_commands {
                    let _ = commands.send(UpdateCommand::Resume);
                }
            }
            UpdatePrimaryAction::Install => {
                if let Some(commands) = &self.update_commands {
                    let _ = commands.send(UpdateCommand::Install);
                }
            }
        }
        cx.notify();
    }

    fn render_update_pill(&self, id: &'static str, cx: &mut Context<Self>) -> Option<AnyElement> {
        let label = self.update_status.pill_label()?;
        let action = self.primary_update_action();
        let (bg, fg) = match &self.update_status {
            UpdateStatus::Failed { .. } => (theme::warm_soft(), theme::danger()),
            UpdateStatus::Paused { .. } => (theme::warm_soft(), theme::warm()),
            UpdateStatus::Ready { .. } | UpdateStatus::Installed { .. } => {
                (theme::accent(), theme::accent_ink())
            }
            _ => (theme::accent_soft(), theme::accent()),
        };
        Some(
            div()
                .id(id)
                .test_support()
                .px(px(9.))
                .py(px(5.))
                .rounded(px(14.))
                .bg(bg)
                .text_color(fg)
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .cursor_pointer()
                .hover(|style| style.opacity(0.86))
                .on_click(
                    cx.listener(move |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                        this.perform_update_action(action, cx);
                    }),
                )
                .child(label)
                .into_any_element(),
        )
    }

    fn render_update_panel(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut actions = div().flex().flex_wrap().items_center().gap(px(8.));
        match &self.update_status {
            UpdateStatus::Available { manual, .. } => {
                actions = actions.child(update_action_button(
                    if *manual {
                        "Open release page"
                    } else {
                        "Download update"
                    },
                    "update-download",
                    UpdatePrimaryAction::Download,
                    true,
                    cx,
                ));
            }
            UpdateStatus::Downloading { .. } | UpdateStatus::Verifying { .. } => {
                actions = actions
                    .child(update_action_button(
                        "Pause",
                        "update-pause",
                        UpdatePrimaryAction::Pause,
                        true,
                        cx,
                    ))
                    .child(update_cancel_button("Cancel download", cx));
            }
            UpdateStatus::Paused { .. } => {
                actions = actions
                    .child(update_action_button(
                        "Resume",
                        "update-resume",
                        UpdatePrimaryAction::Resume,
                        true,
                        cx,
                    ))
                    .child(update_cancel_button("Cancel download", cx));
            }
            UpdateStatus::Ready { .. } => {
                actions = actions
                    .child(update_action_button(
                        "Install update",
                        "update-install",
                        UpdatePrimaryAction::Install,
                        true,
                        cx,
                    ))
                    .child(update_cancel_button("Discard", cx));
            }
            UpdateStatus::Failed { .. } => {
                actions = actions
                    .child(update_action_button(
                        "Retry",
                        "update-retry",
                        UpdatePrimaryAction::Retry,
                        true,
                        cx,
                    ))
                    .child(
                        div()
                            .id("update-dismiss")
                            .test_support()
                            .px(px(10.))
                            .py(px(7.))
                            .rounded(px(8.))
                            .bg(theme::pill_bg())
                            .text_color(theme::text_soft())
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .cursor_pointer()
                            .on_click(cx.listener(
                                |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                                    if let Some(commands) = &this.update_commands {
                                        let _ = commands.send(UpdateCommand::Dismiss);
                                    }
                                    cx.notify();
                                },
                            ))
                            .child("Dismiss"),
                    );
            }
            UpdateStatus::Idle | UpdateStatus::UpToDate => {
                actions = actions.child(update_action_button(
                    "Check for updates",
                    "update-check",
                    UpdatePrimaryAction::Check,
                    true,
                    cx,
                ));
            }
            UpdateStatus::Checking | UpdateStatus::Installed { .. } => {}
        }
        let detail = self.update_status.detail();
        div()
            .id("update-panel")
            .test_support()
            .flex()
            .flex_col()
            .gap(px(8.))
            .p(px(12.))
            .rounded(px(12.))
            .bg(theme::pill_bg())
            .border_1()
            .border_color(theme::border())
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::text_primary())
                            .child("Updates"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_muted())
                            .child(format!("current v{}", env!("CARGO_PKG_VERSION"))),
                    ),
            )
            .child(div().text_xs().text_color(theme::text_soft()).child(detail))
            .when(
                matches!(
                    &self.update_status,
                    UpdateStatus::Downloading { .. }
                        | UpdateStatus::Paused { .. }
                        | UpdateStatus::Verifying { .. }
                ),
                |panel| {
                    let percent = f32::from(self.update_status.percent()) / 100.0;
                    panel.child(
                        div()
                            .w_full()
                            .h(px(6.))
                            .rounded(px(3.))
                            .bg(theme::input_bg())
                            .child(
                                div()
                                    .h(px(6.))
                                    .w(relative(percent.clamp(0.0, 1.0)))
                                    .rounded(px(3.))
                                    .bg(theme::accent()),
                            ),
                    )
                },
            )
            .child(actions)
            .when(!self.update_log.is_empty(), |panel| {
                panel.child(
                    div()
                        .text_xs()
                        .text_color(theme::text_muted())
                        .child(self.update_log.clone()),
                )
            })
            .into_any_element()
    }

    fn set_bootstrap_nav_page(&mut self, page: BootstrapListPage, cx: &mut Context<Self>) {
        self.bootstrap_list_page = page;
        self.menu_open = false;
        if matches!(page, BootstrapListPage::Profile) {
            self.identities = BootstrapState::list_identities().unwrap_or_default();
        }
        cx.notify();
    }

    fn apply_active_identity(&mut self, state: BootstrapState, cx: &mut Context<Self>) {
        let initial_room = 0usize;
        let initial_thread = self
            .bootstrap_prefs
            .last_thread(initial_room)
            .unwrap_or_else(|| BOOTSTRAP_ROOMS[initial_room].first_thread);
        let initial_stream = BOOTSTRAP_CHANNELS[initial_thread].room_id;
        self.store = ChatStore::bootstrap_catalog();
        self.store.select_room(initial_thread);
        self.bootstrap_active_room = initial_room;
        self.bootstrap_active_stream = initial_stream;
        self.bootstrap_streams.clear();
        for (index, channel) in BOOTSTRAP_CHANNELS.iter().enumerate() {
            self.bootstrap_streams.insert(channel.room_id, index);
        }
        self.bootstrap_private_peers.clear();
        self.bootstrap_profiles.clear();
        self.bootstrap_activity_ms.clear();
        self.bootstrap_loaded_streams.clear();
        self.wire_event_envelopes.clear();
        self.outbox.clear();
        self.next_outbox_id = 1;
        self.fresh_message_ids.clear();
        self.selected_messages.clear();
        self.selection_anchor = None;
        self.profile_panel = None;
        self.bootstrap_state = Some(state.clone());
        self.local_public_key = Some(state.identity().public_key);
        self.identity_label =
            SharedString::from(format!("@{} · switching identity…", state.handle));
        self.bootstrap_list_page = BootstrapListPage::Profile;
        self.identities = BootstrapState::list_identities().unwrap_or_default();
        if let Some(commands) = &self.bootstrap_commands {
            let _ = commands.send(BootstrapCommand::ReloadIdentity { initial_stream });
        }
        let cache = BootstrapCache::load(&state.public_key_hex());
        self.hydrate_bootstrap_cache(cache, cx);
        let count = self
            .store
            .active_room_opt()
            .map_or(0, |room| room.messages.len());
        self.message_list
            .reset_with_uniform_height(count, px(MESSAGE_HEIGHT_HINT));
        self.message_list.set_follow_mode(FollowMode::Tail);
        self.message_list.scroll_to_end();
        cx.notify();
    }

    fn switch_identity_to(&mut self, public_key: [u8; 32], cx: &mut Context<Self>) {
        match BootstrapState::switch_identity(public_key) {
            Ok(state) => self.apply_active_identity(state, cx),
            Err(error) => {
                self.relay_status = SharedString::from("Identity error");
                self.relay_detail = SharedString::from(error);
                cx.notify();
            }
        }
    }

    fn create_new_identity(&mut self, cx: &mut Context<Self>) {
        match BootstrapState::create_new() {
            Ok(state) => self.apply_active_identity(state, cx),
            Err(error) => {
                self.relay_status = SharedString::from("Identity error");
                self.relay_detail = SharedString::from(error);
                cx.notify();
            }
        }
    }

    fn render_bootstrap_contacts(&self, cx: &mut Context<Self>) -> Div {
        let mut contacts = self
            .bootstrap_profiles
            .values()
            .filter(|profile| Some(profile.public_key) != self.local_public_key)
            .cloned()
            .collect::<Vec<_>>();
        contacts.sort_by_key(|profile| profile.label());
        let mut list = div().flex().flex_col().gap(px(4.));
        if contacts.is_empty() {
            list = list.child(
                div()
                    .px(px(10.))
                    .py(px(12.))
                    .text_xs()
                    .text_color(theme::text_muted())
                    .child(
                        "No contacts yet. Open a message author's profile to start a private chat; resolved identities appear here.",
                    ),
            );
        }
        for profile in contacts {
            let public_key = profile.public_key;
            let key_id = u64::from_le_bytes(public_key[..8].try_into().unwrap());
            let title = profile.label();
            let handle = format!("@{} · {}", profile.handle, profile.kind.name());
            let ident = self.identicon_for(&public_key);
            list = list.child(
                div()
                    .id(("bootstrap-contact", key_id))
                    .test_support()
                    .px(px(10.))
                    .py(px(8.))
                    .rounded(px(10.))
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .cursor_pointer()
                    .hover(|style| style.bg(theme::sidebar_hover()))
                    .on_click(cx.listener(
                        move |this: &mut ChatView, _: &ClickEvent, window, cx| {
                            if let Some(profile) = this.bootstrap_profiles.get(&public_key).cloned()
                            {
                                this.open_private_chat_with_profile(&profile, window, cx);
                            }
                        },
                    ))
                    .child(
                        div()
                            .w(px(34.))
                            .h(px(34.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded(px(17.))
                            .bg(ident.background)
                            .child(
                                gpui_kit::svg()
                                    .data(ident.svg.as_bytes())
                                    .size(px(23.))
                                    .text_color(theme::avatar_text()),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .min_w_0()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::text_primary())
                                    .truncate()
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_muted())
                                    .truncate()
                                    .child(handle),
                            ),
                    ),
            );
        }
        list
    }

    fn render_bootstrap_settings(&self, cx: &mut Context<Self>) -> Div {
        div()
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(self.render_update_panel(cx))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .child(profile_fact(
                        "Connection",
                        format!("{} · {}", self.relay_status, self.relay_detail),
                    ))
                    .child(profile_fact(
                        "Relay",
                        format!("{} · Noise_IKpsk2 · encrypted", BOOTSTRAP_RELAY_HOST),
                    ))
                    .child(profile_fact("Identity", self.identity_label.to_string()))
                    .child(profile_fact(
                        "Version",
                        format!("Toloo {}", env!("CARGO_PKG_VERSION")),
                    )),
            )
    }

    fn render_bootstrap_identities(&self, cx: &mut Context<Self>) -> Div {
        let local_hex = self
            .local_public_key
            .map(|key| crate::api::encode_hex(&key))
            .unwrap_or_default();
        let current_title = self
            .bootstrap_profiles
            .get(&self.local_public_key.unwrap_or([0u8; 32]))
            .map(|profile| profile.label())
            .or_else(|| {
                self.identities
                    .iter()
                    .find(|identity| identity.active)
                    .map(|identity| identity.handle.clone())
            })
            .unwrap_or_else(|| "Current identity".to_owned());
        let current_handle = self
            .bootstrap_profiles
            .get(&self.local_public_key.unwrap_or([0u8; 32]))
            .map(|profile| format!("@{}", profile.handle))
            .unwrap_or_else(|| {
                self.identities
                    .iter()
                    .find(|identity| identity.active)
                    .map(|identity| format!("@{}", identity.handle))
                    .unwrap_or_else(|| "Resolving identity…".to_owned())
            });
        let mut panel = div()
            .flex()
            .flex_col()
            .gap(px(10.))
            .child(profile_fact("Active identity", current_title))
            .child(profile_fact("Handle", current_handle))
            .when(!local_hex.is_empty(), |panel| {
                panel.child(profile_fact("Public key", local_hex.clone()))
            })
            .child(sidebar_section_label("IDENTITIES · TAP TO SWITCH"));
        if self.identities.is_empty() {
            panel = panel.child(
                div()
                    .px(px(8.))
                    .text_xs()
                    .text_color(theme::text_muted())
                    .child("No stored identities yet."),
            );
        }
        for identity in &self.identities {
            let summary = identity.clone();
            let public_key = identity.public_key;
            let key_id = u64::from_le_bytes(public_key[..8].try_into().unwrap());
            let active = identity.active;
            panel = panel.child(
                div()
                    .id(("identity-row", key_id))
                    .test_support()
                    .px(px(10.))
                    .py(px(8.))
                    .rounded(px(10.))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .cursor_pointer()
                    .when(active, |row| row.bg(theme::sidebar_active()))
                    .when(!active, |row| row.bg(theme::pill_bg()))
                    .hover(|style| style.bg(theme::sidebar_hover()))
                    .on_click(cx.listener(
                        move |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                            if !summary.active {
                                this.switch_identity_to(public_key, cx);
                            }
                        },
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .min_w_0()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(if active {
                                        theme::accent()
                                    } else {
                                        theme::text_primary()
                                    })
                                    .truncate()
                                    .child(summary.handle.clone()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_muted())
                                    .truncate()
                                    .child(format!("{}…", &summary.public_key_hex[..12])),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(if active {
                                theme::accent()
                            } else {
                                theme::text_muted()
                            })
                            .child(if active { "Active" } else { "Switch" }),
                    ),
            );
        }
        panel = panel.child(
            div()
                .id("identity-create")
                .test_support()
                .mt(px(4.))
                .px(px(12.))
                .py(px(8.))
                .rounded(px(9.))
                .bg(theme::accent())
                .text_color(theme::accent_ink())
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .cursor_pointer()
                .on_click(
                    cx.listener(|this: &mut ChatView, _: &ClickEvent, _window, cx| {
                        this.create_new_identity(cx);
                    }),
                )
                .child("Add new identity"),
        );
        panel = panel.child(div().text_xs().text_color(theme::text_muted()).child(
            "Tap Profile in the chat header or the Profile tab to switch identities on mobile.",
        ));
        panel
    }

    fn render_mobile_nav_island(&self, cx: &mut Context<Self>) -> AnyElement {
        let tabs = [
            ("Chats", CHAT_ICON_SVG, BootstrapListPage::Root),
            ("Contacts", CONTACTS_ICON_SVG, BootstrapListPage::Contacts),
            ("Settings", SETTINGS_ICON_SVG, BootstrapListPage::Settings),
            ("Profile", PROFILE_ICON_SVG, BootstrapListPage::Profile),
        ];
        let current = match self.bootstrap_list_page {
            BootstrapListPage::RoomThreads(_) => BootstrapListPage::Root,
            other => other,
        };
        let mut island = div()
            .id("mobile-nav-island")
            .test_support()
            .w_full()
            .px(px(10.))
            .py(px(8.))
            .flex()
            .justify_center();
        let mut bar = div()
            .flex()
            .items_center()
            .gap(px(2.))
            .px(px(6.))
            .py(px(5.))
            .rounded(px(24.))
            .bg(theme::pill_bg())
            .border_1()
            .border_color(theme::border_strong());
        for (label, icon, page) in tabs {
            let active = current == page;
            let color = if active {
                theme::accent()
            } else {
                theme::text_muted()
            };
            bar = bar.child(
                div()
                    .id(SharedString::from(format!("mobile-nav-tab-{label}")))
                    .test_support()
                    .px(px(12.))
                    .py(px(7.))
                    .rounded(px(18.))
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(2.))
                    .when(active, |item| item.bg(theme::accent_soft()))
                    .cursor_pointer()
                    .hover(|style| style.bg(theme::sidebar_hover()))
                    .on_click(cx.listener(
                        move |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                            this.set_bootstrap_nav_page(page, cx);
                        },
                    ))
                    .child(
                        div()
                            .w(px(18.))
                            .h(px(18.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(
                                gpui_kit::svg()
                                    .data(icon.as_bytes())
                                    .size(px(17.))
                                    .text_color(color),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .font_weight(if active {
                                FontWeight::BOLD
                            } else {
                                FontWeight::MEDIUM
                            })
                            .text_color(color)
                            .child(label),
                    ),
            );
        }
        island = island.child(bar);
        island.into_any_element()
    }

    fn render_sidebar_menu(&self, cx: &mut Context<Self>) -> AnyElement {
        let item = |label: &'static str, id: &'static str| {
            div()
                .id(id)
                .test_support()
                .px(px(12.))
                .py(px(9.))
                .rounded(px(8.))
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme::text_soft())
                .cursor_pointer()
                .hover(|style| style.bg(theme::sidebar_hover()))
                .child(label)
        };
        div()
            .id("sidebar-menu")
            .test_support()
            .mx(px(8.))
            .mt(px(8.))
            .p(px(6.))
            .rounded(px(12.))
            .bg(theme::pill_bg())
            .border_1()
            .border_color(theme::border_strong())
            .flex()
            .flex_col()
            .gap(px(2.))
            .child(
                item("Switch identity", "menu-identities").on_click(cx.listener(
                    |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                        this.set_bootstrap_nav_page(BootstrapListPage::Profile, cx);
                    },
                )),
            )
            .child(item("Contacts", "menu-contacts").on_click(cx.listener(
                |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                    this.set_bootstrap_nav_page(BootstrapListPage::Contacts, cx);
                },
            )))
            .child(item("Settings", "menu-settings").on_click(cx.listener(
                |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                    this.set_bootstrap_nav_page(BootstrapListPage::Settings, cx);
                },
            )))
            .child(
                item("Check for updates", "menu-check-update").on_click(cx.listener(
                    |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                        this.menu_open = false;
                        if let Some(commands) = &this.update_commands {
                            let _ = commands.send(UpdateCommand::Check { announce: true });
                        }
                        cx.notify();
                    },
                )),
            )
            .child(
                item("Share offline bundle", "menu-share").on_click(cx.listener(
                    |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                        this.menu_open = false;
                        this.share_offline_bundle(cx);
                    },
                )),
            )
            .child(
                item("Scan offline bundle", "menu-scan").on_click(cx.listener(
                    |this: &mut ChatView, _: &ClickEvent, window, cx| {
                        this.menu_open = false;
                        this.bundle_scan_open = true;
                        this.bundle_scan_input.update(cx, |input, cx| {
                            input.focus(window, cx);
                        });
                        cx.notify();
                    },
                )),
            )
            .into_any_element()
    }

    fn identicon_for(&self, public_key: &[u8; 32]) -> Identicon {
        if let Some(found) = self.identicon_cache.borrow().get(public_key) {
            return found.clone();
        }
        let art = identicon(public_key);
        self.identicon_cache
            .borrow_mut()
            .insert(*public_key, art.clone());
        art
    }

    fn room_identicon(&self, label: &str) -> Identicon {
        self.identicon_for(&identicon_key_for_label(label))
    }

    fn hydrate_bootstrap_cache(&mut self, cache: BootstrapCache, cx: &mut Context<Self>) {
        if let Some(state) = &self.bootstrap_state {
            self.local_public_key = Some(state.identity().public_key);
            self.identity_label = SharedString::from(format!("@{} · local identity", state.handle));
        }
        self.bootstrap_profiles = cache.profiles.clone();
        let profiles = self
            .bootstrap_profiles
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for profile in profiles {
            self.add_or_update_private_chat(&profile);
        }
        self.next_outbox_id = self.next_outbox_id.max(cache.next_outbox_id).max(1);
        let now = ui_now_ms();
        let mut changed_outbox = false;
        for mut entry in cache.outbox {
            self.next_outbox_id = self.next_outbox_id.max(entry.id.saturating_add(1));
            if entry.status == OutboxStatus::Pending {
                entry.status = OutboxStatus::Failed;
                entry.last_error = Some("Interrupted before confirmation".to_owned());
                entry.updated_at_ms = now;
                changed_outbox = true;
            }
            self.outbox.insert(entry.id, entry);
        }
        self.wire_event_envelopes = cache.envelopes;
        let mut streams = self
            .wire_event_envelopes
            .keys()
            .copied()
            .collect::<BTreeSet<_>>();
        for entry in self.outbox.values() {
            streams.insert(entry.stream_id);
        }
        let had_history = self
            .wire_event_envelopes
            .values()
            .any(|raws| !raws.is_empty());
        for stream_id in streams {
            self.rebuild_stream(stream_id, cx);
        }
        if had_history {
            self.relay_detail = SharedString::from("Saved history loaded · connecting…");
        }
        if changed_outbox {
            self.persist_bootstrap_cache();
        }
    }

    fn persist_bootstrap_cache(&self) {
        let Some(state) = &self.bootstrap_state else {
            return;
        };
        let cache = BootstrapCache {
            envelopes: self.wire_event_envelopes.clone(),
            profiles: self.bootstrap_profiles.clone(),
            outbox: self.outbox.values().cloned().collect(),
            next_outbox_id: self.next_outbox_id,
        };
        let _ = cache.save(&state.public_key_hex());
    }

    fn apply_wire_history(
        &mut self,
        stream_id: [u8; 32],
        wire_messages: Vec<WireMessage>,
        cx: &mut Context<Self>,
    ) {
        self.wire_event_envelopes.insert(
            stream_id,
            wire_messages
                .iter()
                .map(|message| message.raw.clone())
                .collect(),
        );
        self.rebuild_stream(stream_id, cx);
        self.persist_bootstrap_cache();
    }

    fn rebuild_stream(&mut self, stream_id: [u8; 32], cx: &mut Context<Self>) {
        let Some(index) = self.bootstrap_streams.get(&stream_id).copied() else {
            return;
        };
        self.bootstrap_loaded_streams.insert(stream_id);
        let server_messages = self
            .wire_event_envelopes
            .get(&stream_id)
            .map(|raws| {
                raws.iter()
                    .filter_map(|raw| parse_wire_message(raw).ok().flatten())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let server_eids = server_messages
            .iter()
            .map(|message| message.eid)
            .collect::<BTreeSet<_>>();
        let before = self.outbox.len();
        self.outbox
            .retain(|_, entry| entry.stream_id != stream_id || !server_eids.contains(&entry.eid));
        let removed_outbox = self.outbox.len() != before;
        let mut ui_messages = server_messages
            .iter()
            .map(|message| self.wire_to_ui_message(message))
            .collect::<Vec<_>>();
        let local_pk = self.local_public_key;
        let local_author = local_pk
            .and_then(|pk| self.bootstrap_profiles.get(&pk))
            .map(|profile| profile.label())
            .unwrap_or_else(|| "You".to_owned());
        let mut outbox_entries = self
            .outbox
            .values()
            .filter(|entry| entry.stream_id == stream_id)
            .cloned()
            .collect::<Vec<_>>();
        outbox_entries.sort_by_key(|entry| (entry.timestamp_ms, entry.id));
        for entry in outbox_entries {
            let pending = entry.status == OutboxStatus::Pending;
            let failed = entry.status == OutboxStatus::Failed;
            let direction = first_strong_direction(&entry.text);
            let single_emoji = is_single_emoji(&entry.text);
            ui_messages.push(Message {
                id: entry.message_id(),
                author: SharedString::from(local_author.clone()),
                sender_initial: initial_of(&local_author),
                text: SharedString::from(entry.text.clone()),
                time: SharedString::from(format_wire_time(entry.timestamp_ms)),
                own: true,
                direction,
                single_emoji,
                sender_kind: IdentityKind::Standard,
                affiliate: false,
                media: None,
                sender_pk: local_pk,
                timestamp_ms: Some(entry.timestamp_ms),
                pending,
                failed,
            });
        }
        ui_messages.sort_by_key(|message| (message.timestamp_ms.unwrap_or_default(), message.id));
        if let Some(last) = ui_messages.last()
            && let Some(timestamp) = last.timestamp_ms
        {
            let entry = self.bootstrap_activity_ms.entry(index).or_insert(0);
            *entry = (*entry).max(timestamp);
        }
        let active = self.store.active_index() == index;
        let update = self.store.apply_wire_messages(index, ui_messages, active);
        if removed_outbox {
            self.persist_bootstrap_cache();
        }
        if !update.changed {
            return;
        }
        if active {
            self.selected_messages.clear();
            self.selection_anchor = None;
            let count = self.store.active_room().messages.len();
            if update.appended_only && update.old_len > 0 && count >= update.old_len {
                let added = count - update.old_len;
                if added > 0 {
                    self.message_list
                        .splice(update.old_len..update.old_len, added);
                }
            } else if !update.appended_only || update.old_len == 0 {
                self.message_list
                    .reset_with_uniform_height(count, px(MESSAGE_HEIGHT_HINT));
            }
            self.message_list.set_follow_mode(FollowMode::Tail);
            self.message_list.scroll_to_end();
            if update.old_len > 0 && !update.new_ids.is_empty() {
                for id in &update.new_ids {
                    self.fresh_message_ids.insert(*id);
                }
                let ids = update.new_ids;
                cx.spawn(async move |this, cx| {
                    cx.background_executor()
                        .timer(Duration::from_millis(200))
                        .await;
                    let _ = this.update(cx, |view, cx| {
                        let mut removed = false;
                        for id in ids {
                            removed |= view.fresh_message_ids.remove(&id);
                        }
                        if removed {
                            cx.notify();
                        }
                    });
                })
                .detach();
            }
        }
    }

    fn mark_outbox_failed(&mut self, eid: [u8; 32], error: String, cx: &mut Context<Self>) {
        let mut stream_id = None;
        for entry in self.outbox.values_mut() {
            if entry.eid == eid {
                entry.status = OutboxStatus::Failed;
                entry.last_error = Some(error.clone());
                entry.updated_at_ms = ui_now_ms();
                stream_id = Some(entry.stream_id);
                break;
            }
        }
        if let Some(stream_id) = stream_id {
            self.rebuild_stream(stream_id, cx);
            self.persist_bootstrap_cache();
        }
    }

    fn retry_outbox(&mut self, eid: [u8; 32], cx: &mut Context<Self>) {
        let Some(entry) = self.outbox.values_mut().find(|entry| entry.eid == eid) else {
            return;
        };
        entry.status = OutboxStatus::Pending;
        entry.last_error = None;
        entry.attempts = entry.attempts.saturating_add(1);
        entry.updated_at_ms = ui_now_ms();
        let stream_id = entry.stream_id;
        let envelope = entry.envelope.clone();
        self.rebuild_stream(stream_id, cx);
        self.persist_bootstrap_cache();
        let send_result: Result<(), String> = match &self.bootstrap_commands {
            Some(commands) => commands
                .send(BootstrapCommand::SendMessage {
                    stream_id,
                    eid,
                    envelope,
                })
                .map_err(|_| "Bootstrap network worker stopped".to_owned()),
            None => Err("Bootstrap network worker is not running".to_owned()),
        };
        if let Err(error) = send_result {
            self.mark_outbox_failed(eid, error, cx);
            self.relay_status = SharedString::from("Send failed");
            self.relay_detail = SharedString::from("Network worker is not running");
        } else {
            self.relay_status = SharedString::from("Sending");
            self.relay_detail = SharedString::from("Retrying queued message…");
        }
        cx.notify();
    }

    fn cancel_outbox(&mut self, eid: [u8; 32], cx: &mut Context<Self>) {
        let Some(entry) = self.outbox.values().find(|entry| entry.eid == eid).cloned() else {
            return;
        };
        self.outbox.retain(|_, entry| entry.eid != eid);
        self.rebuild_stream(entry.stream_id, cx);
        self.persist_bootstrap_cache();
        cx.notify();
    }

    fn wire_to_ui_message(&self, message: &WireMessage) -> Message {
        let own = self.local_public_key == Some(message.sender_pk);
        let profile = self.bootstrap_profiles.get(&message.sender_pk);
        let author = if let Some(profile) = profile {
            profile.label()
        } else if own {
            "You".to_owned()
        } else {
            let raw = crate::api::encode_hex(&message.sender_pk);
            format!("peer-{}", &raw[..6])
        };
        let sender_initial = initial_of(&author);
        let id = u64::from_le_bytes(message.eid[..8].try_into().unwrap());
        let direction = first_strong_direction(&message.text);
        let single_emoji = is_single_emoji(&message.text);
        Message {
            id,
            author: SharedString::from(author),
            sender_initial,
            text: SharedString::from(message.text.clone()),
            time: SharedString::from(format_wire_time(message.timestamp_ms)),
            own,
            direction,
            single_emoji,
            sender_kind: profile
                .map(|profile| profile.kind)
                .unwrap_or(IdentityKind::Standard),
            affiliate: profile.is_some_and(|profile| profile.has_org),
            media: None,
            sender_pk: Some(message.sender_pk),
            timestamp_ms: Some(message.timestamp_ms),
            pending: false,
            failed: false,
        }
    }

    fn bootstrap_private_peer_for_index(&self, index: usize) -> Option<[u8; 32]> {
        self.bootstrap_private_peers
            .iter()
            .find_map(|(peer_pk, room_index)| (*room_index == index).then_some(*peer_pk))
    }

    fn active_bootstrap_label(&self) -> String {
        let index = self.store.active_index();
        if let Some(peer_pk) = self.bootstrap_private_peer_for_index(index) {
            return self
                .bootstrap_profiles
                .get(&peer_pk)
                .map(|profile| format!("private chat with {}", profile.label()))
                .unwrap_or_else(|| "private chat".to_owned());
        }
        if let Some(room_index) = room_for_thread(index)
            && let Some(channel) = BOOTSTRAP_CHANNELS.get(index)
        {
            return format!("{} / {}", BOOTSTRAP_ROOMS[room_index].name, channel.name);
        }
        "relay".to_owned()
    }

    fn select_bootstrap_room(
        &mut self,
        room_index: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(room) = BOOTSTRAP_ROOMS.get(room_index) else {
            return;
        };
        self.bootstrap_active_room = room_index;
        if room.thread_count > 1 {
            self.bootstrap_list_page = BootstrapListPage::RoomThreads(room_index);
            cx.notify();
            return;
        }
        let thread_index = self
            .bootstrap_prefs
            .last_thread(room_index)
            .unwrap_or(room.first_thread);
        self.select_bootstrap_thread(thread_index, true, window, cx);
    }

    fn select_bootstrap_thread(
        &mut self,
        thread_index: usize,
        close_mobile: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(room_index) = room_for_thread(thread_index) else {
            return;
        };
        let Some(channel) = BOOTSTRAP_CHANNELS.get(thread_index) else {
            return;
        };
        self.bootstrap_active_room = room_index;
        self.bootstrap_list_page = if BOOTSTRAP_ROOMS[room_index].thread_count > 1 {
            BootstrapListPage::RoomThreads(room_index)
        } else {
            BootstrapListPage::Root
        };
        self.bootstrap_prefs
            .set_last_thread(room_index, thread_index);
        let stream_id = channel.room_id;
        self.select_store_stream(thread_index, stream_id, close_mobile, window, cx);
        self.relay_detail = SharedString::from(format!(
            "Live thread {} / {} / {} · id {}",
            BOOTSTRAP_ROOMS[room_index].name,
            channel.subcategory_name,
            channel.name,
            &channel.identity_hex()[..8]
        ));
    }

    fn select_bootstrap_private(
        &mut self,
        peer_pk: [u8; 32],
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(&index) = self.bootstrap_private_peers.get(&peer_pk) else {
            return;
        };
        let Some(local_pk) = self.local_public_key else {
            return;
        };
        self.bootstrap_list_page = BootstrapListPage::Root;
        let stream_id = private_stream_id(&local_pk, &peer_pk);
        self.select_store_stream(index, stream_id, true, window, cx);
        self.relay_detail = SharedString::from(format!("Live {}", self.active_bootstrap_label()));
    }

    fn select_store_stream(
        &mut self,
        index: usize,
        stream_id: [u8; 32],
        close_mobile: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.store.select_room(index);
        self.bootstrap_active_stream = stream_id;
        if close_mobile {
            self.mobile_sidebar_open = false;
        }
        self.selected_messages.clear();
        self.selection_anchor = None;
        let count = self
            .store
            .active_room_opt()
            .map_or(0, |room| room.messages.len());
        self.message_list
            .reset_with_uniform_height(count, px(MESSAGE_HEIGHT_HINT));
        self.message_list.set_follow_mode(FollowMode::Tail);
        self.message_list.scroll_to_end();
        if let Some(commands) = &self.bootstrap_commands {
            let _ = commands.send(BootstrapCommand::SetActive { stream_id });
        }
        self.input.update(cx, |input, cx| input.focus(window, cx));
        cx.notify();
    }

    fn open_private_chat_with_profile(
        &mut self,
        profile: &WireProfile,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.add_or_update_private_chat(profile);
        let Some(&index) = self.bootstrap_private_peers.get(&profile.public_key) else {
            return;
        };
        let Some(local_pk) = self.local_public_key else {
            return;
        };
        let stream_id = private_stream_id(&local_pk, &profile.public_key);
        self.profile_panel = None;
        self.bootstrap_list_page = BootstrapListPage::Root;
        self.select_store_stream(index, stream_id, true, window, cx);
        self.relay_detail = SharedString::from(format!("Live {}", self.active_bootstrap_label()));
    }

    fn bootstrap_back(&mut self, cx: &mut Context<Self>) -> bool {
        if self.profile_panel.is_some() {
            self.profile_panel = None;
            cx.notify();
            return true;
        }
        if self.compact_layout && !self.mobile_sidebar_open {
            self.mobile_sidebar_open = true;
            cx.notify();
            return true;
        }
        if !matches!(self.bootstrap_list_page, BootstrapListPage::Root) {
            self.bootstrap_list_page = BootstrapListPage::Root;
            cx.notify();
            return true;
        }
        false
    }

    /// The current in-memory state. Exposed for tests and future protocol
    /// adapters.
    pub fn store(&self) -> &ChatStore {
        &self.store
    }

    /// Switch mock viewer identity kind to exercise badge/Sponsored visibility.
    pub fn set_identity_kind(
        &mut self,
        kind: crate::protocol::identity::IdentityKind,
        cx: &mut Context<Self>,
    ) {
        if self.store.set_identity_kind(kind) {
            cx.notify();
        }
    }

    /// Update one message to exercise unified Message/attachment rendering.
    pub fn set_message_media(
        &mut self,
        room_index: usize,
        message_id: u64,
        media: Option<MessageMedia>,
        caption: Option<&str>,
        cx: &mut Context<Self>,
    ) {
        let mut changed = self.store.set_message_media(room_index, message_id, media);
        if let Some(caption) = caption {
            changed |= self.store.set_message_text(room_index, message_id, caption);
        }
        if changed {
            cx.notify();
        }
    }

    /// Mock/cached Sparks wallet state (WSS snapshot + delta).
    pub fn wallet(&self) -> &ClientSparks {
        &self.wallet
    }

    /// Configured role-scoped authority trust set.
    pub fn authorities(&self) -> &AuthoritySet {
        &self.authorities
    }

    /// Last explicit role-scoped warning from adding a custom authority key.
    pub fn authority_warning(&self) -> Option<&str> {
        self.authority_warning.as_deref()
    }

    /// Apply a pushed WalletSnapshot and re-render.
    pub fn apply_wallet_snapshot(
        &mut self,
        snapshot: &SparksWalletSnapshot,
        cx: &mut Context<Self>,
    ) -> Result<(), SparksError> {
        self.wallet.apply_snapshot(snapshot)?;
        cx.notify();
        Ok(())
    }

    /// Apply a pushed WalletDelta and re-render.
    pub fn apply_wallet_delta(
        &mut self,
        delta: &SparksWalletDelta,
        cx: &mut Context<Self>,
    ) -> Result<(), SparksError> {
        self.wallet.apply_delta(delta)?;
        cx.notify();
        Ok(())
    }

    /// Add a custom third-party authority key, exposing the role-scoped
    /// security warning in the UI.
    pub fn add_custom_authority(
        &mut self,
        role: AuthorityRole,
        public_key: [u8; 32],
        key_hex: &str,
        cx: &mut Context<Self>,
    ) -> Result<String, AuthorityError> {
        let warning = self.authorities.add_custom(role, public_key, key_hex)?;
        self.authority_warning = Some(warning.clone());
        cx.notify();
        Ok(warning)
    }

    /// Remove a custom authority key and clear the warning when successful.
    pub fn remove_custom_authority(
        &mut self,
        role: AuthorityRole,
        public_key: &[u8; 32],
        cx: &mut Context<Self>,
    ) -> Result<(), AuthorityError> {
        self.authorities.remove(role, public_key)?;
        self.authority_warning = None;
        cx.notify();
        Ok(())
    }

    /// The composer textarea state, exposed for IME and focus tests.
    pub fn input(&self) -> &Entity<TextareaState> {
        &self.input
    }

    /// The virtualized message list state, exposed for scroll and follow tests.
    pub fn message_list(&self) -> &ListState {
        &self.message_list
    }

    /// IDs of messages selected for a bulk action in the active room.
    pub fn selected_messages(&self) -> &BTreeSet<u64> {
        &self.selected_messages
    }

    /// Number of messages currently selected.
    pub fn selected_message_count(&self) -> usize {
        self.selected_messages.len()
    }

    /// Whether a message ID is part of the current selection.
    pub fn is_message_selected(&self, id: u64) -> bool {
        self.selected_messages.contains(&id)
    }

    /// Live composer byte-budget status.
    pub fn budget(&self) -> BudgetStatus {
        self.budget
    }

    /// Current budget mode (public room or encrypted DM).
    pub fn chat_mode(&self) -> ChatMode {
        self.chat_mode
    }

    /// Switch the composer between public-room and encrypted-DM budgeting.
    pub fn set_chat_mode(&mut self, mode: ChatMode, cx: &mut Context<Self>) {
        if self.chat_mode == mode {
            return;
        }
        self.chat_mode = mode;
        let value = self.input.read(cx).value();
        self.update_budget(&value);
        cx.notify();
    }

    fn update_budget(&mut self, text: &str) {
        self.budget = measure_message_budget(text, self.chat_mode);
    }

    fn select_room(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        if !self.store.select_room(index) {
            return;
        }

        self.selected_messages.clear();
        self.selection_anchor = None;
        self.mobile_sidebar_open = false;
        let count = self
            .store
            .active_room_opt()
            .map_or(0, |room| room.messages.len());
        self.message_list
            .reset_with_uniform_height(count, px(MESSAGE_HEIGHT_HINT));
        self.message_list.set_follow_mode(FollowMode::Tail);
        self.message_list.scroll_to_end();
        self.input.update(cx, |input, cx| input.focus(window, cx));
        cx.notify();
    }

    fn clear_selection(&mut self, cx: &mut Context<Self>) {
        if self.selected_messages.is_empty() && self.selection_anchor.is_none() {
            return;
        }
        self.selected_messages.clear();
        self.selection_anchor = None;
        cx.notify();
    }

    fn toggle_message_selection(&mut self, id: u64, cx: &mut Context<Self>) {
        if self.selected_messages.remove(&id) {
            if self.selection_anchor == Some(id) {
                self.selection_anchor = self.selected_messages.iter().next().copied();
            }
        } else {
            self.selected_messages.insert(id);
            self.selection_anchor = Some(id);
        }
        cx.notify();
    }

    fn select_message_range(&mut self, id: u64, cx: &mut Context<Self>) {
        let messages = &self.store.active_room().messages;
        let Some(clicked) = messages.iter().position(|message| message.id == id) else {
            return;
        };
        let anchor = self
            .selection_anchor
            .and_then(|anchor| messages.iter().position(|message| message.id == anchor))
            .unwrap_or(clicked);
        let (start, end) = if anchor <= clicked {
            (anchor, clicked)
        } else {
            (clicked, anchor)
        };
        for message in &messages[start..=end] {
            self.selected_messages.insert(message.id);
        }
        if self.selection_anchor.is_none() {
            self.selection_anchor = Some(id);
        }
        cx.notify();
    }

    fn copy_selected(&mut self, cx: &mut Context<Self>) {
        let copied = self
            .store
            .active_room()
            .messages
            .iter()
            .filter(|message| self.selected_messages.contains(&message.id))
            .map(|message| message.text.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        if !copied.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(copied));
        }
    }

    fn delete_selected(&mut self, cx: &mut Context<Self>) {
        if self.selected_messages.is_empty() {
            return;
        }
        let removed = self
            .store
            .delete_messages_in_active(&self.selected_messages);
        self.selected_messages.clear();
        self.selection_anchor = None;
        if removed > 0 {
            let count = self.store.active_room().messages.len();
            self.message_list
                .reset_with_uniform_height(count, px(MESSAGE_HEIGHT_HINT));
            self.message_list.set_follow_mode(FollowMode::Tail);
            self.message_list.scroll_to_end();
        }
        cx.notify();
    }

    fn handle_selection_key(
        &mut self,
        key: &str,
        modifiers: &Modifiers,
        cx: &mut Context<Self>,
    ) -> bool {
        let back = key == "escape" || (key == "left" && modifiers.alt);
        if back && self.bootstrap_back(cx) {
            return true;
        }
        if self.selected_messages.is_empty() {
            return false;
        }
        if key == "escape" {
            self.clear_selection(cx);
            true
        } else if (key == "delete" || key == "backspace") && !modifiers.modified() {
            self.delete_selected(cx);
            true
        } else if modifiers.secondary(cx) && key.eq_ignore_ascii_case("c") {
            self.copy_selected(cx);
            true
        } else {
            false
        }
    }

    fn send_message(&mut self, raw: &str, window: &mut Window, cx: &mut Context<Self>) {
        if self.bootstrap_mode {
            let Some(text) = normalize_text(raw) else {
                return;
            };
            let Some(state) = self.bootstrap_state.clone() else {
                self.relay_status = SharedString::from("Error");
                self.relay_detail = SharedString::from("Local identity is not loaded");
                cx.notify();
                return;
            };
            let stream_id = self.bootstrap_active_stream;
            let label = self.active_bootstrap_label();
            let now_ms = ui_now_ms().max(1);
            let (envelope, eid) = match build_message_envelope(&state, stream_id, &text, now_ms) {
                Ok(value) => value,
                Err(error) => {
                    self.relay_status = SharedString::from("Error");
                    self.relay_detail = SharedString::from(format!("Cannot sign message: {error}"));
                    cx.notify();
                    return;
                }
            };
            let id = self.next_outbox_id;
            self.next_outbox_id = self.next_outbox_id.saturating_add(1);
            self.outbox.insert(
                id,
                OutboxEntry {
                    id,
                    stream_id,
                    eid,
                    text,
                    timestamp_ms: now_ms,
                    envelope: envelope.clone(),
                    status: OutboxStatus::Pending,
                    attempts: 1,
                    last_error: None,
                    updated_at_ms: now_ms,
                },
            );
            self.rebuild_stream(stream_id, cx);
            self.persist_bootstrap_cache();
            let send_result: Result<(), String> = match &self.bootstrap_commands {
                Some(commands) => commands
                    .send(BootstrapCommand::SendMessage {
                        stream_id,
                        eid,
                        envelope,
                    })
                    .map_err(|_| "Bootstrap network worker stopped".to_owned()),
                None => Err("Bootstrap network worker is not running".to_owned()),
            };
            match send_result {
                Ok(()) => {
                    self.relay_status = SharedString::from("Sending");
                    self.relay_detail =
                        SharedString::from(format!("Sending queued message to {label}…"));
                }
                Err(error) => {
                    self.mark_outbox_failed(eid, error.clone(), cx);
                    self.relay_status = SharedString::from("Send failed");
                    self.relay_detail = SharedString::from(error);
                }
            }
            self.input.update(cx, |input, cx| {
                input.set_value("", window, cx);
                input.focus(window, cx);
            });
            self.update_budget("");
            cx.notify();
            return;
        }
        let Some(_message) = self.store.send_to_active(raw) else {
            return;
        };

        let new_len = self.store.active_room().messages.len();
        let old_len = new_len - 1;
        self.message_list.splice(old_len..old_len, 1);
        self.message_list.scroll_to_end();

        self.input.update(cx, |input, cx| {
            input.set_value("", window, cx);
            input.focus(window, cx);
        });
        self.update_budget("");
        cx.notify();
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> Div {
        if self.bootstrap_mode {
            return self.render_bootstrap_sidebar(cx);
        }
        let weak = cx.entity().downgrade();
        let compact = self.compact_layout;
        let room_list = uniform_list(
            "room-list",
            self.store.room_count(),
            cx.processor(
                move |this: &mut ChatView, range: std::ops::Range<usize>, _window, _cx| {
                    range
                        .map(|ix| render_room_row(this, ix, &weak))
                        .collect::<Vec<_>>()
                },
            ),
        )
        .w_full()
        .h_full();

        let close_button = div()
            .id("sidebar-close")
            .test_support()
            .h(px(32.))
            .px(px(10.))
            .flex()
            .items_center()
            .justify_center()
            .rounded(px(9.))
            .bg(theme::pill_bg())
            .text_color(theme::text_soft())
            .text_xs()
            .font_weight(FontWeight::MEDIUM)
            .cursor_pointer()
            .on_click(
                cx.listener(|this: &mut ChatView, _: &ClickEvent, _window, cx| {
                    this.mobile_sidebar_open = false;
                    cx.notify();
                }),
            )
            .child("Close");

        div()
            .when(compact, |sidebar| sidebar.w_full().min_w(px(0.)))
            .when(!compact, |sidebar| {
                sidebar.w(px(SIDEBAR_WIDTH)).min_w(px(SIDEBAR_WIDTH))
            })
            .h_full()
            .flex()
            .flex_col()
            .bg(theme::sidebar())
            .when(!compact, |sidebar| {
                sidebar.border_r_1().border_color(theme::border())
            })
            .child(
                div()
                    .px(px(16.))
                    .pt(px(16.))
                    .pb(px(12.))
                    .border_b_1()
                    .border_color(theme::border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_lg()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::text_primary())
                                    .child("Toloo"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_muted())
                                    .child(self.sidebar_summary.clone()),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .when(compact, |row| row.child(close_button))
                            .child(badge(
                                if self.bootstrap_mode { "o3" } else { "Mock" },
                                theme::accent_soft(),
                                theme::accent(),
                            )),
                    ),
            )
            .child(div().flex_1().min_h_0().w_full().child(room_list))
            .when(self.bootstrap_mode, |sidebar| {
                sidebar.child(self.render_bootstrap_status())
            })
            .when(self.show_mock_status, |sidebar| {
                sidebar.child(self.render_mock_status())
            })
    }

    fn latest_thread_for_room(&self, room_index: usize) -> usize {
        let Some(room) = BOOTSTRAP_ROOMS.get(room_index) else {
            return 0;
        };
        let Some(range) = thread_range_for_room(room_index) else {
            return room.first_thread;
        };
        let mut best_thread = self
            .bootstrap_prefs
            .last_thread(room_index)
            .unwrap_or(room.first_thread);
        let mut best_activity = 0u64;
        for thread_index in range {
            let activity = self
                .bootstrap_activity_ms
                .get(&thread_index)
                .copied()
                .unwrap_or(0);
            if activity > best_activity {
                best_activity = activity;
                best_thread = thread_index;
            }
        }
        best_thread
    }

    fn bootstrap_room_summary(&self, room_index: usize) -> BootstrapRoomSummary {
        let room = &BOOTSTRAP_ROOMS[room_index];
        let latest_thread = self.latest_thread_for_room(room_index);
        let mut unread = 0usize;
        let mut activity_ms = 0u64;
        if let Some(range) = thread_range_for_room(room_index) {
            for thread_index in range {
                if let Some(thread) = self.store.rooms().get(thread_index) {
                    unread = unread.saturating_add(thread.unread);
                    activity_ms = activity_ms.max(
                        self.bootstrap_activity_ms
                            .get(&thread_index)
                            .copied()
                            .unwrap_or(0),
                    );
                }
            }
        }
        let (sender, preview, time) = if let Some(thread) = self.store.rooms().get(latest_thread)
            && let Some(last) = thread.messages.last()
        {
            let sender = last
                .sender_pk
                .and_then(|pk| self.bootstrap_profiles.get(&pk))
                .map(|profile| profile.label())
                .unwrap_or_else(|| last.author.to_string());
            (
                sender,
                last.text.replace('\n', " "),
                thread.time.to_string(),
            )
        } else {
            (String::new(), "No messages yet".to_owned(), "--".to_owned())
        };
        let thread_name = BOOTSTRAP_CHANNELS
            .get(latest_thread)
            .map(|channel| channel.name.to_owned())
            .unwrap_or_else(|| room.name.to_owned());
        BootstrapRoomSummary {
            thread_name,
            sender,
            preview,
            time,
            unread,
            activity_ms,
        }
    }

    fn sorted_root_entries(&self) -> Vec<BootstrapRootEntry> {
        let mut entries: Vec<(u64, u8, u32, [u8; 32], BootstrapRootEntry)> = Vec::new();
        for room_index in 0..BOOTSTRAP_ROOMS.len() {
            let summary = self.bootstrap_room_summary(room_index);
            entries.push((
                summary.activity_ms,
                0,
                room_index as u32,
                [0u8; 32],
                BootstrapRootEntry::Room(room_index),
            ));
        }
        for (peer_pk, &index) in &self.bootstrap_private_peers {
            entries.push((
                self.bootstrap_activity_ms.get(&index).copied().unwrap_or(0),
                1,
                u32::MAX,
                *peer_pk,
                BootstrapRootEntry::Private(*peer_pk),
            ));
        }
        entries.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.3.cmp(&b.3))
        });
        entries.into_iter().map(|entry| entry.4).collect()
    }

    fn sorted_threads_for_room(&self, room_index: usize) -> Vec<usize> {
        let Some(range) = thread_range_for_room(room_index) else {
            return Vec::new();
        };
        let mut threads = range.collect::<Vec<_>>();
        threads.sort_by(|&a, &b| {
            let pin_order = match (thread_pin_rank(a), thread_pin_rank(b)) {
                (Some(left), Some(right)) => left.cmp(&right),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            };
            let activity_a = self.bootstrap_activity_ms.get(&a).copied().unwrap_or(0);
            let activity_b = self.bootstrap_activity_ms.get(&b).copied().unwrap_or(0);
            pin_order
                .then_with(|| activity_b.cmp(&activity_a))
                .then_with(|| a.cmp(&b))
        });
        threads
    }

    fn thread_preview(&self, thread_index: usize) -> (String, String, String) {
        let Some(thread) = self.store.rooms().get(thread_index) else {
            return (String::new(), String::new(), "--".to_owned());
        };
        let Some(last) = thread.messages.last() else {
            return (
                String::new(),
                BOOTSTRAP_CHANNELS
                    .get(thread_index)
                    .map(|channel| channel.description.to_owned())
                    .unwrap_or_else(|| "No messages yet".to_owned()),
                "--".to_owned(),
            );
        };
        let sender = last
            .sender_pk
            .and_then(|pk| self.bootstrap_profiles.get(&pk))
            .map(|profile| profile.label())
            .unwrap_or_else(|| last.author.to_string());
        (
            sender,
            last.text.replace('\n', " "),
            thread.time.to_string(),
        )
    }

    fn render_bootstrap_sidebar(&self, cx: &mut Context<Self>) -> Div {
        let compact = self.compact_layout;
        let close_button = div()
            .id("sidebar-close")
            .test_support()
            .h(px(32.))
            .px(px(10.))
            .flex()
            .items_center()
            .justify_center()
            .rounded(px(9.))
            .bg(theme::pill_bg())
            .text_color(theme::text_soft())
            .text_xs()
            .font_weight(FontWeight::MEDIUM)
            .cursor_pointer()
            .on_click(
                cx.listener(|this: &mut ChatView, _: &ClickEvent, _window, cx| {
                    this.mobile_sidebar_open = false;
                    cx.notify();
                }),
            )
            .child("Close");

        let header = match self.bootstrap_list_page {
            BootstrapListPage::RoomThreads(room_index) => {
                let room = &BOOTSTRAP_ROOMS[room_index];
                div()
                    .px(px(14.))
                    .pt(px(14.))
                    .pb(px(12.))
                    .border_b_1()
                    .border_color(theme::border())
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(
                        back_icon_button("bootstrap-list-back").on_click(cx.listener(
                            |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                                this.bootstrap_list_page = BootstrapListPage::Root;
                                cx.notify();
                            },
                        )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .min_w_0()
                            .flex_1()
                            .child(
                                div()
                                    .text_lg()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::text_primary())
                                    .truncate()
                                    .child(room.name),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_muted())
                                    .truncate()
                                    .child(room.description),
                            ),
                    )
            }
            BootstrapListPage::Root => {
                let summary = SharedString::from(format!(
                    "Rooms + Privates · {} chats",
                    BOOTSTRAP_ROOMS.len() + self.bootstrap_private_peers.len()
                ));
                div()
                    .px(px(16.))
                    .pt(px(16.))
                    .pb(px(12.))
                    .border_b_1()
                    .border_color(theme::border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .min_w_0()
                            .child(
                                div()
                                    .id("sidebar-menu-toggle")
                                    .test_support()
                                    .w(px(32.))
                                    .h(px(32.))
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .rounded(px(9.))
                                    .bg(theme::pill_bg())
                                    .border_1()
                                    .border_color(theme::border_strong())
                                    .cursor_pointer()
                                    .hover(|style| style.bg(theme::sidebar_hover()))
                                    .on_click(cx.listener(
                                        |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                                            this.menu_open = !this.menu_open;
                                            cx.notify();
                                        },
                                    ))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap(px(3.))
                                            .child(
                                                div()
                                                    .w(px(14.))
                                                    .h(px(1.5))
                                                    .rounded(px(1.))
                                                    .bg(theme::text_soft()),
                                            )
                                            .child(
                                                div()
                                                    .w(px(14.))
                                                    .h(px(1.5))
                                                    .rounded(px(1.))
                                                    .bg(theme::text_soft()),
                                            )
                                            .child(
                                                div()
                                                    .w(px(14.))
                                                    .h(px(1.5))
                                                    .rounded(px(1.))
                                                    .bg(theme::text_soft()),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.))
                                    .min_w_0()
                                    .child(
                                        div()
                                            .text_lg()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme::text_primary())
                                            .child("Toloo"),
                                    )
                                    .child(
                                        div()
                                            .id("bootstrap-sidebar-summary")
                                            .test_support()
                                            .text_xs()
                                            .text_color(theme::text_muted())
                                            .child(summary),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .when_some(
                                self.render_update_pill("sidebar-update-badge", cx),
                                |row, pill| row.child(pill),
                            )
                            .when(compact, |row| row.child(close_button))
                            .child(badge("o3", theme::accent_soft(), theme::accent())),
                    )
            }
            BootstrapListPage::Contacts
            | BootstrapListPage::Settings
            | BootstrapListPage::Profile => {
                let (title, subtitle) = match self.bootstrap_list_page {
                    BootstrapListPage::Contacts => ("Contacts", "Resolved identities"),
                    BootstrapListPage::Settings => ("Settings", "Updates and relay"),
                    _ => ("Profile", "Identity switcher"),
                };
                div()
                    .px(px(14.))
                    .pt(px(14.))
                    .pb(px(12.))
                    .border_b_1()
                    .border_color(theme::border())
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(
                        back_icon_button("bootstrap-page-back").on_click(cx.listener(
                            |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                                this.set_bootstrap_nav_page(BootstrapListPage::Root, cx);
                            },
                        )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .min_w_0()
                            .flex_1()
                            .child(
                                div()
                                    .text_lg()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::text_primary())
                                    .truncate()
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_muted())
                                    .truncate()
                                    .child(subtitle),
                            ),
                    )
                    .when(compact, |row| row.child(close_button))
            }
        };

        let mut list = div().flex().flex_col().gap(px(2.)).px(px(8.)).py(px(8.));
        match self.bootstrap_list_page {
            BootstrapListPage::Root => {
                for entry in self.sorted_root_entries() {
                    match entry {
                        BootstrapRootEntry::Room(room_index) => {
                            list = list.child(self.render_bootstrap_room_row(room_index, cx));
                        }
                        BootstrapRootEntry::Private(peer_pk) => {
                            if let Some(&index) = self.bootstrap_private_peers.get(&peer_pk) {
                                list = list
                                    .child(self.render_bootstrap_private_row(peer_pk, index, cx));
                            }
                        }
                    }
                }
            }
            BootstrapListPage::RoomThreads(room_index) => {
                for thread_index in self.sorted_threads_for_room(room_index) {
                    list = list.child(self.render_bootstrap_thread_row(thread_index, cx));
                }
            }
            BootstrapListPage::Contacts => {
                list = list.child(self.render_bootstrap_contacts(cx));
            }
            BootstrapListPage::Settings => {
                list = list.child(self.render_bootstrap_settings(cx));
            }
            BootstrapListPage::Profile => {
                list = list.child(self.render_bootstrap_identities(cx));
            }
        }

        let show_mobile_island =
            compact && !matches!(self.bootstrap_list_page, BootstrapListPage::RoomThreads(_));
        div()
            .when(compact, |sidebar| sidebar.w_full().min_w(px(0.)))
            .when(!compact, |sidebar| sidebar.w_full().h_full())
            .h_full()
            .flex()
            .flex_col()
            .bg(theme::sidebar())
            .child(header)
            .when(self.menu_open, |sidebar| {
                sidebar.child(self.render_sidebar_menu(cx))
            })
            .child(
                div()
                    .id("bootstrap-sidebar-scroll")
                    .test_support()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scroll()
                    .child(list),
            )
            .when(show_mobile_island, |sidebar| {
                sidebar.child(self.render_mobile_nav_island(cx))
            })
            .child(self.render_bootstrap_status())
    }

    fn render_bootstrap_room_row(&self, room_index: usize, cx: &mut Context<Self>) -> AnyElement {
        let room = &BOOTSTRAP_ROOMS[room_index];
        let summary = self.bootstrap_room_summary(room_index);
        let active = room_for_thread(self.store.active_index()) == Some(room_index);
        let title = room.name.to_owned();
        let ident = self.room_identicon(&format!("room:{}", room.id));
        let preview_line = if summary.sender.is_empty() {
            summary.preview.clone()
        } else {
            format!("{}: {}", summary.sender, summary.preview)
        };
        let unread = summary.unread;
        let unread_badge_el = unread_badge(unread);
        let unread_anim_id =
            SharedString::from(format!("bootstrap-room-unread-{room_index}-{unread}"));
        let bubble = div()
            .w_full()
            .rounded(px(9.))
            .bg(theme::pill_bg())
            .px(px(8.))
            .py(px(5.))
            .flex()
            .flex_col()
            .gap(px(1.))
            .min_w_0()
            .child(
                div()
                    .truncate()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(if active {
                        theme::accent()
                    } else {
                        theme::text_soft()
                    })
                    .child(summary.thread_name.clone()),
            )
            .child(
                div()
                    .truncate()
                    .text_xs()
                    .text_color(theme::text_muted())
                    .child(preview_line),
            );
        div()
            .id(("bootstrap-room-row", room_index))
            .test_support()
            .w_full()
            .px(px(10.))
            .py(px(8.))
            .flex()
            .items_center()
            .gap(px(9.))
            .rounded(px(10.))
            .cursor_pointer()
            .when(active, |row| row.bg(theme::sidebar_active()))
            .when(!active, |row| row.bg(theme::sidebar()))
            .hover(move |style| {
                style.bg(if active {
                    theme::sidebar_active()
                } else {
                    theme::sidebar_hover()
                })
            })
            .on_click(
                cx.listener(move |this: &mut ChatView, _: &ClickEvent, window, cx| {
                    this.select_bootstrap_room(room_index, window, cx);
                }),
            )
            .child(
                div()
                    .w(px(38.))
                    .h(px(38.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(19.))
                    .bg(ident.background)
                    .child(
                        gpui_kit::svg()
                            .data(ident.svg.as_bytes())
                            .size(px(38. * 0.68))
                            .text_color(theme::avatar_text()),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(5.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(if active {
                                        theme::text_primary()
                                    } else {
                                        theme::text_soft()
                                    })
                                    .child(title),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_xs()
                                    .text_color(theme::text_dim())
                                    .child(summary.time),
                            )
                            .when(unread > 0, |row| {
                                row.child(
                                    unread_badge_el.with_animation(
                                        unread_anim_id,
                                        Animation::new(Duration::from_millis(180))
                                            .with_easing(ease_out_quint()),
                                        |el, delta| el.opacity(delta).top(px((1.0 - delta) * 4.0)),
                                    ),
                                )
                            })
                            .child(
                                div()
                                    .id(("bootstrap-room-info", room_index))
                                    .test_support()
                                    .w(px(18.))
                                    .h(px(18.))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .rounded(px(9.))
                                    .bg(theme::pill_bg())
                                    .text_color(theme::text_muted())
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .cursor_pointer()
                                    .hover(|style| style.bg(theme::sidebar_hover()))
                                    .on_click(cx.listener(
                                        move |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                                            cx.stop_propagation();
                                            this.open_room_profile(room_index, cx);
                                        },
                                    ))
                                    .child("i"),
                            ),
                    )
                    .child(bubble),
            )
            .into_any_element()
    }

    fn render_bootstrap_thread_row(
        &self,
        thread_index: usize,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Some(channel) = BOOTSTRAP_CHANNELS.get(thread_index) else {
            return div().into_any_element();
        };
        let Some(thread) = self.store.rooms().get(thread_index) else {
            return div().into_any_element();
        };
        let active = self.store.active_index() == thread_index;
        let title = channel.name.to_owned();
        let (sender, preview, time) = self.thread_preview(thread_index);
        let preview_line = if sender.is_empty() {
            preview
        } else {
            format!("{sender}: {preview}")
        };
        let unread = thread.unread;
        let ident = self.identicon_for(&channel.room_id);
        let unread_badge_el = unread_badge(unread);
        div()
            .id(("bootstrap-thread-row", thread_index))
            .test_support()
            .w_full()
            .px(px(10.))
            .py(px(8.))
            .flex()
            .items_center()
            .gap(px(10.))
            .rounded(px(10.))
            .cursor_pointer()
            .when(active, |row| row.bg(theme::sidebar_active()))
            .when(!active, |row| row.bg(theme::sidebar()))
            .hover(move |style| {
                style.bg(if active {
                    theme::sidebar_active()
                } else {
                    theme::sidebar_hover()
                })
            })
            .on_click(
                cx.listener(move |this: &mut ChatView, _: &ClickEvent, window, cx| {
                    this.select_bootstrap_thread(thread_index, true, window, cx);
                }),
            )
            .child(
                div()
                    .w(px(32.))
                    .h(px(32.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(16.))
                    .bg(ident.background)
                    .child(
                        gpui_kit::svg()
                            .data(ident.svg.as_bytes())
                            .size(px(32. * 0.68))
                            .text_color(theme::avatar_text()),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(if active {
                                        theme::accent()
                                    } else {
                                        theme::text_soft()
                                    })
                                    .child(title),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_xs()
                                    .text_color(theme::text_dim())
                                    .child(time),
                            )
                            .when(unread > 0, |row| row.child(unread_badge_el)),
                    )
                    .child(
                        div()
                            .truncate()
                            .text_xs()
                            .text_color(theme::text_muted())
                            .child(preview_line),
                    ),
            )
            .into_any_element()
    }

    fn render_bootstrap_private_row(
        &self,
        peer_pk: [u8; 32],
        index: usize,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Some(room) = self.store.rooms().get(index) else {
            return div().into_any_element();
        };
        let active = self.store.active_index() == index;
        let title = room.title.to_string();
        let preview = room.preview.to_string();
        let time = room.time.to_string();
        let unread = room.unread;
        let ident = self.identicon_for(&peer_pk);
        let unread_badge_el = unread_badge(unread);
        let preview_line = if let Some(last) = room.messages.last() {
            let sender = if last.own {
                "You".to_owned()
            } else {
                self.bootstrap_profiles
                    .get(&peer_pk)
                    .map(|profile| profile.label())
                    .unwrap_or_else(|| last.author.to_string())
            };
            format!("{sender}: {}", last.text.replace('\n', " "))
        } else {
            preview
        };
        div()
            .id(("bootstrap-private-row", index))
            .test_support()
            .w_full()
            .px(px(10.))
            .py(px(8.))
            .flex()
            .items_center()
            .gap(px(9.))
            .rounded(px(10.))
            .cursor_pointer()
            .when(active, |row| row.bg(theme::sidebar_active()))
            .when(!active, |row| row.bg(theme::sidebar()))
            .hover(move |style| {
                style.bg(if active {
                    theme::sidebar_active()
                } else {
                    theme::sidebar_hover()
                })
            })
            .on_click(
                cx.listener(move |this: &mut ChatView, _: &ClickEvent, window, cx| {
                    this.select_bootstrap_private(peer_pk, window, cx);
                }),
            )
            .child(
                div()
                    .w(px(38.))
                    .h(px(38.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(19.))
                    .bg(ident.background)
                    .child(
                        gpui_kit::svg()
                            .data(ident.svg.as_bytes())
                            .size(px(26.))
                            .text_color(theme::avatar_text()),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(if active {
                                        theme::text_primary()
                                    } else {
                                        theme::text_soft()
                                    })
                                    .child(title),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_xs()
                                    .text_color(theme::text_dim())
                                    .child(time),
                            )
                            .when(unread > 0, |row| row.child(unread_badge_el))
                            .child(
                                div()
                                    .id(("bootstrap-private-info", index))
                                    .test_support()
                                    .w(px(18.))
                                    .h(px(18.))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .rounded(px(9.))
                                    .bg(theme::pill_bg())
                                    .text_color(theme::text_muted())
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .cursor_pointer()
                                    .hover(|style| style.bg(theme::sidebar_hover()))
                                    .on_click(cx.listener(
                                        move |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                                            cx.stop_propagation();
                                            this.open_user_profile(peer_pk, cx);
                                        },
                                    ))
                                    .child("i"),
                            ),
                    )
                    .child(
                        div()
                            .truncate()
                            .text_xs()
                            .text_color(theme::text_muted())
                            .child(preview_line),
                    ),
            )
            .into_any_element()
    }

    fn render_bootstrap_status(&self) -> Div {
        let status_label = self.relay_status.to_string();
        let status_color = if status_label == "Online" {
            theme::accent()
        } else if matches!(status_label.as_str(), "Error" | "Send failed" | "Offline") {
            theme::danger()
        } else {
            theme::warm()
        };
        div()
            .w_full()
            .px(px(14.))
            .py(px(10.))
            .border_t_1()
            .border_color(theme::border())
            .flex()
            .flex_col()
            .gap(px(4.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::text_soft())
                            .child("Relay"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(status_color)
                            .child(self.relay_status.clone()),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(theme::text_muted())
                    .child(format!(
                        "{} · Noise_IKpsk2 · encrypted",
                        BOOTSTRAP_RELAY_HOST
                    )),
            )
            .child(
                div()
                    .id("bootstrap-identity")
                    .test_support()
                    .text_xs()
                    .text_color(theme::accent())
                    .child(self.identity_label.clone()),
            )
            .child(
                div()
                    .id("bootstrap-relay-detail")
                    .test_support()
                    .text_xs()
                    .text_color(theme::text_muted())
                    .child(self.relay_detail.clone()),
            )
    }

    fn render_sidebar_toggle(&self, cx: &mut Context<Self>) -> AnyElement {
        let bar = || {
            div()
                .w(px(15.))
                .h(px(1.5))
                .rounded(px(1.))
                .bg(theme::text_soft())
        };
        div()
            .id("mobile-sidebar-toggle")
            .w(px(36.))
            .h(px(36.))
            .flex_shrink_0()
            .flex()
            .items_center()
            .justify_center()
            .rounded(px(10.))
            .bg(theme::pill_bg())
            .border_1()
            .border_color(theme::border_strong())
            .cursor_pointer()
            .on_click(
                cx.listener(|this: &mut ChatView, _: &ClickEvent, _window, cx| {
                    this.mobile_sidebar_open = true;
                    cx.notify();
                }),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .child(bar())
                    .child(bar())
                    .child(bar()),
            )
            .into_any_element()
    }

    fn render_mock_status(&self) -> Div {
        let wallet = &self.wallet.wallet;
        let unlock_days = if wallet.earned_pending_sparks > 0
            && wallet.earned_pending_unlock_at_ms > MOCK_SERVER_TIME_MS
        {
            wallet
                .earned_pending_unlock_at_ms
                .saturating_sub(MOCK_SERVER_TIME_MS)
                .div_ceil(DAY_MS)
                .max(1)
        } else {
            0
        };
        let unlock_label = if unlock_days > 0 {
            format!("21-day hold · {unlock_days}d unlock")
        } else {
            "no pending hold".to_owned()
        };
        let mut panel = div()
            .w_full()
            .px(px(14.))
            .py(px(10.))
            .border_t_1()
            .border_color(theme::border())
            .flex()
            .flex_col()
            .gap(px(6.))
            .child(
                div()
                    .id("sparks-wallet")
                    .test_support()
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::text_soft())
                                    .child("Sparks wallet · WSS cached"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_muted())
                                    .child(format!("seq {}", wallet.sequence)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                div()
                                    .id("sparks-purchased")
                                    .test_support()
                                    .text_xs()
                                    .text_color(theme::text_soft())
                                    .child(format!("{} purchased", wallet.purchased_sparks)),
                            )
                            .child(
                                div()
                                    .id("sparks-earned-available")
                                    .test_support()
                                    .text_xs()
                                    .text_color(theme::accent())
                                    .child(format!("{} avail", wallet.earned_available_sparks)),
                            )
                            .child(
                                div()
                                    .id("sparks-earned-pending")
                                    .test_support()
                                    .text_xs()
                                    .text_color(theme::warm())
                                    .child(format!("{} pending", wallet.earned_pending_sparks)),
                            ),
                    )
                    .child(
                        div()
                            .id("sparks-pending-unlock")
                            .test_support()
                            .text_xs()
                            .text_color(theme::text_muted())
                            .child(unlock_label),
                    ),
            );
        if let Some(warning) = &self.authority_warning {
            panel = panel.child(
                div()
                    .id("authority-warning")
                    .test_support()
                    .w_full()
                    .rounded(px(8.))
                    .bg(theme::warm_soft())
                    .px(px(8.))
                    .py(px(6.))
                    .text_xs()
                    .text_color(theme::warm())
                    .child(warning.clone()),
            );
        }
        panel
    }

    fn render_bootstrap_header(&self, cx: &mut Context<Self>) -> Div {
        let compact = self.compact_layout;
        let header_height = if compact { px(64.) } else { px(76.) };
        let header_px = if compact { px(12.) } else { px(24.) };
        let Some(room) = self.store.active_room_opt() else {
            return div()
                .h(header_height)
                .w_full()
                .flex_shrink_0()
                .px(header_px)
                .flex()
                .items_center()
                .gap(px(9.))
                .bg(theme::header())
                .border_b_1()
                .border_color(theme::border())
                .when(compact, |header| {
                    header.child(self.render_sidebar_toggle(cx))
                })
                .child(
                    div()
                        .text_lg()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::text_primary())
                        .child("No rooms yet"),
                );
        };
        let active_index = self.store.active_index();
        let private_peer = self.bootstrap_private_peer_for_index(active_index);
        let (title, meta, avatar, avatar_tone, thread_badge, profile_target, identicon) =
            if let Some(peer_pk) = private_peer {
                let profile = self.bootstrap_profiles.get(&peer_pk);
                let title = profile
                    .map(|profile| profile.label())
                    .unwrap_or_else(|| room.title.to_string());
                let meta = profile
                    .map(|profile| {
                        format!(
                            "@{} · {} · private chat",
                            profile.handle,
                            profile.kind.name()
                        )
                    })
                    .unwrap_or_else(|| room.header_meta.to_string());
                let avatar = initial_of(&title);
                (
                    title,
                    meta,
                    avatar,
                    room.avatar_tone,
                    "DM".to_owned(),
                    ProfileTarget::User {
                        public_key: peer_pk,
                    },
                    Some(self.identicon_for(&peer_pk)),
                )
            } else {
                let thread_index = active_index.min(BOOTSTRAP_CHANNELS.len() - 1);
                let room_index =
                    room_for_thread(thread_index).unwrap_or(self.bootstrap_active_room);
                let room_info = &BOOTSTRAP_ROOMS[room_index];
                let channel = &BOOTSTRAP_CHANNELS[thread_index];
                let title = room_info.name.to_owned();
                let meta = format!(
                    "{} / {} · id {}",
                    channel.subcategory_name,
                    channel.name,
                    &channel.identity_hex()[..8]
                );
                let avatar = initial_of(&title);
                (
                    title,
                    meta,
                    avatar,
                    room_index,
                    channel.name.to_owned(),
                    ProfileTarget::Room { room_index },
                    Some(self.room_identicon(&format!("room:{}", room_info.id))),
                )
            };
        let direction_label = room.direction.label();
        let direction_bg = if room.direction.is_rtl() {
            theme::warm_soft()
        } else {
            theme::accent_soft()
        };
        let direction_fg = if room.direction.is_rtl() {
            theme::warm()
        } else {
            theme::accent()
        };
        let avatar_size = if compact { 36.0 } else { 42.0 };
        let avatar_el = if let Some(art) = identicon {
            div()
                .w(px(avatar_size))
                .h(px(avatar_size))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .rounded(px(avatar_size / 2.0))
                .bg(art.background)
                .child(
                    gpui_kit::svg()
                        .data(art.svg.as_bytes())
                        .size(px(avatar_size * 0.68))
                        .text_color(theme::avatar_text()),
                )
        } else {
            div()
                .w(px(avatar_size))
                .h(px(avatar_size))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .rounded(px(avatar_size / 2.0))
                .bg(theme::avatar(avatar_tone))
                .text_color(theme::avatar_text())
                .font_weight(FontWeight::SEMIBOLD)
                .child(avatar)
        };
        let profile_target_left = profile_target;
        let profile_target_button = profile_target;
        div()
            .h(header_height)
            .w_full()
            .flex_shrink_0()
            .px(header_px)
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .bg(theme::header())
            .border_b_1()
            .border_color(theme::border())
            .child(
                div()
                    .id("bootstrap-chat-profile")
                    .test_support()
                    .flex()
                    .items_center()
                    .gap(if compact { px(9.) } else { px(12.) })
                    .min_w_0()
                    .cursor_pointer()
                    .when(compact, |left| {
                        left.child(
                            back_icon_button("bootstrap-chat-back").on_click(cx.listener(
                                |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                                    cx.stop_propagation();
                                    this.mobile_sidebar_open = true;
                                    cx.notify();
                                },
                            )),
                        )
                    })
                    .on_click(cx.listener(
                        move |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                            match profile_target_left {
                                ProfileTarget::Room { room_index } => {
                                    this.open_room_profile(room_index, cx);
                                }
                                ProfileTarget::User { public_key } => {
                                    this.open_user_profile(public_key, cx);
                                }
                            }
                        },
                    ))
                    .child(avatar_el)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .min_w_0()
                            .child(
                                div()
                                    .text_lg()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::text_primary())
                                    .truncate()
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_muted())
                                    .truncate()
                                    .child(meta),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .flex_shrink_0()
                    .when(!compact, |chips| {
                        chips.child(badge(
                            thread_badge,
                            theme::chip_bg(),
                            theme::text_secondary(),
                        ))
                    })
                    .when_some(self.render_update_pill("update-badge", cx), |row, pill| {
                        row.child(pill)
                    })
                    .child(badge(direction_label, direction_bg, direction_fg))
                    .child(
                        div()
                            .id("bundle-share-button")
                            .test_support()
                            .px(px(10.))
                            .py(px(5.))
                            .rounded(px(8.))
                            .bg(theme::pill_bg())
                            .text_color(theme::text_soft())
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .cursor_pointer()
                            .hover(|style| style.bg(theme::sidebar_hover()))
                            .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                                this.share_offline_bundle(cx);
                            }))
                            .child("Share"),
                    )
                    .child(
                        div()
                            .id("bundle-scan-button")
                            .test_support()
                            .px(px(10.))
                            .py(px(5.))
                            .rounded(px(8.))
                            .bg(theme::pill_bg())
                            .text_color(theme::text_soft())
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .cursor_pointer()
                            .hover(|style| style.bg(theme::sidebar_hover()))
                            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                                this.bundle_scan_open = true;
                                this.bundle_scan_input.update(cx, |input, cx| {
                                    input.focus(window, cx);
                                });
                                cx.notify();
                            }))
                            .child("Scan"),
                    )
                    .child(
                        div()
                            .id("bootstrap-profile-button")
                            .test_support()
                            .px(px(10.))
                            .py(px(5.))
                            .rounded(px(8.))
                            .bg(theme::pill_bg())
                            .text_color(theme::text_soft())
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .cursor_pointer()
                            .hover(|style| style.bg(theme::sidebar_hover()))
                            .on_click(cx.listener(
                                move |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                                    if this.compact_layout {
                                        this.mobile_sidebar_open = true;
                                        this.set_bootstrap_nav_page(BootstrapListPage::Profile, cx);
                                        return;
                                    }
                                    match profile_target_button {
                                        ProfileTarget::Room { room_index } => {
                                            this.open_room_profile(room_index, cx);
                                        }
                                        ProfileTarget::User { public_key } => {
                                            this.open_user_profile(public_key, cx);
                                        }
                                    }
                                },
                            ))
                            .child("Profile"),
                    ),
            )
    }

    fn render_header(&self, cx: &mut Context<Self>) -> Div {
        if !self.selected_messages.is_empty() {
            return self.render_selection_header(cx);
        }
        if self.bootstrap_mode {
            return self.render_bootstrap_header(cx);
        }

        let compact = self.compact_layout;
        let header_height = if compact { px(64.) } else { px(76.) };
        let header_px = if compact { px(12.) } else { px(24.) };
        let Some(room) = self.store.active_room_opt() else {
            return div()
                .h(header_height)
                .w_full()
                .flex_shrink_0()
                .px(header_px)
                .flex()
                .items_center()
                .gap(px(9.))
                .bg(theme::header())
                .border_b_1()
                .border_color(theme::border())
                .when(compact, |header| {
                    header.child(self.render_sidebar_toggle(cx))
                })
                .child(
                    div()
                        .text_lg()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::text_primary())
                        .child("No rooms yet"),
                );
        };
        let direction_label = room.direction.label();
        let direction_bg = if room.direction.is_rtl() {
            theme::warm_soft()
        } else {
            theme::accent_soft()
        };
        let direction_fg = if room.direction.is_rtl() {
            theme::warm()
        } else {
            theme::accent()
        };

        div()
            .h(header_height)
            .w_full()
            .flex_shrink_0()
            .px(header_px)
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .bg(theme::header())
            .border_b_1()
            .border_color(theme::border())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(if compact { px(9.) } else { px(12.) })
                    .min_w_0()
                    .when(compact, |left| left.child(self.render_sidebar_toggle(cx)))
                    .child({
                        let ident = self.room_identicon(&format!("room:{}", room.id));
                        let size = if compact { 36.0 } else { 42.0 };
                        div()
                            .w(px(size))
                            .h(px(size))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded(px(size / 2.0))
                            .bg(ident.background)
                            .child(
                                gpui_kit::svg()
                                    .data(ident.svg.as_bytes())
                                    .size(px(size * 0.68))
                                    .text_color(theme::avatar_text()),
                            )
                    })
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .min_w_0()
                            .child(
                                div()
                                    .text_lg()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::text_primary())
                                    .truncate()
                                    .child(room.title.clone()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_muted())
                                    .truncate()
                                    .child(room.header_meta.clone()),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .flex_shrink_0()
                    .when(!compact, |chips| {
                        chips.child(badge(
                            room.language_badge.clone(),
                            theme::chip_bg(),
                            theme::text_secondary(),
                        ))
                    })
                    .child(badge(direction_label, direction_bg, direction_fg)),
            )
    }

    fn render_selection_header(&self, cx: &mut Context<Self>) -> Div {
        let count = self.selected_messages.len();
        let compact = self.compact_layout;
        let button = |id: &'static str, label: &'static str| {
            div()
                .id(id)
                .test_support()
                .h(px(36.))
                .px(px(14.))
                .when(compact, |button| button.h(px(32.)).px(px(9.)).text_xs())
                .flex()
                .items_center()
                .justify_center()
                .flex_shrink_0()
                .rounded(px(10.))
                .bg(theme::pill_bg())
                .text_color(theme::text_soft())
                .text_sm()
                .font_weight(FontWeight::MEDIUM)
                .cursor_pointer()
                .hover(|style| style.bg(theme::sidebar_hover()))
                .child(label)
        };

        div()
            .h(if compact { px(64.) } else { px(76.) })
            .w_full()
            .flex_shrink_0()
            .px(if compact { px(10.) } else { px(24.) })
            .flex()
            .items_center()
            .gap(if compact { px(8.) } else { px(12.) })
            .bg(theme::selection_bar())
            .border_b_1()
            .border_color(theme::border())
            .child(button("clear-selection", "Cancel").on_click(cx.listener(
                |this: &mut Self, _: &ClickEvent, _window, cx| {
                    this.clear_selection(cx);
                },
            )))
            .child(
                div()
                    .id("selection-count")
                    .test_support()
                    .flex()
                    .flex_col()
                    .gap(px(1.))
                    .min_w_0()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::text_primary())
                            .when(compact, |label| label.text_base())
                            .when(!compact, |label| label.text_lg())
                            .child(format!("{count} selected")),
                    )
                    .when(!compact, |summary| {
                        summary.child(
                            div()
                                .text_xs()
                                .text_color(theme::text_muted())
                                .child("Esc to cancel · Del to delete"),
                        )
                    }),
            )
            .child(div().flex_1())
            .child(button("copy-selected", "Copy").on_click(cx.listener(
                |this: &mut Self, _: &ClickEvent, _window, cx| {
                    this.copy_selected(cx);
                },
            )))
            .child(button("delete-selected", "Delete").on_click(cx.listener(
                |this: &mut Self, _: &ClickEvent, _window, cx| {
                    this.delete_selected(cx);
                },
            )))
    }

    fn render_messages(&self, cx: &mut Context<Self>) -> AnyElement {
        let status_label = self.relay_status.to_string();
        let remote_loading = matches!(
            status_label.as_str(),
            "Connecting" | "Registering" | "Sending"
        );
        if self.bootstrap_mode
            && remote_loading
            && !self
                .bootstrap_loaded_streams
                .contains(&self.bootstrap_active_stream)
        {
            return div()
                .id("message-list")
                .test_support()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap(px(12.))
                .flex_1()
                .min_h_0()
                .w_full()
                .bg(theme::canvas())
                .child(Spinner::new().color(theme::accent()))
                .child(
                    div()
                        .id("bootstrap-loading")
                        .test_support()
                        .text_sm()
                        .text_color(theme::text_muted())
                        .child("Loading messages…"),
                )
                .into_any_element();
        }
        if self.store.is_empty() {
            return div()
                .id("message-list")
                .test_support()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .flex_1()
                .min_h_0()
                .w_full()
                .bg(theme::canvas())
                .child(
                    div()
                        .text_sm()
                        .text_color(theme::text_muted())
                        .child("No rooms yet. Launch with --mock for the offline demo corpus."),
                )
                .into_any_element();
        }
        if self
            .store
            .active_room_opt()
            .is_some_and(|room| room.messages.is_empty())
        {
            return div()
                .id("message-list")
                .test_support()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .flex_1()
                .min_h_0()
                .w_full()
                .bg(theme::canvas())
                .child(
                    div()
                        .text_sm()
                        .text_color(theme::text_muted())
                        .child("No messages yet — say hello."),
                )
                .into_any_element();
        }

        let weak = cx.entity().downgrade();
        let message_list = list(
            self.message_list.clone(),
            cx.processor(move |this: &mut ChatView, ix: usize, _window, _cx| {
                render_message(this, ix, &weak)
            }),
        )
        .flex_1()
        .min_h_0()
        .w_full();

        div()
            .id("message-list")
            .test_support()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .w_full()
            .bg(theme::canvas())
            .child(message_list)
            .into_any_element()
    }

    fn render_composer(&self, cx: &mut Context<Self>) -> Div {
        let compact = self.compact_layout;
        let has_text = !self.input.read(cx).value().trim().is_empty();
        div()
            .w_full()
            .flex_shrink_0()
            .px(if compact { px(8.) } else { px(16.) })
            .py(if compact { px(8.) } else { px(10.) })
            .bg(theme::header())
            .border_t_1()
            .border_color(theme::border())
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_end()
                    .gap(px(4.))
                    .px(if compact { px(8.) } else { px(10.) })
                    .py(if compact { px(6.) } else { px(8.) })
                    .rounded(px(14.))
                    .bg(theme::input_bg())
                    .child(
                        div()
                            .id("composer")
                            .test_support()
                            .flex_1()
                            .min_w_0()
                            .child(
                                Textarea::new(&self.input)
                                    .w_full()
                                    .appearance(false)
                                    .bordered(false)
                                    .text_color(theme::text_primary()),
                            ),
                    )
                    .when(has_text, |row| {
                        let row = if self.budget.ratio >= 0.80
                            || self.budget.is_warning()
                            || self.budget.is_exceeded()
                        {
                            row.child(self.render_budget_indicator())
                        } else {
                            row
                        };
                        row.child(self.render_send_button(cx))
                    }),
            )
    }

    fn render_send_button(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("send-button")
            .test_support()
            .w(px(32.))
            .h(px(32.))
            .flex_shrink_0()
            .flex()
            .items_center()
            .justify_center()
            .cursor_pointer()
            .hover(|style| style.opacity(0.72))
            .on_click(cx.listener(|this: &mut Self, _: &ClickEvent, window, cx| {
                let value = this.input.read(cx).value();
                this.send_message(&value, window, cx);
            }))
            .child(
                gpui_kit::svg()
                    .data(SEND_ICON_SVG.as_bytes())
                    .size(px(22.))
                    .text_color(theme::accent()),
            )
            .into_any_element()
    }

    fn render_budget_indicator(&self) -> AnyElement {
        let status = self.budget;
        let color = if status.is_exceeded() {
            theme::danger()
        } else if status.is_warning() {
            theme::warm()
        } else {
            theme::accent()
        };
        let label_color = if status.is_exceeded() {
            theme::danger()
        } else if status.is_warning() {
            theme::warm()
        } else {
            theme::text_muted()
        };

        div()
            .id("composer-budget")
            .test_support()
            .flex()
            .flex_col()
            .items_center()
            .gap(px(2.))
            .child(
                div()
                    .id("composer-budget-ring")
                    .test_support()
                    .w(px(28.))
                    .h(px(28.))
                    .child(
                        ProgressCircle::new("composer-budget-progress")
                            .value(status.percent())
                            .color(color)
                            .w(px(28.))
                            .h(px(28.))
                            .accessibility_label(status.parts_label()),
                    ),
            )
            .when(!self.compact_layout, |indicator| {
                indicator.child(
                    div()
                        .id("composer-budget-parts")
                        .test_support()
                        .text_xs()
                        .text_color(label_color)
                        .child(status.parts_label()),
                )
            })
            .into_any_element()
    }

    fn render_profile_panel(&self, cx: &mut Context<Self>) -> AnyElement {
        let compact = self.compact_layout;
        let Some(target) = self.profile_panel else {
            return div().into_any_element();
        };
        let heading = match target {
            ProfileTarget::Room { .. } => "Room profile",
            ProfileTarget::User { .. } => "User profile",
        };
        let body = match target {
            ProfileTarget::Room { room_index } => self
                .render_room_profile_body(room_index, cx)
                .into_any_element(),
            ProfileTarget::User { public_key } => self
                .render_user_profile_body(public_key, cx)
                .into_any_element(),
        };
        div()
            .id("profile-panel")
            .test_support()
            .w_full()
            .min_w(px(0.))
            .h_full()
            .flex()
            .flex_col()
            .bg(theme::sidebar())
            .when(!compact, |panel| {
                panel.border_l_1().border_color(theme::border())
            })
            .child(
                div()
                    .px(px(14.))
                    .py(px(12.))
                    .border_b_1()
                    .border_color(theme::border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .min_w_0()
                            .when(compact, |row| {
                                row.child(back_icon_button("profile-back").on_click(cx.listener(
                                    |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                                        this.profile_panel = None;
                                        cx.notify();
                                    },
                                )))
                            })
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::text_primary())
                                    .truncate()
                                    .child(heading),
                            ),
                    )
                    .when(!compact, |row| {
                        row.child(
                            div()
                                .id("profile-close")
                                .test_support()
                                .h(px(30.))
                                .px(px(10.))
                                .flex()
                                .items_center()
                                .justify_center()
                                .rounded(px(8.))
                                .bg(theme::pill_bg())
                                .text_color(theme::text_soft())
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .cursor_pointer()
                                .hover(|style| style.bg(theme::sidebar_hover()))
                                .on_click(cx.listener(
                                    |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                                        this.profile_panel = None;
                                        cx.notify();
                                    },
                                ))
                                .child("Close"),
                        )
                    }),
            )
            .child(
                div()
                    .id("profile-panel-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p(px(16.))
                    .child(body),
            )
            .into_any_element()
    }

    fn render_room_profile_body(&self, room_index: usize, cx: &mut Context<Self>) -> Div {
        let Some(room) = BOOTSTRAP_ROOMS.get(room_index) else {
            return div().child("Room not found");
        };
        let selected_thread = self
            .bootstrap_prefs
            .last_thread(room_index)
            .unwrap_or(room.first_thread);
        let ident = self.room_identicon(&format!("room:{}", room.id));
        let mut panel = div()
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .child(
                        div()
                            .w(px(54.))
                            .h(px(54.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded(px(27.))
                            .bg(ident.background)
                            .child(
                                gpui_kit::svg()
                                    .data(ident.svg.as_bytes())
                                    .size(px(54. * 0.68))
                                    .text_color(theme::avatar_text()),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.))
                            .min_w_0()
                            .child(
                                div()
                                    .text_lg()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::text_primary())
                                    .child(room.name),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_muted())
                                    .child(format!("Room · id {}", room.id)),
                            ),
                    ),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(theme::text_soft())
                    .child(room.description),
            )
            .child(
                div()
                    .flex()
                    .gap(px(8.))
                    .child(profile_fact("Threads", room.thread_count.to_string()))
                    .child(profile_fact(
                        "Default",
                        format!("# {}", BOOTSTRAP_CHANNELS[selected_thread].name),
                    )),
            )
            .child(sidebar_section_label("THREADS"));
        for thread_index in self.sorted_threads_for_room(room_index) {
            let channel = &BOOTSTRAP_CHANNELS[thread_index];
            let active = self.store.active_index() == thread_index;
            panel = panel.child(
                div()
                    .id(("profile-thread", thread_index))
                    .test_support()
                    .px(px(10.))
                    .py(px(8.))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .rounded(px(8.))
                    .cursor_pointer()
                    .when(active, |row| row.bg(theme::sidebar_active()))
                    .when(!active, |row| row.bg(theme::pill_bg()))
                    .hover(|style| style.bg(theme::sidebar_hover()))
                    .on_click(cx.listener(
                        move |this: &mut ChatView, _: &ClickEvent, window, cx| {
                            this.select_bootstrap_thread(thread_index, true, window, cx);
                            this.profile_panel = None;
                            cx.notify();
                        },
                    ))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(if active {
                                theme::accent()
                            } else {
                                theme::text_soft()
                            })
                            .child(format!("# {}", channel.name)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_dim())
                            .child(channel.subcategory_name),
                    ),
            );
        }
        panel
    }

    fn render_user_profile_body(&self, public_key: [u8; 32], cx: &mut Context<Self>) -> Div {
        let key_hex = crate::api::encode_hex(&public_key);
        let profile = self.bootstrap_profiles.get(&public_key);
        let is_self = self.local_public_key == Some(public_key);
        let title = profile
            .map(|profile| profile.label())
            .unwrap_or_else(|| format!("peer-{}", &key_hex[..6]));
        let handle = profile
            .map(|profile| format!("@{}", profile.handle))
            .unwrap_or_else(|| "Identity not resolved yet".to_owned());
        let kind_label = profile
            .map(|profile| {
                let mut label = profile.kind.name().to_owned();
                if profile.has_issuer {
                    label.push_str(" · verified");
                }
                if profile.has_org {
                    label.push_str(" · affiliated");
                }
                if profile.sequence > 0 {
                    label.push_str(&format!(" · seq {}", profile.sequence));
                }
                label
            })
            .unwrap_or_else(|| "Standard".to_owned());
        let about = profile
            .map(|profile| profile.about.trim().to_owned())
            .filter(|about| !about.is_empty());
        let ident = self.identicon_for(&public_key);
        let mut panel = div().flex().flex_col().gap(px(12.)).child(
            div()
                .flex()
                .items_center()
                .gap(px(12.))
                .child(
                    div()
                        .w(px(54.))
                        .h(px(54.))
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(px(27.))
                        .bg(ident.background)
                        .child(
                            gpui_kit::svg()
                                .data(ident.svg.as_bytes())
                                .size(px(36.))
                                .text_color(theme::avatar_text()),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(3.))
                        .min_w_0()
                        .child(
                            div()
                                .text_lg()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme::text_primary())
                                .child(title),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_muted())
                                .child(handle),
                        ),
                ),
        );
        if profile.is_none() {
            panel = panel.child(
                div()
                    .text_xs()
                    .text_color(theme::warm())
                    .child("Waiting for this user's signed Identity envelope from the relay…"),
            );
        }
        panel = panel.child(
            div()
                .flex()
                .flex_col()
                .gap(px(8.))
                .child(profile_fact("Kind", kind_label))
                .when_some(about, |panel, about| {
                    panel.child(profile_fact("About", about))
                })
                .child(profile_fact("Public key", key_hex.clone()))
                .when(is_self, |panel| {
                    panel.child(profile_fact("Role", "This is you".to_owned()))
                }),
        );
        let mut actions = div().flex().flex_wrap().gap(px(8.)).mt(px(4.));
        let key_for_copy = key_hex;
        actions = actions.child(
            div()
                .id("profile-copy-key")
                .test_support()
                .px(px(10.))
                .py(px(7.))
                .rounded(px(8.))
                .bg(theme::pill_bg())
                .text_color(theme::text_soft())
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .cursor_pointer()
                .hover(|style| style.bg(theme::sidebar_hover()))
                .on_click(move |_: &ClickEvent, _: &mut Window, cx: &mut App| {
                    cx.write_to_clipboard(ClipboardItem::new_string(key_for_copy.clone()));
                })
                .child("Copy public key"),
        );
        if !is_self && profile.is_some() {
            actions = actions.child(
                div()
                    .id("profile-open-private")
                    .test_support()
                    .px(px(10.))
                    .py(px(7.))
                    .rounded(px(8.))
                    .bg(theme::accent())
                    .text_color(theme::accent_ink())
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .cursor_pointer()
                    .hover(|style| style.bg(theme::accent_hover()))
                    .on_click(cx.listener(
                        move |this: &mut ChatView, _: &ClickEvent, window, cx| {
                            if let Some(profile) = this.bootstrap_profiles.get(&public_key).cloned()
                            {
                                this.open_private_chat_with_profile(&profile, window, cx);
                            }
                        },
                    ))
                    .child("Open private chat"),
            );
        }
        panel = panel.child(actions);
        panel
    }

    fn render_main(&self, cx: &mut Context<Self>) -> Div {
        div()
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .flex_col()
            .child(self.render_header(cx))
            .when(self.bundle_scan_open, |main| {
                main.child(self.render_bundle_scan_bar(cx))
            })
            .child(self.render_messages(cx))
            .child(self.render_composer(cx))
    }
}

impl Render for ChatView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let compact = gpui_kit::is_mobile() || window.viewport_size().width < px(768.);
        self.compact_layout = compact;

        let (safe_top, safe_bottom, safe_left, safe_right) = if gpui_kit::is_mobile() {
            let safe = window.insets().safe_area;
            (safe.top, safe.bottom, safe.left, safe.right)
        } else {
            (px(0.), px(0.), px(0.), px(0.))
        };
        let root = div()
            .flex()
            .w_full()
            .h_full()
            .pt(safe_top)
            .pb(safe_bottom)
            .pl(safe_left)
            .pr(safe_right)
            .bg(theme::canvas())
            .text_color(theme::text_primary())
            .child(TextSelectionLayer);

        if compact {
            if self.profile_panel.is_some() {
                root.child(self.render_profile_panel(cx))
            } else if self.mobile_sidebar_open {
                root.child(self.render_sidebar(cx))
            } else {
                root.child(self.render_main(cx))
            }
        } else if self.bootstrap_mode {
            let sidebar_panel = resizable_panel()
                .size(px(SIDEBAR_WIDTH))
                .size_range(px(240.)..px(480.))
                .flex_none()
                .fixed()
                .child(self.render_sidebar(cx));
            let main_panel = resizable_panel().child(self.render_main(cx));
            let profile_panel = resizable_panel()
                .visible(self.profile_panel.is_some())
                .size(px(PROFILE_PANEL_WIDTH))
                .size_range(px(260.)..px(480.))
                .flex_none()
                .fixed()
                .child(self.render_profile_panel(cx));
            let group = h_resizable("desktop-layout")
                .child(sidebar_panel)
                .child(main_panel)
                .child(profile_panel);
            root.child(div().flex_1().min_w_0().h_full().child(group))
        } else {
            root.child(self.render_sidebar(cx))
                .child(self.render_main(cx))
        }
    }
}

fn back_icon_button(id: &'static str) -> gpui_kit::Stateful<Div> {
    div()
        .id(id)
        .w(px(34.))
        .h(px(34.))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(10.))
        .bg(theme::pill_bg())
        .cursor_pointer()
        .hover(|style| style.bg(theme::sidebar_hover()))
        .child(
            gpui_kit::svg()
                .data(BACK_ICON_SVG.as_bytes())
                .size(px(18.))
                .text_color(theme::text_soft()),
        )
}

fn profile_fact(label: &'static str, value: String) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(2.))
        .px(px(10.))
        .py(px(8.))
        .rounded(px(8.))
        .bg(theme::pill_bg())
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme::text_dim())
                .child(label),
        )
        .child(div().text_xs().text_color(theme::text_soft()).child(value))
}

fn sidebar_section_label(label: &'static str) -> Div {
    div()
        .px(px(8.))
        .pt(px(8.))
        .pb(px(4.))
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(theme::text_dim())
        .child(label)
}

fn update_action_button(
    label: &'static str,
    id: &'static str,
    action: UpdatePrimaryAction,
    primary: bool,
    cx: &mut Context<ChatView>,
) -> AnyElement {
    let (bg, fg) = if primary {
        (theme::accent(), theme::accent_ink())
    } else {
        (theme::pill_bg(), theme::text_soft())
    };
    div()
        .id(id)
        .test_support()
        .px(px(10.))
        .py(px(7.))
        .rounded(px(8.))
        .bg(bg)
        .text_color(fg)
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .cursor_pointer()
        .hover(|style| style.opacity(0.86))
        .on_click(
            cx.listener(move |this: &mut ChatView, _: &ClickEvent, _window, cx| {
                this.perform_update_action(action, cx);
            }),
        )
        .child(label)
        .into_any_element()
}

fn update_cancel_button(label: &'static str, cx: &mut Context<ChatView>) -> AnyElement {
    div()
        .id("update-cancel")
        .test_support()
        .px(px(10.))
        .py(px(7.))
        .rounded(px(8.))
        .bg(theme::warm_soft())
        .text_color(theme::warm())
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .cursor_pointer()
        .on_click(
            cx.listener(|this: &mut ChatView, _: &ClickEvent, _window, cx| {
                if let Some(control) = &this.update_control {
                    control.cancel();
                }
                if let Some(commands) = &this.update_commands {
                    let _ = commands.send(UpdateCommand::Cancel);
                }
                cx.notify();
            }),
        )
        .child(label)
        .into_any_element()
}

fn unread_badge(unread: usize) -> Div {
    div()
        .relative()
        .min_w(px(20.))
        .h(px(18.))
        .px(px(6.))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(9.))
        .bg(theme::accent())
        .text_color(theme::accent_ink())
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .child(unread.to_string())
}

fn render_room_row(this: &mut ChatView, ix: usize, weak: &WeakEntity<ChatView>) -> AnyElement {
    let room = &this.store.rooms()[ix];
    let active = this.store.active_index() == ix;

    let title = room.title.clone();
    let preview = room.preview.clone();
    let time = room.time.clone();
    let ident = this.room_identicon(&format!("room:{}", room.id));
    let meta = room.row_meta.clone();
    let unread = room.unread;
    let sponsored = room.sponsored
        && crate::protocol::directory::can_display_sponsored(this.store.identity_kind());

    let weak = weak.clone();
    let activate = move |_: &ClickEvent, window: &mut Window, cx: &mut App| {
        let _ = weak.update(cx, |this, cx| this.select_room(ix, window, cx));
    };

    div()
        .id(("room-row", ix))
        .test_support()
        .h(px(ROOM_ROW_HEIGHT))
        .w_full()
        .px(px(14.))
        .py(px(10.))
        .flex()
        .items_center()
        .gap(px(11.))
        .cursor_pointer()
        .when(active, |row| row.bg(theme::sidebar_active()))
        .when(!active, |row| row.bg(theme::sidebar()))
        .hover(move |style| {
            style.bg(if active {
                theme::sidebar_active()
            } else {
                theme::sidebar_hover()
            })
        })
        .on_click(activate)
        .child(
            div()
                .w(px(42.))
                .h(px(42.))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .rounded(px(21.))
                .bg(ident.background)
                .child(
                    gpui_kit::svg()
                        .data(ident.svg.as_bytes())
                        .size(px(42. * 0.68))
                        .text_color(theme::avatar_text()),
                ),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(if active {
                                    theme::text_primary()
                                } else {
                                    theme::text_soft()
                                })
                                .child(title),
                        )
                        .when(sponsored, |row| {
                            row.child(
                                div()
                                    .id(("sponsored-badge", ix))
                                    .test_support()
                                    .flex_shrink_0()
                                    .px(px(5.))
                                    .rounded(px(5.))
                                    .bg(theme::warm())
                                    .text_color(theme::accent_ink())
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("Ad / Sponsored"),
                            )
                        })
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_xs()
                                .text_color(theme::text_dim())
                                .child(time),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_xs()
                                .text_color(theme::text_muted())
                                .child(preview),
                        )
                        .when(unread > 0, |row| {
                            row.child(
                                div()
                                    .min_w(px(20.))
                                    .h(px(18.))
                                    .px(px(6.))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .rounded(px(9.))
                                    .bg(theme::accent())
                                    .text_color(theme::accent_ink())
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(unread.to_string()),
                            )
                        }),
                )
                .child(
                    div()
                        .truncate()
                        .text_xs()
                        .text_color(theme::text_dim())
                        .child(meta),
                ),
        )
        .into_any_element()
}

fn message_text_style(color: Hsla, rtl: bool, single_emoji: bool) -> TextStyleRefinement {
    TextStyleRefinement {
        color: Some(color),
        font_size: Some(if single_emoji { px(24.) } else { px(16.) }.into()),
        line_height: Some(if single_emoji { px(34.) } else { px(23.) }.into()),
        text_align: Some(if rtl {
            TextAlign::Right
        } else {
            TextAlign::Left
        }),
        ..Default::default()
    }
}

/// Render the unified EntityProfile + VerificationBadge header block used by
/// users, rooms, packs, and catalogs.
pub fn render_profile_summary(
    kind: IdentityKind,
    profile: &EntityProfile,
    badge: &VerificationBadge,
) -> Div {
    render_profile_summary_at(kind, profile, badge, 0)
}

/// Effective UI badge projection with graceful expiry.
pub fn effective_profile_badge(
    kind: IdentityKind,
    badge: &VerificationBadge,
    now_ms: u64,
) -> (IdentityKind, &'static str) {
    let issuer_active = badge.issuer_active_at(now_ms);
    let org_active = badge.org_active_at(now_ms);
    let effective_kind = if issuer_active {
        kind
    } else {
        IdentityKind::Standard
    };
    let label = if org_active {
        "affiliated"
    } else if issuer_active {
        "verified"
    } else {
        "standard"
    };
    (effective_kind, label)
}

/// Graceful badge expiry: an expired issuer or org badge renders as Standard.
pub fn render_profile_summary_at(
    kind: IdentityKind,
    profile: &EntityProfile,
    badge: &VerificationBadge,
    now_ms: u64,
) -> Div {
    let (effective_kind, label) = effective_profile_badge(kind, badge, now_ms);
    let issuer_active = label != "standard";
    let badge_label = if label == "standard" {
        effective_kind.name().to_owned()
    } else {
        format!("{} · {label}", effective_kind.name())
    };
    div().child(
        div()
            .id("entity-profile")
            .test_support()
            .flex()
            .items_center()
            .gap(px(8.))
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .child(profile.name.clone()),
            )
            .when(issuer_active, |row| {
                row.child(
                    div()
                        .px(px(6.))
                        .py(px(2.))
                        .rounded(px(6.))
                        .child(SharedString::from(badge_label)),
                )
            }),
    )
}

fn render_message(this: &ChatView, ix: usize, weak: &WeakEntity<ChatView>) -> AnyElement {
    let message = &this.store.active_room().messages[ix];
    let id = message.id;
    let is_own = message.own;
    let pending = message.pending;
    let failed = message.failed;
    let outbox_entry = this
        .outbox
        .values()
        .find(|entry| entry.message_id() == id)
        .cloned();
    let is_rtl = message.direction.is_rtl();
    let is_single_emoji = message.single_emoji;
    let sending_messages = &this.store.active_room().messages;
    let grouped_with_prev = if ix > 0 {
        let previous = &sending_messages[ix - 1];
        let same_sender = match (previous.sender_pk, message.sender_pk) {
            (Some(left), Some(right)) => left == right,
            (None, None) => previous.own == message.own && previous.author == message.author,
            _ => false,
        };
        same_sender
            && match (previous.timestamp_ms, message.timestamp_ms) {
                (Some(left), Some(right)) => {
                    right >= left && right.saturating_sub(left) <= MESSAGE_GROUP_WINDOW_MS
                }
                _ => true,
            }
    } else {
        false
    };
    let sender_pk = message.sender_pk;
    let sender_profile = sender_pk.and_then(|pk| this.bootstrap_profiles.get(&pk));
    let author = sender_profile
        .map(|profile| SharedString::from(profile.label()))
        .unwrap_or_else(|| message.author.clone());
    let sender_initial = sender_profile
        .map(|profile| initial_of(&profile.label()))
        .unwrap_or_else(|| message.sender_initial.clone());
    let sender_identicon = sender_pk.map(|pk| this.identicon_for(&pk));
    let text = message.text.clone();
    let time = message.time.clone();
    let sender_kind = sender_profile
        .map(|profile| profile.kind)
        .unwrap_or(message.sender_kind);
    let affiliate = sender_profile
        .map(|profile| profile.has_org)
        .unwrap_or(message.affiliate);
    let media = message.media.clone();
    let has_text = !text.is_empty();
    let media_image = if let Some(media) = &media {
        let mut cache = this.thumbhash_cache.borrow_mut();
        if !media.thumbhash.is_empty() {
            cache.request(media.blake3_hash, &media.thumbhash);
        }
        cache.image(&media.blake3_hash)
    } else {
        None
    };

    let compact = this.compact_layout;
    let selected = this.selected_messages.contains(&id);
    let selection_active = !this.selected_messages.is_empty();
    let selection_count = this.selected_messages.len();
    let group_name = SharedString::from(format!("message-row-{ix}"));

    let body_color = if failed {
        theme::danger()
    } else if pending {
        theme::text_muted()
    } else if is_own {
        theme::bubble_own_text()
    } else {
        theme::text_primary()
    };

    let mut author_el = div()
        .id(("message-author", ix))
        .test_support()
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(if is_own {
            theme::bubble_own_meta()
        } else {
            theme::accent()
        })
        .child(author);
    if let Some(public_key) = sender_pk {
        let weak_author = weak.clone();
        author_el = author_el.cursor_pointer().on_click(
            move |_: &ClickEvent, _: &mut Window, cx: &mut App| {
                let _ = weak_author.update(cx, |this, cx| {
                    this.open_user_profile(public_key, cx);
                });
                cx.stop_propagation();
            },
        );
    }

    let bubble = div()
        .relative()
        .max_w(relative(if compact { 0.86 } else { 0.68 }))
        .min_w_0()
        .flex()
        .flex_col()
        .gap(px(4.))
        .px(if compact { px(11.) } else { px(14.) })
        .py(if grouped_with_prev {
            px(6.)
        } else if compact {
            px(9.)
        } else {
            px(10.)
        })
        .rounded(px(14.))
        .border_1()
        .when(is_own && !pending && !failed, |bubble| {
            bubble
                .bg(theme::bubble_own())
                .border_color(theme::bubble_own_border())
        })
        .when(pending, |bubble| {
            bubble
                .bg(theme::pill_bg())
                .border_color(theme::border_strong())
        })
        .when(failed, |bubble| {
            bubble.bg(theme::pill_bg()).border_color(theme::danger())
        })
        .when(!is_own, |bubble| {
            bubble
                .bg(theme::bubble_other())
                .border_color(theme::bubble_other_border())
        })
        .when(selected, |bubble| bubble.border_color(theme::accent()))
        .when(!grouped_with_prev, |bubble| {
            bubble.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(author_el)
                    .when(sender_kind != IdentityKind::Standard, |row| {
                        let badge_data = badge_svg(sender_kind).unwrap_or_default();
                        let badge_tint = badge_color(sender_kind)
                            .map(|hex| gpui_kit::rgb(hex).into())
                            .unwrap_or_else(theme::accent);
                        row.child(
                            div()
                                .id(("identity-badge", ix))
                                .test_support()
                                .flex()
                                .items_center()
                                .w(px(14.))
                                .h(px(14.))
                                .child(
                                    gpui_kit::svg()
                                        .data(badge_data.as_bytes())
                                        .size(px(14.))
                                        .text_color(badge_tint),
                                ),
                        )
                    })
                    .when(affiliate, |row| {
                        row.child(
                            div()
                                .id(("affiliate-badge", ix))
                                .test_support()
                                .flex()
                                .items_center()
                                .w(px(12.))
                                .h(px(12.))
                                .child(
                                    gpui_kit::svg()
                                        .data(AFFILIATE_MINI_BADGE_SVG.as_bytes())
                                        .size(px(12.))
                                        .text_color(theme::warm()),
                                ),
                        )
                    })
                    .child(
                        div()
                            .text_xs()
                            .text_color(if is_own {
                                theme::bubble_own_meta()
                            } else {
                                theme::text_dim()
                            })
                            .child(time),
                    ),
            )
        })
        .when(has_text, |bubble| {
            bubble.child(
                div()
                    .id(("message-text", ix))
                    .test_support()
                    .min_w_0()
                    .when(is_rtl, |body| body.text_right())
                    .when(!is_rtl, |body| body.text_left())
                    .child(
                        SelectableText::new(("message-selectable", ix), text.clone())
                            .in_paint_order()
                            .selection_color(theme::text_selection())
                            .text_style(message_text_style(body_color, is_rtl, is_single_emoji)),
                    ),
            )
        })
        .when(media.is_some(), |bubble| {
            let media = media.as_ref().expect("media present");
            let label = match media.media_kind {
                1 => "Photo",
                2 => "Video / GIF",
                3 => "Audio",
                4 => "Document",
                5 => "Sticker",
                _ => media.alt.as_str(),
            };
            let mut panel = div()
                .id(("message-media", ix))
                .test_support()
                .min_w(px(180.))
                .min_h(px(96.))
                .px(px(12.))
                .py(px(10.))
                .rounded(px(10.))
                .bg(theme::message_hover())
                .border_1()
                .border_color(theme::border_strong())
                .text_xs()
                .text_color(theme::text_muted());
            if let Some(image) = media_image.clone() {
                panel = panel.child(gpui_kit::img(image).size(px(120.)));
            }
            bubble.child(panel.child(SharedString::from(label)))
        })
        .when(pending, |bubble| {
            let mut row = div().flex().items_center().gap(px(8.)).child(
                div()
                    .id(("message-pending", ix))
                    .test_support()
                    .text_xs()
                    .text_color(theme::text_dim())
                    .child("Sending… waiting for relay"),
            );
            if let Some(entry) = outbox_entry.clone() {
                let eid = entry.eid;
                let weak_cancel = weak.clone();
                row = row.child(
                    div()
                        .id(("message-cancel-pending", ix))
                        .test_support()
                        .cursor_pointer()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::text_soft())
                        .on_click(move |_: &ClickEvent, _: &mut Window, cx: &mut App| {
                            let _ = weak_cancel.update(cx, |this, cx| {
                                this.cancel_outbox(eid, cx);
                            });
                        })
                        .child("Cancel"),
                );
            }
            bubble.child(row)
        })
        .when(failed, |bubble| {
            let mut row = div().flex().items_center().gap(px(8.)).child(
                div()
                    .id(("message-failed", ix))
                    .test_support()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme::danger())
                    .child("Not delivered"),
            );
            if let Some(entry) = outbox_entry.clone() {
                let eid = entry.eid;
                let weak_retry = weak.clone();
                let weak_cancel = weak.clone();
                row = row
                    .child(
                        div()
                            .id(("message-retry", ix))
                            .test_support()
                            .cursor_pointer()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::accent())
                            .on_click(move |_: &ClickEvent, _: &mut Window, cx: &mut App| {
                                let _ = weak_retry.update(cx, |this, cx| {
                                    this.retry_outbox(eid, cx);
                                });
                            })
                            .child("Retry"),
                    )
                    .child(
                        div()
                            .id(("message-cancel", ix))
                            .test_support()
                            .cursor_pointer()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::text_soft())
                            .on_click(move |_: &ClickEvent, _: &mut Window, cx: &mut App| {
                                let _ = weak_cancel.update(cx, |this, cx| {
                                    this.cancel_outbox(eid, cx);
                                });
                            })
                            .child("Cancel"),
                    );
            }
            bubble.child(row)
        });
    let bubble: AnyElement = if this.fresh_message_ids.contains(&id) {
        bubble
            .with_animation(
                ("message-enter", id),
                Animation::new(Duration::from_millis(170)).with_easing(ease_out_quint()),
                |el, delta| el.opacity(delta).top(px((1.0 - delta) * 6.0)),
            )
            .into_any_element()
    } else {
        bubble.into_any_element()
    };

    let weak_checkbox = weak.clone();
    let checkbox_id = id;
    let checkbox = div()
        .id(("message-checkbox", ix))
        .test_support()
        .w(if compact { px(18.) } else { px(20.) })
        .h(if compact { px(18.) } else { px(20.) })
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(10.))
        .border_1()
        .border_color(if selected {
            theme::accent()
        } else {
            theme::border_strong()
        })
        .bg(if selected {
            theme::accent()
        } else {
            theme::checkbox_bg()
        })
        .text_color(theme::accent_ink())
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .cursor_pointer()
        .when(selected || selection_active, |cb| cb.opacity(1.))
        .when(!(selected || selection_active), |cb| {
            cb.opacity(0.)
                .group_hover(group_name.clone(), |style| style.opacity(1.))
        })
        .on_click(move |_, _, cx| {
            let _ = weak_checkbox.update(cx, |this, cx| {
                this.toggle_message_selection(checkbox_id, cx);
            });
            cx.stop_propagation();
        })
        .when(selected, |cb| cb.child("✓"));

    let weak_click = weak.clone();
    let activate = move |event: &ClickEvent, window: &mut Window, cx: &mut App| {
        if TextSelection::has_selection(window, cx) {
            return;
        }
        let shift = event.modifiers().shift;
        let _ = weak_click.update(cx, |this, cx| {
            if shift {
                this.select_message_range(id, cx);
            } else {
                this.toggle_message_selection(id, cx);
            }
        });
        cx.stop_propagation();
    };

    let weak_menu = weak.clone();
    let context_text = text;
    let context_id = id;
    let context_selected = selected;
    let menu_builder =
        move |menu: PopupMenu, _window: &mut Window, _cx: &mut Context<PopupMenu>| {
            let text_for_copy = context_text.clone();
            let weak_select = weak_menu.clone();
            let mut menu = menu.item(PopupMenuItem::new("Copy text").on_click(move |_, _, cx| {
                cx.write_to_clipboard(ClipboardItem::new_string(text_for_copy.to_string()));
            }));
            if let Some(public_key) = sender_pk {
                let weak_profile = weak_menu.clone();
                menu = menu.item(
                    PopupMenuItem::new("View profile").on_click(move |_, _, cx| {
                        let _ = weak_profile.update(cx, |this, cx| {
                            this.open_user_profile(public_key, cx);
                        });
                    }),
                );
            }
            menu = menu.item(
                PopupMenuItem::new(if context_selected {
                    "Deselect message"
                } else {
                    "Select message"
                })
                .on_click(move |_, _, cx| {
                    let _ = weak_select.update(cx, |this, cx| {
                        this.toggle_message_selection(context_id, cx);
                    });
                }),
            );
            if selection_count > 0 {
                let weak_copy = weak_menu.clone();
                menu = menu.item(
                    PopupMenuItem::new(format!("Copy selected ({selection_count})")).on_click(
                        move |_, _, cx| {
                            let _ = weak_copy.update(cx, |this, cx| {
                                this.copy_selected(cx);
                            });
                        },
                    ),
                );
                let weak_delete = weak_menu.clone();
                menu = menu.item(
                    PopupMenuItem::new(format!("Delete selected ({selection_count})"))
                        .danger()
                        .on_click(move |_, _, cx| {
                            let _ = weak_delete.update(cx, |this, cx| {
                                this.delete_selected(cx);
                            });
                        }),
                );
            }
            menu
        };

    let row = div()
        .id(("message-row", ix))
        .test_support()
        .group(group_name)
        .w_full()
        .flex()
        .items_start()
        .gap(px(if compact { 7. } else { 10. }))
        .px(if compact { px(10.) } else { px(24.) })
        .py(if grouped_with_prev { px(1.) } else { px(5.) })
        .when(selected, |row| row.bg(theme::message_selected()))
        .hover(move |style| {
            style.bg(if selected {
                theme::message_selected_hover()
            } else {
                theme::message_hover()
            })
        })
        .on_click(activate);

    let row = if is_own {
        row.justify_end().child(checkbox).child(bubble)
    } else {
        let avatar_size = if compact { 24.0 } else { 28.0 };
        let avatar_el: AnyElement = if grouped_with_prev {
            div()
                .w(px(avatar_size))
                .h(px(avatar_size))
                .flex_shrink_0()
                .into_any_element()
        } else {
            let mut avatar_el = if let Some(ident) = sender_identicon {
                div()
                    .id(("message-avatar", ix))
                    .test_support()
                    .w(px(avatar_size))
                    .h(px(avatar_size))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(avatar_size / 2.0))
                    .bg(ident.background)
                    .child(
                        gpui_kit::svg()
                            .data(ident.svg.as_bytes())
                            .size(px(avatar_size * 0.68))
                            .text_color(theme::avatar_text()),
                    )
            } else {
                div()
                    .id(("message-avatar", ix))
                    .test_support()
                    .w(px(avatar_size))
                    .h(px(avatar_size))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(avatar_size / 2.0))
                    .bg(theme::avatar(ix))
                    .text_color(theme::avatar_text())
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(sender_initial)
            };
            if let Some(public_key) = sender_pk {
                let weak_avatar = weak.clone();
                avatar_el = avatar_el.cursor_pointer().on_click(
                    move |_: &ClickEvent, _: &mut Window, cx: &mut App| {
                        let _ = weak_avatar.update(cx, |this, cx| {
                            this.open_user_profile(public_key, cx);
                        });
                        cx.stop_propagation();
                    },
                );
            }
            avatar_el.into_any_element()
        };
        row.justify_start()
            .child(checkbox)
            .child(avatar_el)
            .child(bubble)
    };

    row.context_menu(menu_builder).into_any_element()
}

fn badge(label: impl Into<SharedString>, bg: Hsla, fg: Hsla) -> Div {
    let label: SharedString = label.into();
    div()
        .px(px(10.))
        .py(px(4.))
        .rounded(px(8.))
        .bg(bg)
        .text_color(fg)
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .child(label)
}

fn ui_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn format_wire_time(timestamp_ms: u64) -> String {
    let minutes = (timestamp_ms / 1000 / 60) % (24 * 60);
    format!("{:02}:{:02}", minutes / 60, minutes % 60)
}

fn seed_mock_sparks_and_authorities() -> (ClientSparks, AuthoritySet, Option<String>) {
    let mut wallet = ClientSparks::new(MOCK_SPARKS_SUBJECT);
    let unlock_at_ms = MOCK_SERVER_TIME_MS + EARNED_HOLD_MS;
    wallet
        .apply_snapshot(&SparksWalletSnapshot {
            subject_pubkey: MOCK_SPARKS_SUBJECT,
            wallet: crate::api::sparks::SparksWallet {
                purchased_sparks: 500,
                earned_available_sparks: 200,
                earned_pending_sparks: 1_000,
                earned_pending_unlock_at_ms: unlock_at_ms,
                sequence: 1,
            },
            server_time_ms: MOCK_SERVER_TIME_MS,
        })
        .expect("deterministic mock wallet snapshot");
    wallet
        .apply_delta(&SparksWalletDelta {
            subject_pubkey: MOCK_SPARKS_SUBJECT,
            sequence: 2,
            purchased_delta: 250,
            earned_available_delta: 0,
            earned_pending_delta: 500,
            earned_pending_unlock_at_ms: Some(unlock_at_ms),
        })
        .expect("deterministic mock wallet delta");

    let mut authorities = AuthoritySet::with_builtin_hq();
    let key_hex = crate::api::encode_hex(&MOCK_CUSTOM_AUTHORITY_KEY);
    let warning = authorities
        .add_custom(
            AuthorityRole::DirectoryCurator,
            MOCK_CUSTOM_AUTHORITY_KEY,
            &key_hex,
        )
        .expect("deterministic mock custom authority");
    (wallet, authorities, Some(warning))
}

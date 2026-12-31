//! GPUI view for the Toloo mock chat client.
//!
//! The view owns the `ChatStore` plus two virtualized list states: a fixed
//! height `uniform_list` for the 150-room sidebar, and a variable height
//! bottom-aligned `list` for the active room's messages. Typing only touches
//! the composer's `InputState`; the view subscribes to `PressEnter` and room
//! clicks, so keystrokes do not re-render the room or message lists.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::sync::mpsc::{Sender, TryRecvError};
use std::time::Duration;

use gpui_kit::base::{SelectableText, TextSelection, TextSelectionLayer};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::menu::{ContextMenuExt, PopupMenu, PopupMenuItem};
use gpui_kit::component::progress::ProgressCircle;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, App, ClickEvent, ClipboardItem, Context, Div, Entity, FollowMode, FontWeight, Hsla,
    ListAlignment, ListState, Modifiers, Render, SharedString, Subscription, TestSupportExt as _,
    TextAlign, TextStyleRefinement, WeakEntity, Window, div, list, px, relative, uniform_list,
};

use crate::api::sparks::{EARNED_HOLD_MS, SparksError, SparksWalletDelta, SparksWalletSnapshot};
use crate::bootstrap::{
    BOOTSTRAP_CHANNELS, BOOTSTRAP_RELAY_HOST, BOOTSTRAP_RELAY_PORT, category_count,
};
use crate::client::badges::{AFFILIATE_MINI_BADGE_SVG, badge_color, badge_svg};
use crate::client::bidi::{first_strong_direction, is_single_emoji};
use crate::client::bootstrap_wire::WireMessage;
use crate::client::bootstrap_worker::{BootstrapCommand, BootstrapEvent, spawn_bootstrap_worker};
use crate::client::data::{Message, MessageMedia, initial_of};
use crate::client::media::ThumbhashCache;
use crate::client::sparks::ClientSparks;
use crate::client::store::ChatStore;
use crate::client::theme;
use crate::protocol::authority::{AuthorityError, AuthorityRole, AuthoritySet};
use crate::protocol::identity::IdentityKind;
use crate::protocol::primitives::{EntityProfile, VerificationBadge};
use crate::protocol::{BudgetStatus, ChatMode, measure_message_budget};

const SIDEBAR_WIDTH: f32 = 312.0;
const ROOM_ROW_HEIGHT: f32 = 78.0;
const MESSAGE_HEIGHT_HINT: f32 = 54.0;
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

pub struct ChatView {
    store: ChatStore,
    input: Entity<InputState>,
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
    bootstrap_commands: Option<Sender<BootstrapCommand>>,
    relay_status: SharedString,
    relay_detail: SharedString,
    identity_label: SharedString,
    local_public_key: Option<[u8; 32]>,
    compact_layout: bool,
    mobile_sidebar_open: bool,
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
        let store = if bootstrap_mode {
            ChatStore::bootstrap_catalog()
        } else if options.mock {
            ChatStore::seeded()
        } else {
            ChatStore::empty()
        };
        let (bootstrap_commands, bootstrap_events) = if bootstrap_mode {
            let (commands, events) = spawn_bootstrap_worker();
            (Some(commands), Some(events))
        } else {
            (None, None)
        };
        let chat_mode = ChatMode::PublicRoom;
        let budget = measure_message_budget("", chat_mode);
        let input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Write a message…")
                .submit_on_enter(true)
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
            SharedString::from(format!(
                "{} channels · {} categories · {} subcategories",
                store.room_count(),
                category_count(),
                crate::bootstrap::subcategory_count()
            ))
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

        let view = Self {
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
            bootstrap_commands,
            relay_status: SharedString::from(if bootstrap_mode { "Connecting" } else { "" }),
            relay_detail: SharedString::from(if bootstrap_mode {
                format!(
                    "DE relay {}:{} · Noise_IKpsk2 TCP",
                    BOOTSTRAP_RELAY_HOST, BOOTSTRAP_RELAY_PORT
                )
            } else {
                String::new()
            }),
            identity_label: SharedString::from(if bootstrap_mode {
                "Registering identity…"
            } else {
                ""
            }),
            local_public_key: None,
            compact_layout: false,
            mobile_sidebar_open: false,
            thumbhash_cache: RefCell::new(ThumbhashCache::new()),
            _subscriptions: vec![subscription, key_interceptor],
        };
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
        view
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
                handle,
                public_key_hex,
            } => {
                if let Ok(bytes) = crate::api::decode_hex(&public_key_hex, "public_key")
                    && let Ok(key) = <[u8; 32]>::try_from(bytes.as_slice())
                {
                    self.local_public_key = Some(key);
                }
                let short = crate::api::encode_hex(&eid);
                let short = &short[..12];
                self.identity_label = SharedString::from(if accepted {
                    format!("{handle} · registered {short}…")
                } else {
                    format!("{handle} · registration unconfirmed ({short}…)")
                });
            }
            BootstrapEvent::History {
                index,
                room_id: _,
                messages,
            } => {
                self.apply_wire_messages(index, messages);
            }
            BootstrapEvent::Sent {
                index,
                room_id: _,
                eid,
                accepted,
                messages,
            } => {
                self.apply_wire_messages(index, messages);
                let short = crate::api::encode_hex(&eid);
                let short = &short[..12];
                self.relay_status =
                    SharedString::from(if accepted { "Online" } else { "Unconfirmed" });
                self.relay_detail = SharedString::from(if accepted {
                    format!("Relay returned message {short}… via RoomHistory")
                } else {
                    format!("Relay history did not contain message {short}…")
                });
            }
            BootstrapEvent::Error(message) => {
                self.relay_status = SharedString::from("Error");
                self.relay_detail = SharedString::from(message);
            }
        }
        cx.notify();
    }

    fn apply_wire_messages(&mut self, index: usize, messages: Vec<WireMessage>) {
        let local_pk = self.local_public_key;
        let ui_messages: Vec<Message> = messages
            .into_iter()
            .map(|message| {
                let own = local_pk == Some(message.sender_pk);
                let author = if own {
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
                    text: SharedString::from(message.text),
                    time: SharedString::from(format_wire_time(message.timestamp_ms)),
                    own,
                    direction,
                    single_emoji,
                    sender_kind: IdentityKind::Standard,
                    affiliate: false,
                    media: None,
                }
            })
            .collect();
        if self.store.set_wire_messages(index, ui_messages) {
            self.selected_messages.clear();
            self.selection_anchor = None;
            if index == self.store.active_index() {
                let count = self.store.active_room().messages.len();
                self.message_list
                    .reset_with_uniform_height(count, px(MESSAGE_HEIGHT_HINT));
                self.message_list.set_follow_mode(FollowMode::Tail);
                self.message_list.scroll_to_end();
            }
        }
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

    /// The composer input state, exposed for IME and focus tests.
    pub fn input(&self) -> &Entity<InputState> {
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
        if self.bootstrap_mode
            && let Some(channel) = BOOTSTRAP_CHANNELS.get(index)
        {
            if let Some(commands) = &self.bootstrap_commands {
                let _ = commands.send(BootstrapCommand::FetchRoom {
                    index,
                    room_id: channel.room_id,
                });
            }
            self.relay_detail = SharedString::from(format!(
                "Fetching {} / {} / {} from DE relay…",
                channel.category_name, channel.subcategory_name, channel.name
            ));
        }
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
            let Some(text) = crate::client::bootstrap_wire::normalize_text(raw) else {
                return;
            };
            let index = self.store.active_index();
            let Some(channel) = BOOTSTRAP_CHANNELS.get(index) else {
                return;
            };
            if let Some(commands) = &self.bootstrap_commands {
                if commands
                    .send(BootstrapCommand::SendMessage {
                        index,
                        room_id: channel.room_id,
                        text,
                    })
                    .is_err()
                {
                    self.relay_status = SharedString::from("Error");
                    self.relay_detail = SharedString::from("Bootstrap network worker stopped");
                } else {
                    self.relay_status = SharedString::from("Sending");
                    self.relay_detail = SharedString::from(format!(
                        "Signing and sending to {} / {} / {}…",
                        channel.category_name, channel.subcategory_name, channel.name
                    ));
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
                                if self.bootstrap_mode {
                                    "DE Test"
                                } else {
                                    "Mock"
                                },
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

    fn render_bootstrap_status(&self) -> Div {
        let status_label = self.relay_status.to_string();
        let status_color = if status_label == "Online" {
            theme::accent()
        } else if status_label == "Error" {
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
                            .child("DE bootstrap relay"),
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
                        "{}:{} · Noise_IKpsk2 TCP",
                        BOOTSTRAP_RELAY_HOST, BOOTSTRAP_RELAY_PORT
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

    fn render_header(&self, cx: &mut Context<Self>) -> Div {
        if !self.selected_messages.is_empty() {
            return self.render_selection_header(cx);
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
                    .child(
                        div()
                            .w(if compact { px(36.) } else { px(42.) })
                            .h(if compact { px(36.) } else { px(42.) })
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded(if compact { px(18.) } else { px(21.) })
                            .bg(theme::avatar(room.avatar_tone))
                            .text_color(theme::avatar_text())
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(room.avatar.clone()),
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
        div()
            .w_full()
            .flex_shrink_0()
            .flex()
            .items_center()
            .gap(if compact { px(8.) } else { px(10.) })
            .px(if compact { px(10.) } else { px(20.) })
            .py(if compact { px(10.) } else { px(14.) })
            .bg(theme::header())
            .border_t_1()
            .border_color(theme::border())
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .px(px(6.))
                    .py(px(2.))
                    .rounded(px(12.))
                    .bg(theme::input_bg())
                    .border_1()
                    .border_color(theme::border_strong())
                    .child(
                        Input::new(&self.input)
                            .id("composer")
                            .w_full()
                            .appearance(false)
                            .bordered(false)
                            .focus_bordered(false)
                            .text_color(theme::text_primary()),
                    ),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(6.))
                    .child(self.render_budget_indicator())
                    .child(
                        div()
                            .id("send-button")
                            .test_support()
                            .h(if compact { px(38.) } else { px(40.) })
                            .px(if compact { px(13.) } else { px(18.) })
                            .flex()
                            .items_center()
                            .justify_center()
                            .flex_shrink_0()
                            .rounded(px(12.))
                            .bg(theme::accent())
                            .text_color(theme::accent_ink())
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .cursor_pointer()
                            .hover(|style| style.bg(theme::accent_hover()))
                            .on_click(cx.listener(|this: &mut Self, _: &ClickEvent, window, cx| {
                                let value = this.input.read(cx).value();
                                this.send_message(&value, window, cx);
                            }))
                            .child("Send"),
                    ),
            )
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

    fn render_main(&self, cx: &mut Context<Self>) -> Div {
        div()
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .flex_col()
            .child(self.render_header(cx))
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
            if self.mobile_sidebar_open {
                root.child(self.render_sidebar(cx))
            } else {
                root.child(self.render_main(cx))
            }
        } else {
            root.child(self.render_sidebar(cx))
                .child(self.render_main(cx))
        }
    }
}

fn render_room_row(this: &mut ChatView, ix: usize, weak: &WeakEntity<ChatView>) -> AnyElement {
    let room = &this.store.rooms()[ix];
    let active = this.store.active_index() == ix;

    let title = room.title.clone();
    let preview = room.preview.clone();
    let time = room.time.clone();
    let avatar = room.avatar.clone();
    let meta = room.row_meta.clone();
    let unread = room.unread;
    let avatar_tone = room.avatar_tone;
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
                .bg(theme::avatar(avatar_tone))
                .text_color(theme::avatar_text())
                .font_weight(FontWeight::SEMIBOLD)
                .child(avatar),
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
    let is_rtl = message.direction.is_rtl();
    let is_single_emoji = message.single_emoji;
    let author = message.author.clone();
    let sender_initial = message.sender_initial.clone();
    let text = message.text.clone();
    let time = message.time.clone();
    let sender_kind = message.sender_kind;
    let affiliate = message.affiliate;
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

    let body_color = if is_own {
        theme::bubble_own_text()
    } else {
        theme::text_primary()
    };

    let bubble = div()
        .max_w(relative(if compact { 0.86 } else { 0.68 }))
        .min_w_0()
        .flex()
        .flex_col()
        .gap(px(4.))
        .px(if compact { px(11.) } else { px(14.) })
        .py(if compact { px(9.) } else { px(10.) })
        .rounded(px(14.))
        .border_1()
        .when(is_own, |bubble| {
            bubble
                .bg(theme::bubble_own())
                .border_color(theme::bubble_own_border())
        })
        .when(!is_own, |bubble| {
            bubble
                .bg(theme::bubble_other())
                .border_color(theme::bubble_other_border())
        })
        .when(selected, |bubble| bubble.border_color(theme::accent()))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(if is_own {
                            theme::bubble_own_meta()
                        } else {
                            theme::accent()
                        })
                        .child(author),
                )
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
        });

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
        .py(px(5.))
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
        row.justify_start()
            .child(checkbox)
            .child(
                div()
                    .w(if compact { px(24.) } else { px(28.) })
                    .h(if compact { px(24.) } else { px(28.) })
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(if compact { px(12.) } else { px(14.) })
                    .bg(theme::avatar(ix))
                    .text_color(theme::avatar_text())
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(sender_initial),
            )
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

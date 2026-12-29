//! GPUI view for the Toloo mock chat client.
//!
//! The view owns the `ChatStore` plus two virtualized list states: a fixed
//! height `uniform_list` for the 150-room sidebar, and a variable height
//! bottom-aligned `list` for the active room's messages. Typing only touches
//! the composer's `InputState`; the view subscribes to `PressEnter` and room
//! clicks, so keystrokes do not re-render the room or message lists.

use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, App, ClickEvent, Context, Div, Entity, FollowMode, FontWeight, Hsla, ListAlignment,
    ListState, Render, SharedString, Subscription, TestSupportExt as _, WeakEntity, Window, div,
    list, px, relative, uniform_list,
};

use crate::store::ChatStore;
use crate::theme;

const SIDEBAR_WIDTH: f32 = 312.0;
const ROOM_ROW_HEIGHT: f32 = 78.0;
const MESSAGE_HEIGHT_HINT: f32 = 54.0;

pub struct ChatView {
    store: ChatStore,
    input: Entity<InputState>,
    message_list: ListState,
    sidebar_summary: SharedString,
    _subscriptions: Vec<Subscription>,
}

impl ChatView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let store = ChatStore::seeded();
        let input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Write a message…")
                .submit_on_enter(true)
        });

        let message_list = ListState::new(
            store.active_room().messages.len(),
            ListAlignment::Bottom,
            px(80.),
        );
        message_list
            .reset_with_uniform_height(store.active_room().messages.len(), px(MESSAGE_HEIGHT_HINT));
        message_list.set_follow_mode(FollowMode::Tail);
        message_list.scroll_to_end();

        let subscription = cx.subscribe_in(
            &input,
            window,
            move |this: &mut ChatView, input, event: &InputEvent, window, cx| {
                if let InputEvent::PressEnter { secondary, shift } = event {
                    if *secondary || *shift {
                        return;
                    }
                    let value = input.read(cx).value();
                    this.send_message(&value, window, cx);
                }
            },
        );

        input.update(cx, |input, cx| input.focus(window, cx));
        let sidebar_summary = SharedString::from(format!(
            "{} rooms · {} languages",
            store.room_count(),
            crate::data::LANGUAGE_COUNT
        ));

        Self {
            store,
            input,
            message_list,
            sidebar_summary,
            _subscriptions: vec![subscription],
        }
    }

    /// The current in-memory state. Exposed for tests and future protocol
    /// adapters.
    pub fn store(&self) -> &ChatStore {
        &self.store
    }

    /// The composer input state, exposed for IME and focus tests.
    pub fn input(&self) -> &Entity<InputState> {
        &self.input
    }

    /// The virtualized message list state, exposed for scroll and follow tests.
    pub fn message_list(&self) -> &ListState {
        &self.message_list
    }

    fn select_room(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        if !self.store.select_room(index) {
            return;
        }

        let count = self.store.active_room().messages.len();
        self.message_list
            .reset_with_uniform_height(count, px(MESSAGE_HEIGHT_HINT));
        self.message_list.set_follow_mode(FollowMode::Tail);
        self.message_list.scroll_to_end();
        self.input.update(cx, |input, cx| input.focus(window, cx));
        cx.notify();
    }

    fn send_message(&mut self, raw: &str, window: &mut Window, cx: &mut Context<Self>) {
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
        cx.notify();
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> Div {
        let weak = cx.entity().downgrade();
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

        div()
            .w(px(SIDEBAR_WIDTH))
            .min_w(px(SIDEBAR_WIDTH))
            .h_full()
            .flex()
            .flex_col()
            .bg(theme::sidebar())
            .border_r_1()
            .border_color(theme::border())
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
                    .child(badge("Mock", theme::accent_soft(), theme::accent())),
            )
            .child(div().flex_1().min_h_0().w_full().child(room_list))
    }

    fn render_header(&self) -> Div {
        let room = self.store.active_room();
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
            .h(px(76.))
            .w_full()
            .flex_shrink_0()
            .px(px(24.))
            .flex()
            .items_center()
            .justify_between()
            .bg(theme::header())
            .border_b_1()
            .border_color(theme::border())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .min_w_0()
                    .child(
                        div()
                            .w(px(42.))
                            .h(px(42.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded(px(21.))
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
                    .child(badge(
                        room.language_badge.clone(),
                        theme::chip_bg(),
                        theme::text_secondary(),
                    ))
                    .child(badge(direction_label, direction_bg, direction_fg)),
            )
    }

    fn render_messages(&self, cx: &mut Context<Self>) -> AnyElement {
        let message_list = list(
            self.message_list.clone(),
            cx.processor(move |this: &mut ChatView, ix: usize, _window, _cx| {
                render_message(this, ix)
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
        div()
            .w_full()
            .flex_shrink_0()
            .flex()
            .items_center()
            .gap(px(10.))
            .px(px(20.))
            .py(px(14.))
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
                    .id("send-button")
                    .test_support()
                    .h(px(40.))
                    .px(px(18.))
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
            )
    }

    fn render_main(&self, cx: &mut Context<Self>) -> Div {
        div()
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .flex_col()
            .child(self.render_header())
            .child(self.render_messages(cx))
            .child(self.render_composer(cx))
    }
}

impl Render for ChatView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .w_full()
            .h_full()
            .bg(theme::canvas())
            .text_color(theme::text_primary())
            .child(self.render_sidebar(cx))
            .child(self.render_main(cx))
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

fn render_message(this: &ChatView, ix: usize) -> AnyElement {
    let message = &this.store.active_room().messages[ix];
    let is_own = message.own;
    let is_rtl = message.direction.is_rtl();
    let is_single_emoji = message.single_emoji;
    let author = message.author.clone();
    let sender_initial = message.sender_initial.clone();
    let text = message.text.clone();
    let time = message.time.clone();

    let bubble = div()
        .max_w(relative(0.68))
        .flex()
        .flex_col()
        .gap(px(4.))
        .px(px(14.))
        .py(px(10.))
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
        .child(
            div()
                .when(is_single_emoji, |body| body.text_2xl().line_height(px(34.)))
                .when(!is_single_emoji, |body| {
                    body.text_base().line_height(px(23.))
                })
                .when(is_rtl, |body| body.text_right())
                .when(!is_rtl, |body| body.text_left())
                .text_color(if is_own {
                    theme::bubble_own_text()
                } else {
                    theme::text_primary()
                })
                .child(text),
        );

    let row = div()
        .id(("message-row", ix))
        .test_support()
        .w_full()
        .flex()
        .items_start()
        .gap(px(10.))
        .px(px(24.))
        .py(px(5.));

    if is_own {
        row.justify_end().child(bubble)
    } else {
        row.justify_start()
            .child(
                div()
                    .w(px(28.))
                    .h(px(28.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(14.))
                    .bg(theme::avatar(ix))
                    .text_color(theme::avatar_text())
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(sender_initial),
            )
            .child(bubble)
    }
    .into_any_element()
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

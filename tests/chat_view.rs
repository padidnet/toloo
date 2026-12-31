use gpui_kit::base::{Root, TextSelection};
use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::prelude::*;
use gpui_kit::test::{TestInput, TestQueryExt, TestWindowExt};
use gpui_kit::{
    App, ElementId, ElementInputHandler, Entity, Modifiers, ScrollDelta, TestAppContext, Window,
    WindowHandle, point, px, size,
};
use toloo::client::bidi::Direction;
use toloo::client::ui::{ChatView, ClientOptions};
use toloo::protocol::ChatMode;

fn mount(cx: &mut TestAppContext) -> (WindowHandle<Root>, Entity<ChatView>) {
    cx.update(gpui_kit::init);
    cx.update(|cx: &mut App| Theme::change(ThemeMode::Dark, None, cx));

    let mut content = None;
    let window = cx.open_window(size(px(1180.), px(760.)), |window, cx| {
        let view = cx.new(|cx| ChatView::new(window, cx));
        content = Some(view.clone());
        Root::new(view, window, cx)
    });

    (window, content.expect("window builder ran"))
}

fn click_room(cx: &mut TestAppContext, handle: WindowHandle<Root>, row: usize) {
    cx.update_window(handle.into(), |_, window, cx| {
        window.click(("room-row", row), cx);
    })
    .unwrap();
    cx.run_until_parked();
}

fn composer_value(cx: &mut TestAppContext, handle: WindowHandle<Root>) -> String {
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        window
            .find("composer")
            .value()
            .unwrap_or_default()
            .to_string()
    })
    .unwrap()
}

#[gpui_kit::test]
fn clicking_sidebar_rows_switches_rooms_and_clears_unread(cx: &mut TestAppContext) {
    let (handle, view) = mount(cx);

    cx.update(|cx| assert_eq!(view.read(cx).store().active_index(), 0));

    click_room(cx, handle, 3);
    cx.update(|cx| {
        assert_eq!(view.read(cx).store().active_index(), 3);
        assert_eq!(view.read(cx).store().active_room().unread, 0);
    });

    click_room(cx, handle, 5);
    cx.update(|cx| {
        assert_eq!(view.read(cx).store().active_index(), 5);
        assert_eq!(view.read(cx).store().active_room().language_code, "fa");
        assert_eq!(
            view.read(cx).store().active_room().direction,
            Direction::Rtl
        );
    });
}

#[gpui_kit::test]
fn typing_and_pressing_enter_sends_and_clears_the_composer(cx: &mut TestAppContext) {
    let (handle, view) = mount(cx);
    let before_len = cx.update(|cx| view.read(cx).store().active_room().messages.len());

    cx.update_window(handle.into(), |_, window, cx| {
        window.click("composer", cx);
        window.input("Hello from GPUI", cx);
    })
    .unwrap();
    assert_eq!(composer_value(cx, handle), "Hello from GPUI");

    cx.update_window(handle.into(), |_, window, cx| {
        window.press("enter", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update(|cx| {
        let store = view.read(cx).store();
        let room = store.active_room();
        assert_eq!(room.messages.len(), before_len + 1);
        let last = room.messages.last().unwrap();
        assert_eq!(last.text, "Hello from GPUI");
        assert!(last.own);
        assert_eq!(last.time, "now");
        assert_eq!(room.preview, "Hello from GPUI");
        assert_eq!(room.time, "now");
    });
    assert_eq!(composer_value(cx, handle), "");
}

#[gpui_kit::test]
fn clicking_send_button_sends_the_message(cx: &mut TestAppContext) {
    let (handle, view) = mount(cx);
    let before_len = cx.update(|cx| view.read(cx).store().active_room().messages.len());

    cx.update_window(handle.into(), |_, window, cx| {
        window.click("composer", cx);
        window.input("Sent with the button", cx);
        window.click("send-button", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update(|cx| {
        let room = view.read(cx).store().active_room();
        assert_eq!(room.messages.len(), before_len + 1);
        assert_eq!(room.messages.last().unwrap().text, "Sent with the button");
    });
    assert_eq!(composer_value(cx, handle), "");
}

#[gpui_kit::test]
fn shift_enter_and_empty_messages_do_not_send(cx: &mut TestAppContext) {
    let (handle, view) = mount(cx);
    let before_len = cx.update(|cx| view.read(cx).store().active_room().messages.len());

    cx.update_window(handle.into(), |_, window, cx| {
        window.click("composer", cx);
        window.press("enter", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update(|cx| {
        assert_eq!(
            view.read(cx).store().active_room().messages.len(),
            before_len
        );
    });

    cx.update_window(handle.into(), |_, window, cx| {
        window.input("Still drafting", cx);
        window.press("shift-enter", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update(|cx| {
        assert_eq!(
            view.read(cx).store().active_room().messages.len(),
            before_len
        );
    });
    assert_eq!(composer_value(cx, handle), "Still drafting");
}

#[gpui_kit::test]
fn sending_rtl_text_updates_direction_and_survives_room_switch_isolation(cx: &mut TestAppContext) {
    let (handle, view) = mount(cx);
    let other_len = cx.update(|cx| view.read(cx).store().rooms()[0].messages.len());

    click_room(cx, handle, 5);

    cx.update_window(handle.into(), |_, window, cx| {
        window.click("composer", cx);
        window.input("سلام دنیا", cx);
        window.press("enter", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update(|cx| {
        let store = view.read(cx).store();
        let room = store.active_room();
        let last = room.messages.last().unwrap();
        assert_eq!(last.text, "سلام دنیا");
        assert_eq!(last.direction, Direction::Rtl);
        assert!(last.own);
        assert_eq!(last.author, room.you_label);
        assert_eq!(store.rooms()[0].messages.len(), other_len);
    });
    assert_eq!(composer_value(cx, handle), "");
}

fn observed_rows(window: &Window, key: &str) -> usize {
    window
        .elements()
        .iter()
        .filter(|element| {
            matches!(
                element.path().last(),
                Some(ElementId::NamedInteger(name, _)) if name.as_ref() == key
            )
        })
        .count()
}

#[gpui_kit::test]
fn long_lists_only_render_their_visible_window(cx: &mut TestAppContext) {
    let (handle, view) = mount(cx);

    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let rooms = observed_rows(window, "room-row");
        let messages = observed_rows(window, "message-row");

        assert!(rooms > 0 && rooms < 20, "visible room rows: {rooms}");
        assert!(
            messages > 0 && messages < 25,
            "visible message rows: {messages}"
        );
        assert!(window.try_find(("room-row", 120usize)).is_none());
        let message_list = window.find("message-list");
        assert!(message_list.visible());
        assert!(
            message_list.bounds().size.height > px(400.),
            "message viewport should fill the area between header and composer, got {:?}",
            message_list.bounds()
        );
    })
    .unwrap();

    let active_len = cx.update(|cx| view.read(cx).store().active_room().messages.len());
    assert!(active_len > 25, "stress corpus should exceed one viewport");
}

#[gpui_kit::test]
fn scrolling_pauses_and_resumes_tail_follow_and_room_switch_resets_it(cx: &mut TestAppContext) {
    let (handle, view) = mount(cx);

    cx.update_window(handle.into(), |_, window, cx| window.render_frame(cx))
        .unwrap();

    cx.update(|cx| {
        let list = view.read(cx).message_list();
        assert!(list.is_following_tail());
        assert_eq!(
            list.item_count(),
            view.read(cx).store().active_room().messages.len()
        );
    });

    cx.update_window(handle.into(), |_, window, cx| {
        window.scroll(
            "message-list",
            ScrollDelta::Pixels(point(px(0.), px(160.))),
            cx,
        );
    })
    .unwrap();
    cx.run_until_parked();

    cx.update(|cx| {
        let list = view.read(cx).message_list();
        let count = view.read(cx).store().active_room().messages.len();
        assert!(!list.is_following_tail());
        assert!(list.logical_scroll_top().item_ix < count);
    });

    cx.update_window(handle.into(), |_, window, cx| {
        window.scroll(
            "message-list",
            ScrollDelta::Pixels(point(px(0.), px(-10_000.))),
            cx,
        );
        window.render_frame(cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update(|cx| assert!(view.read(cx).message_list().is_following_tail()));

    // Scroll away again, then switch rooms: the new room must start at its tail.
    cx.update_window(handle.into(), |_, window, cx| {
        window.scroll(
            "message-list",
            ScrollDelta::Pixels(point(px(0.), px(160.))),
            cx,
        );
    })
    .unwrap();
    cx.run_until_parked();

    click_room(cx, handle, 4);
    let expected_len = cx.update(|cx| view.read(cx).store().active_room().messages.len());
    cx.update(|cx| {
        let list = view.read(cx).message_list();
        assert_eq!(list.item_count(), expected_len);
        assert!(list.is_following_tail());
    });
}

#[gpui_kit::test]
fn ime_composition_does_not_send_before_commit_and_enter(cx: &mut TestAppContext) {
    let (handle, view) = mount(cx);
    let input = cx.update(|cx| view.read(cx).input().clone());
    let before_len = cx.update(|cx| view.read(cx).store().active_room().messages.len());

    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        window.click("composer", cx);
        let bounds = window.find("composer").bounds();
        let mut test_input =
            TestInput::new(ElementInputHandler::new(bounds, input.clone()), window);
        test_input.compose_text(None, "にほん", Some(1..3), cx);
        assert!(test_input.marked_text_range(cx).is_some());
        drop(test_input);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update(|cx| {
        assert_eq!(
            view.read(cx).store().active_room().messages.len(),
            before_len
        );
    });

    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let bounds = window.find("composer").bounds();
        let mut test_input =
            TestInput::new(ElementInputHandler::new(bounds, input.clone()), window);
        test_input.commit_text("日本語", cx);
        assert_eq!(test_input.marked_text_range(cx), None);
        drop(test_input);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update(|cx| {
        assert_eq!(
            view.read(cx).store().active_room().messages.len(),
            before_len
        );
    });
    assert_eq!(composer_value(cx, handle), "日本語");

    cx.update_window(handle.into(), |_, window, cx| {
        window.press("enter", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update(|cx| {
        let room = view.read(cx).store().active_room();
        assert_eq!(room.messages.len(), before_len + 1);
        let last = room.messages.last().unwrap();
        assert_eq!(last.text, "日本語");
        assert_eq!(last.direction, Direction::Ltr);
        assert!(!last.single_emoji);
        assert!(last.own);
    });
    assert_eq!(composer_value(cx, handle), "");
}

#[gpui_kit::test]
fn message_text_can_be_partially_selected_and_copied(cx: &mut TestAppContext) {
    let (handle, view) = mount(cx);

    let (text, bounds) = cx
        .update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            let len = view.read(cx).store().active_room().messages.len();
            let index = len - 1;
            let text = view.read(cx).store().active_room().messages[index]
                .text
                .to_string();
            let bounds = window.find(("message-text", index)).bounds();
            (text, bounds)
        })
        .unwrap();

    let from = point(bounds.left() + px(4.), bounds.top() + px(10.));
    let to = point(
        bounds.left() + bounds.size.width * 0.45,
        bounds.top() + px(10.),
    );
    cx.update_window(handle.into(), |_, window, cx| {
        window.drag(from, to, cx);
    })
    .unwrap();
    cx.run_until_parked();

    let selected = cx
        .update_window(handle.into(), |_, window, cx| {
            TextSelection::selected_text(window, cx)
        })
        .unwrap();
    assert!(
        !selected.is_empty(),
        "drag should select part of the message"
    );
    assert!(
        selected.len() < text.len(),
        "selection should be partial, got {selected:?} from {text:?}"
    );
    assert!(
        text.contains(selected.trim()),
        "selected text {selected:?} should come from {text:?}"
    );

    cx.update(|cx| {
        assert_eq!(view.read(cx).selected_message_count(), 0);
    });

    let copy_key = if cfg!(target_os = "macos") {
        "cmd-c"
    } else {
        "ctrl-c"
    };
    cx.update_window(handle.into(), |_, window, cx| {
        window.press(copy_key, cx);
    })
    .unwrap();
    cx.run_until_parked();

    let clipboard = cx.update(|cx| {
        cx.read_from_clipboard()
            .and_then(|item| item.text())
            .unwrap_or_default()
    });
    assert_eq!(clipboard, selected);
}

#[gpui_kit::test]
fn clicking_and_hovering_messages_selects_multiple_with_range_support(cx: &mut TestAppContext) {
    let (handle, view) = mount(cx);
    let (len, ids) = cx.update(|cx| {
        let messages = &view.read(cx).store().active_room().messages;
        (
            messages.len(),
            messages.iter().map(|m| m.id).collect::<Vec<_>>(),
        )
    });
    let last = len - 1;
    let second_last = len - 2;
    let third_last = len - 3;

    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        window.click(("message-row", last), cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update(|cx| {
        assert_eq!(view.read(cx).selected_message_count(), 1);
        assert!(view.read(cx).is_message_selected(ids[last]));
    });

    cx.update_window(handle.into(), |_, window, cx| {
        window.click(("message-row", second_last), cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update(|cx| {
        let view = view.read(cx);
        assert_eq!(view.selected_message_count(), 2);
        assert!(view.is_message_selected(ids[last]));
        assert!(view.is_message_selected(ids[second_last]));
    });

    // Clicking a selected row removes it from the selection.
    cx.update_window(handle.into(), |_, window, cx| {
        window.click(("message-row", second_last), cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update(|cx| {
        assert_eq!(view.read(cx).selected_message_count(), 1);
        assert!(view.read(cx).is_message_selected(ids[last]));
    });

    // Cancel clears the selection and restores the normal chat header.
    cx.update_window(handle.into(), |_, window, cx| {
        window.click("clear-selection", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update(|cx| {
        assert_eq!(view.read(cx).selected_message_count(), 0);
    });

    // Shift-click selects the whole range from the last clicked message.
    cx.update_window(handle.into(), |_, window, cx| {
        window.click(("message-row", last), cx);
        window.click_with_modifiers(("message-row", third_last), Modifiers::shift(), cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update(|cx| {
        let view = view.read(cx);
        assert_eq!(view.selected_message_count(), 3);
        for (index, id) in ids.iter().enumerate().take(last + 1).skip(third_last) {
            assert!(view.is_message_selected(*id), "missing row {index}");
        }
    });

    // Hover reveals the checkbox and clicking it toggles only once.
    cx.update_window(handle.into(), |_, window, cx| {
        window.click("clear-selection", cx);
        window.hover(("message-row", second_last), cx);
        window.render_frame(cx);
        window.click(("message-checkbox", second_last), cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update(|cx| {
        let view = view.read(cx);
        assert_eq!(view.selected_message_count(), 1);
        assert!(view.is_message_selected(ids[second_last]));
    });
}

#[gpui_kit::test]
fn selection_toolbar_copies_and_deletes_selected_messages(cx: &mut TestAppContext) {
    let (handle, view) = mount(cx);
    let (len, second_last_text, last_text, second_last_id, last_id) = cx.update(|cx| {
        let messages = &view.read(cx).store().active_room().messages;
        let len = messages.len();
        (
            len,
            messages[len - 2].text.to_string(),
            messages[len - 1].text.to_string(),
            messages[len - 2].id,
            messages[len - 1].id,
        )
    });
    let last = len - 1;
    let second_last = len - 2;

    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        window.click(("message-row", last), cx);
        window.click(("message-row", second_last), cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle.into(), |_, window, cx| {
        window.click("copy-selected", cx);
    })
    .unwrap();
    cx.run_until_parked();
    let clipboard = cx.update(|cx| {
        cx.read_from_clipboard()
            .and_then(|item| item.text())
            .unwrap_or_default()
    });
    assert_eq!(clipboard, format!("{second_last_text}\n{last_text}"));

    cx.update_window(handle.into(), |_, window, cx| {
        window.click("delete-selected", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update(|cx| {
        let view = view.read(cx);
        assert_eq!(view.selected_message_count(), 0);
        let room = view.store().active_room();
        assert_eq!(room.messages.len(), len - 2);
        assert!(
            !room
                .messages
                .iter()
                .any(|message| { message.id == second_last_id || message.id == last_id })
        );
        assert_eq!(view.message_list().item_count(), len - 2);
        assert_eq!(room.preview, room.messages.last().unwrap().text);
    });
}

#[gpui_kit::test]
fn keyboard_shortcuts_clear_and_delete_selected_messages(cx: &mut TestAppContext) {
    let (handle, view) = mount(cx);
    let (len, last_id) = cx.update(|cx| {
        let messages = &view.read(cx).store().active_room().messages;
        (messages.len(), messages.last().unwrap().id)
    });
    let last = len - 1;

    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        window.click(("message-row", last), cx);
        window.press("escape", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update(|cx| {
        assert_eq!(view.read(cx).selected_message_count(), 0);
        assert_eq!(view.read(cx).store().active_room().messages.len(), len);
    });

    cx.update_window(handle.into(), |_, window, cx| {
        window.click(("message-row", last), cx);
        window.press("delete", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update(|cx| {
        let view = view.read(cx);
        assert_eq!(view.selected_message_count(), 0);
        let room = view.store().active_room();
        assert_eq!(room.messages.len(), len - 1);
        assert!(room.messages.iter().all(|message| message.id != last_id));
        assert_eq!(view.message_list().item_count(), len - 1);
    });
}

#[gpui_kit::test]
fn right_clicking_a_message_opens_actions_and_copies_text(cx: &mut TestAppContext) {
    let (handle, view) = mount(cx);
    let (len, text) = cx.update(|cx| {
        let messages = &view.read(cx).store().active_room().messages;
        (messages.len(), messages.last().unwrap().text.to_string())
    });
    let last = len - 1;

    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        window.right_click(("message-row", last), cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("popup-menu").is_some());
        window.within("popup-menu").click(0usize, cx);
    })
    .unwrap();
    cx.run_until_parked();

    let clipboard = cx.update(|cx| {
        cx.read_from_clipboard()
            .and_then(|item| item.text())
            .unwrap_or_default()
    });
    assert_eq!(clipboard, text);
}

#[gpui_kit::test]
fn composer_budget_tracks_public_and_private_limits(cx: &mut TestAppContext) {
    let (handle, view) = mount(cx);
    let long_text = "a".repeat(3801);

    cx.update_window(handle.into(), |_, window, cx| {
        window.click("composer", cx);
        let input = view.read(cx).input().clone();
        input.update(cx, |state, cx| state.replace_all(long_text, window, cx));
    })
    .unwrap();
    cx.run_until_parked();

    cx.update(|cx| {
        let view = view.read(cx);
        assert_eq!(view.budget().parts, 2);
        assert!(view.budget().exceeded);
        assert!(view.budget().is_exceeded());
        assert_eq!(view.budget().parts_label(), "2 messages");
    });

    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.find("composer-budget-ring").visible());
        assert!(window.find("composer-budget-parts").visible());
    })
    .unwrap();

    cx.update(|cx| {
        view.update(cx, |view, cx| view.set_chat_mode(ChatMode::PrivateDm, cx));
        let budget = view.read(cx).budget();
        assert_eq!(budget.max_plaintext_bytes, 3710);
        assert_eq!(budget.parts, 2);
        assert_eq!(budget.payload_bytes, 91 + 90);
    });
}

#[gpui_kit::test]
fn non_mock_client_starts_with_an_empty_store(cx: &mut TestAppContext) {
    cx.update(gpui_kit::init);
    cx.update(|cx: &mut gpui_kit::App| Theme::change(ThemeMode::Dark, None, cx));

    let mut content = None;
    let handle = cx.open_window(size(px(1180.), px(760.)), |window, cx| {
        let view = cx.new(|cx| {
            ChatView::new_with_options(
                window,
                cx,
                ClientOptions {
                    mock: false,
                    bootstrap: false,
                },
            )
        });
        content = Some(view.clone());
        Root::new(view, window, cx)
    });
    let view = content.expect("window builder ran");

    cx.update(|cx| assert!(view.read(cx).store().is_empty()));

    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.find("message-list").visible());
        window.click("composer", cx);
        window.input("No room yet", cx);
        window.press("enter", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update(|cx| {
        assert!(view.read(cx).store().is_empty());
        assert_eq!(view.read(cx).store().room_count(), 0);
    });
}

#[gpui_kit::test]
fn sponsored_badge_renders_for_standard_and_hides_for_verified_identity(cx: &mut TestAppContext) {
    let (handle, view) = mount(cx);
    let sponsored_visible = cx
        .update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            window.try_find(("sponsored-badge", 1usize)).is_some()
        })
        .unwrap();
    assert!(sponsored_visible);

    cx.update(|cx| {
        view.update(cx, |view, cx| {
            view.set_identity_kind(toloo::protocol::identity::IdentityKind::Personal, cx);
        });
    });
    let sponsored_hidden = cx
        .update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            window.try_find(("sponsored-badge", 1usize)).is_none()
        })
        .unwrap();
    assert!(sponsored_hidden);
}

#[gpui_kit::test]
fn mock_corpus_renders_svg_identity_and_affiliate_badges(cx: &mut TestAppContext) {
    let (handle, _view) = mount(cx);
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(
            observed_rows(window, "identity-badge") >= 5,
            "expected SVG identity badges for all visible non-standard kinds"
        );
        assert!(
            observed_rows(window, "affiliate-badge") >= 1,
            "expected the Depth-3 affiliate mini-badge on a visible message"
        );
    })
    .unwrap();
}

#[gpui_kit::test]
fn mock_wallet_and_custom_authority_warning_render_and_update(cx: &mut TestAppContext) {
    use toloo::api::sparks::{EARNED_HOLD_MS, SparksWalletDelta};
    use toloo::protocol::authority::AuthorityRole;

    let (handle, view) = mount(cx);
    cx.update(|cx| {
        let view = view.read(cx);
        assert_eq!(view.wallet().wallet.purchased_sparks, 750);
        assert_eq!(view.wallet().wallet.earned_available_sparks, 200);
        assert_eq!(view.wallet().wallet.earned_pending_sparks, 1_500);
        assert_eq!(
            view.wallet().wallet.earned_pending_unlock_at_ms,
            1_800_000_000_000 + EARNED_HOLD_MS
        );
        assert_eq!(view.wallet().wallet.sequence, 2);
        assert_eq!(
            view.authorities()
                .keys_for(AuthorityRole::DirectoryCurator)
                .count(),
            2
        );
        let warning = view.authority_warning().expect("custom authority warning");
        assert!(warning.contains("DirectoryCurator"));
        assert!(warning.contains("verify the key fingerprint"));
    });

    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        for id in [
            "sparks-wallet",
            "sparks-purchased",
            "sparks-earned-available",
            "sparks-earned-pending",
            "sparks-pending-unlock",
            "authority-warning",
        ] {
            assert!(window.find(id).visible(), "{id} should be visible");
        }
        assert!(window.find("sparks-wallet").bounds().size.width > px(0.));
        assert!(window.find("authority-warning").bounds().size.height > px(0.));
    })
    .unwrap();

    cx.update(|cx| {
        view.update(cx, |view, cx| {
            view.apply_wallet_delta(
                &SparksWalletDelta {
                    subject_pubkey: [0x24; 32],
                    sequence: 3,
                    purchased_delta: -50,
                    earned_available_delta: 25,
                    earned_pending_delta: 0,
                    earned_pending_unlock_at_ms: None,
                },
                cx,
            )
            .unwrap();
            let key = [0x66; 32];
            let key_hex = toloo::api::encode_hex(&key);
            let warning = view
                .add_custom_authority(AuthorityRole::Moderator, key, &key_hex, cx)
                .unwrap();
            assert!(warning.contains("Moderator"));
            view.remove_custom_authority(AuthorityRole::Moderator, &key, cx)
                .unwrap();
            assert_eq!(view.authority_warning(), None);
        });
        let view = view.read(cx);
        assert_eq!(view.wallet().wallet.purchased_sparks, 700);
        assert_eq!(view.wallet().wallet.earned_available_sparks, 225);
        assert_eq!(view.wallet().wallet.sequence, 3);
    });

    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.find("sparks-purchased").visible());
        assert!(window.try_find("authority-warning").is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn standalone_sticker_message_with_empty_body_renders_media_without_empty_caption(
    cx: &mut TestAppContext,
) {
    use toloo::client::data::MessageMedia;
    let (handle, view) = mount(cx);
    let (room_index, message_id, message_index) = cx.update(|cx| {
        let store = view.read(cx).store();
        let room = store.active_room();
        let index = room.messages.len() - 1;
        (store.active_index(), room.messages[index].id, index)
    });
    let thumbhash = toloo::protocol::encode_thumbhash_rgba(
        2,
        2,
        &[
            255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 255, 255,
        ],
    )
    .unwrap();
    let media = MessageMedia {
        media_kind: 5,
        blake3_hash: [0x24; 32],
        thumbhash,
        alt: "Sticker".to_owned(),
    };
    cx.update(|cx| {
        view.update(cx, |view, cx| {
            view.set_message_media(room_index, message_id, Some(media.clone()), Some(""), cx);
        });
    });
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find(("message-media", message_index)).is_some());
        assert!(window.try_find(("message-text", message_index)).is_none());
    })
    .unwrap();
    // With a caption, both media and Text render in the same bubble.
    cx.update(|cx| {
        view.update(cx, |view, cx| {
            view.set_message_media(
                room_index,
                message_id,
                Some(media),
                Some("caption text"),
                cx,
            );
        });
    });
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find(("message-media", message_index)).is_some());
        assert!(window.try_find(("message-text", message_index)).is_some());
    })
    .unwrap();
}

#[test]
fn profile_badge_projection_expires_gracefully_to_standard() {
    use toloo::client::ui::effective_profile_badge;
    use toloo::protocol::identity::IdentityKind;
    use toloo::protocol::primitives::VerificationBadge;

    let badge = VerificationBadge {
        has_issuer_sig: true,
        issued_at_ms: 100,
        expires_at_ms: 1_000,
        has_org_sig: true,
        affiliate_issued_at_ms: 200,
        affiliate_expires_at_ms: 800,
        ..VerificationBadge::default()
    };
    assert_eq!(
        effective_profile_badge(IdentityKind::Personal, &badge, 500),
        (IdentityKind::Personal, "affiliated")
    );
    assert_eq!(
        effective_profile_badge(IdentityKind::Personal, &badge, 900),
        (IdentityKind::Personal, "verified")
    );
    assert_eq!(
        effective_profile_badge(IdentityKind::Personal, &badge, 1_001),
        (IdentityKind::Standard, "standard")
    );
}

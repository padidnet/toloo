use gpui_kit::base::Root;
use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::prelude::*;
use gpui_kit::test::{TestInput, TestQueryExt, TestWindowExt};
use gpui_kit::{
    App, ElementId, ElementInputHandler, Entity, ScrollDelta, TestAppContext, Window, WindowHandle,
    point, px, size,
};
use toloo::bidi::Direction;
use toloo::ui::ChatView;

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

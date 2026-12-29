use gpui_kit::base::Root;
use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::prelude::*;
use gpui_kit::test::TestWindowExt;
use gpui_kit::{App, Entity, TestAppContext, WindowHandle, px, size};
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

use std::time::{Duration, Instant};

use gpui_kit::base::Root;
use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::prelude::*;
use gpui_kit::test::{TestQueryExt, TestWindowExt};
use gpui_kit::{App, ElementId, Entity, TestAppContext, Window, WindowHandle, px, size};
use toloo::client::ui::ChatView;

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

fn average_ms(samples: &[Duration]) -> f64 {
    let total: f64 = samples
        .iter()
        .map(|sample| sample.as_secs_f64() * 1000.0)
        .sum();
    total / samples.len() as f64
}

fn p95_ms(samples: &[Duration]) -> f64 {
    let mut sorted = samples.to_vec();
    sorted.sort();
    let index = ((sorted.len() as f64 - 1.0) * 0.95).round() as usize;
    sorted[index].as_secs_f64() * 1000.0
}

fn max_ms(samples: &[Duration]) -> f64 {
    samples
        .iter()
        .map(|sample| sample.as_secs_f64() * 1000.0)
        .fold(0.0_f64, f64::max)
}

#[gpui_kit::test]
fn scrolling_and_room_switches_stay_within_frame_budget(cx: &mut TestAppContext) {
    let debug = cfg!(debug_assertions);
    let scroll_frames = if debug { 8 } else { 240 };
    let switch_samples = if debug { 4 } else { 40 };
    let send_samples = if debug { 4 } else { 30 };

    let (handle, view) = mount(cx);
    let list = cx.update(|cx| view.read(cx).message_list().clone());

    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
    })
    .unwrap();
    cx.run_until_parked();

    let (visible_rooms, visible_messages) = cx
        .update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            (
                observed_rows(window, "room-row"),
                observed_rows(window, "message-row"),
            )
        })
        .unwrap();

    let mut scroll_durations = Vec::with_capacity(scroll_frames);
    cx.update_window(handle.into(), |_, window, cx| {
        // Warm up layout/shaping and move away from the tail so scroll_by
        // actually shifts the viewport on every sample.
        list.scroll_by(px(-120.));
        window.render_frame(cx);
        for _ in 0..3 {
            list.scroll_by(px(-120.));
            window.render_frame(cx);
        }

        for frame in 0..scroll_frames {
            let delta = if frame % 2 == 0 { px(-120.) } else { px(120.) };
            let started = Instant::now();
            list.scroll_by(delta);
            window.render_frame(cx);
            scroll_durations.push(started.elapsed());
        }
    })
    .unwrap();

    let mut switch_durations = Vec::with_capacity(switch_samples);
    for sample in 0..switch_samples {
        let row = if sample % 2 == 0 { 3usize } else { 5usize };
        let started = Instant::now();
        cx.update_window(handle.into(), |_, window, cx| {
            window.click(("room-row", row), cx);
        })
        .unwrap();
        cx.run_until_parked();
        switch_durations.push(started.elapsed());
    }

    let mut send_durations = Vec::with_capacity(send_samples);
    for sample in 0..send_samples {
        let text = format!("perf message {sample} 🚀");
        cx.update_window(handle.into(), |_, window, cx| {
            view.update(cx, |view, cx| {
                let input = view.input().clone();
                input.update(cx, |state, cx| state.set_value(text.clone(), window, cx));
            });
        })
        .unwrap();

        let started = Instant::now();
        cx.update_window(handle.into(), |_, window, cx| {
            window.press("enter", cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
        })
        .unwrap();
        send_durations.push(started.elapsed());
    }
    cx.run_until_parked();

    let scroll_avg = average_ms(&scroll_durations);
    let scroll_p95 = p95_ms(&scroll_durations);
    let switch_avg = average_ms(&switch_durations);
    let send_avg = average_ms(&send_durations);
    let profile = if debug { "debug" } else { "release" };

    println!(
        "PERF profile={profile} visible_rooms={visible_rooms} visible_messages={visible_messages} scroll_samples={} scroll_avg_ms={scroll_avg:.3} scroll_p95_ms={scroll_p95:.3} scroll_max_ms={:.3} switch_samples={} switch_avg_ms={switch_avg:.3} switch_p95_ms={:.3} send_samples={} send_avg_ms={send_avg:.3} send_p95_ms={:.3}",
        scroll_durations.len(),
        max_ms(&scroll_durations),
        switch_durations.len(),
        p95_ms(&switch_durations),
        send_durations.len(),
        p95_ms(&send_durations),
    );

    let (scroll_budget, switch_budget, send_budget) = if debug {
        (400.0, 2_000.0, 2_000.0)
    } else {
        (4.0, 10.0, 10.0)
    };

    assert!(
        scroll_avg <= scroll_budget,
        "average scroll frame {scroll_avg:.3} ms exceeded {scroll_budget:.1} ms budget"
    );
    assert!(
        scroll_p95 <= scroll_budget * 2.0,
        "p95 scroll frame {scroll_p95:.3} ms exceeded {:.1} ms budget",
        scroll_budget * 2.0
    );
    assert!(
        switch_avg <= switch_budget,
        "average room switch {switch_avg:.3} ms exceeded {switch_budget:.1} ms budget"
    );
    assert!(
        send_avg <= send_budget,
        "average send {send_avg:.3} ms exceeded {send_budget:.1} ms budget"
    );
    assert!(visible_rooms > 0 && visible_rooms < 20);
    assert!(visible_messages > 0 && visible_messages < 25);
}

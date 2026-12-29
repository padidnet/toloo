use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::prelude::*;
use gpui_kit::*;
use toloo::client::ui::{ChatView, ClientOptions};

fn main() {
    let mut mock = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--mock" => mock = true,
            "-h" | "--help" => {
                println!(
                    "toloo — blazing-fast, text-first chat client\n\nUsage: toloo [--mock]\n\nOptions:\n  --mock       Launch with the deterministic offline mock corpus\n  -h, --help   Show this help message\n"
                );
                return;
            }
            other => {
                eprintln!("error: unknown option `{other}`");
                std::process::exit(2);
            }
        }
    }

    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(move |cx| {
            gpui_kit::init(cx);
            Theme::change(ThemeMode::Dark, None, cx);
            cx.activate(true);

            let bounds = Bounds::centered(None, size(px(1180.), px(760.)), cx);
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    window_min_size: Some(size(px(820.), px(560.))),
                    ..Default::default()
                },
                cx,
                move |window, cx| {
                    cx.new(|cx| ChatView::new_with_options(window, cx, ClientOptions { mock }))
                },
            )
            .detach_and_log_err(cx);
        });
}

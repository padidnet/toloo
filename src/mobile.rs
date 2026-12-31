//! Android and iOS entry points for the Toloo GPUI client.
//!
//! Both hosts run the same [`ChatView`] with the official GPUI 0.3 platform
//! supplied by the pinned `gpui-mobile` revision. Desktop `gpui_kit::application()`
//! is intentionally not used on mobile; each host provides its own platform and
//! drives the native lifecycle.

use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::prelude::*;
use gpui_kit::*;

use crate::client::ui::{ChatView, ClientOptions};

/// Register the Toloo application callback, initialize GPUI Kit, and open the
/// fullscreen chat window. Called from both the Android and iOS entry points.
fn open_chat(cx: &mut App) {
    #[cfg(target_os = "android")]
    register_android_fonts(cx);

    gpui_kit::init(cx);
    gpui_mobile::set_system_chrome(&gpui_mobile::SystemChromeStyle {
        status_bar_color: Some(0x0A0F15),
        status_bar_style: gpui_mobile::StatusBarContentStyle::Light,
        navigation_bar_color: Some(0x0D141D),
    });
    Theme::change(ThemeMode::Dark, None, cx);

    let open = gpui_kit::open_window(
        WindowOptions {
            window_bounds: None,
            ..Default::default()
        },
        cx,
        |window, cx| {
            cx.new(|cx| {
                ChatView::new_with_options(
                    window,
                    cx,
                    ClientOptions {
                        mock: false,
                        bootstrap: true,
                    },
                )
            })
        },
    );
    open.detach_and_log_err(cx);
    cx.activate(true);
}

/// Register the bundled Noto script fonts before any layout caches are built.
///
/// `gpui-mobile` only probes a fixed set of `/system/fonts` paths, which misses
/// Persian/Arabic/Urdu (`NotoNaskhArabic`), Devanagari (`NotoSansDevanagari`
/// `.ttf` vs `.otf`), Bengali, and Tamil on many Android devices. The APK
/// ships these fonts under `assets/fonts`, and GPUI reads them into Cosmic Text
/// so fallback shaping works regardless of vendor system font paths.
#[cfg(target_os = "android")]
fn register_android_fonts(cx: &mut App) {
    use std::borrow::Cow;
    use std::ffi::CString;

    const BUNDLED_FONTS: &[&str] = &[
        "fonts/NotoSans-Regular.ttf",
        "fonts/NotoSansArabic-Regular.ttf",
        "fonts/NotoSansDevanagari-Regular.ttf",
        "fonts/NotoSansBengali-Regular.ttf",
        "fonts/NotoSansTamil-Regular.ttf",
        "fonts/NotoSansHebrew-Regular.ttf",
        "fonts/NotoSansThai-Regular.ttf",
    ];

    let Some(app) = gpui_mobile::android::jni::android_app() else {
        log::warn!("AndroidApp unavailable; bundled script fonts were not registered");
        return;
    };
    let asset_manager = app.asset_manager();
    let mut fonts: Vec<Cow<'static, [u8]>> = Vec::with_capacity(BUNDLED_FONTS.len());

    for path in BUNDLED_FONTS {
        let Ok(c_path) = CString::new(*path) else {
            continue;
        };
        let Some(mut asset) = asset_manager.open(&c_path) else {
            log::warn!("bundled font asset missing: {path}");
            continue;
        };
        match asset.buffer() {
            Ok(bytes) => {
                log::info!("loading bundled font {path} ({} bytes)", bytes.len());
                fonts.push(Cow::Owned(bytes.to_vec()));
            }
            Err(error) => {
                log::warn!("failed to read bundled font {path}: {error}");
            }
        }
    }

    if !fonts.is_empty()
        && let Err(error) = cx.text_system().add_fonts(fonts)
    {
        log::error!("failed to register bundled Android fonts: {error}");
    }
}

// ── Android ──────────────────────────────────────────────────────────────────

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub fn android_main(app: android_activity::AndroidApp) {
    android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(log::LevelFilter::Info)
            .with_tag("toloo"),
    );

    gpui_mobile::android::jni::install_panic_hook();
    log::info!("Toloo {} Android entry", env!("CARGO_PKG_VERSION"));

    let _platform = gpui_mobile::android::jni::init_platform(&app);
    let Some(shared) = gpui_mobile::android::jni::shared_platform() else {
        log::error!("android_main: AndroidPlatform was not initialized");
        return;
    };

    Application::with_platform(shared.into_rc())
        .with_assets(gpui_kit::assets::Assets)
        .run(|cx: &mut App| {
            open_chat(cx);
        });
}

// ── iOS ──────────────────────────────────────────────────────────────────────

#[cfg(target_os = "ios")]
struct NsLogLogger;

#[cfg(target_os = "ios")]
impl log::Log for NsLogLogger {
    fn enabled(&self, _metadata: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        let message = format!(
            "[{}] {}: {}",
            record.level(),
            record.target(),
            record.args()
        );
        nslog(&message);
    }

    fn flush(&self) {}
}

#[cfg(target_os = "ios")]
static NS_LOG_LOGGER: NsLogLogger = NsLogLogger;

#[cfg(target_os = "ios")]
fn nslog(message: &str) {
    use objc2::runtime::AnyObject;
    use objc2::{class, msg_send};

    unsafe {
        unsafe extern "C" {
            fn NSLog(format: *mut AnyObject, ...);
        }

        let message = std::ffi::CString::new(message).unwrap_or_default();
        let format = std::ffi::CString::new("%@").unwrap_or_default();
        let ns_message: *mut AnyObject = msg_send![class!(NSString), alloc];
        let ns_message: *mut AnyObject =
            msg_send![ns_message, initWithUTF8String: message.as_ptr()];
        let ns_format: *mut AnyObject = msg_send![class!(NSString), alloc];
        let ns_format: *mut AnyObject = msg_send![ns_format, initWithUTF8String: format.as_ptr()];
        NSLog(ns_format, ns_message);
    }
}

/// C entry point called by the UIKit host from `GPIOChatView.init` before
/// `gpui_ios_run_demo()` starts the embedded GPUI application.
#[cfg(target_os = "ios")]
#[unsafe(no_mangle)]
pub extern "C" fn gpui_ios_register_app() {
    let _ = log::set_logger(&NS_LOG_LOGGER).map(|()| log::set_max_level(log::LevelFilter::Info));
    std::panic::set_hook(Box::new(|info| {
        nslog(&format!("Toloo panic: {info}"));
    }));

    gpui_mobile::ios::ffi::set_app_callback_with_assets(
        gpui_kit::assets::Assets,
        Box::new(|cx: &mut App| {
            open_chat(cx);
        }),
    );
}

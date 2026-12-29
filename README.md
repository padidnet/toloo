# Toloo

Toloo is a fresh, text-first chat client built with [GPUI](https://gpui.rs) through [`gpui-kit`](https://gpui-kit.com). It is designed around one priority: text chat should open rooms and scroll through history without the UI getting in the way.

This first milestone is a standalone desktop client backed by a deterministic in-memory mock corpus. No old client code is imported, and no network connection is required.

## What is in this milestone

- **150 mock rooms across 30 languages** — English, Persian, Chinese, Arabic, French, Spanish, German, Portuguese, Russian, Japanese, Korean, Hindi, Urdu, Turkish, Italian, Dutch, Polish, Ukrainian, Hebrew, Indonesian, Vietnamese, Thai, Greek, Swedish, Czech, Romanian, Swahili, Bengali, Tamil, and Azerbaijani.
- **120 native-language rooms + 30 mixed-language global rooms.** Every language has four native-only rooms and one multilingual lounge.
- **RTL and bidi coverage.** Persian, Arabic, Urdu, and Hebrew rooms include right-to-left messages plus deliberate LTR+RTL mixed messages. Mixed rooms combine scripts as well.
- **Emoji coverage.** Every room contains at least one single-emoji message and at least one inline-emoji message.
- **Local sending.** Type in the composer and press `Enter` (or click **Send**) to append a message to the active room. The room preview, timestamp, and message list update immediately. Empty messages are ignored.
- **Virtualized lists everywhere.** The 150-room sidebar is a fixed-height `uniform_list`. The message history uses GPUI's variable-height `list` with bottom alignment and `FollowMode::Tail`, so only visible messages are rendered and new messages keep the view pinned to the bottom.
- **Precomputed summaries.** Room titles, previews, timestamps, avatars, membership counts, and direction flags are stored once instead of being recalculated on every frame.
- **Lightweight typing path.** Typing only updates the composer `InputState`; the chat view subscribes to `InputEvent::PressEnter` so keystrokes do not re-render the room list or message history.
- **RTL-aware bubbles.** First-strong-character detection decides message direction; RTL bodies are right-aligned inside bubbles and shaped by GPUI's text system.

## Run

Requirements: a recent stable Rust toolchain and the GPUI native dependencies for your platform (on Debian/Ubuntu: `build-essential`, `pkg-config`, `libfontconfig-dev`, `libwayland-dev`, `libx11-xcb-dev`, `libxcb-randr0-dev`, `libxcb-xfixes0-dev`, `libxkbcommon-dev`, `libxkbcommon-x11-dev`).

```bash
cargo run --release
```

## Test

All checks run through GitHub Actions; see `.github/workflows/ci.yml`.

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

The test suite covers:

- Unicode direction detection, emoji detection, and mixed-script detection.
- Corpus invariants: room count, language count, per-room message count, unique IDs, single-emoji messages, inline emoji, RTL+LTR coverage, mixed-language room coverage, and deterministic generation.
- Room selection, unread clearing, local sending, whitespace-only rejection, preview updates, RTL outgoing messages, and room isolation.
- Headless GPUI interaction tests for switching rooms, typing, pressing Enter to send, and clearing the composer.

## Layout

The crate stays deliberately small and flat:

| File | Role |
| --- | --- |
| `src/main.rs` | Desktop entry point, theme initialization, window creation. |
| `src/lib.rs` | Library surface used by the binary and integration tests. |
| `src/theme.rs` | Dark palette and avatar tones. |
| `src/bidi.rs` | Unicode first-strong direction helpers and emoji detection. |
| `src/data.rs` | Language packs, deterministic mock generator, message and room types. |
| `src/store.rs` | `ChatStore`: room selection, local sends, summary updates. |
| `src/ui.rs` | `ChatView`: sidebar, header, virtualized message list, composer. |
| `tests/chat_view.rs` | Headless GPUI UI interaction tests. |

## Design notes

- **One dependency:** `gpui-kit` is the only application dependency. It bundles GPUI, GPUI Base, GPUI Component, and assets behind a single facade.
- **Fixed-height room rows:** each sidebar row is exactly `78px` high, which keeps `uniform_list` layout O(visible rows).
- **Variable-height message rows:** bubbles wrap naturally, and `ListState` measures only the visible range plus a small overdraw.
- **Incremental updates:** sending a message splices exactly one item into `ListState` (`splice(old..old, 1)`) and re-engages tail following instead of resetting the entire list. Switching rooms resets the list with a uniform height hint and tail-follows the newest message.
- **Stable mock data:** generation uses a small SplitMix64 PRNG with fixed seeds, so rooms, messages, emoji placement, and timestamps are identical on every run.

## Roadmap

1. **Desktop mock milestone (this repo state):** finish visual polish and real-device performance measurements.
2. **Protocol milestone:** connect `ChatStore` to the Toloo protocol with incremental room/message sync while keeping the rendering model unchanged.
3. **Mobile + web:** validate GPUI's IME, RTL shaping, and frame pacing on Android/iOS, and evaluate the mini-app web renderer separately before committing to a single mobile stack.

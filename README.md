# Toloo

Toloo is a fresh, text-first chat client built with [GPUI](https://gpui.rs) through [`gpui-kit`](https://gpui-kit.com). It is designed around one priority: text chat should open rooms and scroll through history without the UI getting in the way.

This first milestone is a standalone desktop client backed by a deterministic in-memory mock corpus. No old client code is imported, and no network connection is required.

## What is in this milestone

- **150 mock rooms across 30 languages** — English, Persian, Chinese, Arabic, French, Spanish, German, Portuguese, Russian, Japanese, Korean, Hindi, Urdu, Turkish, Italian, Dutch, Polish, Ukrainian, Hebrew, Indonesian, Vietnamese, Thai, Greek, Swedish, Czech, Romanian, Swahili, Bengali, Tamil, and Azerbaijani.
- **120 native-language rooms + 30 mixed-language global rooms.** Every language has four native-only rooms and one multilingual lounge.
- **RTL and bidi coverage.** Persian, Arabic, Urdu, and Hebrew rooms include right-to-left messages plus deliberate LTR+RTL mixed messages. Mixed rooms combine scripts as well.
- **Emoji coverage.** Every room contains at least one single-emoji message and at least one inline-emoji message.
- **Local sending.** Type in the composer and press `Enter` (or click **Send**) to append a message to the active room. The room preview, timestamp, and message list update immediately. Empty messages are ignored.
- **Selectable message text.** Message bodies use native GPUI text selection, so dragging selects partial text inside a message (or across visible messages) and copies it with the platform copy shortcut.
- **Message multi-selection.** Click messages to toggle selection, Shift-click to select a contiguous range, or hover a row to reveal its checkbox. Selected messages show a highlighted row/bubble and a selection toolbar with **Cancel**, **Copy**, and **Delete** actions.
- **Message actions and shortcuts.** Right-click any message for a context menu with copy, select/deselect, and bulk-selection actions. `Escape` clears selection, `Delete`/`Backspace` deletes selected messages, and the platform copy shortcut copies selected messages.
- **Virtualized lists everywhere.** The 150-room sidebar is a fixed-height `uniform_list`. The message history uses GPUI's variable-height `list` with bottom alignment and `FollowMode::Tail`, so only visible messages are rendered and new messages keep the view pinned to the bottom.
- **Precomputed summaries.** Room titles, previews, timestamps, avatars, membership counts, direction flags, language badges, header/row metadata, and sender initials are stored once instead of being recalculated on every frame.
- **Lightweight typing path.** Typing only updates the composer `InputState`; the chat view subscribes to `InputEvent::PressEnter` so keystrokes do not re-render the room list or message history.
- **RTL-aware bubbles.** First-strong-character detection decides message direction; RTL bodies are right-aligned inside bubbles and shaped by GPUI's text system.
- **IME-safe composition.** Composer composition text is handled by `InputState`; preedit remains local to the composer and only a committed message on `Enter` or **Send** appends to the room.

## Run

Requirements: a recent stable Rust toolchain and the GPUI native dependencies for your platform (on Debian/Ubuntu: `build-essential`, `pkg-config`, `libfontconfig-dev`, `libwayland-dev`, `libx11-xcb-dev`, `libxcb-randr0-dev`, `libxcb-xfixes0-dev`, `libxkbcommon-dev`, `libxkbcommon-x11-dev`).

```bash
cargo run --release
```

## Install on Arch Linux

Toloo is distributed as the signed `toloo-bin` package from the [Paddi.net Arch Linux repository](https://github.com/padidnet/packages-archlinux):

```bash
curl -fsSL https://padidnet.github.io/packages-archlinux/padidnet.asc | sudo pacman-key --add -
sudo pacman-key --lsign-key AD498A4ABC52213509261D7B92BEAFCA822B21ED
curl -fsSL https://padidnet.github.io/packages-archlinux/add-repo.sh | sudo bash
sudo pacman -Syu toloo-bin
```

The repository setup script is idempotent and skips adding `[padidnet]` to `/etc/pacman.conf` when an active section is already configured.

## Test

All checks run through GitHub Actions; see `.github/workflows/ci.yml`. The `quality` job runs the formatting, lint, and test gates; the `performance` job runs the release-profile frame-budget gate and uploads a `perf-report` artifact.

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --release --locked --test performance -- --nocapture
```

The test suite covers:

- Unicode direction detection, emoji detection, and mixed-script detection.
- Corpus invariants: room count, language count, per-room message count, unique IDs, single-emoji messages, inline emoji, RTL+LTR coverage, mixed-language room coverage, precomputed display fields, and deterministic generation.
- Room selection, unread clearing, local sending, whitespace-only rejection, preview updates, RTL outgoing messages, room isolation, and message deletion preview/time updates.
- Message text selection and copy, multi-select click/hover/checkbox/shift-range behavior, selection toolbar copy/delete, keyboard shortcuts, and the message context menu.
- Headless GPUI interaction tests for switching rooms, typing, pressing Enter to send, clicking Send, Shift+Enter/empty-message behavior, and clearing the composer.
- IME composition tests: marked Japanese preedit stays in the composer without sending; committed text sends only on Enter.
- List virtualization assertions: only visible room and message rows register in the frame, and the message viewport occupies the space between header and composer.
- Scroll/follow behavior: scrolling up pauses tail follow, scrolling back to the bottom resumes it, and switching rooms resets the message list to the new room's tail.
- Release-profile performance gate in `tests/performance.rs`.

## Layout

The crate stays deliberately small and flat:

| File | Role |
| --- | --- |
| `src/main.rs` | Desktop entry point, theme initialization, window creation. |
| `src/lib.rs` | Library surface used by the binary and integration tests. |
| `src/theme.rs` | Dark palette and avatar tones. |
| `src/bidi.rs` | Unicode first-strong direction helpers and emoji detection. |
| `src/data.rs` | Language packs, deterministic mock generator, message and room types. |
| `src/store.rs` | `ChatStore`: room selection, local sends, message deletion, summary updates. |
| `src/ui.rs` | `ChatView`: sidebar, header/selection toolbar, virtualized message list, message selection/actions, composer. |
| `tests/chat_view.rs` | Headless GPUI UI interaction, IME, virtualization, and scroll tests. |
| `tests/performance.rs` | Headless frame-budget benchmarks for scroll, room switch, and send. |

## Design notes

- **One dependency:** `gpui-kit` is the only application dependency. It bundles GPUI, GPUI Base, GPUI Component, and assets behind a single facade.
- **Fixed-height room rows:** each sidebar row is exactly `78px` high, which keeps `uniform_list` layout O(visible rows).
- **Variable-height message rows:** bubbles wrap naturally, and `ListState` measures only the visible range plus a small overdraw.
- **Incremental updates:** sending a message splices exactly one item into `ListState` (`splice(old..old, 1)`) and re-engages tail following instead of resetting the entire list. Switching rooms resets the list with a uniform height hint and tail-follows the newest message.
- **Stable mock data:** generation uses a small SplitMix64 PRNG with fixed seeds, so rooms, messages, emoji placement, and timestamps are identical on every run.

## Performance evidence

The release-performance job builds with the optimized release profile and runs headless GPUI tests that measure complete render/layout/text-shaping frames without a GPU rasterizer. On the GitHub Actions Ubuntu 24.04 runner (2026-12-29, run `52500976535`):

| Measurement | Result |
| --- | --- |
| Registered room rows / message rows per frame | 9 / 8 out of 150 rooms and up to 40 messages |
| Message scroll frame, average (240 samples) | 0.500 ms |
| Message scroll frame, p95 / max | 0.519 ms / 0.571 ms |
| Room switch including pointer dispatch and full frames, average (40 samples) | 2.523 ms |
| Local message send end-to-end including composer clear and frame, average (30 samples) | 2.071 ms |

Release gates in `tests/performance.rs` fail if average scroll frames exceed 4 ms (p95 over 8 ms), or if average room switches or sends exceed 10 ms. These numbers cover CPU-side GPUI rendering, layout, shaping, and state updates in a headless harness; they do not measure GPU presentation or real-device frame pacing. Physical desktop/mobile devices must still be checked before making hardware-specific FPS claims. The report is uploaded as the `perf-report` artifact for every CI run.

## Release

Pushing a `v*` tag runs `.github/workflows/release.yml`. The workflow builds and packages release binaries for Linux x86_64, macOS x86_64 (runs on Apple Silicon via Rosetta 2), and Windows x86_64. As soon as the Linux build finishes, `publish-linux` creates (or updates) the GitHub release with the Linux archive and generated release notes, and the `sync-arch-package` job immediately updates the Arch package. macOS and Windows builds run in parallel as best-effort extras; if they succeed, `publish-extras` attaches their archives to the existing release, and if they fail or get cancelled due to runner pressure, the Linux release and Arch package still complete:

```bash
git tag v0.1.0
git push origin v0.1.0
```

Expected assets: `toloo-v0.1.0-linux-x86_64.tar.gz`, `toloo-v0.1.0-macos-x86_64.tar.gz`, and `toloo-v0.1.0-windows-x86_64.zip`.

The `sync-arch-package` job calls `.github/workflows/update-arch-package.yml` with a write-enabled deploy key (`PACKAGES_ARCHLINUX_DEPLOY_KEY`). It updates `toloo-bin`'s version and checksums in `padidnet/packages-archlinux` as soon as the Linux release asset exists, pushes the commit as `padidadmin`, and that push triggers the signed Arch package build, Pages deployment, and live installation verification.

## Roadmap

1. **Desktop mock milestone (this repo state):** finish visual polish and real-device performance measurements.
2. **Protocol milestone:** connect `ChatStore` to the Toloo protocol with incremental room/message sync while keeping the rendering model unchanged.
3. **Mobile + web:** validate GPUI's IME, RTL shaping, and frame pacing on Android/iOS, and evaluate the mini-app web renderer separately before committing to a single mobile stack.

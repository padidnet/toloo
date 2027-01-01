# Toloo

Toloo is a fresh, text-first chat client built with [GPUI](https://gpui.rs) through [`gpui-kit`](https://gpui-kit.com). It is designed around one priority: text chat should open rooms and scroll through history without the UI getting in the way.

The crate now has two binary targets from day one: the GPUI desktop client (`toloo`) behind the default `client` feature, and the bare-metal Linux/OpenWrt relay (`toloo-server`) behind the optional `server` feature. The codebase is split into independently versioned layers: the data protocol in `src/protocol/`, the relay request/API layer in `src/api/`, and the Toloo Stealth Transport in `src/transport/`. No old client code is imported.

The client starts with no data by default; pass `--mock` to launch the standalone deterministic in-memory mock corpus for UI/hardware testing.

## What is in this milestone

- **150 mock rooms across 30 languages** — English, Persian, Chinese, Arabic, French, Spanish, German, Portuguese, Russian, Japanese, Korean, Hindi, Urdu, Turkish, Italian, Dutch, Polish, Ukrainian, Hebrew, Indonesian, Vietnamese, Thai, Greek, Swedish, Czech, Romanian, Swahili, Bengali, Tamil, and Azerbaijani.
- **120 native-language rooms + 30 mixed-language global rooms.** Every language has four native-only rooms and one multilingual lounge.
- **RTL and bidi coverage.** Persian, Arabic, Urdu, and Hebrew rooms include right-to-left messages plus deliberate LTR+RTL mixed messages. Mixed rooms combine scripts as well.
- **Emoji coverage.** Every room contains at least one single-emoji message and at least one inline-emoji message.
- **Local sending.** Type in the composer and press `Enter` (or click **Send**) to append a message to the active room. The room preview, timestamp, and message list update immediately. Empty messages are ignored.
- **Live byte-budget ring.** The composer shows a circular budget indicator above **Send**. It counts UTF-8 bytes (3,796 B plaintext + 4 B Message framing per public message; 3,710 B plaintext + 4 B Message framing + 6 B Private inner header + 80 B crypto overhead per encrypted DM), turns amber above 88%, turns red when a message needs multiple parts, and reports the part count.
- **Local redb storage backend.** `LocalStore` persists identity keys, cached X25519 pair keys, TOFU pins, room message rows, and byte-offset sync cursors in a 4 KiB page-aligned redb B-tree.
- **Relay storage and routing core.** `StoragePool` pre-allocates and maps `pool.dat` with `fallocate`/`mmap2`, appends fixed-header envelopes, strictly upgrades EVENT lifecycle depth in-place, zero-overwrites HardBan/expired-status payloads in-place while preserving slot alignment, and maintains a flat `Box<[u64]>` Struct-of-Arrays index with `index.snap` checkpoints. `Router` enforces device-slot limits (4 per identity for `--profile server`, 2 for `--profile router`), LRU eviction, global u32 room/peer aliases, and a 60-second Bloom replay filter.
- **Toloo Stealth Transport.** The transport layer lives in `src/transport/` with its own name and version (`TOLOO_TRANSPORT_NAME`, `TOLOO_TRANSPORT_VERSION`), independent from the data protocol. `toloo-server keygen` creates per-relay magic headers H1..H4, S1/S2 padding lengths, junk packet settings, and a benign mimic template embedded in a `fanak://relay/...` invite URI. `toloo-server uri` reprints the URI from a key file. The transport implements Noise_IKpsk2, junk pre-packets, silent scanner drops, handshake response timestamps, multiplexed frame headers with masked TCP lengths, RESUME/SYNC_SLICE codecs, UDP + TCP listeners, and an optional `--tui` ratatui dashboard.
- **Data protocol core.** `src/protocol/` implements the envelope header, event/type registry, BLAKE3 eid/PoW, strict `verify_strict` Ed25519 signatures (public Depth 1/2; Private recipient-ack Depth 3) with domain-separated badges and dual-signed RoomRotate, the Private (`0x0001`) X25519/ChaCha20-Poly1305 wrapper with its 6-byte inner header, sender/recipient/timestamp-bound KDF and domain-separated rotating DM tags, shared `AssetSource`/`Text`/`EntityProfile`/`VerificationBadge`/`MediaAttachment` primitives, unified `Identity`/`DirectoryCatalog`/`ReportPayload` layouts, WebP/TGS validation with RGBA ThumbHash encoding, and live budget math. It has no dependency on the transport or API layers.
- **Selectable message text.** Message bodies use native GPUI text selection, so dragging selects partial text inside a message (or across visible messages) and copies it with the platform copy shortcut.
- **Message multi-selection.** Click messages to toggle selection, Shift-click to select a contiguous range, or hover a row to reveal its checkbox. Selected messages show a highlighted row/bubble and a selection toolbar with **Cancel**, **Copy**, and **Delete** actions.
- **Message actions and shortcuts.** Right-click any message for a context menu with copy, select/deselect, and bulk-selection actions. `Escape` clears selection, `Delete`/`Backspace` deletes selected messages, and the platform copy shortcut copies selected messages.
- **Virtualized lists everywhere.** The 150-room sidebar is a fixed-height `uniform_list`. The message history uses GPUI's variable-height `list` with bottom alignment and `FollowMode::Tail`, so only visible messages are rendered and new messages keep the view pinned to the bottom.
- **Precomputed summaries.** Room titles, previews, timestamps, avatars, membership counts, direction flags, language badges, header/row metadata, and sender initials are stored once instead of being recalculated on every frame.
- **Lightweight typing path.** Typing updates the composer `InputState` and the O(1) integer budget calculation without touching room or message list state.
- **RTL-aware bubbles.** First-strong-character detection decides message direction; RTL bodies are right-aligned inside bubbles and shaped by GPUI's text system.
- **IME-safe composition.** Composer composition text is handled by `InputState`; preedit remains local to the composer and only a committed message on `Enter` or **Send** appends to the room.

## WebAssembly + SolidJS web client

The static web client lives in `web/` and mirrors the GPUI desktop style and
interaction model one-to-one: the same dark palette, 312 px sidebar, 78 px
room rows, 76 px header, bubble treatment, selection toolbar, context menu,
composer byte-budget ring, Spark wallet strip, badges, and virtualized-feeling
150-room / 30-language deterministic mock corpus. Responsive breakpoints adapt
the same layout for desktop (`>= 1200 px`), tablet (`768–1199 px`), and phone
(`<= 767 px`) with a slide-in room drawer and compact single-column chat.

Outbound relay connectivity uses the Rust/wasm32 **Noise_IKpsk2-over-WebSocket**
transport bridge:

- `src/transport/ws_client.rs` is a sans-IO outbound state machine shared by
  native and wasm32 targets. It derives the canonical `/ws/<blake3(pk||psk)>`
  path, sends Noise_IKpsk2 Flight 1 in the first WS binary message, validates
  Flight 2, and seals/opens multiplexed `FrameHeader` frames (including server
  `0xFE` coalesced batches).
- `src/wasm.rs` exports a wasm-bindgen `WasmNoiseWsSession` bridge plus seed/
  identity helpers, canonical API `Hello`/message encoding, and ThumbHash
  preview decoding.
- `web/src/lib/relay.ts` owns the browser `WebSocket` and drives the Rust
  session; the web app's Relay panel opens the socket, performs the handshake,
  sends the canonical API `Hello`, logs encrypted API traffic, and exposes the
  viewer identity/budget controls used by the mock UI.

The wasm feature is target-isolated from native update/TCP/UDP/proxy and
server-only dependencies; `protocol` and `transport` remain free of GPUI/OS
dependencies and the server-only builds remain unchanged.

```bash
# One-shot static web build (requires wasm-bindgen CLI 0.2.131 + Node 22)
./scripts/build-web.sh

# Individual steps
./scripts/build-wasm.sh
cd web && npm ci && npm run build
# Static output: web/dist/
```

## Android + iOS (GPUI mobile)

The `gpui-mobile` backend supplies the native Android (Vulkan/GLES via NDK) and
iOS (Metal via UIKit) platforms for the same `ChatView` used on desktop. The
dependency is pinned to a tested `gpui-mobile` revision that shares official
`gpui = 0.3.0` with `gpui-kit 1.2.0`; the hosts use the current
`Application::with_platform`, `gpui_kit::init`, and fullscreen
`WindowOptions { window_bounds: None, .. }` entry points rather than copying
example code.

- `src/mobile.rs` exports the Android `android_main` entry (cdylib loaded by
  `dev.gpui.mobile.GpuiActivity`) and the iOS `gpui_ios_register_app` callback
  (staticlib linked into the Swift UIKit host).
- `mobile/android/` is a Gradle project packaging `libtoloo.so` into a
  NativeActivity APK (`arm64-v8a`, API 26+). It compiles the Java helpers
  shipped by the pinned `gpui-mobile` checkout from Cargo's git cache.
- `mobile/ios/` is an XcodeGen project embedding GPUI in a Swift UIKit
  container, with a `CADisplayLink` frame source, safe-area/keyboard-aware
  layout, and an unsigned `.ipa` packaging script.
- Mobile layout adapts the same palette and components for phone widths: a
  full-width room drawer opened from the header, compact header/composer
  spacing, wider bubbles, and safe-area insets on both platforms.
- Mobile uses a fixed bottom navigation bar for **Chats, Contacts, Settings,
  and Profile**; top-level pages do not render redundant back or Close buttons,
  and the navigation bar is hidden inside thread/chat views. The chat header
  has a single back arrow on mobile and tapping the avatar/title opens the
  profile panel. Connection state is a small fixed indicator dot in the header
  (details live in Settings) instead of a moving relay footer. While a chat is
  syncing, “Loading new messages…” appears as the subtitle under the chat name;
  cached messages render immediately and never wait on the network or spinner.
  Desktop exposes the same destinations through a menu before the "Toloo"
  sidebar title.
- Local identities are stored under `<state_dir>/identities/`; the identity
  switcher can activate any stored identity or create a new one, and the
  bootstrap worker reconnects with the selected seed.
- The Android APK bundles Noto fallback fonts (Arabic/Persian/Urdu, Devanagari,
  Bengali, Tamil, Hebrew, Thai, Latin/Greek/Cyrillic, and CBDT color emoji)
  and registers them at startup, so complex scripts do not depend on vendor
  `/system/fonts` filenames or take the tofu path.

Prerequisites: Rust stable with `aarch64-linux-android` (Android) or
`aarch64-apple-ios` (iOS), `cargo-ndk`, Android SDK/NDK + JDK 17, and for iOS
macOS + Xcode + `xcodegen` (`brew install xcodegen`).

```bash
# Unsigned release Android APK (arm64-v8a)
./scripts/build-android.sh --release
# Output: mobile/android/app/build/outputs/apk/release/app-release.apk

# Unsigned release iOS .ipa (device arm64)
./scripts/build-ios.sh --release
# Output: mobile/ios/build/toloo-ios-release-unsigned.ipa

# Local debug builds / iOS simulator
./scripts/build-android.sh --debug
./scripts/build-ios.sh --debug --simulator
```

CI jobs `android` and `ios` build these artifacts without signing and upload
`toloo-android-unsigned-apk` and `toloo-ios-unsigned-ipa`. The iOS host is
device-only in CI because the `.ipa` must contain an arm64 device build;
simulator builds remain available locally.

### Android test signing

Android release APKs are signed with the committed test-only keystore
`mobile/android/test-signing.p12` (PKCS#12 alias `toloo-test`), so every
v0.5.5+ release uses the same certificate and installs as an in-place update.
Earlier v0.4.x/v0.5.0/v0.5.1 APKs were signed with a fresh per-runner debug key;
devices with one of those installed must uninstall it once before installing
v0.5.5 or newer. This key is public test material, not a production signing key.

## Hard-coded relay bootstrap

The release clients include a hard-coded bootstrap relay, room/thread catalog,
and private-chat support:

- Relay: `85.17.146.101:55501` over native Stealth TCP (`Noise_IKpsk2`), with SSH-mimic on port `22` through the SSH-aware multiplexer. The previous DE relay at `138.199.236.120` remains available as a fallback.
- The relay URI with public key/PSK/stealth parameters lives in
  `src/bootstrap.rs` as `BOOTSTRAP_RELAY_URI`.
- `BOOTSTRAP_ROOMS` defines 4 rooms (`Community`, `Technology`, `Languages`,
  `Creative`). Each room owns 6 threads from `BOOTSTRAP_CHANNELS` (24 total,
  grouped under the 8 subcategory labels), and every thread has a deterministic
  32-byte stream identity
  (`SHA-256("toloo-bootstrap-channel-v1:<category>/<subcategory>/<channel>")`).
- The default chat listing is a unified, activity-sorted mix of **Rooms** and
  **Privates**. Rooms with multiple threads navigate to a dedicated thread-list
  page in the same sidebar (with a back button); threads sort by server pin
  order (`BOOTSTRAP_PINNED_THREADS`) and then latest activity. The active
  thread per room is persisted in `bootstrap_prefs.txt`.
- Room rows show a preview bubble for the latest active thread (thread name,
  sender, and truncated message tail), while consecutive messages from the same
  sender are visually grouped with deterministic public-key identicon avatars.
  Rooms and threads also use circular deterministic pixel identicons for every
  avatar, including headers and profile panels.
- Optimistic outgoing messages appear immediately as a gray `Sending… waiting
  for relay` bubble until RoomHistory acknowledges the signed envelope; failed
  sends turn into a red-accented `Not delivered — relay did not acknowledge`
  bubble instead of disappearing.
- History pages start with **one-record pagination** via `before_timestamp_ms`
  so the active thread loads 8 messages as tiny request/response exchanges
  rather than one multi-kilobyte response. The client automatically tunes its
  path parameters: it probes larger pages only after a run of fast successes,
  remembers page sizes that timed out so they are never retried on that path,
  backs off to 1-record requests and a 1500ms cadence after a timeout, and
  recovers automatically. No manual `--slow` flag is required; `--slow` remains
  available to force the conservative profile. `--verbose` logs every
  RoomHistory request/response (stream, limit, cursor, records, bytes, elapsed
  ms), adaptive page/limit/timeout/cadence parameters, frame send/receive
  sizes, and send acknowledgement stage.
- **Server payload limits:** `MAX_ENVELOPE_BYTES` (4 KiB) bounds one protocol
  envelope, while `MAX_REPORT_ENVELOPE_BYTES` is 64 KiB for report entries and
  API frames carry a `u16` payload length. WebSocket binary messages may be up
  to `MAX_WS_MESSAGE_BYTES` (512 KiB) with up to 32 coalesced frames. A 7.3 KiB
  RoomHistory response was therefore valid on the server and was not a buffer
  violation; the client now adapts page size because many TCP segments stall on
  lossy paths.
- **Compact, reversible RoomHistory transport:** identity verification and
  steady-state probes use `RoomHistoryIds` (hex EIDs/timestamps only, no
  envelope bytes). Envelopes are fetched in adaptive small byte ranges via
  `RoomHistoryChunk` (starting at 32 bytes, ramping up to 1 KiB on healthy
  links and immediately halving on timeout), so even a path that can only pass
  ~250-byte responses can register and stay online. Page limits, chunk sizes,
  poll cadence, and timeouts all recover upward after sustained successes, so a
  temporary multi-minute degradation does not permanently reduce response
  sizing.
- The composer is a wrapping multi-line editor (12 lines desktop, 6 mobile,
  Enter sends, Shift+Enter inserts a newline) with a merged icon-only send
  action, and loads conversations behind an explicit spinner. Desktop sidebars
  and profile panes are resizable; narrow/portrait desktop and mobile use
  dedicated listing/chat pages with back navigation and Escape/Back handling.
- On launch without `--mock`, the Linux/Android/iOS client connects to the DE
  relay, sends a canonical API `Hello`, registers a signed Standard `Identity`
  envelope, and polls the active thread every ~500 ms for live messages while
  rotating through all room threads and subscribed private chats so sidebar
  previews, timestamps, and unread badges update when new messages arrive.
- Signed Depth-1 text `Message` envelopes are sent to the active thread or
  private stream and verified by fetching them back from the relay before the
  UI marks them accepted. New messages animate into the timeline, and users
  discovered in room histories appear under **Privates** with deterministic
  peer-to-peer private stream IDs.
- Clicking a room/private header, sidebar info button, or message author opens
  a profile panel with room details or the signed Identity envelope's handle,
  display name, kind, public key, and metadata.
- Persistent identity seed/device ID/issued timestamp are stored under the
  platform data/support directory in `bootstrap_identity.txt`; thread
  preferences live in `bootstrap_prefs.txt` (override with
  `TOLOO_BOOTSTRAP_STATE_DIR` for tests). On desktop, startup keeps this
  bootstrap chat identity synchronized with the CLI identity in `toloo.redb`
  (an existing `bootstrap_identity.txt` is preserved and used as the identity
  of record).
- Bootstrap conversations are **local-first**: signed envelopes, resolved
  profiles, private-chat mappings, and the outbox are persisted per identity in
  `bootstrap_cache_<pubkey>.json`. The UI paints cached history, previews, and
  pending/failed outbox bubbles immediately on launch, before any network
  fetch completes. Failed sends stay in the outbox across restarts with
  **Retry** and **Cancel** actions; retries reuse the exact signed envelope/EID
  so an already-delivered message cannot be duplicated. Pending sends
  interrupted by shutdown become failed outbox entries on the next launch.
- Transport dialing tries configured `--proxy-list` SOCKS5/HTTP endpoints,
  then the real-SSH tunnel to the o3 relay on port 22 using the restricted
  `toloo-tunnel` account/key (authorized only for forwarding to the internal
  WebSocket listener; key material lives in `assets/` and
  `src/client/ssh_native.rs`) and runs Noise_IKpsk2-over-WebSocket over that
  tunnel. Desktop spawns `ssh -N -L ...` when available (override with
  `TOLOO_SSH_BINARY`) and falls back to the built-in native SSH-2 client;
  Android/iOS always use the built-in native SSH client
  (`curve25519-sha256`, `ssh-ed25519`, `aes128-gcm@openssh.com`, public-key
  auth, one `direct-tcpip` channel) so SSH works on mobile without a system
  `ssh` binary. Set `TOLOO_SSH_NATIVE=1` on desktop to test the native client.
  Next it tries the TLS Noise-over-WebSocket ingress
  (`wss://o3-relay.w4r.app` on port 443 through Cloudflare's edge in front of
  o3, with real TLS and certificate/SNI validation; override with
  `TOLOO_BOOTSTRAP_WSS_URL`), optional plaintext WebSocket via
  `TOLOO_BOOTSTRAP_WS_URL`, the SSH-2.0-shaped Noise ingress (`ssh-mimic`,
  port 22 on the o3 relay through the SSH-aware mux; override with
  `TOLOO_BOOTSTRAP_SSH_PORT`), and native Stealth TCP on port 55501.
  `--transport ssh` tries the real SSH tunnel first and then falls back to the
  SSH mimic. The SSH-mimic transport exchanges normal OpenSSH-style
  identification banners, frames Noise_IKpsk2 handshake and data messages
  inside SSH binary packets (`uint32 packet_length`, padding length, random
  padding), and supports both ChaChaPoly payloads and auth-only `c=0`
  (configure `listen_ssh` / `ssh_cipher` in `[node]`; self-hosters can place it
  on port 22 or any SSH-reachable port). The o3 relay runs
  `scripts/ssh-mux.py` on port 22: it discovers and sends the backend `sshd`
  identification banner, validates the first unencrypted SSH packet, forwards
  real `SSH_MSG_KEXINIT` clients to `sshd` on `127.0.0.1:2222`, and forwards
  other valid SSH-framed packets to the Toloo SSH-mimic listener on
  `127.0.0.1:55503`. A sample systemd unit is provided in
  `scripts/toloo-ssh-mux.service`; move `sshd` to the fallback port first, then
  cut port 22 over to the mux. Direct connections leave the advertised TCP MSS
  to the operating system by default; `TOLOO_TCP_MSS=<bytes>` overrides it
  (`0` disables), and request timeouts grow adaptively up to 10 minutes to
  survive long TCP retransmission stalls. Use
  `--transport auto|proxy|wss|ws|ssh|native` to force a specific path. The UI only reports `Online` after the identity
  envelope and active `RoomHistory` round-trip succeed. WebSocket binary
  messages distinguish coalesced frame batches from single encrypted frames by
  validating the batch structure, so a random single frame beginning with
  `0xFE` is no longer dropped. `--verbose` logs each transport attempt,
  handshake stage, request timeout, and reconnect error; `--proxy-list` can
  route through a local Trojan/SOCKS or HTTP proxy when direct traffic is
  filtered.

The o3 relay is provisioned with `/opt/toloo/toloo-server` as systemd service
`toloo.service`, persistent state under `/var/lib/toloo`, key
`/var/lib/toloo/relay.key`, `sshd` on fallback port `2222`, and
`toloo-ssh-mux.service` on port `22`. The DE fallback relay uses
`/opt/toloo-test/toloo-server` as `toloo-test.service` with state under
`/var/lib/toloo-test`.

## Run

Requirements: a recent stable Rust toolchain and the GPUI native dependencies for your platform (on Debian/Ubuntu: `build-essential`, `pkg-config`, `libfontconfig-dev`, `libwayland-dev`, `libx11-xcb-dev`, `libxcb-randr0-dev`, `libxcb-xfixes0-dev`, `libxkbcommon-dev`, `libxkbcommon-x11-dev`).

```bash
# Offline mock corpus for UI/hardware testing
cargo run --release -- --mock

# Normal client launch (automatically creates/loads your identity under the XDG/platform data directory)
cargo run --release

# Client CLI commands and diagnostics (no GUI launched)
./target/release/toloo --help
./target/release/toloo --version
./target/release/toloo --verbose --data-dir /tmp/toloo-profile
./target/release/toloo paths
./target/release/toloo keygen [--force] [--print-seed]
./target/release/toloo identity

# Server-only build (no GPUI/X11/Wayland/OpenGL dependency tree)
cargo build --release --no-default-features --features server --bin toloo-server
./target/release/toloo-server --help
./target/release/toloo-server --version

# Relay key/URI generation and daemon options
./target/release/toloo-server keygen --host relay.example.org --port 443 --out relay.key
./target/release/toloo-server uri --config relay.key
./target/release/toloo-server --config relay.key --pool pool.dat --tui
./target/release/toloo-server --profile router --max-devices-per-identity 2
```

## Client storage paths

Toloo uses standard per-user application directories and never creates a legacy
`~/.toloo` directory:

- Linux/BSD (XDG Base Directory spec): `$XDG_DATA_HOME/toloo` (default
  `~/.local/share/toloo`), `$XDG_CONFIG_HOME/toloo` (default `~/.config/toloo`),
  `$XDG_CACHE_HOME/toloo` (default `~/.cache/toloo`), `$XDG_STATE_HOME/toloo`
  (default `~/.local/state/toloo`), and `$XDG_RUNTIME_DIR/toloo` when set.
- macOS: `~/Library/Application Support/toloo` and `~/Library/Caches/toloo`
  (explicit `XDG_*` overrides are honored).
- Windows: `%LOCALAPPDATA%\toloo` and `%APPDATA%\toloo`.

The local redb database lives at `<data_dir>/toloo.redb` and stores the client
identity in its `ed25519` identity slot. `toloo keygen` creates or replaces that
identity, while `toloo identity` and `toloo paths` inspect it. `--data-dir`
overrides the data directory for a run or command without touching the rest of
the configured paths.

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

All checks run through GitHub Actions; see `.github/workflows/ci.yml`. The `quality` job runs formatting, lint, and tests; the `server` job checks the server-only feature set and binary; the `web` job builds the wasm bridge and static SolidJS app; the `android` and `ios` jobs build unsigned mobile artifacts; the `performance` job runs the release-profile frame-budget gate and uploads a `perf-report` artifact.

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo clippy --locked --no-default-features --features server --bin toloo-server -- -D warnings
cargo build --release --locked --no-default-features --features server --bin toloo-server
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
- Protocol golden vectors: 286-byte EVENT header offsets, 114-byte signed statement prefix, Depth 1 signature/eid/PoW vector, strict verification, DM cold decrypt/self-recovery/key-rotation grace, Report AEAD AAD/Fault proofs, shared primitive/album invariants, and public/DM budget boundaries.
- Local redb storage round-trip tests and a test that a non-`--mock` client starts with an empty store.
- Release-profile performance gate in `tests/performance.rs`.

## Layout

```text
src/
├── lib.rs                  # Exports protocol, api, transport, and feature-gated client/server modules
├── protocol/               # Data layer: envelope, type registry, Private wrapper, shared primitives, media/report validation, budget math
├── api/                    # Relay request/response API layer (not envelopes), independently versioned
├── transport/              # Toloo Stealth Transport: Noise_IKpsk2, stealth framing, TCP/UDP framing, replay filter
│   ├── mod.rs
│   ├── stealth.rs
│   ├── noise.rs
│   └── tcp.rs
├── bin/
│   ├── toloo.rs            # GPUI client binary (required-features = ["client"])
│   └── toloo-server.rs     # Relay daemon with keygen/uri subcommands and --tui
├── wasm.rs                 # wasm-bindgen bridge for outbound Noise WS + protocol helpers
├── mobile.rs               # Android/iOS GPUI mobile entry points (pinned gpui-mobile)
├── client/                 # Feature-gated GPUI client
│   ├── mod.rs
│   ├── theme.rs
│   ├── bidi.rs
│   ├── data.rs
│   ├── store.rs            # ChatStore + local redb LocalStore backend
│   └── ui.rs               # Sidebar, selection toolbar, message list, budget ring, composer
└── server/                 # Feature-gated relay core
    ├── mod.rs
    ├── pool.rs             # fallocate + mmap flat log + SoA index + index.snap
    ├── router.rs           # sessions, device limits/LRU, alias table, replay filter
    └── tui.rs              # Optional ratatui operator dashboard
```

| Path | Role |
| --- | --- |
| `src/lib.rs` | Crate facade with `protocol`, `api`, `transport`, `#[cfg(feature = "client")] client`, and `#[cfg(feature = "server")] server`. |
| `src/bin/toloo.rs` | Desktop entry point; supports `--mock` and `--help`. |
| `src/bin/toloo-server.rs` | Relay daemon entry point; `keygen`, `uri`, headless UDP/TCP listeners, `--tui`, `--profile`. |
| `src/client/ui.rs` | `ChatView`: sidebar, selection toolbar, virtualized message list, bullet/standalone media bubbles, profile/badge projection, message actions, budget ring, composer. |
| `src/client/store.rs` | `ChatStore` mock/empty state and `LocalStore` redb persistence backend. |
| `src/protocol/` | Data protocol: envelope/type registry, PoW/eid/strict signatures, Private encryption/decryption, shared primitives, WebP/TGS/ThumbHash/media/report validation, live budget math, 4 KiB zstd dictionary. |
| `src/api/` | Relay request/response and capability layer (not envelopes), versioned independently. |
| `src/transport/` | Toloo Stealth Transport: invite URI, Noise_IKpsk2 handshake/data helpers, masked frames, RESUME/SYNC_SLICE, TCP packet framing, replay Bloom filter. |
| `src/server/` | Zero-copy storage pool, device-slot router/aliases, ratatui dashboard. |
| `tests/client.rs` | Bidi, mock corpus, theme, `ChatStore`, and redb `LocalStore` tests. |
| `tests/protocol.rs` | Envelope/flag/depth/PoW/signature vectors, Private cold-decrypt/self-recovery/rotation, shared primitives/media validation, report AEAD/Fault proofs, scope/interaction aggregation, budget limits, dictionary, stealth URI/framing, and Noise handshake tests. |
| `tests/server.rs` | Storage pool/index/snapshot, monotonic lifecycle/HardBan wipe, room rotation/channel/scope/pin state machine, trust/status/report/moderation, and session router/device-slot/alias tests. |
| `tests/chat_view.rs` | Headless GPUI interaction, selection, budget, empty-state, standalone/captioned media, badge-expiry projection, IME, virtualization, and scroll tests. |
| `tests/performance.rs` | Headless frame-budget benchmarks for scroll, room switch, and send. |
| `web/` | Static SolidJS + Vite web client (responsive desktop/tablet/phone copy of GPUI). |
| `scripts/build-wasm.sh` | Builds the wasm32 `wasm` feature and runs `wasm-bindgen --target web`. |
| `scripts/build-web.sh` | Builds wasm + static web bundle into `web/dist/`. |
| `mobile/android/` | Gradle host project packaging `libtoloo.so` into an unsigned NativeActivity APK. |
| `mobile/ios/` | XcodeGen + Swift UIKit host project producing an unsigned arm64 `.ipa`. |
| `scripts/build-android.sh` | Builds the Android arm64 release APK via `cargo-ndk` + Gradle. |
| `scripts/build-ios.sh` | Builds the iOS unsigned device `.ipa` (or simulator `.app`) via XcodeGen + `xcodebuild`. |

## Design notes

- **Feature-gated UI:** `gpui-kit` is optional and only compiled for the default `client` feature. A server-only build pulls in neither GPUI nor X11/Wayland/OpenGL libraries.
- **Independent layers:** `protocol`, `api`, and `transport` are always compiled and have no OS/GUI dependencies. The protocol layer does not depend on transport; transport carries opaque envelope/API payloads; each layer is versioned separately so a transport upgrade does not require a data-protocol upgrade and vice versa.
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

## Fanak Bundles and optical transport

Toloo now ships the first `fanak://` link type: **fanak bundles** (`.fanak` /
`fanak://b/...`). A bundle is a self-contained signed room snapshot containing
one Room Identity statement, its Thread envelopes, and up to 100 signed
events/messages (maximum 1 MiB uncompressed body). Bundles decode and verify
offline using `verify_strict` Ed25519 checks without relay/network access.

- `Bundle::encode` chooses the smallest of dictionary Zstd (`0x02`), standalone
  Zstd (`0x01`), or raw (`0x00`); decoding enforces a strict 1 MiB decompression
  ceiling to reject zip bombs.
- `fanak://b/<base64url>` is the single-string text link form.
- `FANAK://B/{I}:{N}/{BASE45}` is the uppercase RFC 9285 Base45 multi-frame
  optical transport (1..=4095 frames), with Phone (V11-M), TvBroadcast (V8-Q,
  5 FPS PAL timing + operator placement hint), and Webcam (V9-M) presets.
- Animated exports use a 5-pass hybrid schedule (sequential pass + 4 shuffled
  passes with boundary deduplication); scanners tolerate out-of-order/mid-stream
  entry and duplicates.
- `LocalStore::import_bundle` atomically imports room/thread/event records into
  `toloo.redb`, deduplicating events by EID.
- CLI:
  - `toloo bundle export --room <id> [--thread <id>] [--limit 100] --out <file.fanak> [--uri]`
  - `toloo bundle import <file.fanak | fanak://b/...>`
  - `toloo bundle inspect <file.fanak | fanak://b/...>`
  - `toloo optical-export <file.fanak> --preset phone|tv|webcam --format svg|webp|pdf --out <path>`

Relay and proxy invite links now use the `fanak://` scheme (`fanak://relay/` and
`fanak://proxy/`), while legacy `toloo://` invite URIs remain parseable.

## Self-update

All clients verify updates against the developer-signed release head
(`release-head.json` + `release-head.sig`) pinned to `RELEASE_SIGNER`; there is
no unsigned `lastupdate` channel. A background worker checks the latest signed
release and shows a reactive update badge and Settings/Updates panel:

- **Download** starts a resumable download to a `.part` file. **Pause** stops at
  a chunk boundary while keeping the partial file, **Resume** continues with
  HTTP `Range` requests, and **Cancel** aborts and deletes partial/staged data.
- Before staging, the artifact is verified against the signed head's exact
  size and BLAKE3 hash (`verify_asset`). Tampered mirrors are rejected and the
  downloader falls back to the next configured source.
- **Install** hands off to the platform updater: Linux/macOS extract and swap
  the binary through a detached rollback-capable shell helper; Windows uses a
  detached PowerShell swap helper; Android opens the verified APK in the system
  package installer via `FileProvider`; iOS opens the official release page
  (App Store/TestFlight distribution); the web client verifies the signed head
  in WASM and shows an update/reload pill.
- Update state is reactive: available, downloading percentage, paused,
  verifying, ready-to-install, installed, failed/retry, and cancel controls.

## Release

Pushing a `v*` tag runs `.github/workflows/release.yml`. The workflow builds and packages release binaries for Linux x86_64, Android arm64 (test-signed APK), iOS arm64 (unsigned IPA), macOS x86_64 (runs on Apple Silicon via Rosetta 2), and Windows x86_64. As soon as the Linux build finishes, `publish-linux` creates (or updates) the GitHub release with the Linux archive and generated release notes, and the `sync-arch-package` job immediately updates the Arch package. Android publishes its unsigned APK to the same release; iOS, macOS, and Windows run in parallel as best-effort extras. If an extra fails or gets cancelled due to runner pressure, the Linux release and Arch package still complete:

```bash
git tag v0.8.0
git push origin v0.8.0
```

Expected assets for `v0.8.0`: `toloo-v0.8.0-linux-x86_64.tar.gz`, `toloo-v0.8.0-android-arm64.apk`, `toloo-v0.8.0-ios-arm64-unsigned.ipa`, `toloo-v0.8.0-macos-x86_64.tar.gz`, `toloo-v0.8.0-windows-x86_64.zip`, the static `toloo-server-v0.8.0-linux-x86_64-musl.tar.gz`, plus the signed `release-head.json` and `release-head.sig` update metadata.

Manual releases can be started from the Actions tab (`Release` → `Run workflow`) or with `gh`. The `tag` input is created automatically by GitHub if it does not exist, and individual targets can be enabled or disabled:

```bash
# Linux + Android test release: creates v0.8.0, publishes both artifacts and updates Arch package
gh workflow run release.yml \
  -f tag=v0.8.0 -f linux=true -f android=true -f ios=true \
  -f macos=false -f windows=false -f server=true
```

The `sync-arch-package` job calls `.github/workflows/update-arch-package.yml` with a write-enabled deploy key (`PACKAGES_ARCHLINUX_DEPLOY_KEY`). It updates `toloo-bin`'s version and checksums in `padidnet/packages-archlinux` as soon as the Linux release asset exists, pushes the commit as `padidadmin`, and that push triggers the signed Arch package build, Pages deployment, and live installation verification.

## Roadmap

1. **Foundation milestone (this repo state):** dual binary targets, independent protocol/api/transport layers, data protocol envelope and type registry, Private wrapper and unified shared primitives with background ThumbHash rendering, live budget ring, redb local storage, Toloo Stealth Transport (Noise_IKpsk2), zero-copy relay pool, device-slot router, keygen/uri CLI, and optional TUI.
2. **Transport + relay follow-up:** wire the client sync path into incremental `ListState::splice` updates, complete 0-RTT state handoff on resume, and add Linux io_uring/SO_ZEROCOPY with ephemeral epoll fallback.
3. **Mobile + web:** validate GPUI's IME, RTL shaping, and frame pacing on Android/iOS, and evaluate the mini-app web renderer separately before committing to a single mobile stack.

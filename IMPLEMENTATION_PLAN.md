# Toloo Protocol 1.0 — Forward Compatibility and Safe Self-Update Implementation Plan

Status: Planning document
Target: Toloo Protocol 1.0 Draft → 1.0 stable
Scope: Data-protocol forward compatibility, signed release/registry artifacts,
opaque storage/sync preservation, capability negotiation, and safe
client/server updates.

## 1. Goals

1. Ship Protocol 1.0 with a data format that can evolve additively:
   - global type IDs are never reused;
   - new payload types can be introduced without changing the envelope shell,
     transport framing, or storage layout;
   - old nodes preserve and seed envelopes they cannot yet interpret when safe
     to do so;
   - state changes are applied only when the node has the required schema and
     semantics.
2. Make the developer's Toloo identity the root of trust for:
   - bundled type registries;
   - signed release heads;
   - release asset proofs;
   - peer-distributed update announcements.
3. Never use a `lastupdate` timestamp or unsigned version file as an update
   authority.
4. Support safe automatic updates for both clients and servers:
   - upstream URL (GitHub release assets) and optional user-configured mirror
     URLs;
   - full signature/hash verification against the compiled-in developer
     identity;
   - monotonic epochs and rollback protection;
   - atomic staging and rollback;
   - zero connection drops for servers during graceful updates via a stable
     supervisor and versioned workers.
5. Allow a third-party Toloo implementation to rebrand its release root by
   changing a single developer-identity line in `src/config.rs` and configuring
   the matching signing key in its own CI secrets.

Non-goals of this milestone:

- Premium TURN/P2P transport implementation (it builds on the capability
  negotiation and type registry established here).
- Package-manager replacement on managed Linux distributions; package-owned
  binaries must not be self-overwritten in place.
- Dynamic executable code/plugins loaded from a registry or update file.

## 2. Layer and module boundaries

The implementation keeps independently versioned layers:

```text
src/
├── config.rs               # ReleaseSigner identity + default upstream/mirror config
├── protocol/               # Data protocol: envelope shell, types, registry,
│                           #   schema engine, signatures, encryption, budgets
├── api/                    # Request/API layer: Hello/capabilities, sync,
│                           #   registry fetch/apply, artifact/head exchange
├── transport/              # Toloo Stealth Transport: Noise, stealth framing,
│                           #   TCP/UDP framing, replay, peer transport hooks
├── update/                 # Release head codecs, signature verification,
│                           #   canonical signing, fetch/verify/stage/apply
├── server/                 # Supervisor, workers, storage broker, opaque store,
│                           #   router, pool, tui
├── client/                 # GPUI client, local store, client updater integration
└── bin/
    ├── toloo.rs
    └── toloo-server.rs
```

Dependency direction:

- `protocol` depends on no transport/API/update/server/client module.
- `transport` treats envelope bytes and API messages as opaque payloads.
- `api` carries request/response, capability negotiation, registry exchange,
  opaque sync, and artifact exchange; API messages are not envelopes.
- `update` verifies signed release heads and artifacts using the pinned
  developer identity from `config.rs`.
- `server`/`client` compose layers and own local state.

## 3. ReleaseSigner identity and release proof model

### 3.1 Identity

The developer identity is a normal Toloo Ed25519 identity keypair. The public
key is compiled into `src/config.rs`:

```rust
// src/config.rs
pub const RELEASE_SIGNER: [u8; 32] = [/* 32-byte Ed25519 public key */];
pub const DEFAULT_UPSTREAM_URL: &str =
    "https://github.com/padidnet/toloo/releases/latest/download";
```

Rules:

- Third-party implementations replace `RELEASE_SIGNER` (one identity line;
  upstream URL is independently configurable).
- The private key is stored only in GitHub Actions secrets as a normal Toloo
  identity seed/private key. Signing happens only in CI or an offline release
  process, never at runtime on client devices.
- Release signatures use a dedicated domain string, e.g.
  `toloo-release-head-v1`, so release signatures cannot be replayed as
  protocol event/statement signatures.
- The identity key format matches Toloo's normal Ed25519 key encoding. A helper
  utility can generate it with the existing keygen tooling.

### 3.2 Signed release head

There is no `lastupdate` file. The only authoritative version announcement is a
signed release head. Each GitHub release includes:

- `release-head.json` — canonical deterministic JSON manifest
- `release-head.sig` — detached Ed25519 signature by `RELEASE_SIGNER`
- all platform assets referenced by the head
- checksum proof inside the signed head (BLAKE3 per asset)

Minimal head schema:

```json
{
  "format": 1,
  "kind": "server",
  "channel": "stable",
  "epoch": 42,
  "version": "1.0.0",
  "protocol_version": 1,
  "registry_epoch": 7,
  "transport_version": 1,
  "api_version": 1,
  "minimum_from_version": "1.0.0",
  "previous_head_blake3": "<64 hex or null for first>",
  "created_at_ms": 1800000000000,
  "assets": [
    {
      "name": "toloo-server-v1.0.0-linux-x86_64-musl.tar.gz",
      "platform": "linux-x86_64-musl",
      "size": 1234567,
      "blake3": "<64 hex>",
      "url": "releases/download/v1.0.0/toloo-server-v1.0.0-linux-x86_64-musl.tar.gz"
    }
  ]
}
```

Signature calculation:

```text
payload = canonical_json(release-head without signature fields)
digest  = BLAKE3("toloo-release-head-v1" || payload)
sig     = Ed25519(developer_private_key, digest)
```

Verification:

1. Decode/canonicalize the head deterministically; reject ambiguous JSON,
   unknown fields unless explicitly allowed, duplicate keys, and oversized
   heads.
2. Verify Ed25519 signature with the compiled `RELEASE_SIGNER`.
3. Verify monotonic `epoch` against the local accepted head and chain via
   `previous_head_blake3`; reject equal/older epochs and rollback attempts.
4. Verify every selected asset's `blake3` and `size`.
5. Check `protocol_version`, `transport_version`, and `api_version`
   compatibility before applying.
6. Only then stage the artifact.

The signature is the trust boundary; mirrors and peer providers are untrusted
byte carriers.

### 3.3 Release workflow changes

Update the release workflow to:

1. Build all release assets.
2. Compute BLAKE3 hashes for all assets.
3. Generate canonical `release-head.json` for the release.
4. Sign the head with `TOLOO_RELEASE_SIGNER_PRIVATE_KEY` from GitHub Actions secrets
   (a normal Toloo identity key; never committed).
5. Upload `release-head.json`, `release-head.sig`, and assets to the GitHub
   release.
6. Add a CI verification job that verifies the signed head and every asset using
   the public key compiled in `config.rs`.

A third-party implementation changes `RELEASE_SIGNER` in `config.rs`, sets
its own `TOLOO_RELEASE_SIGNER_PRIVATE_KEY`, and publishes its own signed heads. No
other verification code changes are required.

## 4. Data-protocol forward compatibility

### 4.1 Align implementation with the Protocol 1.0 Draft

Before building update machinery, align `src/protocol/` with `ENVELOPES.md`:

- 2-byte common shell: `u16` global type ID only.
- Global class type blocks and unassigned range.
- Fixed signed-statement profile and EVENT profile.
- Strict rejection of `0x0000`, unassigned type IDs, and invalid class/type
  combinations.
- Regenerate golden vectors and test fixtures.
- Keep transport and API modules independent of these changes.
- Final Protocol 1.0 hardening: mandatory `verify_strict` everywhere,
  0-indexed monotonic revisions, domain-separated `VerificationBadge`
  issuer/affiliate signatures with `affiliate_issued_at_ms` and graceful
  expiry, public Depth <= 2 vs Private recipient-ack Depth 3, strict monotonic
  EVENT lifecycle upgrades, Private outer flag hygiene with inner whitelist and
  strict inner parsing, sender/recipient/timestamp-bound DM KDF with
  domain-separated rotating tags and 7-day X25519 key-rotation grace, unified
  `EntityProfile`/`VerificationBadge`/`MediaAttachment` primitives, REPORT AEAD
  shell AAD/age/replay/Fault proofs, toggleable Reactions and masked
  multi-choice PollVote, Tombstone Message-only/scope rules, dual-signed
  RoomRotate and current-authority Depth-2 verification, unified
  `TrustStatement`, Trust/HardBan/ClearLabel/RevokeVerification moderation
  state, in-place payload zero-overwrite for HardBan and expired UserStatus,
  relative Table offsets, and streaming/decompression byte caps.

### 4.2 Bundled signed type registry

Ship a bundled `types.json` (or canonical equivalent) with every binary:

- `format_version`, `protocol_version`, `minimum_engine_version`, `epoch`,
  `previous_epoch_hash`, type definitions and declarative payload schemas,
  developer signature.
- Verify signature against `RELEASE_SIGNER` on installation/startup.
- Reject malformed, redefined, rolled-back, or engine-incompatible registries.
- Store the accepted registry atomically with a rollback copy.
- Registry updates can be delivered by update heads, API exchange, `.toloo`
  files, `toloo://` URIs, or QR transfer.

Schema restrictions for data-only registry updates:

- declarative field grammar only: fixed integers, bounded byte strings/UTF-8,
  fixed arrays, bounded arrays, optional/required fields, enums/bitfields,
  built-in primitives (`Text`, `AssetSource`, `EntityProfile`, `VerificationBadge`, `MediaAttachment`, `ReplyHeader`, hashes);
- no recursion, no dynamic code, no arbitrary URL fetching, no new authority
  rules;
- every field has explicit bounds and total payload validation is bounded;
- only new declared types may be added; existing type IDs are immutable.

New classes, authority rules, lifecycle semantics, crypto, transport behavior,
or API semantics require binary updates, not just registry updates.

### 4.3 Strict validation and quarantine

Validation pipeline:

1. shell/type/class block checks;
2. strict known-type/schema validation;
3. envelope signatures, depth lifecycle, PoW, flags, room rules;
4. authoritative storage only after all checks pass.

To preserve data that arrives before a registry update:

- Add an **opaque sync cache/quarantine** separate from authoritative storage.
- Store raw serialized envelopes bounded by global/per-sender caps, TTL, and
  dedup by envelope ID/hash.
- For known class/profile envelopes with unknown payload types, verify all
  envelope-level rules before quarantine.
- Never apply quarantined envelopes to room/user/state state, never display them
  as supported, and never report them as validated.
- When a signed registry with a compatible schema arrives, revalidate and
  promote valid envelopes atomically; discard invalid ones.
- If a schema requires a newer schema-engine version, keep them opaque until the
  binary updates.
- Servers can serve quarantined/opaque envelopes to newer peers/clients for
  seeding and sync, but must advertise the limitation in capabilities.

### 4.4 Capability and version exchange

Transport handshake negotiates only transport version. Immediately after the
session is established, the API layer exchanges `Hello`:

```text
Hello {
  api_version,
  data_protocol_version,
  type_registry_epoch,
  type_registry_hash,
  schema_engine_version,
  transport_version,
  capabilities: bitset,
  software_version,
}
```

Capability examples:

- `OPAQUE_SYNC_CACHE`
- `REGISTRY_FETCH_APPLY`
- `SIGNED_HEAD_EXCHANGE`
- `PEER_SIGNALING`
- `P2P_DIRECT`
- `TURN_RELAY`
- compression/sync/report endpoint features

Both sides use capability intersection:

- clients do not attempt P2P calls with a relay/peer that does not advertise
  `PEER_SIGNALING`/`P2P_DIRECT`;
- clients can still use an old relay for opaque sync/storage if it advertises
  `OPAQUE_SYNC_CACHE`;
- clients know when a relay cannot enforce new room rules and avoid treating it
  as authoritative for that state;
- transport upgrades affect only transport version; data/API capabilities remain
  independently negotiated.

### 4.5 Baseline APIs that must exist in 1.0

Add to `src/api/` before freeze:

- `Hello` / capability negotiation (inside encrypted session).
- `RegistryGet(epoch_or_hash)` and `RegistryApply(signed_registry_bytes)`.
- Opaque envelope fetch/sync support with explicit flags/status.
- Signed head/artifact announcement and chunk fetch/offer for blackout mesh
  propagation.
- Sync APIs that can transfer raw envelope bytes without requiring the relay to
  parse payload semantics.

## 5. Safe storage/sync forward compatibility

### 5.1 Server storage

Split storage into two logical spaces while retaining the compact mmap design:

1. **Authoritative pool**: fully validated envelopes and state; existing
   zero-copy `StoragePool` semantics, strictly monotonic in-place EVENT depth upgrades (public max Depth 2, Private recipient-ack Depth 3), and in-place payload zero-overwrite for HardBan/expired status while preserving slot alignment.
2. **Opaque/quarantine pool**: raw envelope records with bounded metadata
   (type ID, size, hash, sender/room if verifiable, arrival time, TTL).
   Separate quotas and eviction; not included in authoritative room state.

On registry promotion:

- validate quarantined envelopes with the newly accepted schema;
- append valid ones to the authoritative pool (through the single writer);
- preserve original envelope bytes/eids;
- remove promoted entries from quarantine;
- leave engine-incompatible entries opaque.

### 5.2 Client storage

Use the existing redb `LocalStore` plus a bounded quarantine table:

- keyed by envelope hash/eid/type;
- displayed as unsupported/update-client placeholder;
- promoted after signed registry validation;
- never shown as normal content until validated;
- keep opaque data across restarts with TTL/cap limits.

### 5.3 Sync behavior

- Sync APIs carry envelope bytes with an explicit validation/quarantine status;
- newer clients verify payloads themselves and can consume opaque records from
  older relays;
- old relays never claim to have validated unknown payloads;
- state-dependent operations (room membership/rules) require a relay that
  understands the relevant state schema; otherwise clients use peers that do or
  defer until update.

## 6. Safe zero-drop server self-updates

### 6.1 Process architecture

Split `toloo-server` into:

```text
Stable supervisor
  - owns TCP listener and UDP socket(s)
  - owns session/flow routing table
  - verifies signed release heads and downloads/stages updates
  - starts/stops versioned worker processes
  - pins existing sessions to old worker
  - assigns new sessions to newest healthy worker
  - drains old worker until sessions close or drain deadline

Versioned worker
  - implements API/data protocol version(s)
  - handles sessions assigned by supervisor
  - sends envelope/state mutations to stable storage service

Stable storage service / broker
  - sole owner of pool.dat, mmap, index.snap
  - serializes append/upgrade/checkpoint operations
  - exposes batched IPC to workers and read-only mmap views
```

Rules:

- Only one process owns/writes `pool.dat` and `index.snap` at a time.
- Workers never independently mmap-write the same pool.
- UDP dispatch stays in the supervisor (or uses explicitly connected
  per-session sockets) so adding a worker cannot rehash existing UDP flows.
- TCP/FD handoff uses inherited/listener descriptors and/or SCM_RIGHTS as
  appropriate; old accepted sockets remain with the old worker.
- New connections always go to the latest compatible worker.
- Old workers drain active sessions; a configurable drain timeout limits
  resource lifetime.
- If an update changes transport version incompatibly, old sessions remain on
  old workers and new sessions use new workers; workers/supervisor negotiate
  supported transport/data/API versions.

### 6.2 Update lifecycle

1. Supervisor polls signed release head from configured upstream and/or
   user-configured mirror URLs every 15 minutes with jitter and conditional HTTP
   caching (`ETag`/`If-None-Match`).
2. Verify signature against `RELEASE_SIGNER`, epoch/monotonicity, previous
   hash, compatibility ranges, and asset hash/size.
3. Download selected artifact to a private temp directory; verify BLAKE3/size
   again after download.
4. Extract/install into versioned directory, never over a package-manager-owned
   binary path.
5. Run new worker in self-check mode; verify handshake/API/storage compatibility.
6. Start new worker, notify supervisor of readiness.
7. Supervisor switches new-session assignment to the new worker; old worker
   stops accepting new sessions and drains existing ones.
8. On failure/crash/health-check failure, supervisor kills new worker, keeps
   old worker active, records rollback/audit entry.
9. Garbage-collect old versions only after they are completely drained and a
   retention window passes; always keep current + previous known-good binary.

### 6.3 Mirror and upstream URL policy

Configuration priorities:

1. explicit runtime/CLI/config override if supplied;
2. user-configured mirror URLs;
3. compiled `DEFAULT_UPSTREAM_URL`.

Rules:

- Mirrors and upstream are untrusted transport; only signed release heads and
  hashed assets are trusted.
- Try mirrors with bounded timeouts/backoff; accept the first valid signed head
  with the highest monotonic epoch; reject conflicting signed heads.
- Never follow redirects to unverified schemes or fetch arbitrary URLs from
  registry/head content.
- No `lastupdate` timestamp is consulted anywhere.

### 6.4 Client updates

- Clients use the same signed release head/asset verification code.
- Downloads go to a staging directory; verify signature/hash; atomic swap on
  restart or explicit safe relaunch.
- Preserve local database/identity/vault state; client update must not touch
  user data.
- Package-managed builds can disable self-replacement and rely on the package
  manager, while still using signed heads for update notification.
- Clients can carry and exchange signed release heads/registry/artifacts with
  peers for blackout environments; carriers remain untrusted.

## 7. Implementation milestones

### M0 — Protocol 1.0 code alignment

Tasks:

- Align `src/protocol/` with `ENVELOPES.md` Protocol 1.0 draft: 2-byte shell,
  global class blocks, strict unassigned rejection, class profiles, signatures,
  IDs, limits.
- Update golden vectors/tests; remove stale v3-layout assumptions from tests.
- Lock layer imports: protocol has no transport/API/update dependencies.

Acceptance:

- All protocol tests/vectors pass for the draft format.
- Transport/API/server/client compile against `protocol` without protocol
  changes outside `src/protocol/`.
- Strict rejection tests cover unknown/unassigned type IDs, invalid classes,
  malformed payloads.

### M1 — ReleaseSigner identity, release head, and signing workflow

Tasks:

- Add `src/config.rs` with `RELEASE_SIGNER` and default upstream URL.
- Add `src/update/` release-head codec/canonicalization/signature
  verification (Ed25519, domain-separated).
- Add release signing CLI/helper used only in CI/offline release process.
- Update `.github/workflows/release.yml` to emit `release-head.json`,
  `release-head.sig`, and asset hashes; add verification job.

Acceptance:

- CI verifies an example release head against `RELEASE_SIGNER`.
- Tampered head/asset/rollback/wrong signer/unknown fields tests fail closed.
- Changing one identity line is sufficient for a third-party implementation to
  validate its own signed head.

### M2 — Bundled signed registry + schema engine

Tasks:

- Add canonical signed `types.json`/registry format with bundled release copy
  and pinned developer verification.
- Implement bounded declarative schema engine for allowed EVENT payload types.
- Keep core state classes native; unknown state/unassigned IDs rejected.
- Add registry epoch/hash/monotonic checks and atomic local persistence.

Acceptance:

- Registry signature/rollback/schema-limit tests.
- Add a test-only EVENT type in a signed fixture registry and validate/reject
  payloads without recompiling the validator.
- Engine-incompatible registry entries are rejected; old nodes preserve
  envelope bytes only in quarantine.

### M3 — API Hello, capabilities, and baseline forward-compatible APIs

Tasks:

- Implement `Hello` capability/version exchange inside encrypted session.
- Add registry fetch/apply API and signed head/artifact exchange API.
- Add `OPAQUE_SYNC_CACHE`, `REGISTRY_FETCH_APPLY`, peer/TURN capability bits.
- Ensure client/server negotiate capabilities and never attempt unsupported
  peer-session features.

Acceptance:

- Old/new client/relay interoperability tests with mismatched versions.
- P2P feature attempt is skipped/fallback when peer/relay lacks capability.
- Registry push/apply works without internet and updates a relay's accepted
  type set after signature verification.

### M4 — Opaque quarantine storage and promotion

Tasks:

- Add bounded opaque/quarantine store for server and client.
- Route unknown EVENT payloads into quarantine only after envelope-level
  validation; reject malformed envelopes.
- Promote quarantined envelopes on compatible signed registry update.
- Extend sync APIs to carry opaque records/validation status.

Acceptance:

- High-volume unknown-type spam is bounded/dropped without filling
  authoritative pool.
- New-type events survive restart in quarantine and promote exactly once after
  registry update.
- Old relay can seed opaque records to a new relay/client.

### M5 — Supervisor, workers, storage broker, zero-drop handoff

Tasks:

- Refactor `toloo-server.rs` into supervisor + worker + storage broker.
- Implement TCP listener/handler handoff and supervisor-owned UDP session
  routing.
- Implement worker lifecycle, drain timeout, health checks, rollback.
- Benchmark supervisor dispatch and storage IPC against release performance
  gates.

Acceptance:

- Integration test: update while high-throughput TCP/UDP sessions and new
  connections run; zero dropped established TCP sessions, zero lost/duplicated
  valid envelopes, storage pool/index consistent across restart.
- Crash/rollback tests leave old worker serving.
- Performance regression within agreed budget.

### M6 — Updater, mirrors, client updates, blackout artifact propagation

Tasks:

- Implement periodic signed-head poller with jitter, ETag, mirror fallback,
  timeouts, and no `lastupdate` logic.
- Atomic versioned downloads, verification, staging, retention, rollback.
- Server supervisor integration and client staged update/relaunch.
- Peer artifact/head exchange for blackout mesh; QR/URI/file transfer path.
- Docs/operational guide for package-managed deployments.

Acceptance:

- End-to-end update tests using local HTTPS/HTTP mock upstream/mirrors.
- Tampered mirror, stale head, replay, malformed head, offline upstream,
  checksum mismatch, disk-full, and concurrent updater tests.
- Zero-drop server test passes while update streams from mirror/peer-carried
  artifact.

## 8. Test and CI expansion

Add GitHub Actions jobs/tests for:

- Protocol registry/schema unit/property/fuzz tests.
- Release head canonicalization/signature/rollback tests and cross-identity
  third-party config test.
- API capability negotiation matrix (old/new client vs old/new server).
- Quarantine capacity/TTL/promotion tests under flood.
- Supervisor zero-drop integration harness with two dummy server versions under
  concurrent TCP/UDP load.
- Mirror/upstream failure injection and update rollback tests.
- Static musl server build + smoke tests; client update staging tests.
- Soak/performance gate including update handoff.

## 9. Security invariants

- No executable action from an unsigned or invalidly signed file.
- No `lastupdate` timestamp trust; only signed release heads with monotonic
  epoch/chain and pinned `RELEASE_SIGNER`.
- Release head signature domain is distinct from event/statement signatures.
- Registry and type IDs are append-only; no ID reuse/redefinition.
- Unknown types are never applied to authoritative state.
- Quarantine is bounded, authenticated where possible, and separate from
  authoritative storage.
- One writer for storage pool/index; no concurrent mmap mutation.
- Package-managed binaries are not overwritten by self-update.
- ReleaseSigner private key stays in CI/offline release infrastructure; no runtime
  key material on clients/servers.

## 10. Rollout order

1. M0 protocol alignment (required before freezing registry ABI).
2. M1 release identity/head/proofs.
3. M2 registry/schema engine and M3 capability APIs.
4. M4 quarantine/promotion and sync status.
5. M5 supervisor/worker/storage broker (foundational for safe server updates).
6. M6 updater/mirrors/client/blackout distribution.
7. Enable self-update by default only after M5 zero-drop and M6 mirror/rollback
   suites pass; offer opt-in through config for operators first.

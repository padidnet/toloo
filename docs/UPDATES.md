# Toloo updates, mirrors, and zero-drop relay handoff

This guide covers release trust, mirror configuration, staged installation,
blackout propagation, and package-managed deployments.

## Trust root

- The only release authority is a canonical `release-head.json` signed by the
  Ed25519 identity compiled in `src/config.rs` (`RELEASE_SIGNER`).
- `release-head.sig` is a detached canonical proof containing the signer public
  key, the domain-separated head digest, and the Ed25519 signature over
  `BLAKE3("toloo-release-head-v1" || canonical_head)`.
- Release heads carry a monotonic `epoch`, `previous_head_blake3`, protocol /
  registry / transport / API versions, and per-asset `size` + BLAKE3 hashes.
- There is no `lastupdate` file or unsigned version authority anywhere.
- Third-party implementations replace the single `RELEASE_SIGNER` line in
  `src/config.rs`, set `TOLOO_RELEASE_SIGNER_PRIVATE_KEY` in their release CI, and
  use `toloo-release` to sign heads. The compiled identity verifies every
  downloaded head locally before any state is persisted.

## Release CI

`.github/workflows/release.yml` builds assets, signs the release head, uploads
`release-head.json` and `release-head.sig`, and runs a `verify-release` job
that re-downloads the published files and verifies the head, proof, and every
listed asset against the compiled identity.

Offline / CI helper examples:

```bash
toloo-release keygen
TOLOO_RELEASE_SIGNER_PRIVATE_KEY=<seed-hex> toloo-release build-head \
  --kind toloo --channel stable --epoch 42 --version 1.0.0 \
  --previous <previous-digest-or-none> --minimum-from 1.0.0 \
  --asset "toloo-1.0.0-linux-x86_64.tar.gz|linux-x86_64|releases/download/v1.0.0/toloo-1.0.0-linux-x86_64.tar.gz|dist/toloo-1.0.0-linux-x86_64.tar.gz" \
  --out release-head.json --proof-out release-head.sig
toloo-release verify --head release-head.json --proof release-head.sig \
  --asset-dir dist --require-all-assets
```

## Source, mirror, and cache policy

- Upstream defaults to `DEFAULT_UPSTREAM_URL`; `TOLOO_UPSTREAM_URL` overrides it.
- Mirrors default to `DEFAULT_MIRROR_URLS`; `TOLOO_MIRROR_URLS` supplies a
  comma-separated runtime list.
- Sources are tried in mirror-then-upstream order. A source base URL is combined
  only with safe single-component file names (`release-head.json`,
  `release-head.sig`, and the signed asset `name`). Signed asset URL metadata is
  never used to fetch arbitrary hosts or schemes.
- Each poll fetches heads with bounded timeouts and `If-None-Match`; `304`
  responses reuse locally cached signed head/proof bytes, which are verified
  again before use.
- Multiple reachable sources are compared: the highest valid monotonic epoch is
  selected, same-epoch conflicting signed heads are rejected, and older or
  equivocating heads are rejected against the persisted accepted chain. All
  head/proof/asset bytes are untrusted carriers until verified.
- Poll delays use a bounded jitter window around the 15-minute default interval.

## Staging, atomic install, rollback, and retention

`UpdatePoller::download_and_stage` downloads the platform asset into a private
staging directory, verifies `size` and BLAKE3 before and after writing to disk,
and never touches installed state on failure. `install_staged` verifies the
staged file again, writes a manifest inside a temporary version directory, and
atomically renames it to `v<version>-epoch<epoch>`. `current.json` and
`previous.json` pointers are updated atomically; `rollback_pointer` swaps them
back. `prune_installed` removes older version directories past the retention
window while keeping current and previous.

## Server zero-drop handoff

`toloo-server` separates the stable supervisor/routing layer from versioned
workers and a single-writer storage broker:

- `StorageBrokerHandle` owns the only `StoragePool` instance on a dedicated
  thread. Workers send batched envelope/API operations over bounded channels;
  they never mmap-write `pool.dat` or `index.snap`.
- `Supervisor` pins every accepted session to the worker generation that
  accepted it. Activating a new worker steers only new sessions to the new
  generation; old workers enter `Draining { deadline_ms }`, stop when their
  last pinned session closes, or are stopped by `expire_drains` at the drain
  deadline.
- Failed new workers roll back to the previous known-good worker. Retention GC
  keeps the current and previous known-good workers.
- `ServerUpdateCoordinator::check_and_activate` polls signed heads, stages and
  verifies the artifact, installs it into a new version directory, and only
  then registers/activates the new worker. A failed download or install leaves
  the current worker untouched.

## Package-managed deployments

Package managers own the installed binary on managed Linux distributions. Such
builds set `UpdateConfig.self_replace_enabled = false`: signed heads can still
be polled for update notification, but `install_staged` returns
`SelfReplaceDisabled` and never overwrites package-owned paths. The package
manager remains responsible for upgrading the binary.

## Blackout / peer propagation

API v1 messages (control stream id `0` inside an encrypted transport session)
allow peers to exchange signed release heads, proofs, and release artifacts
when upstream and mirrors are unreachable. Peers can push heads/proofs and
artifact chunks to a relay; the relay verifies `verify_release_head` against
the compiled developer identity and BLAKE3/size before caching, then serves
verified chunks to other peers on request. Carriers remain untrusted; every
receiving client/server re-verifies signatures and hashes.

## Protocol 1.0 data-layer hardening notes

The data protocol in `src/protocol/` is independent of release update
transport. Clients and servers share the exact Protocol 1.0 envelope rules
documented in `ENVELOPES.md`: strict Ed25519 verification, domain-separated
`VerificationBadge` signatures and graceful expiry, sender/recipient/timestamp
bound Private KDFs, strictly monotonic EVENT depth upgrades, dual-signed
RoomRotate current-authority verification, REPORT AEAD AAD/replay/Fault
validation, and streaming byte caps for external JSON/URI payloads. Updating
either binary must preserve these protocol invariants; signed release heads
and registry documents remain separate trust domains with their own domain
strings.

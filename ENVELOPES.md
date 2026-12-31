# Toloo Protocol 1.0 — Envelope Specification

Status: Draft — Toloo Protocol 1.0
Scope: Data/envelope layer: envelope classes, type registry, binary layouts,
validation, and serialization. Wire framing, transport, and request APIs are
separate layers with independent versions.

## 1. Conventions and terminology

All multi-byte integers are unsigned little-endian unless a field is explicitly
marked signed. Sizes are in bytes. All text is validated UTF-8. "MUST", "MUST
NOT", "SHOULD", and "MAY" are normative.

An **envelope** is the smallest portable, self-contained, verifiable unit of
Toloo data. Every envelope consists of:

1. A fixed 2-byte common shell containing only the global type ID.
2. A type-defined body and payload.
3. An enclosing wire frame or storage record that supplies the envelope slice
   boundary.

Three concepts are distinct:

- **Envelope**: portable domain data exchanged between nodes, stored in the
  local database, or serialized to a `.toloo` file or `toloo://` URI.
- **Class**: authority and lifecycle domain of an envelope. There are six:
  `USER`, `TRUST`, `ROOM`, `EVENT`, `DIRECTORY`, `REPORT`.
- **Type**: payload schema identifier scoped to a class.

The following are not envelopes:

- Wire session frames (multiplexed requests, responses, sync slices, acks,
  resume state, and stream framing).
- Storage engine metadata, database indexes, checkpoints of local databases,
  and cache entries.
- QR transfer fragments used only to transport a long `toloo://` URI.
- External files referenced by an envelope through a hash/URL pointer, such as
  `market.json`, `apps.json`, curator list feeds, and media files.

## 2. Common envelope shell

Every serialized envelope begins with the following 2-byte shell.

```text
Offset  Size  Field  Type      Description
────────────────────────────────────────────────────────────────────────────
0x0000  2 B   type   u16 (LE)  Global type ID (Section 2.1).
────────────────────────────────────────────────────────────────────────────
0x0002  ...   body   [u8]      Type-defined body and payload.
```

There is no per-envelope version byte, class byte, flags field, length field,
or reserved field. The class is derived from the type ID block. Each type
defines its own payload layout and its own flags inside the body only if the
type needs flags. Fixed-size types have a length known from their type ID;
variable-size types carry internal field lengths, and opaque terminal fields
(`Private` ciphertext, `REPORT` sealed body) use the enclosing slice length.
The total serialized envelope length is supplied by the enclosing wire frame
or `.toloo` record framing (Section 7); `body` runs to the end of that exact
slice.

Type IDs are global across Toloo protocol generations and are never reused.
A type ID uniquely identifies its schema and class, so the protocol generation
is negotiated by the wire session handshake or outer container/application
format rather than repeated in every envelope. Older clients reject unknown
type IDs safely.

No padding, alignment, trailer, or implicit terminator is added by the
envelope format.

### 2.1 Type registry blocks

Type IDs are global `u16` values. Class blocks partition authority; only type
IDs explicitly defined in this document (or assigned in a future compatible
revision) are valid.

| Range | Class block | Slots | Meaning |
| --- | --- | ---: | --- |
| `0x0000` | — | 1 | Invalid. MUST be rejected. |
| `0x0001..=0x00FF` | `EVENT` | 255 | Core chat/private/room content events |
| `0x0100..=0x01FF` | `USER` | 256 | Self-authored identity/profile/status |
| `0x0200..=0x02FF` | `TRUST` | 256 | Reputation/vouch/flag/curator statements |
| `0x0300..=0x03FF` | `ROOM` | 256 | Room authority/state/actions |
| `0x0400..=0x04FF` | `DIRECTORY` | 256 | Relay/service and market pointers |
| `0x0500..=0x05FF` | `REPORT` | 256 | Encrypted issuer submissions |
| `0x0600..=0xFFFF` | Unassigned | 64,000 | Unassigned; invalid in Protocol 1.0 |

Within the class blocks, type IDs not listed in Sections 5 and 10 are
unassigned and invalid in Protocol 1.0. A parser MUST reject `0x0000`, every
unassigned type ID, and every type ID outside its class block.

### 2.2 Per-type flags

There is no shared flag field. A type defines a flags field in its body only
when needed:

- `EVENT` has a `u16 flags` field at the start of its body.
- `REPORT` has a `u16 report_flags` field inside its body.
- Other classes have no shared flags; if a future type needs flags it defines
  its own field in its payload.

### 2.3 Draft evolution and final freeze policy

Toloo Protocol 1.0 is currently in Draft. During the Draft stage:

- No wire compatibility with earlier drafts is required.
- Fields, layouts, type IDs, flags, profiles, limits, and cryptographic domain
  strings may change freely as the design improves.
- No reserved fields are kept for future features; every byte present in a
  serialized envelope has a current defined meaning.
- New functionality is added by defining new types, events, and APIs and
  implementing them across the server and client. Future features are not
  pre-allocated in existing envelopes.
- Type IDs are globally unique. A type ID is never redefined or reused for a
  different schema or class.

Before the 1.0 release, the entire wire format is reviewed and frozen as a
whole: common shell layout, global type registry, class ownership, type payload
schemas, field offsets, endianness, limits, flag meanings, and all
signature/ID/encryption domain strings.

After the 1.0 freeze:

- Existing fields, types, flags, payload layouts, limits, and cryptographic
  inputs are immutable.
- New features are implemented by assigning new type IDs and adding their
  server and client APIs. Existing type layouts do not change.
- Any change that alters validation, IDs, signatures, field layouts, or
  payload interpretation of existing objects requires a new protocol major
  version and a new specification. Type IDs are still not reused.

Application release versions are independent of the protocol wire version. A
client can release a new application version while the wire protocol remains
Protocol 1.0.

## 3. Envelope classes

| Class | Type block | Signer / authority | Lifecycle model | Maximum total size |
| --- | --- | --- | --- | --- |
| `EVENT` | `0x0001..=0x00FF` | Author key + room authority where applicable | Append-only; public Depth 1→2, Private Depth 1/3 recipient ack; optional ephemeral | 4,096 B |
| `USER` | `0x0100..=0x01FF` | User identity key | Monotonic revision, latest-wins | 4,096 B |
| `TRUST` | `0x0200..=0x02FF` | Issuer / attester / curator key | Revisioned statements and list pointers | 4,096 B |
| `ROOM` | `0x0300..=0x03FF` | Room authority key (`room_pk`) | Revisioned room state and room actions | 4,096 B |
| `DIRECTORY` | `0x0400..=0x04FF` | Publisher / relay / curator key | Monotonic revision, latest-wins | 4,096 B |
| `REPORT` | `0x0500..=0x05FF` | Optional reporter key; encrypted to issuer | One-shot encrypted submission; not gossiped | 65,536 B |

### 3.1 Class authority rules

- `EVENT`: `sender_pk` is the author. Public room events require the room
  authority depth-2 signature for committed status. Private events bypass the
  room authority and MUST have zero `sig_depth2`.
- `USER`: `signer_pk` is the identity key described by the envelope. It is used
  for self-authored profile and status data.
- `TRUST`: `signer_pk` is an issuer, attester, or curator. The payload names the
  subject or the referenced list/feed. TRUST statements are public claims, not
  objective consensus.
- `ROOM`: `signer_pk` MUST be the current room authority key (`room_pk`) for the
  room identified by the envelope/type. Room state changes are versioned; stale
  revisions MUST NOT overwrite newer state.
- `DIRECTORY`: `signer_pk` is the publisher of the service advertisement or
  catalog pointer. It is not an identity profile or trust statement.
- `REPORT`: addressed to an issuer X25519 key. Optional `reporter_pk` and
  signature are outside or inside the encrypted envelope according to the
  report envelope layout in Section 4.4.

## 4. Common cryptographic framing

### 4.1 Signed statement profile (USER, TRUST, ROOM, DIRECTORY)

These four classes use the same compact signed body layout.

```text
Offset  Size  Field          Type        Description
──────────────────────────────────────────────────────────────────────────────
[ Common shell at 0x0000..0x0002: type u16 LE ]
0x0002  32 B  signer_pk      [u8; 32]    Ed25519 public key
0x0022  8 B   revision       u64 (LE)    0-indexed monotonic revision for
                                         (type, signer_pk); 0 = initial
0x002A  8 B   timestamp_ms   u64 (LE)    Author Unix timestamp in ms
0x0032  64 B  signature      [u8; 64]    Ed25519 signature (Section 4.1.1)
0x0072  ...   payload        [u8]        Type-defined payload to end of
                                         envelope slice
──────────────────────────────────────────────────────────────────────────────
```

The fixed signed-statement body is 112 bytes; total size is
`114 + payload_len`, where `payload_len <= 3982` is determined by the
enclosing slice length and validated against the type schema.

A receiver MUST reject envelopes where:

- total size > 4096 or payload does not exactly match the type schema.
- `signer_pk` is not a valid Ed25519 public key or is not permitted for the
  class/type.
- Any Ed25519 signature fails `ed25519_dalek::VerifyingKey::verify_strict`.
  Strict verification is mandatory for every signature check in this
  specification (statement, EVENT Depth 1/2/3, `VerificationBadge`,
  `RoomRotate`, and REPORT reporter signatures).
- `revision` is 0-indexed: `revision == 0` for initial creation and every
  update MUST use `new_revision > old_revision`. A lower or equal conflicting
  revision is rejected (for the same `(type, signer_pk, state_key)`).
- `revision` is lower than the highest valid revision seen for the same
  `(type, signer_pk)`.
- Two different valid envelopes exist for the same
  `(type, signer_pk, revision)` (equivocation).

For revisioned state types, newer valid revisions replace older state and old
revisions MUST NOT be re-gossiped as current state. For statement types whose
semantics are append-only, `revision` MUST still be unique per signer/type;
receivers may retain history according to local policy.

#### 4.1.1 Statement ID and signature

Let `shell_bytes` be the 2 bytes at `0x0000..0x0002`, `payload` be the bytes at
`0x0072..`, and the signed statement prefix be the fields `signer_pk`,
`revision`, and `timestamp_ms` in that order.

```text
content_id = BLAKE3(
  "toloo-statement-id"
  || shell_bytes
  || signer_pk
  || revision
  || timestamp_ms
  || payload
)

signature = Ed25519(
  signer_private_key,
  BLAKE3("toloo-statement-sig" || content_id)
)
```

The signature field is not included in `content_id`. `content_id` is the
canonical identifier used for deduplication and storage indexing of signed
statement envelopes.

### 4.2 EVENT profile

`EVENT` is the only class with a fixed 286-byte header (including the 2-byte
common shell), its own `u16` flags field in the body, and Depth 1/2/3 lifecycle
signatures.

EVENT flags (`u16` at offset `0x0002`):

| Bit | Mask | Name | Meaning |
| --- | --- | --- | --- |
| 0 | `0x0001` | `HAS_REPLY` | Payload starts with a 36-byte `ReplyHeader` |
| 1 | `0x0002` | `IS_BOT_SENDER` | Automated account indicator |
| 2 | `0x0004` | `EPHEMERAL_NO_STORE` | Forward in RAM only; never persist |
| 3 | `0x0008` | `BURN_AFTER_READ` | Private inner flags only; local wipe after view |
| 4 | `0x0010` | `SPONSORED` | Message with Depth 2 room authority only |
| 5 | `0x0020` | `AD_SPONSORED` | Message rendered with the “Ad / Sponsored” badge; private relays filter this bit without a new event type |
| 6–15 | — | Unassigned | MUST be zero |

Flag combinations:

- `HAS_REPLY` is valid only for `Message` (`0x0002`). It MUST NOT appear on
  the outer `Private` wrapper.
- `BURN_AFTER_READ` MUST NOT appear in an outer EVENT header. It is valid only
  in the 6-byte inner header of `Private`, and requires `burn_after_sec > 0`.
- `SPONSORED` is valid only on `Message` (EVENT type `0x0002`) when
  `sig_depth2` is nonzero.
- `AD_SPONSORED` (`0x20`) is valid only on `Message` and leaves the UI and
  MediaAttachment layout identical except for the “Ad / Sponsored” badge.
  Private/allowlisted relays may reject it with one bit test
  (`flags & 0x0020 != 0`).
- On the outer `Private` header, ONLY `EPHEMERAL_NO_STORE` may be set; every
  other outer bit (including `HAS_REPLY`, `IS_BOT_SENDER`, `BURN_AFTER_READ`,
  `SPONSORED`, `AD_SPONSORED`) MUST be zero and carried in `inner_flags`.
- `CallSignal` (`EVENT` type `0x0006`) MUST set `EPHEMERAL_NO_STORE`; when
  wrapped inside `Private`, both `inner_flags` and outer Private flags MUST set it.
- `HAS_REPLY` on an `EVENT` media album is valid only with `group_index == 0`.

```text
Offset  Size   Field          Type         Description / cryptographic scope
────────────────────────────────────────────────────────────────────────────────
[ COMMON ENVELOPE SHELL — 2 Bytes ]
0x0000  2 B    type           u16 (LE)     EVENT type (Section 5.4)

[ EVENT BODY — 284 Bytes + Payload ]
0x0002  2 B    flags          u16 (LE)     EVENT flags (table above)
0x0004  2 B    channel_id     u16 (LE)     Room channel (0 = default/general,
                                          1..=65535 = subchannels); MUST be 0
                                          for Private
0x0006  8 B    timestamp_ms   u64 (LE)     Author Unix timestamp in ms
0x000E  8 B    pow_nonce      u64 (LE)     BLAKE3 leading-zero-bit PoW nonce
0x0016  32 B   room_or_tag    [u8; 32]     Public room: room Ed25519 public key.
                                          Private: 8-byte rotating DM tag in
                                          bytes 0..8, zero in bytes 8..32
0x0036  32 B   sender_pk      [u8; 32]     Author Ed25519 public key
0x0056  64 B   sig_depth1     [u8; 64]     Author Ed25519 signature over
                                          BLAKE3("toloo-event-d1" || eid)
0x0096  8 B    commit_ts_ms   u64 (LE)     Room commit time in ms; zero if
                                          uncommitted or Private
0x009E  64 B   sig_depth2     [u8; 64]     Room authority Ed25519 signature
                                          over BLAKE3(
                                            "toloo-event-d2"
                                            || eid || commit_ts_ms_le);
                                          zero for Depth 1 or Private
0x00DE  64 B   sig_depth3     [u8; 64]     Terminal author/recipient signature
                                          over BLAKE3(
                                            "toloo-event-d3"
                                            || eid || commit_ts_ms_le);
                                          zero unless Depth 3
0x011E  0..3800 payload       [u8]         Type-specific payload
────────────────────────────────────────────────────────────────────────────────
Header = 286 bytes. Maximum payload = 3,800 bytes; maximum envelope = 4,086
bytes (within the 4,096-byte class ceiling).
```

Depth derivation:

```text
depth = 3 if sig_depth3 != [0; 64]
      = 2 if sig_depth2 != [0; 64]
      = 1 otherwise
```

Validation rules:

- Total envelope size MUST be `<= 4096`; payload length is the slice length
  minus 286 and MUST be `<= 3800` and match the type schema.
- Public events (type != Private):
  - Depth 1: `sig_depth2 == 0`, `sig_depth3 == 0`, `commit_ts_ms == 0`.
  - Depth 2: `sig_depth2 != 0`, `sig_depth3 == 0`, `commit_ts_ms != 0`.
  - Maximum Depth is **2**: `sig_depth3 != [0; 64]` MUST be rejected for every
    public event. Depth 3 is reserved exclusively for `0x0001 Private`
    recipient acknowledgments.
  - Public room content types (`Message`, `Reaction`, `Tombstone`, `PollVote`)
    require Depth 2 to enter committed room history. Depth 1 versions are
    uncommitted drafts retained for at most `UNCOMMITTED_TTL_MS = 300_000` ms.
  - Uncommitted Depth-1 drafts MUST satisfy the room's active
    `RoomRules.min_pow_bits` at submission and commit time; relays check PoW on
    both drafts and committed public events.
  - Depth-2 signatures are verified with `verify_strict` against the room's
    **current** authority key (resolved by walking valid `RoomRotate`
    envelopes in revision order), while `header.room_or_tag` is always the
    immutable `genesis_room_pk`. Depth-2 signatures from rotated-out obsolete
    keys MUST be rejected.
  - `channel_id == 0` is the default/general channel (and official room-wide
    channel for `RoomAnnounce`). Any public EVENT with `channel_id > 0` MUST
    reference an active `channel_id` in the room's current `RoomMeta`; unknown
    channels MUST be rejected before room authority commits Depth 2.
- Private events (type Private):
  - `channel_id` MUST be 0.
  - `sig_depth2` MUST be zero and `commit_ts_ms` MUST be 0.
  - Allowed depths are Depth 1 (sender-created) and Depth 3 (recipient ack).
  - `sig_depth3` is signed by the recipient; its signer key is derived from
    the Private key exchange, not from `sender_pk`.
- Monotonic lifecycle upgrade rule:
  - For a given `eid`, depth upgrades are strictly monotonic (`1 → 2`, and for
    Private `1 → 3`).
  - Any duplicate `eid` whose incoming depth is `<= stored_depth` MUST be
    dropped immediately without overwriting `sig_depth2`, `sig_depth3`, or
    `commit_ts_ms`. This prevents Depth-2 → Depth-1 downgrade attacks.
- `SPONSORED`, `HAS_REPLY`, `BURN_AFTER_READ`, `EPHEMERAL_NO_STORE`, and
  `CallSignal` flag rules from the EVENT flags table MUST be enforced before
  applying or storing the event.
- Timestamp validation, PoW target validation (`min_pow_bits` from `RoomRules`
  or local/relay policy), and signature verification are performed in that
  order: cheap structural checks, PoW check, then Ed25519 verification.

#### 4.2.1 EVENT ID (eid)

For an EVENT envelope let `author_prefix` be the contiguous bytes
`0x0000..0x0056` (common shell plus `flags`, `channel_id`, `timestamp_ms`,
`pow_nonce`, `room_or_tag`, and `sender_pk`) and `payload` be bytes
`0x011E..`.

```text
eid = BLAKE3("toloo-event-id" || author_prefix || payload)
```

`eid` excludes `sig_depth1`, `commit_ts_ms`, `sig_depth2`, and `sig_depth3`.
It is invariant across lifecycle upgrades (public Depth 1 → 2; Private Depth 1/3 recipient ack).

```text
sig_depth1 = Ed25519(sender_pk, BLAKE3("toloo-event-d1" || eid))
sig_depth2 = Ed25519(room_pk,   BLAKE3("toloo-event-d2" || eid || commit_ts_le))
sig_depth3 = Ed25519(ack_key,   BLAKE3("toloo-event-d3" || eid || commit_ts_le))
```

For Private events, `ack_key` is the recipient identity key that successfully
decrypts the wrapper; the signature is verified against the derived recipient
public key from the X25519 pair.

### 4.3 Private wrapper (`EVENT` type `0x0001`)

`Private` wraps an inner EVENT payload inside ChaCha20-Poly1305 encryption.
All DM interactions (`Message`, `Reaction`, `Tombstone`, `PollVote`, and 1-on-1
`CallSignal`) MUST be wrapped inside `0x0001 Private` when sent in a DM.

```text
Private payload:
Offset  Size  Field             Type        Description
──────────────────────────────────────────────────────────────────────────────
0x00    32 B  salt              [u8; 32]    Random per-message salt
0x20    32 B  recipient_hint    [u8; 32]    recipient_pub XOR BLAKE3(
                                           "toloo-v1-hint"
                                           || sender_priv || salt)
0x40    ...   ciphertext        [u8]        ChaCha20-Poly1305 ciphertext
                                           (ciphertext bytes followed by
                                           16-byte Poly1305 tag)
──────────────────────────────────────────────────────────────────────────────
```

Decrypted plaintext layout (6-byte inner header):

```text
Offset  Size  Field             Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   2 B   inner_event_type  u16 (LE)    Whitelisted EVENT type
                                           (0x0002..=0x0006); Private
                                           nesting is invalid
+0x02   2 B   inner_flags       u16 (LE)    Matches outer EVENT.flags bit-for-bit;
                                           BURN_AFTER_READ permitted here only
+0x04   2 B   burn_after_sec    u16 (LE)    >0 iff BURN_AFTER_READ is set
+0x06   ...   inner_payload     [u8]        Exact payload for inner type
──────────────────────────────────────────────────────────────────────────────
```

Limits and rules:

- Max decrypted plaintext: `3,720` bytes = 6-byte inner header + 3,714-byte
  inner payload. `MAX_PRIVATE_INNER_BYTES = 3,714`.
- Plain UTF-8 `Message` text inside Private max: `3,710` bytes (4-byte minimal
  Message framing + text).
- Outer flag hygiene: on the outer `Private` (`0x0001`) EVENT header, ONLY
  `EPHEMERAL_NO_STORE` (`0x0004`) may be set. Every other outer flag bit
  (`HAS_REPLY`, `IS_BOT_SENDER`, `BURN_AFTER_READ`, `SPONSORED`,
  `AD_SPONSORED`, and reserved bits) MUST be 0 and carried inside
  `inner_flags`.
- Inner event whitelist: `inner_event_type` MUST be one of `0x0002 Message`,
  `0x0003 Reaction`, `0x0004 Tombstone`, `0x0005 PollVote`, or `0x0006
  CallSignal`. Unknown/dynamic inner types and nested `Private` are rejected.
- Inner payload parsing is strict against `inner_flags`: for example, when
  `inner_flags & HAS_REPLY != 0`, the 36-byte `ReplyHeader` sits at decrypted
  offset `+0x06` immediately after the 6-byte inner header, followed by the
  normal `Message` body.
- `BURN_AFTER_READ` (`0x0008`) is valid only in `inner_flags` when
  `burn_after_sec > 0`; it is invalid on the outer Private header. The
  `burn_after_sec` countdown starts locally when the recipient views/renders
  the decrypted message and then triggers local deletion from `toloo.redb`.
- `SPONSORED` (`0x0010`) is invalid in `inner_flags` (rejected with
  `FlagError::SponsoredInvalidInPrivate`); `AD_SPONSORED` follows Message
  attachment rules.
- When wrapping `0x0006 CallSignal` inside `Private`, clients MUST set
  `EPHEMERAL_NO_STORE` (`0x0004`) on BOTH `inner_flags` and the outer Private
  flags so relays forward encrypted WebRTC signaling in RAM without persisting
  SDP/ICE payloads.
- KDF input binds sender, recipient, and timestamp:
  `key = BLAKE3_KDF("toloo-v1-dm" || shared || sender_pk || recipient_pub ||
  timestamp_ms_le || salt)`.
- Rotating DM tag is domain-separated:
  `tag = BLAKE3("toloo-v1-dm-tag" || pair_key || day_epoch_le)[0..8] ||
  [0u8; 24]`. Lookup accepts `day_epoch - 1`, `day_epoch`, and `day_epoch + 1`
  candidates (`MAX_FUTURE_SKEW_MS = 300,000`) to prevent midnight clock-skew
  drops. Outer `room_or_tag` MUST match one candidate tag.
- Sender multi-device self-recovery: a sender's secondary device recovers
  `recipient_pub = recipient_hint XOR BLAKE3("toloo-v1-hint" || sender_priv ||
  salt)`, validates it as a valid non-zero X25519 point, derives `shared`, and
  can decrypt its own sent DM envelopes during sync.
- Rotated-out X25519 private keys are retained locally for a seven-day grace
  window (`KEY_ROTATION_GRACE_MS = 604,800,000`) so in-flight DMs across an
  `enc_pk` rotation still decrypt.
- Outer `sig_depth2` and `commit_ts_ms` MUST be zero.

### 4.4 REPORT profile

REPORT envelopes are encrypted submissions addressed to an issuer X25519 key.
They are not gossiped by room/event replication and are not inserted into the
room event log.

```text
Offset  Size   Field              Type        Description
────────────────────────────────────────────────────────────────────────────────
[ Common shell at 0x0000..0x0002: type u16 LE (REPORT range) ]
0x0002  32 B   issuer_pk          [u8; 32]    Issuer X25519 public key
0x0022  16 B   report_id          [u8; 16]    Random unique report identifier
0x0032  8 B    created_at_ms      u64 (LE)    Creation timestamp
0x003A  2 B    report_flags       u16 (LE)    Bit 0: anonymous, bit 1: signed
0x003C  32 B   reporter_pk        [u8; 32]    Ed25519 reporter key; zero if
                                             anonymous
0x005C  64 B   reporter_signature [u8; 64]    Ed25519 signature if reporter_pk
                                             is nonzero; zero if anonymous
0x009C  ...    sealed_body        [u8]        Ephemeral X25519 public key
                                             (32 B) || nonce (12 B) ||
                                             ChaCha20-Poly1305 ciphertext+tag
────────────────────────────────────────────────────────────────────────────────
Fixed body = 154 bytes; sealed_body length is the remainder of the envelope
slice. Total <= 65,536 bytes.
```

`report_flags` must agree with `reporter_pk`:

- anonymous (`bit 0 = 1`, `bit 1 = 0`): `reporter_pk = 0` and
  `reporter_signature = 0`; endpoint applies admission control (PoW/rate limit/
  blind token).
- signed (`bit 0 = 0`, `bit 1 = 1`): `reporter_pk != 0` and
  `reporter_signature` verifies.
- both bits clear or both set are invalid.

Encryption:

```text
ephemeral_pk = ephemeral X25519 public key (first 32 bytes of sealed_body)
shared       = X25519(ephemeral_priv, issuer_pk)
key          = BLAKE3_KDF("toloo-report", shared || ephemeral_pk || issuer_pk)
nonce        = 12 bytes following ephemeral_pk in sealed_body
ciphertext   = ChaCha20-Poly1305(
  key, nonce,
  plaintext_report_payload,
  AAD = shell[0x0000..0x0002]  // 2-byte global type ID, u16 LE
)
```

Reporter signature input, when signed:

```text
BLAKE3(
  "toloo-report-sig"
  || shell[0x0000..0x0002]
  || issuer_pk || report_id || created_at_ms || report_flags
  || reporter_pk || sealed_body
)
```

The plaintext inside `sealed_body` is `ReportPayload`:

```text
Offset  Size  Field             Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   2 B   target_count      u16 (LE)    Number of target references
+0x02   ...   targets           repeated    [kind u8, len u16 LE, bytes]:
                                           kind 0x01 = eid (32 B)
                                           kind 0x02 = Ed25519 public key (32 B)
                                           kind 0x03 = room_pk (32 B)
                                           kind 0x04 = asset_hash (32 B)
                                           kind 0x05 = custom opaque bytes
+..     2 B   description_len   u16 (LE)    UTF-8 description length
+..     ...   description       utf8        Human-readable description
+..     2 B   evidence_count    u16 (LE)    Number of evidence blobs
+..     ...   evidence          repeated    [len u32 LE, envelope_or_proof]
+..     ...   type_fields       [u8]        Type-specific tail (Section 5.6)
──────────────────────────────────────────────────────────────────────────────
```

The type-specific tail fields are defined in Section 5.6.

Issuer-side anti-replay and age bounds:

- Reject `created_at_ms > now_ms + MAX_FUTURE_SKEW_MS` (5 minutes).
- Reject `created_at_ms < now_ms - MAX_REPORT_AGE_MS` where
  `MAX_REPORT_AGE_MS = 86_400_000` (24 hours).
- Deduplicate by `report_id` (`[u8; 16]`); a second REPORT with the same
  `report_id` MUST be rejected even if other header bytes differ.

`0x0504 Fault` objective proof rule:

- `rule_id == 0x0001` is `StatementEquivocation`; other rule IDs are rejected.
- The proof is verified iff `evidence.len() == 2`, both evidence blobs decode as
  signed statement envelopes, both signatures pass
  `Ed25519::verify_strict`, both share identical `(type, signer_pk, revision)`,
  and `content_id_1 != content_id_2`.

## 5. Type registry and payload schemas

All variable-length payloads are packed contiguously in the listed order.
Absent optional fields are omitted; lengths are byte lengths.

### 5.1 USER (type range `0x0100..=0x01FF`)

Authority: `signer_pk` is the user identity key. State is revisioned.

#### `0x0101` Identity

Unified self-authored Identity payload on the 114-byte signed
statement header (Section 4.1), with `type = 0x0101` and `signature` as the
Depth 1 user signature.

```text
Payload:
+0x00  1 B   kind             u8                0x00 Standard .. 0x05 Unofficial
+..    ...   badge            VerificationBadge Section 6.5 (2 B if unverified)
+..    1 B   handle_len       u8                1..=64
+..    ...   handle           utf8
+..    ...   profile          EntityProfile    Section 6.4
+..    32 B  enc_pk           [u8; 32]          X25519 public key for Private DMs
+..    1 B   meta_count       u8
+..    ...   meta_entries     repeated          [key_len u8, key_utf8,
                                                  value_len u16 LE, value_utf8]
```

The embedded `VerificationBadge` is verified with the universal
domain-separated inputs in Section 6.5. If the issuer badge or org affiliation
is expired (`now_ms > expires_at_ms` or `now_ms > affiliate_expires_at_ms`),
the badge/affiliation expires in the UI and the Identity is projected as
`Standard` (unverified) while remaining structurally valid.

#### `0x0102` UserStatus

```text
Payload:
+0x00  8 B   expires_at_ms    u64 (LE)   0 = no expiry
+0x08  ...   body             Text       Section 6.1
+..    1 B   has_media        u8         0 or 1
+..    ...   media            MediaAttachment present iff has_media == 1
```

Relays and clients purge expired `UserStatus` entries once
`expires_at_ms != 0 && now_ms > expires_at_ms`; expired statuses are rejected
on ingest and removed from active state/storage payloads instead of gossiped.

### 5.2 TRUST (type range `0x0200..=0x02FF`)

#### `0x0201` TrustStatement

Unified revocable trust statement
keyed per `(signer_pk, target_pk)` latest-revision-wins.

```text
Payload:
+0x00  32 B  target_pk        [u8; 32]
+0x20  1 B   stance           u8         0 = Revoke/Neutral, 1 = Vouch, 2 = Flag
+0x21  ...   note             Text       Shared Text primitive (Section 6.1)
```

`0x0202` is unassigned in Protocol 1.0. Higher valid revisions replace older
state for the same `(signer_pk, target_pk)`; stale revisions are rejected.

#### `0x0203` CuratorList

```text
Payload:
+0x00  1 B   list_kind        u8         0 = block list, 1 = allow list
+0x01  ...   source           AssetSource Section 6.3; asset_format = 0x03 Json,
                                          thumbhash_len = 0, hash = list file hash
```

The external curator list file is UTF-8 JSON, max 256 KiB
(`MAX_CURATOR_LIST_BYTES = 262,144`), verified against `source.blake3_hash`
before parsing with a streaming socket-read byte cap.

#### `0x0204` ModerationAction

Uses the signed statement profile (`signer_pk` MUST be a trusted Moderator).
Payload is exactly 38 bytes:

```text
+0x00  1 B   target_kind      u8        1=eid, 2=room_id, 3=pubkey,
                                        4=asset_hash, 5=custom opaque (<=32 B)
+0x01  32 B  target           [u8; 32]
+0x21  1 B   action           u8        0=Label, 1=HardBan (Tier-1 only)
+0x22  2 B   category         u16 LE    0x0000 ClearLabel, 0x0001..=0x000F,
                                        0x0010 RevokeVerification
+0x24  2 B   country_code     [u8;2]    MUST be [0,0] unless category == CourtOrder;
                                        CourtOrder accepts [0,0] or two uppercase
                                        ASCII letters A..=Z
```

Additional moderation rules:

- `category == 0x0000 ClearLabel` is permitted only with `action == 0 Label`
  and lifts a prior label on a higher statement revision.
- `category == 0x0010 RevokeVerification` is Tier-2 Label, requires
  `target_kind == 3 Pubkey`, and immediately revokes a compromised verified
  Identity badge before its `expires_at_ms`.
- `target_kind == 4 asset_hash` filters individual banned items referenced
  inside `DirectoryCatalog` (`market.json` / `apps.json`) without invalidating
  unrelated items in the same pack.
- Tier-1 `HardBan` targeting an eid (`target_kind == 1`, including `0x0001
  Private` eids): conforming relays zero-overwrite the target envelope's
  payload bytes in-place in `pool.dat`, preserving record framing and SoA index
  slot alignment, and stop gossiping/syncing it. Signed `RoomPin` control
  envelopes remain intact so `RoomStateCheckpoint.state_root` Merkle hashes
  never desync; clients simply hide pins that point to banned eids.

### 5.3 ROOM (type range `0x0300..=0x03FF`)

#### `0x0301` RoomMeta

```text
Payload:
+0x00  ...   badge            VerificationBadge Section 6.5
+..    ...   profile          EntityProfile    Section 6.4 (title/icon/topic)
+..    1 B   channel_count    u8
+..    ...   channels         repeated [channel_id u16 LE, name_len u8, name_utf8]
```

Channel IDs are unique and in `1..=65535`; channel 0 is the implicit default
general channel and is not listed. Any EVENT with `channel_id > 0` must match
an active channel in the room's current `RoomMeta`. The badge uses the
domain-separated inputs in Section 6.5 and expires gracefully to `Standard` in
the UI without invalidating the RoomMeta.

#### `0x0302` RoomRules

```text
+0x00  1 B   min_pow_bits     u8         0..=32
+0x01  2 B   slow_mode_sec    u16 LE
+0x03  4 B   retention_mins   u32 LE     0 = relay disk-quota/LRU
+0x07  1 B   allow_media      u8         0 or 1
+0x08  1 B   access_mode      u8         0 = Open, 1 = AllowlistOnly
+0x09  1 B   has_curator      u8         0 or 1
+0x0A  32 B  curator_pk       [u8;32]    present iff has_curator == 1; references
                                        the curator's signed 0x0203 CuratorList
```

#### `0x0303` RoomMember

```text
+0x00  32 B  target_pk        [u8; 32]
+0x20  1 B   member_state     u8         0=None/Left, 1=Banned, 2=Member, 3=Moderator
+0x21  ...   note             Text       Shared Text primitive (Section 6.1)
```

`RoomMember` is strictly single-authority: `signer_pk == current_room_pk` for
every valid transition. A member may self-leave (`signer_pk == target_pk`,
`member_state == 0`) unless banned.

#### `0x0304` RoomRotate

```text
+0x00  32 B  new_room_pk      [u8; 32]
+0x20  64 B  new_room_sig     [u8; 64]
+0x60  ...   reason           Text
```

Dual-signed authority rotation. The signed statement header is signed by the
current `room_pk`; `new_room_sig` is signed by `new_room_pk` over:

```text
BLAKE3("toloo-room-rotate-v1" || signer_pk || new_room_pk || revision_le)
```

Both signatures are verified with `verify_strict`. Room authority walks valid
`RoomRotate` envelopes in revision order. EVENT `room_or_tag` always equals the
immutable `genesis_room_pk`, while Depth-2 signatures verify against the
resolved `current_room_pk`; obsolete rotated-out keys are rejected.

#### `0x0305` RoomPin

```text
+0x00  32 B  target_eid       [u8; 32]
+0x20  1 B   pin_action       u8         1 = Pin, 0 = Unpin
```

A valid `Tombstone` for `target_eid` implicitly unpins `target_eid`; any
`RoomPin` targeting an already-tombstoned eid MUST be rejected.

#### `0x0306` RoomAnnounce

```text
+0x00  2 B   channel_id       u16 LE
+0x02  ...   body             Text
+..    1 B   has_media        u8
+..    ...   media            MediaAttachment present iff has_media == 1
```

#### `0x0307` RoomFork

```text
+0x00  32 B  original_room_pk [u8; 32]
+0x20  8 B   fork_point_seq   u64 LE
+0x28  32 B  fork_point_eid   [u8; 32]
+0x48  ...   reason           Text
```

The redundant `new_room_pk` field is removed: Section 4.1 `signer_pk` is
already the forked room's authority key (`signer_pk == new_room_pk`).

#### `0x0308` RoomStateCheckpoint

`[state_seq u64 LE][state_root 32][members_root 32][rules_hash 32]
[watermark_ts u64 LE]` = 112 bytes. `state_root` commits the current RoomMeta,
RoomRules, RoomMember, and RoomPin control state.

### 5.4 EVENT (type range `0x0001..=0x00FF`)

Six orthogonal core EVENT types:

| Type ID | Name | Payload summary |
| --- | --- | --- |
| `0x0001` | Private | Encrypted wrapper around an inner EVENT (Section 4.3) |
| `0x0002` | Message | Text/caption plus optional unified Attachment union |
| `0x0003` | Reaction | Target eid, action add/remove, emoji/custom AssetSource |
| `0x0004` | Tombstone | Message-only target eid (irreversible) |
| `0x0005` | PollVote | Target Poll Message eid plus u16 option bitmask |
| `0x0006` | CallSignal | Ephemeral WebRTC signaling payload |

Core types end at `0x0006`; dynamic registry types begin at `0x0007`.

#### `0x0002` Message

Sticker, Location, ContactCard, and Poll are unified into Message attachments.

```text
Payload:
+0x00  ...   reply_header     [36]       Present iff HAS_REPLY: target_eid [32],
                                         quote_offset u16 LE, quote_len u16 LE
+..    ...   body             Text       Caption or Poll question. Empty text is
                                         permitted iff attach_kind != 0x00 (pure
                                         sticker/card/location/media/poll bubble);
                                         text_len == 0 with attach_kind == 0x00 is
                                         rejected so empty text-only messages are invalid.
+..    1 B   attach_kind      u8         0x00 None, 0x01 Media, 0x02 Location,
                                         0x03 ContactCard, 0x04 Poll
+..    ...   attachment       [..]       Present iff attach_kind != 0x00:
```

- `0x01 Media`: `MediaAttachment` (Section 6.6).
- `0x02 Location`: `[lat_e7 i32 LE][lon_e7 i32 LE][accuracy_m u16 LE]
  [label_len u8][label_utf8]`; latitude `-900_000_000..=900_000_000`,
  longitude `-1_800_000_000..=1_800_000_000`.
- `0x03 ContactCard`: `[target_pk 32][name_len u8][display_name_utf8]
  [relay_uri_len u16 LE][relay_uri_utf8]`; non-empty relay URI MUST start with
  `toloo://relay/` and be <= 2,048 bytes.
- `0x04 Poll`: `[poll_flags u8][option_count u8 2..=10]
  [len u8, option_utf8] * option_count`. Poll option bits: bit 0
  `ALLOW_MULTIPLE_CHOICE`, bit 1 `ANONYMOUS_VOTES`; other bits zero. `body`
  serves as the poll question.

`HAS_REPLY` on a media album is valid only when `group_index == 0`.

#### `0x0003` Reaction / `0x0004` Tombstone

```text
Reaction: [action u8 (1=Add, 0=Remove)][target_eid 32][fallback_len u8]
          [fallback_utf8][has_custom u8]
          [custom_source AssetSource iff has_custom == 1]
Tombstone: [target_eid 32]
```

Reaction aggregation is latest-`(timestamp_ms, eid)`-wins per
`(target_eid, sender_pk, reaction_key)`, deterministically supporting toggles
and retractions without resolving reaction eids for `Tombstone`.

`Tombstone` MAY ONLY target a `0x0002 Message` and is permanent/irreversible.
Tombstones targeting another Tombstone, PollVote, or CallSignal MUST be
rejected.

#### `0x0005` PollVote

```text
[target_eid 32][option_mask u16 LE]
```

Bit `i` of `option_mask` selects option `i` (up to 10 options); `0x0000`
retracts the vote. Validation against the target Poll rejects bits at or above
`option_count` and, when `ALLOW_MULTIPLE_CHOICE` is clear, requires
`option_mask.count_ones() <= 1`. Aggregation is latest-`(timestamp_ms, eid)`-
wins per `(target_eid, sender_pk)`.

`ANONYMOUS_VOTES` in a Poll is a UI presentation rule only: voter identities
are hidden in the UI while `sender_pk` signatures on PollVote envelopes remain
verifiable to prevent ballot stuffing.

Scope rule: `Reaction`, `Tombstone`, and `PollVote` MUST reference a target_eid
in the exact same `(room_or_tag, channel_id)` (or same DM pair); cross-room and
cross-channel references MUST be rejected.

#### `0x0006` CallSignal

Requires `EPHEMERAL_NO_STORE` on the outer header; when wrapped in Private, the
flag MUST also be set on inner_flags.

```text
[call_id 16][signal_kind u8][sdp_or_cand_len u16 LE][sdp_or_cand_utf8]
```

### 5.5 DIRECTORY (type range `0x0400..=0x04FF`)

#### `0x0401` RelayAnnounce

```text
Payload: [uri_len u16 LE][uri_utf8]
```

`uri_len` MUST be 0..=2048 and non-empty URI MUST start with `toloo://relay/`.

#### `0x0402` DirectoryCatalog

Unified sticker/emoji/theme/mini-app catalog pointer type.

```text
Payload:
+0x00  1 B   catalog_kind     u8         0x01 Sticker, 0x02 Emoji, 0x03 Theme, 0x04 MiniApp
+..    ...   badge            VerificationBadge Section 6.5
+..    ...   profile          EntityProfile    Section 6.4
+..    ...   source           AssetSource    Section 6.3; asset_format = 0x03 Json,
                                          thumbhash_len = 0
```

The badge uses the universal domain-separated signatures in Section 6.5 and
expires gracefully to `Standard` in the UI. `market.json` is capped at
`MAX_MARKET_JSON_BYTES = 262,144` and `apps.json` at
`MAX_APPS_JSON_BYTES = 524,288`, enforced with streaming socket-read caps
before buffering or hashing.

External `market.json` and `apps.json` entries standardize on:

```json
{ "blake3": "<64 hex>", "format": "webp|tgs|json", "thumbhash": "<optional base64>", "sources": ["tl/..."] }
```

#### `0x0403` (unassigned) / `0x0404` DirectoryListing

DirectoryListing is DirectoryCurator-signed listing/Sponsored placement.

### 5.6 REPORT (type range `0x0500..=0x05FF`)

`0x0501 Bug` (`[app_len u8][app][os_len u8][os][steps_len u16 LE][steps]`),
`0x0502 Telemetry` (`[schema_len u8][schema][count u16 LE][key/value pairs]`),
`0x0503 Abuse` (`[category u8][note_len u16 LE][note]`), `0x0504 Fault`
(`[rule_id u16 LE][proof_kind u8]`; rule `0x0001` StatementEquivocation with two
conflicting validly signed statement evidence blobs), and `0x0505 Manual`
(`[subject_len u16 LE][subject][body_len u32 LE][body]`).
ReportPayload targets accept `0x01 eid`, `0x02 pubkey`, `0x03 room_pk`,
`0x04 asset_hash`, and `0x05 custom opaque bytes`.

## 6. Shared payload primitives

### 6.1 Text

```text
+0x00  2 B   text_len      u16 LE
+0x02  ...   text          utf8
+..    1 B   entity_count  u8 0..=255
+..    ...   entities      repeated [offset u16 LE, len u16 LE, kind u8,
                                      extra_len u16 LE, extra bytes]
```

`extra_len` is `u16 LE` so CustomEmoji AssetSource and ExplicitLink URLs are
never truncated at 255 bytes; the maximum extra is 65,535 bytes.

Entity kinds: `0x01 Bold`, `0x02 Italic`, `0x03 Strikethrough`, `0x04 Spoiler`,
`0x05 InlineCode`, `0x06 CodeBlock (language utf8)`, `0x07 Blockquote`,
`0x08 ExplicitLink (URL <= 2048 B)`, `0x09 CustomEmoji (AssetSource)`,
`0x0A Table ([rows 1..=32][cols 1..=16][cell_end_offsets u16 LE * rows*cols])`.

For `0x0A Table`, each `cell_end_offset` is **relative to the entity's `offset`**
(valid range `0..=len` of that entity span), monotonic non-decreasing, and MUST
fall on a UTF-8 character boundary (`is_char_boundary` at `offset + cell_end`).

### 6.2 ReplyHeader

`[target_eid 32][quote_offset u16 LE][quote_len u16 LE]` = 36 bytes.

### 6.3 AssetSource

Single content-addressed external asset pointer (deduplicates hashes, media
metadata, previews, and mirrors):

```text
+0x00  32 B  blake3_hash    [u8; 32]   BLAKE3 of external file bytes
+0x20  1 B   asset_format   u8         0x00 Generic/Raw, 0x01 WebP, 0x02 Tgs,
                                       0x03 Json, 0x04 MediaStream
+0x21  1 B   thumbhash_len  u8         0 or 25..=40
+0x22  ...   thumbhash      [u8; thumbhash_len]
+..    1 B   url_count      u8         1..=4
+..    ...   urls           repeated [len u16 LE, utf8_bytes]
```

- `thumbhash_len` MUST be 0 or 25..=40; values 1..=24 and >40 are invalid.
- `thumbhash_len` MUST be 0 when `asset_format == 0x03 Json` (CuratorList and
  DirectoryCatalog).
- URL entries are 1..=2048 UTF-8 bytes with prefixes `tl/`, `gh/`, `npm/`,
  `https://`, or `http://`; expansion is HTTPS-first as before.
- Relays MUST NOT fetch AssetSource URLs during validation/gossip.

### 6.4 EntityProfile

Shared across Users, Rooms, Sticker/Emoji/Theme Packs, and App Directories:

```text
+0x00  1 B   name_len     u8 1..=255
+..    ...   name         utf8 display name/title
+..    2 B   about_len    u16 LE 0..=1024
+..    ...   about        utf8 bio/topic/description
+..    1 B   has_avatar   u8 0 or 1
+..    ...   avatar       AssetSource iff has_avatar == 1; max 256 KiB,
                          max 256x256 px, optional 25..=40 B ThumbHash
```

### 6.5 VerificationBadge

Optional issuer/org attestation block shared by `0x0101 Identity`, `0x0301
RoomMeta`, and `0x0402 DirectoryCatalog`. Unverified badges consume exactly 2 B
(`has_issuer_sig = 0`, `has_org_sig = 0`).

```text
+0x00  1 B   has_issuer_sig  u8 0 or 1
[if 1:]
+..    8 B   issued_at_ms     u64 LE
+..    8 B   expires_at_ms    u64 LE
+..    2 B   max_affiliates   u16 LE
+..    32 B  issuer_pk        [u8; 32]
+..    64 B  issuer_sig       [u8; 64]
+..    1 B   has_org_sig      u8 0 or 1
[if 1:]
+..    32 B  org_pk           [u8; 32]
+..    2 B   affiliate_slot   u16 LE
+..    8 B   affiliate_issued_at_ms u64 LE
+..    8 B   affiliate_expires_at_ms u64 LE
+..    64 B  org_sig          [u8; 64]
```

Unused issuer/org fields MUST be zero when their presence flag is 0.

Universal domain-separated signatures (`verify_strict` mandatory):

```text
badge issuer (Depth 2):
BLAKE3(
  "toloo-badge-issuer-v1"
  || type_u16_le
  || signer_pk
  || revision_le
  || body_without_badge
  || issued_at_ms_le
  || expires_at_ms_le
  || max_affiliates_le
  || issuer_pk
)

target_id = BLAKE3("toloo-badge-target-v1" || type_u16_le || signer_pk)

badge affiliate (Depth 3):
BLAKE3(
  "toloo-badge-affiliate-v1"
  || target_id
  || org_pk
  || affiliate_slot_le
  || affiliate_issued_at_ms_le
  || affiliate_expires_at_ms_le
)
```

`body_without_badge` is the envelope payload with the VerificationBadge block
removed (for Identity: `kind || handle...`; for RoomMeta: `profile...`; for
DirectoryCatalog: `catalog_kind || profile...`). This binds type, signer,
revision, and content so a badge cannot be replayed across different envelope
types, signers, or revisions. `target_id` deliberately omits revision/content
so subjects can update profile revisions without breaking org affiliation, and
only the parent `org_pk` can set `affiliate_issued_at_ms` used to resolve
`affiliate_slot` reassignments.

Graceful badge expiry: when `now_ms > expires_at_ms` or
`now_ms > affiliate_expires_at_ms`, the verified badge / org affiliation expires
in the UI; the underlying Identity / RoomMeta / DirectoryCatalog remains valid
as `Standard` (unverified). Relays and clients still verify the signature
structurally when present.

### 6.6 MediaAttachment

Shared by Message media attachments, UserStatus, and RoomAnnounce.

```text
+0x00  1 B   media_kind    u8  0x01 Photo, 0x02 Video/GIF, 0x03 Audio,
                               0x04 Document, 0x05 Sticker
+0x01  1 B   group_index   u8  0..=9
+0x02  1 B   group_total   u8  1..=10, group_index < group_total
+0x03  4 B   group_id      u32 LE
+0x07  2 B   width         u16 LE
+0x09  2 B   height        u16 LE
+0x0B  2 B   duration_sec  u16 LE
+0x0D  8 B   byte_size     u64 LE > 0
+0x15  32 B  media_key     [u8; 32] (zero if public)
+0x35  ...   source        AssetSource
```

Album invariants:

- Single item: `group_total == 1 && group_index == 0 && group_id == 0`.
- Multi-item gallery album: `group_total in 2..=10`, `group_index < group_total`,
  `group_id != 0`, and `media_kind` restricted to `0x01 Photo` or
  `0x02 Video/GIF`. Albums for Audio (`0x03`), Document (`0x04`), and Sticker
  (`0x05`) MUST be rejected.
- Clients render partial albums non-blockingly as items arrive.

Hash and encryption semantics:

- `source.blake3_hash` is ALWAYS the BLAKE3 hash of the exact bytes served on
  the mirror: ciphertext when `media_key != [0; 32]`, plaintext when
  `media_key == [0; 32]`.
- When `media_key != [0; 32]`, attachment bytes are encrypted/decrypted with
  ChaCha20-Poly1305 using `key = media_key` and `nonce = [0u8; 12]` (ciphertext
  followed by 16-byte tag).

Media byte validation: WebP static/animated profiles enforce 512x512 max
(stickers/photos/videos), 256x256 / 256 KiB avatars/icons, 100x100 custom
emojis, max 512 KiB and 90 frames; TGS enforces exact 512x512, 60 FPS, <=3.0s /
180 frames, <=64 KiB compressed, strict Telegram Lottie subset. RGBA frame-0
ThumbHash encodes to 25..=40 bytes (with optional alpha).

## 7. Serialization: files, URIs, and QR pages

### 7.1 `.toloo` files

A `.toloo` file is a sequence of records; each record carries exactly one
envelope with no container header or manifest envelope:

```text
[record_len u32 LE][envelope bytes][record_len u32 LE][envelope bytes]...
```

- `record_len` is the byte length of the envelope bytes that follow it
  (including the 2-byte shell and the type body).
- Endianness and fields are exactly as defined in this document.
- A file MAY contain mixed envelope types and classes.
- A parser reads the 4-byte `record_len`, validates it against the envelope
  class maximum for the type inside, reads exactly `record_len` bytes, parses
  the envelope, and repeats.
- A `.toloo` file is invalid if a record is truncated, `record_len < 2`, the
  type is invalid, a signature/encryption check fails, or trailing bytes do
  not form a record.
- Import validates every envelope independently. Record framing is not part of
  the envelope format and is not trusted as envelope metadata.

### 7.2 `toloo://` URIs

A `toloo://` URI serializes one or more envelopes as the same record stream as
Section 7.1:

```text
toloo://<base64url-no-padding(zstd_compress(toloo_record_stream))>
```

- `toloo_record_stream` is the concatenated `.toloo` record stream from
  Section 7.1.
- Compression uses zstd. Decoders MUST enforce
  `MAX_URI_DECOMPRESSED_BYTES = 262,144` (256 KiB) and reject streams that
  exceed it, decompress to invalid record framing, or contain trailing bytes.
- Base64url uses RFC 4648 URL-safe alphabet without `=` padding.
- A decoded stream is parsed exactly as a `.toloo` file; URI encoding does not
  alter envelope validation.
- Importing a URI never automatically opens external URLs or fetches
  AssetSource targets.

### 7.3 QR pagination

A QR code encodes a `toloo://` URI string. When the URI does not fit one QR
code, the URI string is split into QR transport pages. Page payloads are not
envelopes and MUST NOT be accepted as standalone domain data.

Page URI format:

```text
toloo://p/<transfer_id>/<page>/<total>?c=<base64url_chunk>&h=<chunk_hash>
```

| Field | Meaning |
| --- | --- |
| `transfer_id` | Random/unique identifier for this transfer (e.g. 16 bytes base64url) |
| `page` | 1-based page number |
| `total` | Total pages, bounded by implementation (e.g. 1..=256) |
| `c` | URL-safe base64 of one raw chunk of the compressed URI payload (or URI string) |
| `h` | Base64url BLAKE3 hash of the decoded chunk bytes |

Pagination rules:

- Chunk size is bounded by generator for QR reliability; recommended decoded
  chunk size is 1,024–1,536 bytes.
- All pages in a transfer MUST share the same `transfer_id`, `total`, and
  final reconstructed hash/eid.
- Pages may be scanned in any order; duplicates are ignored.
- After all pages are collected, concatenate chunks in page order, verify every
  chunk hash and the complete reconstructed `toloo://` URI/stream hash, then
  decode and validate the envelopes normally.
- A page URI alone is invalid as an envelope.

## 8. Validation and processing order

A conforming receiver processes an envelope through the following ordered
stages. Cheap checks MUST precede expensive cryptographic work.

1. **Shell checks**: exact envelope slice from wire frame/record; at least 2
   bytes; type nonzero, assigned, and within a class block; total slice size
   within class maximum.
2. **Class/type checks**: class derived from type block; payload length and
   fields match the type schema exactly (no trailing bytes).
3. **Block/trust filters**: local blocklist and configured trusted list filters
   where available.
4. **EVENT pre-crypto checks**: depth/flags/channel/type constraints, PoW target
   where required (compute `eid` once for PoW and dedup).
5. **Deduplication**: check `eid`/`content_id` against seen index. If exact
   duplicate, compare incoming depth to stored depth: `new_depth > stored_depth`
   is the only case eligible for verified in-place lifecycle merge; any
   `new_depth <= stored_depth` MUST be dropped immediately without overwriting
   `sig_depth2`, `sig_depth3`, or `commit_ts_ms`.
6. **Class signature checks** (all Ed25519 checks use `verify_strict`):
   - USER/TRUST/ROOM/DIRECTORY: verify statement signature and 0-indexed
     monotonic revision; verify `VerificationBadge` domain-separated signatures
     for badge-bearing USER/ROOM/DIRECTORY payloads; verify dual-signed
     `RoomRotate.new_room_sig`; then validate payload schema.
   - EVENT: verify `sig_depth1`; if Depth 2 verify `sig_depth2` against the
     room's current authority (after walking valid RoomRotate revisions); public
     events have maximum Depth 2 and Private Depth 3 is a recipient ack. Verify
     scope/channel/target restrictions.
   - REPORT: verify optional reporter signature; issuer decrypts with issuer
     private key using the 2-byte shell as AEAD AAD, enforces future skew and
     24-hour age bounds, deduplicates `report_id`, and validates plaintext
     `ReportPayload` (including Fault rule 0x0001 proofs).
7. **State/application checks**:
   - Private: check outer flag hygiene (only EPHEMERAL_NO_STORE), derive
     sender/recipient/timestamp-bound key, decrypt, verify inner whitelist and
     strict inner payload parsing against `inner_flags`, enforce CallSignal
     EPHEMERAL propagation, and reject SPONSORED.
   - USER: verify Identity badge domains and graceful expiry projection; purge
     expired UserStatus (`expires_at_ms != 0 && now_ms > expires_at_ms`).
   - Room: single-authority RoomMember (`signer_pk == current_room_pk`), valid
     RoomRotate dual signatures, channel membership for `channel_id > 0`,
     Tombstone implicit unpin, reject RoomPin of tombstoned eid, and evaluate
     `RoomRules.min_pow_bits` on public events/drafts.
   - TRUST: TrustStatement latest-revision-wins per `(signer_pk, target_pk)`;
     ModerationAction rules including HardBan in-place payload zero-overwrite,
     ClearLabel, RevokeVerification, strict country_code validation.
   - DIRECTORY: store latest revision and verify badge domains; fetch nothing
     during validation; cap external JSON with streaming read caps
     (`MAX_CURATOR_LIST_BYTES`, `MAX_MARKET_JSON_BYTES`, `MAX_APPS_JSON_BYTES`).
   - REPORT: issuer-side age/replay/dedupe and Fault proof verification.
8. **Persistence/gossip**: append valid committed events to log, store
   latest-wins state as snapshot/revision, or deliver report locally. Never
   persist `EPHEMERAL_NO_STORE` or Report envelopes in room logs.

Lifecycle merge rule for EVENT: strictly monotonic upgrades only (`1 → 2` for
public events, `1 → 3` recipient ack for Private). An incoming duplicate with
`new_depth <= stored_depth` MUST be dropped immediately; it MUST NOT overwrite
stored lifecycle fields (preventing Depth-2 → Depth-1 downgrades).

## 9. Unknown and unassigned types

- `0x0000` is invalid.
- `0x0001..=0x05FF` are class blocks for the six classes in Section 2.1. Only
  the type IDs explicitly listed in Sections 5 and 10 are valid in Protocol
  1.0; unassigned IDs inside these blocks are invalid.
- `0x0600..=0xFFFF` are unassigned; all type IDs in this range are invalid in
  Protocol 1.0.
- A receiver MUST reject unknown or unassigned type IDs.
- Future Toloo revisions add features by assigning new global type IDs and
  defining their payload schemas, server behavior, and client behavior. Old
  implementations reject unknown IDs safely. Type IDs are never reused or
  redefined.
- No envelope body may change meaning based on outer context; the type ID and
  its class block are authenticated/domain-separated.

## 10. Registry summary

| Class | Standard type IDs |
| --- | --- |
| EVENT | `0x0001` Private, `0x0002` Message, `0x0003` Reaction, `0x0004` Tombstone, `0x0005` PollVote, `0x0006` CallSignal |
| USER | `0x0101` Identity, `0x0102` UserStatus |
| TRUST | `0x0201` TrustStatement, `0x0203` CuratorList, `0x0204` ModerationAction |
| ROOM | `0x0301` RoomMeta, `0x0302` RoomRules, `0x0303` RoomMember, `0x0304` RoomRotate, `0x0305` RoomPin, `0x0306` RoomAnnounce, `0x0307` RoomFork, `0x0308` RoomStateCheckpoint, `0x0309` RoomGenesis, `0x030A` RoomSequencerCert, `0x030B` RoomMerge |
| DIRECTORY | `0x0401` RelayAnnounce, `0x0402` DirectoryCatalog, `0x0404` DirectoryListing |
| REPORT | `0x0501` Bug, `0x0502` Telemetry, `0x0503` Abuse, `0x0504` Fault, `0x0505` Manual |

Dynamic EVENT registry types occupy `0x0007..=0x00FF`. Maximum total sizes:
4,096 bytes for EVENT/USER/TRUST/ROOM/DIRECTORY; 65,536 bytes for REPORT.

## 11. Constants

| Constant | Value | Meaning |
| --- | --- | --- |
| `ENVELOPE_SHELL_BYTES` | `2` | Global type ID shell size |
| `MAX_ENVELOPE_BYTES` | `4,096` | Max total for non-REPORT envelopes |
| `MAX_REPORT_ENVELOPE_BYTES` | `65,536` | Max total for REPORT |
| `EVENT_HEADER_BYTES` | `286` | EVENT header including common shell |
| `EVENT_MAX_PAYLOAD_BYTES` | `3,800` | Max EVENT payload |
| `STATEMENT_PREFIX_BYTES` | `114` | Signed statement header including shell |
| `UNCOMMITTED_TTL_MS` | `300,000` | Depth 1 draft lifetime |
| `PRIVATE_INNER_HEADER_LEN` | `6` | inner type + inner flags + burn duration |
| `MAX_PRIVATE_PLAINTEXT_BYTES` | `3,720` | Max decrypted Private plaintext |
| `MAX_PRIVATE_INNER_BYTES` | `3,714` | Max Private inner payload |
| `DM_MAX_PLAINTEXT_BYTES` | `3,710` | Max plain Message text inside Private |
| `PUBLIC_MAX_PLAINTEXT_BYTES` | `3,796` | Max plain Message text in public event |
| `MAX_URL_BYTES` | `2,048` | Max bytes per AssetSource entry |
| `MAX_ASSET_MIRRORS` | `4` | Max entries in AssetSource |
| `MIN_THUMBHASH_BYTES` | `25` | Min ThumbHash bytes when present |
| `MAX_THUMBHASH_BYTES` | `40` | Max ThumbHash bytes |
| `MAX_MEDIA_GROUP_ITEMS` | `10` | Max items in media album |
| `MAX_FUTURE_SKEW_MS` | `300,000` | Max future timestamp / DM tag skew |
| `MAX_REPORT_AGE_MS` | `86,400,000` | Max REPORT age (24 hours) |
| `MAX_URI_DECOMPRESSED_BYTES` | `262,144` | Max decompressed `toloo://` URI bytes |
| `MAX_CURATOR_LIST_BYTES` | `262,144` | Max external curator list JSON bytes |
| `MAX_MARKET_JSON_BYTES` | `262,144` | Max `market.json` bytes |
| `MAX_APPS_JSON_BYTES` | `524,288` | Max `apps.json` bytes |
| `KEY_ROTATION_GRACE_MS` | `604,800,000` | 7-day retained X25519 decrypt grace |
| `MAX_POW_BITS` | `32` | Max RoomRules.min_pow_bits |
| `DM_TAG_EPOCH_MS` | `86,400,000` | One day rotating DM tag epoch |

## 12. Layering and version independence

Toloo is organized into independently versioned layers. A change in one layer
must not require changing the wire format or stored data of another layer.

| Layer | Code module | Responsibility | Independence rule |
| --- | --- | --- | --- |
| **Data/envelope** (this document) | `src/protocol/` | Envelope shell, global types, payload schemas, signatures, IDs, class semantics | Versioned as the data protocol; changes to existing definitions require a new protocol major; new features use new type IDs |
| **Request/API** | `src/api/` | Client↔relay requests: submit/fetch envelopes, sync ranges, subscriptions, report submission, capabilities | Versioned/negotiated independently; request formats are not envelopes |
| **Transport/wire** | `src/transport/` — **Toloo Stealth Transport** | Noise_IKpsk2 handshake, stealth headers, UDP/TCP framing, padding, muxed streams, compression, resume/replay protection | Versioned independently as Toloo Stealth Transport; carries opaque envelope slices and API messages; never parses envelope types or payloads |
| **File/URI serialization** | envelope serialization helpers | `.toloo` 4-byte record framing, `toloo://` compressed encoding, QR pagination | Versioned independently as outer serialization; carries opaque envelope bytes |
| **Application release** | client/server binaries | Client/server binaries and UI | Independent of all wire/data protocol versions |

### 12.1 Boundary rules

- Wire frames carry **opaque envelope byte slices** or API messages. A
  transport implementation MUST NOT inspect or depend on envelope type IDs,
  payload layouts, or class semantics.
- The envelope layer MUST NOT depend on a specific transport (UDP, TCP,
  WebSocket, steam relay, or future transports). Transport-specific features
  such as compression, padding, segmentation, retransmission, and framing stay
  below this layer.
- Compression is a transport/serialization concern; envelopes are defined in
  uncompressed serialized form.
- Message batching, multiplexing, stream ordering, acknowledgements, and flow
  control belong to the transport API/framing layer, not to envelope layouts.
- A relay may implement both layers in one process; that does not couple their
  wire formats or version numbers.
- Browser deployments can bind the same data/API layers to a WebSocket
  transport without changing envelopes or type schemas.

### 12.2 Version negotiation

- The Toloo Stealth Transport handshake negotiates **transport version**
  (`TOLOO_TRANSPORT_VERSION`) and advertises supported **data protocol
  version(s)** and **API capabilities** (`TOLOO_API_VERSION`).
- Data protocol versions describe envelope/type semantics. Type IDs remain
  globally unique and are never reused across data protocol majors.
- API capability flags negotiate request features (for example sync slicing,
  compression modes, report endpoints). API changes do not change envelope
  definitions.
- A transport bug fix or framing upgrade increments the transport version only.
  Existing envelopes, stored data, `.toloo` files, and `toloo://` payloads
  remain valid and require no migration or re-signing.
- A data schema change creates a new type ID or (for breaking core changes) a
  new data protocol major version; it does not require a transport rewrite.
- A file/URI serialization change increments the outer file/URI format version
  only; the envelopes inside remain unchanged.

### 12.3 Failure-domain examples

| Change | Required version bump | No change needed |
| --- | --- | --- |
| Fix UDP packet padding/replay window | Transport version | Envelopes, signatures, stored data, URIs |
| Replace TCP multiplexing with another stream transport | Transport version (+ API negotiation if needed) | Data/envelope protocol, type IDs |
| Add a new EVENT payload type | New global type ID | Transport version, envelope shell |
| Change `Message` payload layout | New type ID or data protocol major | Transport version |
| Change `toloo://` compression envelope | File/URI format version | Envelopes, transport, stored data |
| Add a new sync request field | API version/capability flag | Data/envelope protocol |
| Change noise handshake or stealth framing | Transport version | Stored envelopes, type registry |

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
| `EVENT` | `0x0001..=0x00FF` | Author key + room authority where applicable | Append-only; Depth 1→2→3; optional ephemeral | 4,096 B |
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
0x0022  8 B   revision       u64 (LE)    Monotonic revision for
                                         (type, signer_pk)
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

- `HAS_REPLY` is valid only for `Message`, `Sticker`, `Location`, `ContactCard`,
  and `Poll`. It MUST NOT appear on the outer `Private` wrapper.
- `BURN_AFTER_READ` MUST NOT appear in an outer EVENT header. It is valid only
  in the 5-byte inner header of `Private`, and requires `burn_after_sec > 0`.
- `SPONSORED` is valid only on `Message` (EVENT type `0x0002`) when
  `sig_depth2` is nonzero.
- `AD_SPONSORED` (`0x20`) is valid only on `Message` and leaves the UI and
  MediaAttachment layout identical except for the “Ad / Sponsored” badge.
  Private/allowlisted relays may reject it with one bit test
  (`flags & 0x0020 != 0`).
- `CallSignal` (`EVENT` type `0x000A`) MUST set `EPHEMERAL_NO_STORE`.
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
  - Depth 3: `sig_depth2 != 0`, `sig_depth3 != 0`, `commit_ts_ms != 0`.
  - Public room content types (`Message`, `Reaction`, `Tombstone`, `Sticker`,
    `Location`, `ContactCard`, `Poll`, `PollVote`) require Depth 2 to enter
    committed room history. Depth 1 versions are uncommitted drafts retained
    for at most `UNCOMMITTED_TTL_MS = 300_000` ms.
- Private events (type Private):
  - `channel_id` MUST be 0.
  - `sig_depth2` MUST be zero and `commit_ts_ms` MUST be 0.
  - Allowed depths are Depth 1 (sender-created) and Depth 3 (recipient ack).
  - `sig_depth3` is signed by the recipient; its signer key is derived from
    the Private key exchange, not from `sender_pk`.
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
It is invariant across Depth 1 → Depth 2 → Depth 3.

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

Decrypted plaintext layout:

```text
Offset  Size  Field             Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   2 B   inner_event_type  u16 (LE)    EVENT type >= 0x0002; Private
                                           nesting is invalid
+0x02   1 B   inner_flags       u8          EVENT flag bits (Section 4.2);
                                           BURN_AFTER_READ permitted here
+0x03   2 B   burn_after_sec    u16 (LE)    >0 iff BURN_AFTER_READ is set
+0x05   ...   inner_payload     [u8]        Exact payload for inner type
──────────────────────────────────────────────────────────────────────────────
```

Limits:

- Max decrypted plaintext: `3,720` bytes = 5-byte inner header + 3,715-byte
  inner payload.
- `MAX_PRIVATE_INNER_BYTES = 3,715`.
- Plain UTF-8 `Message` text inside Private max: `3,711` bytes
  (4-byte Message framing + text).
- Key derivation:
  - `shared = X25519(sender_priv, recipient_pub)` (commutative)
  - `key = BLAKE3_KDF("toloo-v1-dm" || shared || salt)`
  - Nonce = first 12 bytes of `salt`.
- Rotating DM tag used in `room_or_tag`:
  - `day_epoch = timestamp_ms / 86_400_000`
  - `tag = BLAKE3(pair_key || day_epoch_le)[0..8] || [0u8; 24]`
- Outer `room_or_tag` for Private MUST equal the rotating tag; outer
  `sig_depth2` and `commit_ts_ms` MUST be zero.
- Inner `inner_event_type` MUST be a valid EVENT type other than Private.
- `BURN_AFTER_READ` is valid only in `inner_flags` and requires
  `burn_after_sec > 0`; when the bit is clear, `burn_after_sec` MUST be 0.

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
ciphertext   = ChaCha20-Poly1305(key, nonce, plaintext_report_payload)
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
                                           kind 0x04 = custom opaque bytes
+..     2 B   description_len   u16 (LE)    UTF-8 description length
+..     ...   description       utf8        Human-readable description
+..     2 B   evidence_count    u16 (LE)    Number of evidence blobs
+..     ...   evidence          repeated    [len u32 LE, envelope_or_proof]
+..     ...   type_fields       [u8]        Type-specific tail (Section 5.6)
──────────────────────────────────────────────────────────────────────────────
```

The type-specific tail fields are defined in Section 5.6.

## 5. Type registry and payload schemas

All variable-length payloads are packed contiguously in the listed order.
Absent optional fields are omitted; any length prefix is in bytes.

### 5.1 USER (type range `0x0100..=0x01FF`)

Authority: `signer_pk` is the user's identity key. State is revisioned; only
the highest valid revision per `(type, signer_pk)` is current.

#### `0x0101` UserMeta

```text
Payload:
Offset  Size  Field             Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   1 B   name_len          u8          Display-name UTF-8 length
+0x01   ...   display_name      utf8        Display name
+..     32 B  enc_pk            [u8; 32]    X25519 public key for Private DMs
+..     1 B   has_avatar        u8          0 or 1
+..     ...   avatar            [32+AssetSource] present if has_avatar == 1:
                                           blake3_hash [u8; 32] followed by
                                           AssetSource
+..     1 B   meta_count        u8          Number of extra metadata entries
+..     ...   meta_entries      repeated    [key_len u8, key_utf8,
                                             value_len u16 LE, value_utf8]
──────────────────────────────────────────────────────────────────────────────
```

A UserMeta carries:

- `enc_pk`: the user's long-lived X25519 public key, required so other users
  can create Private envelopes to this identity.
- `display_name`: max 255 UTF-8 bytes.
- `avatar`: BLAKE3 hash of the image bytes plus ranked `AssetSource` mirrors.
  Image bytes are fetched out of band; max avatar size is 256 KiB and max
  dimensions 256×256 px.
- `meta_entries`: arbitrary string key/value profile metadata (for example
  bio, pronouns, website), bounded only by the 4,096-byte class ceiling.

#### `0x0102` UserStatus

Latest-wins personal status/story pin.

```text
Payload:
Offset  Size  Field             Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   8 B   expires_at_ms     u64 (LE)    0 = no expiry; otherwise local
                                           display expiry in Unix ms
+0x08   ...   text              Text        Shared Text primitive (Section 6.1)
+..     1 B   has_media         u8          0 or 1
+..     ...   media             [32+AssetSource] present if has_media == 1:
                                           blake3_hash [u8; 32] followed by
                                           AssetSource
──────────────────────────────────────────────────────────────────────────────
```

A user has at most one current `UserStatus` per revision chain. Expired statuses
are hidden locally after `expires_at_ms`. A sequence of personal posts is a
personal room (ordinary ROOM class with the user's authority key), not a
UserStatus stream.

#### `0x0103` Identity

Full self-signed profile snapshot with optional Depth-2 `IdentityIssuer`
verification and Depth-3 organization affiliation overlay. Fixed header
(327 bytes including shell) followed by variable profile bytes:

```text
0x0000  2 B   type_id                  u16 (LE)  0x0103
0x0002  32 B  subject_pk               [u8; 32]  User Ed25519 identity key
0x0022  8 B   sequence                 u64 (LE)  Monotonic revision
0x002A  8 B   issued_at_ms             u64 (LE)  Original issuance/renewal anchor
0x0032  8 B   expires_at_ms            u64 (LE)  Issuer term expiry (0 if unverified)
0x003A  1 B   kind                     u8        IdentityKind 0x00..=0x05
0x003B  2 B   max_affiliates           u16 (LE)  Depth-2 parent quota (0 for non-parents)
0x003D  2 B   affiliate_slot           u16 (LE)  Depth-3 numbered seat
0x003F  8 B   affiliate_expires_at_ms  u64 (LE)  Depth-3 affiliation expiry
0x0047  64 B  user_sig                 [u8; 64]  Depth 1: subject signature
0x0087  32 B  issuer_pk                [u8; 32]  IdentityIssuer key (zero if self-signed)
0x00A7  64 B  issuer_sig               [u8; 64]  Depth 2: IdentityIssuer cosignature
0x00E7  32 B  org_pk                   [u8; 32]  Approved parent org key (zero if none)
0x0107  64 B  org_sig                  [u8; 64]  Depth 3: parent affiliation signature
0x0147  1 B   handle_len               u8         1..=64
0x0148  ...   handle                   utf8
...     2 B   display_name_len         u16 (LE)   0..=256
...     ...   display_name             utf8
...     32 B  avatar_hash              [u8; 32]   BLAKE3 of avatar bytes
```

- `IdentityKind`: `0x00 Standard`, `0x01 Personal`, `0x02 Organization`,
  `0x03 Community`, `0x04 Government`, `0x05 Unofficial`.
- Verified kinds (`0x01..=0x05`) grant premium relay access and require an
  `IdentityIssuer` cosignature. `Standard` is self-signed only.
- Depth 1 signs `BLAKE3("toloo-identity-user-v1" || core fields)`.
- Depth 2 signs `BLAKE3("toloo-identity-issuer-v1" || core || user_sig ||
  issuer_pk || expires_at_ms || max_affiliates)` and requires term
  `1 year <= expires_at_ms - issued_at_ms <= 5 years`.
- Depth 3 signs `BLAKE3("toloo-identity-affiliate-v1" || identity_id ||
  org_pk || affiliate_slot || affiliate_expires_at_ms)`. `identity_id` is
  `BLAKE3("toloo-identity-id-v1" || leaf identity fields + issuer cosign)`.
- A Depth-3 parent must itself hold a verified Depth-2 Organization,
  Community, or Government identity. Validators require
  `affiliate_slot < parent.max_affiliates` and
  `affiliate_expires_at_ms <= parent.expires_at_ms`. Reassigning a slot with a
  newer `issued_at_ms` supersedes the old member; equal/older conflicts are
  rejected.

Identity cosignature approval is executed by the hard-coded IdentityIssuer
service; clients can publish a self-signed (`issuer_sig == 0`) draft while a
central review is pending. No blocked recipient waits on network lookups:
clients and relays verify the three Ed25519 signatures and quota bounds
offline.

### 5.2 TRUST (type range `0x0200..=0x02FF`)

Authority: `signer_pk` is an issuer, attester, or curator. TRUST envelopes are
signed statements or pointers to signed policy feeds. They do not themselves
create global bans or scores; receivers apply local trust policy.

#### `0x0201` TrustVouch

```text
Payload:
Offset  Size  Field       Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   32 B  target_pk   [u8; 32]    Identity being vouched for
+0x20   2 B   note_len    u16 (LE)    UTF-8 note length
+0x22   ...   note_utf8   utf8        Human-readable reason/note
──────────────────────────────────────────────────────────────────────────────
```

#### `0x0202` TrustFlag

```text
Payload:
Offset  Size  Field       Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   32 B  target_pk   [u8; 32]    Identity being flagged
+0x20   2 B   note_len    u16 (LE)    UTF-8 note length
+0x22   ...   note_utf8   utf8        Human-readable reason/note
──────────────────────────────────────────────────────────────────────────────
```

#### `0x0203` CuratorList

Pointer to an external allowlist/blocklist feed. The feed bytes are not an
envelope; they are an external UTF-8 JSON document pinned by hash.

```text
Payload:
Offset  Size  Field       Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   1 B   list_kind   u8          0 = block list, 1 = allow list,
                                       other values invalid
+0x01   32 B  blake3_hash [u8; 32]    BLAKE3 of the external list file
+0x21   ...   source      AssetSource 1..=4 mirror URLs for the list file
──────────────────────────────────────────────────────────────────────────────
```

External curator list file (UTF-8 JSON, max 256 KiB):

```json
{
  "version": 1,
  "kind": "block",
  "updated_at_ms": 1710000000000,
  "entries": [
    { "target_pk": "<64 lowercase hex>", "action": "block", "note": "reason" }
  ]
}
```

Clients fetch the list only when they choose to follow that curator. The raw
file bytes MUST match `blake3_hash` before parsing.

#### `0x0204` ModerationAction

Moderator-signed semantic label/takedown action. Uses the signed statement
profile (`signer_pk` MUST equal the hard-coded Moderator authority). Payload is
exactly 38 bytes:

```text
+0x00  1 B   target_kind    u8       1=eid, 2=room_id, 3=pubkey, 4=asset_hash
+0x01  32 B  target         [u8;32]
+0x21  1 B   action         u8       0=Label, 1=HardBan (Tier-1 only)
+0x22  2 B   category       u16 LE   0x0001..=0x000F (see moderation table)
+0x24  2 B   country_code   [u8;2]   ISO alpha-2 only for CourtOrder (0,0 = global)
```

Categories and tiers:

- **Tier 1 EmergencyPurge (HardBan):** Csam, Terrorism, Ncii, Malware, SelfHarm,
  Doxxing — globally purged/blocked; never region-overrideable.
- **Tier 2 LegalTakedown (Label):** Copyright, CourtOrder, Impersonation.
- **Tier 3 PolicyLabel (Label):** HateSpeech, UnconstitutionalSymbol, Nsfw,
  GraphicViolence, Gambling, Spam — mapped to client rendering via the bundled
  regional policy table (`DE/EU` vs `US/Global`) or DirectoryCurator-signed
  policy updates (`BLAKE3("toloo-moderation-policy-v1" || canonical_payload)`).

### 5.3 ROOM (type range `0x0300..=0x03FF`)

Authority: `signer_pk` is the room authority key (`room_pk`) or an explicitly
authorized delegated signer whose authorization is included in the signed
payload. Room control envelopes are revisioned latest-wins state.

#### `0x0301` RoomMeta

```text
Payload:
Offset  Size  Field             Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   1 B   title_len         u8          UTF-8 title length
+0x01   ...   title_utf8        utf8        Room title
+..     1 B   has_icon          u8          0 or 1
+..     ...   icon              [32+AssetSource] present if has_icon == 1:
                                           blake3_hash [u8; 32] followed by
                                           AssetSource
+..     1 B   channel_count     u8          User channel count
+..     ...   channels          repeated    [channel_id u16 LE, name_len u8,
                                             name_utf8] * channel_count
──────────────────────────────────────────────────────────────────────────────
```

Room creation is the first signed `RoomMeta` (and initial `RoomRules`) for a
new `room_pk`. `channel_id` values in `channels` MUST be unique and in
`1..=65535`; channel 0 is reserved for official `RoomAnnounce` messages and is
not listed as a user channel.

#### `0x0302` RoomRules

```text
Payload:
Offset  Size  Field             Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   1 B   min_pow_bits      u8          Required public-event PoW bits
                                           (0..=32; >32 invalid)
+0x01   2 B   slow_mode_sec     u16 (LE)    Minimum seconds between member
                                           posts in a channel
+0x03   4 B   retention_mins    u32 (LE)    Committed event retention;
                                           0 = relay disk-quota/LRU
+0x07   1 B   allow_media       u8          0 or 1
+0x08   1 B   access_mode       u8          0 = Open, 1 = AllowlistOnly
+0x09   1 B   has_curator       u8          0 or 1
+0x0A   ...   curator           [32+AssetSource] present if has_curator == 1:
                                           blake3_hash [u8; 32] followed by
                                           AssetSource
──────────────────────────────────────────────────────────────────────────────
```

`min_pow_bits > 32` is invalid. `access_mode` values other than 0 or 1 are
invalid.

#### `0x0303` RoomMember

Membership and moderation role action. Join, leave, ban, unban, and role
changes are state actions, not chat events.

```text
Payload:
Offset  Size  Field       Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   1 B   action      u8          0x01 = Join, 0x02 = Leave,
                                       0x03 = Ban, 0x04 = Unban,
                                       0x05 = SetRole
+0x01   32 B  target_pk   [u8; 32]    Subject identity
+0x21   1 B   role        u8          0 = Banned, 1 = Member, 2 = Moderator
+0x22   2 B   note_len    u16 (LE)    Optional UTF-8 note length
+0x24   ...   note_utf8   utf8        Optional note
──────────────────────────────────────────────────────────────────────────────
```

Role validation:

- `Join` requires role `Member` or `Moderator`.
- `Ban` requires role `Banned`.
- `Unban` requires role `Member`.
- `SetRole` requires role `Member` or `Moderator`.
- `Leave` removes the target from the active member set and uses role
  `Member` only as a wire placeholder.

The latest valid ROOM revision defines the current role set.

#### `0x0304` RoomRotate

Authority rotation within the same room identity.

```text
Payload:
Offset  Size  Field          Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   32 B  new_room_pk    [u8; 32]    New room authority Ed25519 key
+0x20   2 B   reason_len     u16 (LE)    UTF-8 reason length
+0x22   ...   reason_utf8    utf8        Reason
──────────────────────────────────────────────────────────────────────────────
```

`RoomRotate` is signed by the current `room_pk`; after verification, clients
continue the same room identity with `new_room_pk`. It is not a room fork.

#### `0x0305` RoomPin

```text
Payload:
Offset  Size  Field        Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   32 B  target_eid   [u8; 32]    Pinned EVENT eid
+0x20   1 B   pin_action   u8          1 = Pin, 0 = Unpin; other values invalid
──────────────────────────────────────────────────────────────────────────────
```

#### `0x0306` RoomAnnounce

Official room announcement authored by the room authority key.

```text
Payload:
Offset  Size  Field       Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   2 B   channel_id  u16 (LE)    Announcement channel (0 = official)
+0x02   ...   body        Text        Shared Text primitive (Section 6.1)
──────────────────────────────────────────────────────────────────────────────
```

Room announcements are ROOM envelopes, not user-authored EVENT messages.

#### `0x0307` RoomFork

A new room identity continues from a point in an existing room.

```text
Payload:
Offset  Size  Field               Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   32 B  original_room_pk    [u8; 32]    Room being forked
+0x20   32 B  new_room_pk         [u8; 32]    Authority key of the new room
+0x40   8 B   fork_point_seq      u64 (LE)    Original room control sequence
                                           used as the fork base (0 = genesis)
+0x48   32 B  fork_point_eid      [u8; 32]    Anchor eid; zero if fork base is a
                                           control sequence root
+0x68   2 B   reason_len          u16 (LE)    UTF-8 reason length
+0x6A   ...   reason_utf8         utf8        Reason
──────────────────────────────────────────────────────────────────────────────
```

`RoomFork` is signed by `new_room_pk`. It is a lineage claim, not permission
from the original room; clients decide whether to follow a fork. The original
room remains valid.

#### `0x0308` RoomStateCheckpoint

Compact signed control-state snapshot for catch-up and partition recovery.

```text
Payload:
Offset  Size  Field          Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   8 B   state_seq      u64 (LE)    Room control sequence
+0x08   32 B  state_root     [u8; 32]    Merkle root over room control state
+0x28   32 B  members_root   [u8; 32]    Merkle root over membership state
+0x48   32 B  rules_hash     [u8; 32]    BLAKE3 of current RoomRules payload
+0x68   8 B   watermark_ts   u64 (LE)    Latest room-internal commit time
──────────────────────────────────────────────────────────────────────────────
```

A checkpoint lets a peer fetch missing control objects instead of replaying
all history; receivers still verify every signed control envelope they use.

### 5.4 EVENT (type range `0x0001..=0x00FF`)

Authority and lifecycle are defined in Section 4.2. EVENT payloads are
append-only interactions.

#### Event type table

| Type ID | Name | Payload summary |
| --- | --- | --- |
| `0x0001` | Private | Encrypted wrapper around an inner EVENT (Section 4.3) |
| `0x0002` | Message | Text plus optional media attachment/album |
| `0x0003` | Reaction | Target eid plus emoji/custom AssetSource |
| `0x0004` | Tombstone | Retracted/deleted target eid |
| `0x0005` | Sticker | Emoji fallback plus AssetSource |
| `0x0006` | Location | Static coordinates plus label |
| `0x0007` | ContactCard | Shared identity contact card |
| `0x0008` | Poll | Question plus 2–10 options |
| `0x0009` | PollVote | Target poll eid plus option index |
| `0x000A` | CallSignal | Ephemeral call signaling payload |

#### `0x0002` Message

```text
Payload:
Offset  Size  Field             Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   ...   reply_header      [36]        Present iff HAS_REPLY flag is set:
                                           target_eid [32], quote_offset u16,
                                           quote_len u16
+..     ...   body              Text        Message body or album caption
+..     1 B   has_media         u8          0 = text-only; 1 = attachment follows
+..     ...   attachment        [..]        Present iff has_media == 1:
──────────────────────────────────────────────────────────────────────────────
```

Attachment layout (when `has_media == 1`):

```text
Offset  Size  Field             Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   1 B   media_kind        u8          0x01 Photo, 0x02 Video/GIF,
                                           0x03 Audio, 0x04 Document
+0x01   1 B   group_index       u8          0..=9
+0x02   1 B   group_total       u8          1..=10
+0x03   2 B   width             u16 (LE)    Pixels (0 if not applicable)
+0x05   2 B   height            u16 (LE)    Pixels (0 if not applicable)
+0x07   2 B   duration_sec      u16 (LE)    Seconds (0 if not applicable)
+0x09   8 B   byte_size         u64 (LE)    Exact expected file size across
                                           all mirrors
+0x11   32 B  blake3_hash       [u8; 32]    BLAKE3 of file bytes
+0x31   32 B  media_key         [u8; 32]    Optional ChaCha20-Poly1305 key;
                                           zero if public
+0x51   25 B  thumbhash         [u8; 25]    Instant blurry preview
+0x6A   ...   source            AssetSource 1..=4 mirrors
──────────────────────────────────────────────────────────────────────────────
```

Album grouping identity is `(sender_pk, room_or_tag, channel_id, timestamp_ms,
media_kind, group_total)`. `group_index < group_total <= 10`. `HAS_REPLY` on
an album is valid only when `group_index == 0`. Media bytes are fetched outside
the protocol; the envelope carries metadata and mirrors only.

#### `0x0003` Reaction

```text
Payload:
Offset  Size  Field          Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   32 B  target_eid     [u8; 32]    EVENT eid being reacted to
+0x20   1 B   fallback_len   u8          UTF-8 length
+0x21   ...   fallback_utf8  utf8        Unicode emoji/fallback
+..     1 B   has_custom     u8          0 or 1
+..     ...   custom_source  AssetSource present if has_custom == 1
──────────────────────────────────────────────────────────────────────────────
```

#### `0x0004` Tombstone

```text
Payload:
Offset  Size  Field       Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   32 B  target_eid  [u8; 32]    EVENT eid being retracted/deleted
──────────────────────────────────────────────────────────────────────────────
```

Valid tombstone authorization:

- original author (`sender_pk == target.sender_pk`), or
- room authority (`sig_depth2` signed by room `room_pk`), or
- a room moderator listed by current `RoomMember` state.

#### `0x0005` Sticker

```text
Payload:
Offset  Size  Field          Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   ...   reply_header   [36]        Present iff HAS_REPLY flag is set
+..     1 B   fallback_len   u8          UTF-8 length
+..     ...   fallback_utf8  utf8        Unicode fallback
+..     ...   source         AssetSource 1..=4 mirrors
──────────────────────────────────────────────────────────────────────────────
```

#### `0x0006` Location

```text
Payload:
Offset  Size  Field          Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   ...   reply_header   [36]        Present iff HAS_REPLY flag is set
+..     4 B   lat_e7         i32 (LE)    Latitude multiplied by 1e7
+..     4 B   lon_e7         i32 (LE)    Longitude multiplied by 1e7
+..     2 B   accuracy_m     u16 (LE)    Horizontal accuracy in meters
+..     1 B   label_len      u8          UTF-8 label length
+..     ...   label_utf8     utf8        Human-readable label
──────────────────────────────────────────────────────────────────────────────
```

Valid ranges: latitude `-90_000_0000..=90_000_0000`, longitude
`-180_000_0000..=180_000_0000`.

#### `0x0007` ContactCard

```text
Payload:
Offset  Size  Field          Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   ...   reply_header   [36]        Present iff HAS_REPLY flag is set
+..     32 B  target_pk      [u8; 32]    Shared identity Ed25519 key
+..     1 B   name_len       u8          Display-name UTF-8 length
+..     ...   display_name   utf8        Display name
+..     2 B   relay_uri_len  u16 (LE)    0 if omitted
+..     ...   relay_uri      utf8        Optional relay endpoint URI
──────────────────────────────────────────────────────────────────────────────
```

#### `0x0008` Poll

```text
Payload:
Offset  Size  Field          Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   ...   reply_header   [36]        Present iff HAS_REPLY flag is set
+..     1 B   option_count   u8          2..=10
+..     ...   question       Text        Poll question
+..     ...   options        repeated    [len u8, option_utf8] * option_count
──────────────────────────────────────────────────────────────────────────────
```

Each option is 1..=255 UTF-8 bytes. Poll target lookup uses the EVENT eid.

#### `0x0009` PollVote

```text
Payload:
Offset  Size  Field           Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   32 B  target_eid      [u8; 32]    Target Poll EVENT eid
+0x20   1 B   option_index    u8          0..option_count-1
──────────────────────────────────────────────────────────────────────────────
```

#### `0x000A` CallSignal

Requires `EPHEMERAL_NO_STORE` and is never stored to disk by conforming relays.

```text
Payload:
Offset  Size  Field             Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   16 B  call_id           [u8; 16]    Call session identifier
+0x10   1 B   signal_kind       u8          Application-defined signal kind
+0x11   2 B   sdp_or_cand_len   u16 (LE)    UTF-8 length
+0x13   ...   sdp_or_cand       utf8        SDP or ICE candidate text
──────────────────────────────────────────────────────────────────────────────
```

### 5.5 DIRECTORY (type range `0x0400..=0x04FF`)

Authority: `signer_pk` is a publisher, relay operator, or catalog issuer.
Directory envelopes are discovery/catalog pointers; they are not identity
profiles or trust statements. Latest valid revision per `(type, signer_pk)` is
current.

#### `0x0401` RelayAnnounce

```text
Payload:
Offset  Size  Field      Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   2 B   uri_len    u16 (LE)    UTF-8 URI length
+0x02   ...   uri_utf8   utf8        toloo://relay/... backup relay URI
──────────────────────────────────────────────────────────────────────────────
```

A RelayAnnounce is a signed service-endpoint advertisement; it is not a
UserMeta and does not contain profile data.

#### `0x0402` AssetMarket

Signed pointer to an external sticker/emoji/theme market manifest.

```text
Payload:
Offset  Size  Field        Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   1 B   pack_kind    u8          0x01 Sticker, 0x02 Emoji, 0x03 Theme
+0x01   32 B  blake3_hash  [u8; 32]    BLAKE3 of market.json (<= 256 KiB)
+0x21   ...   source       AssetSource 1..=4 mirrors to market.json
──────────────────────────────────────────────────────────────────────────────
```

#### `0x0403` AppMarket

Signed pointer to an external mini-app directory manifest.

```text
Payload:
Offset  Size  Field        Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   32 B  blake3_hash  [u8; 32]    BLAKE3 of apps.json (<= 512 KiB)
+0x20   ...   source       AssetSource 1..=4 mirrors to apps.json
──────────────────────────────────────────────────────────────────────────────
```

#### External market manifests

`market.json` and `apps.json` are external UTF-8 JSON documents, not binary
envelopes. The envelope carries only the hash and mirrors; relays do not fetch
manifests on behalf of clients. Clients fetch only on explicit user action,
verify raw bytes against `blake3_hash`, enforce size limits, then parse.

`market.json` schema (max 256 KiB):

```json
{
  "version": 1,
  "kind": "sticker",
  "name": "Example Pack",
  "items": [
    {
      "id": "wave-1",
      "name": "Wave",
      "blake3": "<64 lowercase hex>",
      "sources": ["tl/pack/wave.webp"]
    }
  ]
}
```

`apps.json` schema (max 512 KiB):

```json
{
  "version": 1,
  "name": "Example Apps",
  "apps": [
    {
      "id": "notes",
      "name": "Notes",
      "entry": "https://apps.example/notes/index.html",
      "icon_blake3": "<64 lowercase hex>",
      "manifest_blake3": "<64 lowercase hex>"
    }
  ]
}
```

Required fields and limits are enforced after JSON parsing; unknown fields are
rejected or ignored according to the manifest version. `kind` in market
manifests must match the `pack_kind` in the AssetMarket envelope.

### 5.6 REPORT (type range `0x0500..=0x05FF`)

Authority and encryption are defined in Section 4.4. REPORT envelopes are
delivered to an issuer endpoint, stored only by that issuer or in a local
outbox, and never gossiped in room logs.

| Type ID | Name | Type-specific tail in `ReportPayload` |
| --- | --- | --- |
| `0x0501` | Bug | `[app_version_len u8, app_version_utf8][os_len u8, os_utf8][steps_len u16, steps_utf8]` |
| `0x0502` | Telemetry | `[schema_len u8, schema_utf8][metric_count u16, (key_len u8, key_utf8, val_len u16, val_utf8)*]` |
| `0x0503` | Abuse | `[category u8][note_len u16, note_utf8]` |
| `0x0504` | Fault | `[rule_id u16][proof_kind u8]` (evidence blobs contain signed conflicting objects/fault proof) |
| `0x0505` | Manual | `[subject_len u16, subject_utf8][body_len u32, body_utf8]` |

Objective `Fault` reports are verified against the named protocol rule and
embedded evidence. `Abuse`/`Manual`/`Bug`/`Telemetry` reports are reviewed by
the issuer as policy/data, not automatically converted into global bans.
Issuers may publish TRUST list updates based on review.

## 6. Shared payload primitives

### 6.1 Text

Used by Message, RoomAnnounce, UserStatus, Poll, and other text-bearing
payloads.

```text
Offset  Size  Field         Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   2 B   text_len      u16 (LE)    UTF-8 byte length
+0x02   ...   text          utf8        Clean text; no markup tags
+..     1 B   entity_count  u8          0..=255
+..     ...   entities      repeated    [offset u16 LE, len u16 LE, kind u8,
                                         extra_len u8, extra bytes] *
                                         entity_count
──────────────────────────────────────────────────────────────────────────────
```

Entity kinds:

| Kind | Name | Extra bytes |
| --- | --- | --- |
| `0x01` | Bold | none (`extra_len = 0`) |
| `0x02` | Italic | none |
| `0x03` | Strikethrough | none |
| `0x04` | Spoiler | none |
| `0x05` | InlineCode | none |
| `0x06` | CodeBlock | UTF-8 language tag (may be empty) |
| `0x07` | Blockquote | none |
| `0x08` | ExplicitLink | UTF-8 target URL (non-empty, no whitespace/control) |
| `0x09` | CustomEmoji | AssetSource; span text is fallback Unicode emoji |
| `0x0A` | Table | `[rows u8: 1..=32][cols u8: 1..=16]` followed by `(u16 LE) * rows * cols` cell end offsets |

Entity validation:

- `offset + len <= text_len` and both endpoints MUST be UTF-8 character
  boundaries (`is_char_boundary`).
- Entities MUST be sorted by offset ascending and non-overlapping:
  `previous.offset + previous.len <= current.offset`.
- `extra_len` is the exact extra byte count (max 255).
- For `Table`, each cell end offset is an absolute UTF-8 byte offset within the
  entity span `offset..offset+len`, monotonic non-decreasing, ending at or
  before `offset+len`, and on a character boundary.
- Unknown entity kinds are invalid.

### 6.2 ReplyHeader

Present at the start of an EVENT payload when `flags & HAS_REPLY != 0`.

```text
Offset  Size  Field         Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   32 B  target_eid    [u8; 32]    EVENT eid being replied to
+0x20   2 B   quote_offset  u16 (LE)    Byte offset into target text
+0x22   2 B   quote_len     u16 (LE)    Quoted byte length
──────────────────────────────────────────────────────────────────────────────
```

The target must exist in the same room/scope when known; clients render the
quoted range and may reject references that are out of bounds.

### 6.3 AssetSource

Binary layout of ranked external mirror pointers:

```text
Offset  Size  Field      Type        Description
──────────────────────────────────────────────────────────────────────────────
+0x00   1 B   url_count  u8          1..=4
+..     ...   entries    repeated    [len u16 LE, utf8_bytes] * url_count
──────────────────────────────────────────────────────────────────────────────
```

Rules:

- Each entry is 1..=2,048 UTF-8 bytes, non-empty.
- Allowed prefixes: `tl/`, `gh/`, `npm/`, `https://`, `http://`.
- Expansion order tries HTTPS mirrors before plain `http://`.
  - `tl/<path>` → `https://toloo.org/<path>` mirror entries
  - `gh/<user>/<repo>[@<ref>]/<path>` →
    `https://raw.githubusercontent.com/<user>/<repo>/<ref_or_HEAD>/<path>`,
    `https://cdn.jsdelivr.net/gh/<user>/<repo>[@<ref>]/<path>`
  - `npm/<pkg>[@<ver>]/<path>` →
    `https://cdn.jsdelivr.net/npm/<pkg>[@<ver>]/<path>`,
    `https://unpkg.com/<pkg>[@<ver>]/<path>`
  - `https://<host>/<path>` → direct HTTPS mirror
  - `http://<host>/<path>` → direct HTTP mirror (must be content-verified by
    the enclosing `blake3_hash`)
- URL entries are strings only; envelopes never embed media bytes.
- Asset fetching is client-side and on demand; relays MUST NOT fetch
  AssetSource URLs during envelope validation or gossip.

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
- Compression uses zstd. Decoders MUST impose an upper bound on decompressed
  bytes and reject streams that exceed it, decompress to invalid record
  framing, or contain trailing bytes.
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
   duplicate, stop after verifying the duplicate cannot be a lifecycle upgrade
   (same id with more depth signatures MUST be merged/validated, not dropped).
6. **Class signature checks**:
   - USER/TRUST/ROOM/DIRECTORY: verify Ed25519 statement signature and
     revision monotonicity, then validate payload schema.
   - EVENT: verify `sig_depth1`; if Depth 2/3 verify `sig_depth2` (public
     events) and `sig_depth3` where present; verify Depth 2 signer matches room
     authority key for the room.
   - REPORT: verify optional reporter signature; issuer decrypts with issuer
     private key and validates plaintext `ReportPayload`.
7. **State/application checks**:
   - Private: derive key, decrypt, validate inner header and inner EVENT payload.
   - Room: verify room authority/version rules, apply latest revision.
   - TRUST: evaluate/store statement or list pointer; local policy decides
     follow/reject.
   - DIRECTORY: store latest revision; fetch nothing during validation.
   - REPORT: issuer-side schema/review handling.
8. **Persistence/gossip**: append valid committed events to log, store
   latest-wins state as snapshot/revision, or deliver report locally. Never
   persist `EPHEMERAL_NO_STORE` or Report envelopes in room logs.

Lifecycle merge rule for EVENT: a Depth 2 or Depth 3 envelope with the same
`eid` as an existing Depth 1 event is an upgrade. It MUST be verified and
merged in place; it MUST NOT be treated as a duplicate to drop.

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
| EVENT | `0x0001` Private, `0x0002` Message, `0x0003` Reaction, `0x0004` Tombstone, `0x0005` Sticker, `0x0006` Location, `0x0007` ContactCard, `0x0008` Poll, `0x0009` PollVote, `0x000A` CallSignal |
| USER | `0x0101` UserMeta, `0x0102` UserStatus |
| TRUST | `0x0201` TrustVouch, `0x0202` TrustFlag, `0x0203` CuratorList |
| ROOM | `0x0301` RoomMeta, `0x0302` RoomRules, `0x0303` RoomMember, `0x0304` RoomRotate, `0x0305` RoomPin, `0x0306` RoomAnnounce, `0x0307` RoomFork, `0x0308` RoomStateCheckpoint |
| DIRECTORY | `0x0401` RelayAnnounce, `0x0402` AssetMarket, `0x0403` AppMarket |
| REPORT | `0x0501` Bug, `0x0502` Telemetry, `0x0503` Abuse, `0x0504` Fault, `0x0505` Manual |

Maximum total sizes: 4,096 bytes for EVENT, USER, TRUST, ROOM, and DIRECTORY;
65,536 bytes for REPORT.

## 11. Constants

| Constant | Value | Meaning |
| --- | --- | --- |
| `ENVELOPE_SHELL_BYTES` | `2` | Global type ID shell size |
| `MAX_SMALL_ENVELOPE_BYTES` | `4,096` | Max total for USER/TRUST/ROOM/EVENT/DIRECTORY |
| `MAX_REPORT_ENVELOPE_BYTES` | `65,536` | Max total for REPORT |
| `EVENT_HEADER_BYTES` | `286` | EVENT header including common shell |
| `EVENT_MAX_PAYLOAD_BYTES` | `3,800` | Max EVENT payload |
| `UNCOMMITTED_TTL_MS` | `300,000` | Depth 1 draft lifetime |
| `MAX_PRIVATE_INNER_BYTES` | `3,715` | Max Private decrypted inner payload |
| `MAX_PRIVATE_TEXT_BYTES` | `3,711` | Max plain Message text inside Private |
| `MAX_PUBLIC_TEXT_BYTES` | `3,796` | Max plain Message text in public event |
| `MAX_ASSET_URL_BYTES` | `2,048` | Max bytes per AssetSource entry |
| `MAX_ASSET_MIRRORS` | `4` | Max entries in AssetSource |
| `MAX_MEDIA_GROUP_ITEMS` | `10` | Max items in homogeneous media album |
| `MAX_FUTURE_SKEW_MS` | `300,000` | Max author timestamp ahead of relay clock |
| `MAX_POW_BITS` | `32` | Max `RoomRules.min_pow_bits` |
| `DM_TAG_EPOCH_MS` | `86,400,000` | One day for rotating DM tag epoch |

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

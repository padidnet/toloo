# Toloo Envelope Classes and Type Registry

Status: Draft for review

This document defines what counts as an envelope in Toloo, how envelopes are
grouped into classes, how types are scoped underneath those classes, and how
each type is serialized.

The short version:

- Every transferable, verifiable piece of Toloo data is an **envelope**.
- An envelope has one **class** and one **type**. The class determines the
  authority model, lifecycle, validation rules, and signature/encryption
  semantics. The type determines the payload schema inside that class.
- Classes are not storage buckets and are not size buckets. A small `EVENT` is
  still an `EVENT`; a large `ROOM` state checkpoint is still a `ROOM` envelope.
- Wire session requests, storage index entries, cache files, and QR pagination
  fragments are transport/internal framing, not envelopes.
- `.toloo` files and `toloo://` URIs are two serialization forms of envelopes,
  not separate objects. Media bytes live outside envelopes behind `AssetSource`
  references.

---

## 1. Why classes exist

A flat numeric event registry eventually becomes an incoherent bag of types.
An integer such as `0x0104` does not tell a parser who is allowed to sign the
object, whether it is latest-wins state or append-only history, whether it is
room-scoped or global, or whether it should be gossiped, stored, or treated as
an out-of-band message.

Classes solve that by grouping types by **authority and lifecycle**:

| Question | Answered by |
| --- | --- |
| Who is allowed to author/authorize this object? | class + type |
| Does it belong to a room, a user identity, a trust relation, or an issuer? | class |
| Is it append-only, latest-wins, encrypted, or expiring? | class + type |
| What signatures/keys/lifecycle fields does it carry? | class |
| What payload schema applies? | class + type |
| What does a receiver do with an unknown type of this class? | class policy |

This avoids both extremes:

- One giant 296-byte header for every 40-byte ban entry is wasteful.
- One completely different binary format per feature is unmaintainable and
  impossible to route/share consistently.

The right compromise is:

1. One tiny common envelope shell for every serialized envelope.
2. A small number of reusable body profiles.
3. A small number of classes with clearly different authority semantics.
4. Class-scoped type IDs with schema validation per type.

---

## 2. How other protocols structure this

Protocols that survive extensibility usually separate **container framing** from
**typed content** and separate **state** from **stream events**.

| Protocol / system | Model | Useful lesson |
| --- | --- | --- |
| **Matrix** | `type` string + `state_key` + `content`; state events are latest-wins keyed state, timeline events are append-only | Room policy/membership is state, chat messages are timeline. This is the same split as `ROOM` vs `EVENT`. |
| **Nostr** | One event envelope with integer `kind`; ranges classify regular, replaceable, ephemeral, and addressable events | Numeric kinds need explicit range/semantics rules; replaceable vs append-only must be defined per type, not guessed from payload. |
| **COSE / CBOR** | Generic `COSE_Sign1` / `COSE_Mac` / `COSE_Encrypt` container plus `typ`/`cty` and typed claims | A small cryptographic container can wrap many payload schemas; domain/type must be authenticated. |
| **AT Protocol** | Lexicon-defined records in collections, stored per repository; PDS/AppView separate hosting from schemas | Schema namespace (`collection` + record) is the type system; hosting/relay policy is separate. |
| **ActivityPub** | Activity/Object vocabulary; actor inbox/outbox; collections and server-level moderation | Object semantics are typed, while delivery and policy are server-scoped. |
| **XMPP** | Stanza kinds (`message`, `presence`, `iq`) plus XML namespaces for extensions | A few top-level stanzas, with extensions namespaced under them, keeps routing simple. |
| **PGP / Verifiable Credentials** | Identity keys are separate from third-party certifications/credentials | Trust statements are a distinct object category, not part of a user's profile. |

The recurring pattern is:

- **Container**: version, class/type, lengths, crypto envelope.
- **Authority class**: user identity, trust statement, room authority, chat
  event, directory/service catalog, private report.
- **Type**: payload schema + lifecycle policy.
- **Unknown type handling**: class-dependent (usually ignore/reject unknown
  state-changing type, forward/ignore unknown event extension).
- **State vs stream**: state-changing objects are latest-wins/versioned;
  messages/interactions are append-only with causal/commit ordering.

Toloo should follow the same structure rather than putting every feature into
one flat event number space or into a single 296-byte header.

---

## 3. The envelope classes

There are six classes. This is a deliberate expansion of the rough four-class
sketch (`USER`, `TRUST`, `ROOM`, `EVENT`, `REPORT`) to avoid forcing unrelated
objects into `USER`:

| Code | Class | Authority / owner | Lifecycle | Purpose |
| --- | --- | --- | --- | --- |
| `0x01` | **USER** | The user's own identity key | Latest-wins / revisioned | Self-authored identity, profile, and personal status data |
| `0x02` | **TRUST** | The issuer/attester/curator | Statements; lists latest-wins | Reputation, vouch/flag, curated allow/block feeds |
| `0x03` | **ROOM** | The room authority key (`room_pk`) | Versioned state + room-scoped statements | Room metadata, rules, membership, moderation, announcements, rotation, forks, checkpoints |
| `0x04` | **EVENT** | The author + room authority where applicable | Append-only / Depth 1→2→3; ephemeral option | Chat/private interactions: messages, reactions, polls, cards, etc. |
| `0x05` | **DIRECTORY** | The publisher/relay/curator key | Latest-wins per signer/type/key | Service and catalog announcements pointing to external directories/markets |
| `0x06` | **REPORT** | Reporter (optional auth) addressed to an issuer key | One-shot encrypted submission; not gossiped | Bug reports, telemetry, abuse/fault reports, manual reports |

### Why these classes, and not `USER` for everything?

A flat grouping that puts `CuratorList`, `AssetMarket`, `RelayAnnounce`,
and `AppMarket` under one umbrella with identity data mixes four
different meanings:

- **`CuratorList`** is a signed trust/policy feed: it states what someone
  considers allowed or blocked. It belongs under **TRUST**, not `USER`.
- **`AssetMarket`** and **`AppMarket`** are signed directory pointers to
  external market/app manifests (`market.json`, `apps.json`) fetched through
  `AssetSource`. Those manifests are UTF-8 JSON files, not binary envelopes.
  They are published by an issuer but are not identity data and not trust
  judgements. They belong under **DIRECTORY**.
- **`RelayAnnounce`** is a service/endpoint announcement (a backup relay URI),
  not a user's personal profile. It is a discovery/service record; put it under
  **DIRECTORY**.
- **`UserMeta`** is the user's self-described identity/profile (display name,
  avatar reference, encryption key, optional profile metadata). It is the
  canonical **USER** type.

### Why `TRUST` is separate

A trust statement is **third-party testimony**: the signer is not describing
themselves, they are saying something about someone else. Keeping it in a
different class from `USER` prevents confusion between:

- “I am this identity” (`USER`)
- “I think this identity is good/bad” (`TRUST`)
- “I am reporting this to an authority” (`REPORT`)
- “These are the community rules” (`ROOM`)

`TRUST` types:

- `TrustVouch`: issuer vouches for a target key.
- `TrustFlag`: issuer flags a target key.
- `CuratorList`: issuer publishes a signed allowlist/blocklist feed reference.

Trust statements are public/portable statements of opinion or policy. Local
reputation scores derived from them stay local; there is no protocol-global
trust score.

### Why `REPORT` is separate from `TRUST`

`TRUST` statements are publishable, signed opinions or list references.
`REPORT` objects are submissions addressed to an issuer (bugs, telemetry,
abuse, fault evidence, manual reports). They:

- are encrypted to an issuer key by default,
- are not gossiped or stored in room logs,
- may be anonymous or reporter-authenticated,
- may contain sensitive evidence/telemetry,
- do not themselves ban anyone; the issuer can later publish `TRUST` list
  updates (`CuratorList`, `TrustFlag`) based on review.

This keeps the data-minimization boundary clean.

### What about forks?

The current event registry has no dedicated fork type. That is an omission, not
a deliberate rejection of forks. `RoomRotate` is not a fork:

- **`RoomRotate`**: the same room identity continues, but its authority key is
  replaced/rotated. The chain remains one room with the same `room_pk` lineage
  and history.
- **`RoomFork`**: a new room identity (`new_room_pk`) is created to continue
  from some point in an existing room (`original_room_pk`). The original room is
  not changed. This is a governance escape hatch for compromise, loss of
  authority, or community split.

Forks should be reintroduced under **ROOM** as `RoomFork`, signed by the new
room authority and referencing the original room key plus a fork point
(sequence/root/eid). A fork announcement is a claim/pointer, not an
authorization over the original room; clients decide whether to follow it.
`RoomFork` is small, versioned, and never needs a 296-byte event header.

### Room announcements, personal channels, and stories

- **Room announcements** are retained as `ROOM` type `RoomAnnounce` (0x0006):
  authored by the room authority key and displayed as the room's official
  announcement surface (channel 0 by default). They are not user-authored
  `EVENT` messages.
- **Personal channels** need no new class or type. A personal broadcast channel
  is simply an ordinary `ROOM` whose authority key belongs to the user (one
  owner), using `RoomMeta`, `RoomRules`, `RoomAnnounce`, and normal `EVENT`
  content as desired. This keeps moderation/permissions/retention uniform.
- **Personal status / stories** are self-authored profile data. This document
  adds `USER` type `UserStatus` (0x0002) as a latest-wins status/story pin with
  an optional expiry and optional media reference. It replaces the previous
  status/story pointer while it is current; it is not a room message stream.
  A multi-post personal feed is better represented as that user's personal
  `ROOM`, not a new envelope class.

### What is deliberately not an envelope class?

| Thing | Why not a class |
| --- | --- |
| Media/file bytes | Not protocol objects. `Message` carries metadata and `AssetSource` references; bytes are fetched externally. |
| External manifests and list feeds | `market.json`, `apps.json`, and curator list files are external UTF-8 JSON referenced by BLAKE3 hash; they are not envelopes. |
| Wire request/response frames | Multiplexed transport session messages are not persisted/gossiped domain objects. |
| Database indexes, snapshots, caches | Storage internals; not portable signed data. |
| Private keys | Local secrets; never plain envelopes. Encrypted backup blobs are local files/opaque payloads, not protocol objects. |

---

## 4. Common envelope shell

Every serialized envelope starts with the same 12-byte shell. All multi-byte
integers are little-endian.

```text
Offset  Size  Field          Type       Meaning
──────────────────────────────────────────────────────────────────────────
[ COMMON ENVELOPE SHELL — 12 Bytes ]
0x0000  1 B   version        u8         Envelope revision (currently 0x03).
0x0001  1 B   class          u8         0x01 USER, 0x02 TRUST, 0x03 ROOM,
                                       0x04 EVENT, 0x05 DIRECTORY, 0x06 REPORT.
0x0002  2 B   type           u16 (LE)   Type ID scoped to the class.
0x0004  2 B   flags          u16 (LE)   Standard low-byte flags; high byte
                                       class/type-specific if defined.
0x0006  2 B   reserved       u16 (LE)   Must be zero in this revision.
0x0008  4 B   body_len       u32 (LE)   Exact bytes following this shell
                                       (class body, excluding shell).
──────────────────────────────────────────────────────────────────────────
0x000C  ...   body           [u8]       Class-specific body + payload.
```

Rules:

- `type == 0x0000` is invalid in every class.
- `0x0001..=0x7FFF` are standard class-scoped types.
- `0x8000..=0xFFFF` are extension types inside that class. Unknown extension
  types are handled according to class policy (usually: forward/ignore for
  EVENT, reject/ignore for authoritative state changes).
- The class byte is authenticated together with the type and body. A parser
  must never reinterpret a body under another class.
- `body_len` is exact; there is no implicit padding to a page or fixed slot.
  Variable-length records are stored/transmitted at their actual size.
- A class may impose its own maximum total envelope size. Current ceilings:
  - EVENT: 4,096 bytes total (one 4 KiB page)
  - USER / TRUST / ROOM / DIRECTORY: 4,096 bytes total
  - REPORT: 65,536 bytes total (not part of the room event log; see §9)

Standard low-byte flags (bits 0–7 of `flags`):

| Bit | Mask | Name | Meaning |
| --- | --- | --- | --- |
| 0 | `0x0001` | `HAS_REPLY` | Payload starts with 36-byte ReplyHeader (EVENT types that support replies) |
| 1 | `0x0002` | `IS_BOT_SENDER` | Automated account marker (EVENT) |
| 2 | `0x0004` | `EPHEMERAL_NO_STORE` | Forward in RAM only; never persist (EVENT) |
| 3 | `0x0008` | `BURN_AFTER_READ` | Inner private flag only; local wipe after view |
| 4 | `0x0010` | `SPONSORED` | Room-authority-approved sponsored Message (Depth 2 required) |
| 5–15 | — | reserved | Must be zero in this revision |

High-byte class/type-specific flags must be defined in the relevant type
section and included in signature/ID inputs.

### Class-specific body profiles

The classes use three body profiles plus REPORT:

1. **Signed statement profile** — USER, TRUST, ROOM, DIRECTORY (§5.1)
2. **Event profile** — EVENT only (§5.2)
3. **Report profile** — REPORT only (§5.3)

The signed statement profile is shared because all four classes are
self-authenticated, latest-wins records. Their classes still differ in
authority semantics, allowed signer keys, payload schemas, replication, and
validation.

---

## 5. Body profiles

### 5.1 Signed statement profile (USER, TRUST, ROOM, DIRECTORY)

The shared body is 116 fixed bytes plus the payload:

```text
Offset  Size  Field          Type       Meaning
──────────────────────────────────────────────────────────────────────────
[ CLASS BODY — FIXED PREFIX, 116 Bytes (starts at 0x000C) ]
0x000C  32 B  signer_pk      [u8; 32]   Ed25519 public key of authority:
                                       USER = user identity
                                       TRUST = issuer/attester/curator
                                       ROOM = room_pk
                                       DIRECTORY = publisher/relay key
0x002C  8 B   revision       u64 (LE)   Monotonic revision for this
                                       (class, type, signer_pk). Reject
                                       rollback/stale revisions.
0x0034  8 B   timestamp_ms   u64 (LE)   Author Unix time in milliseconds.
0x003C  2 B   payload_len    u16 (LE)   Exact payload bytes after 0x0080.
0x003E  2 B   reserved       u16 (LE)   Must be zero.
0x0040  64 B  signature      [u8; 64]   Ed25519 signature over the digest
                                       defined below (excluding signature).
0x0080  ...   payload        [u8]       payload_len bytes, last field.
──────────────────────────────────────────────────────────────────────────
Total envelope size = 12 + 116 + payload_len = 128 + payload_len.
body_len = 116 + payload_len.
```

Domain-separated signing:

```text
content_id = BLAKE3(
  "toloo-statement-id"
  || version
  || class
  || type
  || flags
  || reserved
  || signer_pk
  || revision
  || timestamp_ms
  || payload_len
  || payload
)

signature = Ed25519(signer_priv, BLAKE3("toloo-statement-sig" || content_id))
```

Validation and lifecycle:

- `signer_pk` must be the authority permitted for that class/type:
  - USER: self-key.
  - TRUST: issuer/curator key; statements about a target are in the payload.
  - ROOM: the current `room_pk` (or a verifiable delegated authority proof
    carried in the payload; delegation must be part of the signed content).
  - DIRECTORY: publisher/relay key.
- A receiver keeps the highest valid `revision` per `(class, type, signer_pk)`
  for latest-wins types. Rollback/lower revisions are rejected.
- Multiple devices of one key can use a monotonic revision; ties at the same
  revision with different content are equivocation/invalid.
- The 12-byte shell `flags` and `reserved` are part of the hash.
- The content ID can be used for dedup/mutable-state indexing; the signature is
  not part of the identity.

### 5.2 Event profile (EVENT only)

EVENT keeps a fixed 296-byte header (including the common shell) plus payload.
The total envelope is capped at 4,096 bytes.

```text
Offset  Size   Field          Type        Cryptographic scope & purpose
────────────────────────────────────────────────────────────────────────────────
[ COMMON ENVELOPE SHELL — 12 Bytes ]
0x0000  1 B    version        u8          Envelope revision (0x03).
0x0001  1 B    class          u8          0x04 = EVENT.
0x0002  2 B    type           u16 (LE)    Event type (see §6.4).
0x0004  2 B    flags          u16 (LE)    Event flags (low byte standard).
0x0006  2 B    reserved       u16 (LE)    Must be zero.
0x0008  4 B    body_len       u32 (LE)    284 + payload_len.

[ EVENT BODY — 284 Bytes + Payload ]
0x000C  2 B    channel_id     u16 (LE)    Room channel: 0 = default/general,
                                          1..=65535 = sub-channel; must be 0
                                          for Private.
0x000E  2 B    payload_len    u16 (LE)    Payload bytes following header
                                          (0..=3800). Total <= 4096.
0x0010  8 B    timestamp_ms   u64 (LE)    Author Unix timestamp in ms.
0x0018  8 B    pow_nonce      u64 (LE)    BLAKE3 leading-zero-bit PoW nonce
                                          (0/unused when PoW target is 0).
0x0020  32 B   room_or_tag    [u8; 32]    Room Ed25519 public key for public
                                          room events, or 8-byte rotating DM
                                          tag + 24 zero bytes for Private.
0x0040  32 B   sender_pk      [u8; 32]    Author Ed25519 public key.
0x0060  64 B   sig_depth1     [u8; 64]    Author Ed25519 signature over
                                          BLAKE3("toloo-v3-d1"
                                            || header_author_fields
                                            || reserved_zero
                                            || payload).
0x00A0  8 B    commit_ts_ms   u64 (LE)    Authoritative room commit time
                                          (0 if uncommitted or Private).
0x00A8  64 B   sig_depth2     [u8; 64]    Room Ed25519 signature over
                                          BLAKE3("toloo-v3-d2"
                                            || eid || commit_ts_ms);
                                          zero for Depth 1 or Private.
0x00E8  64 B   sig_depth3     [u8; 64]    Author/recipient terminal ack over
                                          BLAKE3("toloo-v3-d3"
                                            || eid || commit_ts_ms);
                                          zero unless Depth 3.
0x0128  0..3800 payload       [u8]        Type-specific payload.
────────────────────────────────────────────────────────────────────────────────
Total: 296-byte header + up to 3,800-byte payload = 4,096 bytes (one page).
```

Depth is derived from nonzero signatures:

- Depth 1: `sig_depth2 == 0 && sig_depth3 == 0` (draft/uncommitted).
- Depth 2: `sig_depth2 != 0 && sig_depth3 == 0` (room committed).
- Depth 3: `sig_depth3 != 0` (terminal ack; public requires depth 2, Private
  requires `sig_depth2 == 0`).

Event identity (eid) is derived from the immutable author fields + payload and
is invariant across Depth 1 → 2 → 3. Mutable `commit_ts_ms`, `sig_depth2`,
and `sig_depth3` are excluded from the eid and bound by the depth digests.

EVENT types:

| Type ID | Name | Payload summary |
| --- | --- | --- |
| `0x0001` | Private | End-to-end encrypted wrapper around an inner EVENT |
| `0x0002` | Message | Text + optional media attachment/album |
| `0x0003` | Reaction | Target eid + emoji/custom AssetSource |
| `0x0004` | Tombstone | Deleted/retracted target eid |
| `0x0005` | Sticker | Emoji fallback + AssetSource |
| `0x0006` | Location | Static coordinates + label |
| `0x0007` | ContactCard | Shared identity card |
| `0x0008` | Poll | Question + 2–10 options |
| `0x0009` | PollVote | Target poll eid + option index |
| `0x000A` | CallSignal | Ephemeral encrypted call signaling |

> If the implementation keeps the current numeric event registry values, the
> type names and class ownership remain the same; only the class-local numbering
> is a presentation choice in this document.

### 5.3 Report profile (REPORT only)

REPORT envelopes are encrypted submissions addressed to an issuer key. They are
not gossiped, not stored in room logs, and not inserted into TRUST statements
automatically.

```text
Offset  Size   Field              Type        Meaning
────────────────────────────────────────────────────────────────────────────────
[ COMMON ENVELOPE SHELL — 12 Bytes ]
0x0000  1 B    version            u8          Envelope revision.
0x0001  1 B    class              u8          0x06 = REPORT.
0x0002  2 B    type               u16 (LE)    Report kind (see §6.6).
0x0004  2 B    flags              u16 (LE)    Bit 0 anonymous, bit 1 signed,
                                             rest reserved.
0x0006  2 B    reserved           u16 (LE)    Must be zero.
0x0008  4 B    body_len           u32 (LE)    156 + sealed_len.

[ REPORT BODY — 156 Bytes + Sealed Payload ]
0x000C  32 B   issuer_pk          [u8; 32]    Issuer X25519 encryption public
                                             key (or key id resolved to key).
0x002C  16 B   report_id          [u8; 16]    Random unique report identifier.
0x003C  8 B    created_at_ms      u64 (LE)    Report creation time.
0x0044  2 B    flags              u16 (LE)    Mirrored report flags.
0x0046  2 B    reserved           u16 (LE)    Must be zero.
0x0048  32 B   reporter_pk        [u8; 32]    Reporter Ed25519 key; all zero
                                             if anonymous.
0x0068  64 B   reporter_signature [u8; 64]    Signature over header + sealed
                                             payload if reporter_pk nonzero;
                                             all zero if anonymous.
0x00A8  ...    sealed_body        [u8]        X25519 sealed box:
                                             ephemeral_pk 32 B
                                             || nonce 12 B
                                             || ChaCha20-Poly1305 ciphertext
                                                + 16 B tag.
────────────────────────────────────────────────────────────────────────────────
body_len = 156 + sealed_len. Total envelope size = 12 + body_len.
Ceiling: 65,536 bytes total.
```

Report encryption key derivation:

```text
shared = X25519(ephemeral_priv, issuer_pub)
key    = BLAKE3_KDF("toloo-report", shared || ephemeral_pub || issuer_pub)
nonce  = first 12 bytes of sealed_body's nonce field
body   = ChaCha20-Poly1305(key, nonce, plaintext_report_payload)
```

If `reporter_pk` is nonzero, `reporter_signature` covers the canonical report
header (excluding the signature bytes) and `sealed_body`, so the issuer knows
the sender identity without exposing it on the wire to anyone other than the
issuer (the reporter key is inside the report envelope). If `reporter_pk` is
all zero, the report is anonymous and rate-limited by endpoint policy (PoW,
blind token, or relay admission).

The plaintext inside `sealed_body` is a `ReportPayload` (see §6.6). Because a
report can carry evidence and diagnostic text, it has a larger class-specific
ceiling and is never stored in the room event pool.

---

## 6. Type-by-type formats and examples

All variable-length fields below are encoded in the order listed. Strings are
UTF-8 lengths in bytes unless marked otherwise. Integers are little-endian.

### 6.1 USER class (`0x01`)

Authority: `signer_pk` is the user's identity key. Latest-wins by revision.

#### `0x0001` UserMeta

Self-authored identity/profile record.

```text
USER UserMeta payload:
Offset  Size  Field             Type       Meaning
──────────────────────────────────────────────────────────────────────────
+0x00   1 B   name_len           u8         Display-name UTF-8 length (0..255)
+0x01   ...   display_name       utf8       Display name bytes
+..     32 B  enc_pk             [u8; 32]   X25519 public key for Private DMs
+..     1 B   has_avatar         u8         0 or 1
+..     32 B  avatar_hash       [u8; 32]   Present if has_avatar == 1
+..     ...   avatar_source      AssetSource Present if has_avatar == 1
+..     1 B   meta_count         u8         Optional extra metadata entries
+..     ...   meta_entries       repeated   [key_len u8, key_utf8,
                                             val_len u16, val_utf8] * count
```

Example payload bytes for name `"Alice"`, avatar `tl/avatar.webp`:

```text
05 'A' 'l' 'i' 'c' 'e'                 name = "Alice"
32-byte X25519 public key
01                                      has_avatar = 1
32-byte BLAKE3 avatar_hash
02 0C 74 6C 2F 61 76 61 74 61 72 2E 77 65 62   AssetSource: "tl/avatar.webp"
00                                      meta_count = 0
```

Hosting/endpoints are not duplicated here; service/relay announcements use
DIRECTORY `RelayAnnounce`.

#### `0x0002` UserStatus

Latest-wins personal status or story pin (self-authored profile data).

```text
Offset  Size  Field             Type        Meaning
──────────────────────────────────────────────────────────────────────────
+0x00   8 B   expires_at_ms     u64 (LE)   0 = no expiry; otherwise local
                                          display expiry
+0x08   ...   text              Text        Status/story caption
+..     1 B   has_media         u8          0 or 1
+..     32 B  media_hash       [u8; 32]    Present if has_media == 1
+..     ...   media_source      AssetSource Present if has_media == 1
```

`UserStatus` is a single current status per identity (revisioned). Temporary
stories are represented by setting `expires_at_ms`; clients hide expired ones
locally. A sequence of posts belongs in a personal `ROOM`.

### 6.2 TRUST class (`0x02`)

Authority: `signer_pk` is the issuer, attester, or curator. Trust statements are
signed opinions/policy, not objective facts. Local trust evaluation happens on
the client.

#### `0x0001` TrustVouch

```text
Payload:
Offset  Size  Field          Type       Meaning
──────────────────────────────────────────────────────────────────────────
+0x00   32 B  target_pk      [u8; 32]   Identity being vouched for
+0x20   2 B   note_len       u16 (LE)   Reason/note bytes
+0x22   ...   note_utf8      utf8       Human-readable reason
```

#### `0x0002` TrustFlag

```text
Payload:
Offset  Size  Field          Type       Meaning
──────────────────────────────────────────────────────────────────────────
+0x00   32 B  target_pk      [u8; 32]   Identity being flagged
+0x20   2 B   note_len       u16 (LE)   Reason/note bytes
+0x22   ...   note_utf8      utf8       Human-readable reason
```

#### `0x0003` CuratorList

A signed pointer to an external, content-addressed allow/block list (for
example a JSON manifest fetched through `AssetSource`). The issuer signs the
pointer/revision; the referenced file is verified against `blake3_hash`.

```text
Payload:
Offset  Size  Field          Type        Meaning
──────────────────────────────────────────────────────────────────────────
+0x00   1 B   list_kind      u8          0 = block list, 1 = allow list,
                                         other values reserved
+0x01   32 B  blake3_hash    [u8; 32]    BLAKE3 of the list file
+0x21   ...   source         AssetSource 1..=4 mirror URLs (tl/gh/npm/http(s))
```

Example:

```text
01                                      list_kind = allow list
<32-byte blake3 hash>
04                                      AssetSource count = 4
... four length-prefixed mirror entries ...
```

A list file itself is not an envelope; it is external data verified by hash.
The issuer's `CuratorList` envelope is what ties that hash to an identity and
revision.

### 6.3 ROOM class (`0x03`)

Authority: `signer_pk` is the room authority key (`room_pk`) or a delegated
moderator whose authorization is included/proven in the signed content. Room
state is versioned/latest-wins; old revisions are ignored. Membership changes
use explicit actions rather than unbounded join/leave event spam.

#### `0x0001` RoomMeta

```text
Payload:
Offset  Size  Field             Type        Meaning
──────────────────────────────────────────────────────────────────────────
+0x00   1 B   title_len          u8          Room title UTF-8 length
+0x01   ...   title_utf8         utf8        Room title
+..     1 B   has_icon           u8          0 or 1
+..     32 B  icon_hash         [u8; 32]    Present if has_icon == 1
+..     ...   icon_source        AssetSource Present if has_icon == 1
+..     1 B   channel_count      u8          User-channel count (0..255)
+..     ...   channels          repeated    [channel_id u16, name_len u8,
                                             name_utf8] * channel_count
```

Room creation is simply the initial `RoomMeta` (and initial `RoomRules`) signed
by the new room key. There is no separate "create room" event type.

#### `0x0002` RoomRules

```text
Payload:
Offset  Size  Field             Type        Meaning
──────────────────────────────────────────────────────────────────────────
+0x00   1 B   min_pow_bits      u8          Required public-event PoW bits
                                         (0..=32; reject >32)
+0x01   2 B   slow_mode_sec     u16 (LE)    Minimum seconds between posts
+0x03   4 B   retention_mins    u32 (LE)    Committed event retention;
                                         0 = relay disk-quota/LRU
+0x07   1 B   allow_media       u8          0/1
+0x08   1 B   access_mode       u8          0 = Open, 1 = AllowlistOnly
+0x09   1 B   has_curator       u8          0/1
+0x0A   32 B  curator_hash     [u8; 32]    Present if has_curator == 1
+..     ...   curator_source    AssetSource Present if has_curator == 1
```

#### `0x0003` RoomMember

```text
Payload:
Offset  Size  Field       Type       Meaning
────────────────────────────────────────────────────────────────────────────
+0x00   1 B   action      u8         0x01 Join, 0x02 Leave, 0x03 Ban,
                                     0x04 Unban, 0x05 SetRole
+0x01   32 B  target_pk   [u8; 32]   Subject identity
+0x21   1 B   role        u8         0 = Banned, 1 = Member, 2 = Moderator
+0x22   2 B   note_len    u16 (LE)   Optional moderation note
+0x24   ...   note_utf8   utf8       Note bytes
```

Joins, leaves, bans, unbans, and role changes are all `RoomMember` actions in
the ROOM class. They are room state, not chat events, and are versioned with
the room authority.

#### `0x0004` RoomRotate

```text
Payload:
Offset  Size  Field          Type       Meaning
──────────────────────────────────────────────────────────────────────────
+0x00   32 B  new_room_pk    [u8; 32]   New room authority Ed25519 key
+0x20   2 B   reason_len     u16 (LE)   Reason UTF-8 length
+0x22   ...   reason_utf8    utf8       Reason
```

`RoomRotate` continues the same room identity while replacing authority key
material. It is not a fork.

#### `0x0005` RoomPin

```text
Payload:
Offset  Size  Field        Type       Meaning
──────────────────────────────────────────────────────────────────────────
+0x00   32 B  target_eid   [u8; 32]   Pinned event id
+0x20   1 B   pin_action   u8         1 = Pin, 0 = Unpin
```

#### `0x0006` RoomAnnounce

Room-authored announcement. It is ROOM because the room authority is the
author; it is displayed in the room's announcement surface, not as a user
Message.

```text
Payload:
Offset  Size  Field       Type       Meaning
──────────────────────────────────────────────────────────────────────────
+0x00   2 B   channel_id  u16 (LE)   Announcement channel (0 = official)
+0x02   ...   body        Text       Shared Text primitive (§6.4.1)
```

#### `0x0007` RoomFork

Reinstates room forks as an explicit room lifecycle pointer.

```text
Payload:
Offset  Size  Field               Type       Meaning
──────────────────────────────────────────────────────────────────────────────
+0x00   32 B  original_room_pk    [u8; 32]   Room being forked from
+0x20   32 B  new_room_pk         [u8; 32]   New room authority key
+0x40   8 B   fork_point_seq      u64 (LE)   Original room sequence/version
                                          used as fork base (0 if genesis)
+0x48   32 B  fork_point_eid      [u8; 32]   Optional anchor eid (zeros if
                                          fork point is a room-state root)
+0x68   2 B   reason_len          u16 (LE)   Human-readable reason length
+0x6A   ...   reason_utf8         utf8       Reason
```

`RoomFork` is signed by `new_room_pk` (the new room's authority). It is a
published lineage claim, not permission from the original room. Clients may
show forks and let users choose; the original room remains valid. If a
community wants an authority handoff without creating a new room identity, use
`RoomRotate`.

#### `0x0008` RoomStateCheckpoint

Compact signed snapshot for new devices and partition recovery.

```text
Payload:
Offset  Size  Field          Type       Meaning
──────────────────────────────────────────────────────────────────────────
+0x00   8 B   state_seq      u64 (LE)   Monotonic room control sequence
+0x08   32 B  state_root     [u8; 32]   Merkle root of room state objects
+0x28   32 B  members_root   [u8; 32]   Merkle root of RoomMember state
+0x48   32 B  rules_hash     [u8; 32]   BLAKE3 of current RoomRules payload
+0x68   8 B   watermark_ts   u64 (LE)   Latest room-internal commit time
```

The checkpoint lets a peer skip a long ROOM history and fetch only missing
chunks/Merkle proofs. It is an optimization; a room still validates the signed
control objects it depends on.

---

### 6.4 EVENT class (`0x04`)

Authority: author Ed25519 key plus room authority for public room events;
Private bypasses room authority. EVENT payloads are append-only interactions.

#### Shared primitives

**Text** (used by Message, Sticker? announcements, Poll question):

```text
+0x00 2 B  text_len     u16 (LE)   UTF-8 byte length
+0x02 ...  text         utf8       Clean text, no markup
+..   1 B  entity_count u8         0..=255
+..   ...  entities     repeated   [offset u16, len u16, kind u8,
                                    extra_len u8, extra bytes] * count
```

Entity kinds:

| Kind | Name | Extra |
| --- | --- | --- |
| `0x01` | Bold | empty |
| `0x02` | Italic | empty |
| `0x03` | Strikethrough | empty |
| `0x04` | Spoiler | empty |
| `0x05` | InlineCode | empty |
| `0x06` | CodeBlock | UTF-8 language tag |
| `0x07` | Blockquote | empty |
| `0x08` | ExplicitLink | target URL UTF-8 |
| `0x09` | CustomEmoji | AssetSource; span text is fallback emoji |
| `0x0A` | Table | rows, cols, cell end offsets |

Entities must be sorted, non-overlapping, within bounds, and on UTF-8
character boundaries. Table extra is `[rows u8: 1..=32][cols u8: 1..=16]`
followed by `(u16 LE)*rows*cols` monotonically increasing cell-end offsets
within the entity span.

**AssetSource**:

```text
+0x00 1 B  url_count  u8         1..=4
+..   ...  entries    repeated   [len u16 LE, utf8_bytes] * url_count
```

Allowed source prefixes: `tl/`, `gh/`, `npm/`, `https://`, `http://`.
Each entry is 1..=2,048 UTF-8 bytes. Expansion tries HTTPS mirrors before
`http://`.

**ReplyHeader** (present iff `flags & HAS_REPLY != 0`):

```text
+0x00 32 B target_eid  [u8; 32]
+0x20 2 B  quote_offset u16 (LE)     byte offset into target text/payload
+0x22 2 B  quote_len    u16 (LE)     quoted byte length
```

#### `0x0001` Private

Universal encrypted event wrapper. Outer `EVENT` header has `type=0x0001`,
`channel_id=0`, `room_or_tag` = 8-byte rotating tag zero-padded to 32 bytes,
and **no `sig_depth2`** (Private has depth 1 or 3 only).

```text
Private payload:
Offset  Size  Field           Type       Meaning
──────────────────────────────────────────────────────────────────────────
+0x00   32 B  salt            [u8; 32]   Random per-message salt
+0x20   32 B  recipient_hint  [u8; 32]   recipient_pub XOR BLAKE3(
                                        "toloo-v3-hint" || sender_priv||salt)
+0x40   ...   ciphertext      [u8]       ChaCha20-Poly1305 ciphertext+tag;
                                        plaintext is:
                                        [inner_event_type u16 LE]
                                        [inner_flags u8]
                                        [burn_after_sec u16 LE]
                                        [inner_payload ...]
──────────────────────────────────────────────────────────────────────────
```

Constraints:

- `inner_event_type >= 0x0002` and is an EVENT type; nesting Private is invalid.
- `inner_payload <= 3,715` bytes; plain private Message text <= 3,711 bytes.
- `BURN_AFTER_READ` is only valid in inner flags; `burn_after_sec > 0` iff set.
- Outer `EPHEMERAL_NO_STORE` can mark the wrapper non-persistent too.

#### `0x0002` Message

```text
+0x00  optional ReplyHeader if HAS_REPLY (36 B) (group_index must be 0)
+..    Text body (or album caption when has_media == 1 && group_index == 0)
+..    1 B   has_media   u8        0 = text-only, 1 = attachment follows
+if has_media:
+..    1 B   media_kind  u8        0x01 Photo, 0x02 Video/GIF,
                                   0x03 Audio, 0x04 Document
+..    1 B   group_index u8        0..=9
+..    1 B   group_total u8        1..=10
+..    2 B   width       u16 (LE)
+..    2 B   height      u16 (LE)
+..    2 B   duration_sec u16 (LE)
+..    8 B   byte_size   u64 (LE)
+..    32 B  blake3_hash [u8; 32]
+..    32 B  media_key   [u8; 32]   zero if public; optional encryption key
+..    25 B  thumbhash   [u8; 25]
+..    ...   source      AssetSource 1..=4 mirrors
```

Album grouping key: `(sender_pk, room_or_tag, channel_id, timestamp_ms,
media_kind, group_total)`. Media bytes are not part of the envelope.

#### `0x0003` Reaction

```text
+0x00 32 B target_eid    [u8; 32]
+0x20 1 B  fallback_len  u8
+0x21 ...  fallback      utf8 (emoji/fallback)
+..   1 B  has_custom    u8
+..   ...  custom_source AssetSource if has_custom == 1
```

#### `0x0004` Tombstone

```text
+0x00 32 B target_eid [u8; 32]
```

Author or room authority deletion/retraction. No in-place message editing;
authors retract via tombstone.

#### `0x0005` Sticker

```text
+0x00  optional ReplyHeader if HAS_REPLY (36 B)
+..   1 B   fallback_len u8
+..   ...   fallback     utf8
+..   ...   source       AssetSource
```

#### `0x0006` Location

```text
+0x00  optional ReplyHeader if HAS_REPLY (36 B)
+..   4 B   lat_e7       i32 (LE)    latitude * 1e7
+..   4 B   lon_e7       i32 (LE)    longitude * 1e7
+..   2 B   accuracy_m   u16 (LE)
+..   1 B   label_len    u8
+..   ...   label_utf8   utf8
```

#### `0x0007` ContactCard

```text
+0x00  optional ReplyHeader if HAS_REPLY (36 B)
+..   32 B  target_pk    [u8; 32]
+..   1 B   name_len     u8
+..   ...   display_name utf8
+..   2 B   relay_uri_len u16 (LE)  0 if omitted
+..   ...   relay_uri    utf8       optional relay URI
```

#### `0x0008` Poll

```text
+0x00  optional ReplyHeader if HAS_REPLY (36 B)
+..   1 B   poll_flags   u8
+..   1 B   option_count u8         2..=10
+..   ...   question     Text
+..   ...   options      repeated   [len u8, utf8] * option_count
```

#### `0x0009` PollVote

```text
+0x00 32 B target_eid  [u8; 32]    target Poll event id
+0x20 1 B  option_index u8          0..option_count-1
```

#### `0x000A` CallSignal

Requires `EPHEMERAL_NO_STORE` flag; never persisted to disk.

```text
+0x00 16 B call_id        [u8; 16]
+0x10 1 B  signal_kind    u8         e.g. offer/answer/candidate
+0x11 2 B  sdp_or_cand_len u16 (LE)
+0x13 ...  sdp_or_cand    utf8
```

---

### 6.5 DIRECTORY class (`0x05`)

Authority: publisher/relay/curator key. Latest-wins by `(type, signer_pk)`.
These are discovery and catalog pointers, not identity profiles or trust
judgments.

#### `0x0001` RelayAnnounce

```text
Payload:
Offset  Size  Field       Type       Meaning
──────────────────────────────────────────────────────────────────────────
+0x00   2 B   uri_len     u16 (LE)   UTF-8 length
+0x02   ...   uri_utf8    utf8       toloo://relay/... backup relay URI
```

A relay announcement is a node's own service endpoint advertisement. Clients
and relays may cache it for reconnection/gossip; it is not a user profile.

#### `0x0002` AssetMarket

One-click sticker/emoji/theme market entry pointing to a signed manifest.

```text
Payload:
Offset  Size  Field       Type       Meaning
──────────────────────────────────────────────────────────────────────────
+0x00   1 B   pack_kind   u8         0x01 Sticker, 0x02 Emoji, 0x03 Theme
+0x01   32 B  blake3_hash [u8; 32]   Hash of market.json (<= 256 KiB)
+0x21   ...   source      AssetSource 1..=4 mirrors to market.json
```

#### `0x0003` AppMarket

One-click mini-app directory entry pointing to a signed catalog.

```text
Payload:
Offset  Size  Field       Type       Meaning
──────────────────────────────────────────────────────────────────────────
+0x00   32 B  blake3_hash [u8; 32]   Hash of apps.json (<= 512 KiB)
+0x20   ...   source      AssetSource 1..=4 mirrors to apps.json
```

Why not `USER`: a directory catalog may be published by a relay, community
curator, or app-store operator; it describes external resources, not the
publisher's identity. Why not `TRUST`: a catalog is discovery data, not a
vouch/flag/allow-block judgement (though a consumer may choose to trust the
publisher). The manifest itself is external and verified by hash; relays do not
fetch it.

#### External manifests: `market.json` and `apps.json`

`AssetMarket` and `AppMarket` are binary envelopes containing a **pointer**;
their targets are external **UTF-8 JSON** files, not binary envelopes and not
stored in the room log.

Both manifests are pinned by the envelope's `blake3_hash`:

- `market.json` — maximum 256 KiB, UTF-8 JSON:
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
- `apps.json` — maximum 512 KiB, UTF-8 JSON:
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

Clients fetch external manifests only when the user opens/installs the
directory entry, using `AssetSource` mirrors and optional HTTP caching (ETag).
They verify the raw file bytes against the signed envelope's `blake3_hash`
before parsing, enforce the size/schema limits, and never let a manifest make a
relay fetch on its behalf. Curator list feeds referenced by `CuratorList` use
the same external JSON model (UTF-8 JSON, size-capped, hash-pinned). Only the
small pointer envelopes travel over gossip/wire.

---

### 6.6 REPORT class (`0x06`)

Authority: optional reporter key; encrypted to the issuer X25519 key. Reports
are out-of-band submissions, never public gossip. A report may contain:

- signed evidence (envelopes/fault proofs),
- human-written description,
- telemetry or diagnostic fields,
- reference eids/keys.

#### Report type IDs

| Type ID | Name | Purpose |
| --- | --- | --- |
| `0x0001` | Bug | Software bug report / reproduction info |
| `0x0002` | Telemetry | Opt-in diagnostics/metrics submission |
| `0x0003` | Abuse | Spam/harassment/scam/fraud report |
| `0x0004` | Fault | Objective protocol fault/equivocation evidence |
| `0x0005` | Manual | Free-form human report to an issuer |

#### Plaintext `ReportPayload` inside `sealed_body`

```text
Common report payload header:
+0x00 2 B  target_count    u16 (LE)
+0x02 ...  targets         repeated [kind u8, len u16 LE, bytes]
                                 kind 0x01=eid(32), 0x02=public key(32),
                                 0x03=room_pk(32), 0x04=custom bytes
+..   2 B  description_len u16 (LE)
+..   ...  description     utf8
+..   2 B  evidence_count  u16 (LE)
+..   ...  evidence        repeated [len u32 LE, envelope bytes] *
                                  evidence_count
+..   ...   type-specific fields
```

Type-specific fields:

- **Bug**: `[app_version_len u8, app_version_utf8][os_len u8, os_utf8]
  [steps_len u16, steps_utf8]`.
- **Telemetry**: `[schema_len u8, schema_utf8][metric_count u16,
  (key_len u8, key_utf8, val_len u16, val_utf8)*]`.
- **Abuse**: `[category u8][reporter_note_len u16, note_utf8]` plus
  target/evidence references above.
- **Fault**: `[rule_id u16][proof_kind u8]` plus signed conflicting
  envelopes in `evidence`; objective fault proof verification is deterministic.
- **Manual**: `[subject_len u16, subject_utf8][body_len u32, body_utf8]`.

Evidence envelopes are serialized complete envelopes (any class) or complete
fault proof data; the issuer verifies signatures/proofs independently.

Report handling:

- A fault report (`0x0004`) can be checked mathematically if it contains
  conflicting signed authority statements; a subjective report cannot.
- An issuer may later publish a `TRUST` `CuratorList` or `TrustFlag` update
  based on review; reports themselves do not globally ban anyone.
- Report endpoints should enforce size limits, submission PoW/rate limits, and
  anonymity policy; no report is automatically stored in room logs.

---

## 7. Trust, reputation, and lists in this model

The model is intentionally simple:

1. **USER** envelopes describe an identity.
2. **TRUST** envelopes are signed statements/feeds about identities or policy.
3. **REPORT** envelopes are private submissions to an issuer.
4. **ROOM** envelopes are authoritative room state.
5. **EVENT** envelopes are chat activity.
6. **DIRECTORY** envelopes are service/catalog pointers.

Reputation is **local evaluation**: clients choose which TRUST issuers they
follow, combine vouch/flag/list data with their own direct experience, and keep
the resulting score locally. A `CuratorList` points to an external feed whose
hash is signed; the feed itself is not an envelope and need not be fetched
unless a client chooses that curator. No class exists for a global numeric
reputation score, and no protocol-level global ban list is built in.

---

## 8. `.toloo` files, `toloo://` URIs, and QR pagination

`.toloo` files and `toloo://` URIs are two serialization forms of the same
envelopes.

### `.toloo` file

A `.toloo` file is a raw envelope stream / dump — the same serialized envelope
records used in the local database.

- Binary sequence of envelopes; each envelope is self-delimiting via its
  12-byte shell `body_len` (or an explicit record length prefix if the file
  carries storage metadata).
- May contain any mix of USER/TRUST/ROOM/EVENT/REPORT envelopes.
- The importer parses each envelope independently using the same class/type
  validation as wire/network input.
- Dedup uses class-aware envelope IDs; stale revisions are rejected; invalid
  signatures are rejected individually.
- The importer validates each envelope directly; file-level metadata is not
  trusted.

### `toloo://` URI

`toloo://` is a URL-safe representation of serialized envelope bytes:

```text
toloo://<urlsafe-base64(zstd-compress(envelope_bytes))>
```

- A single envelope can be shared directly in a URI.
- Multiple envelopes can be shared as multiple URI segments separated by a
  URL-safe separator (`.`), preserving the original segment order; each
  segment decodes and validates individually.
- `.toloo` files are the bulk/binary form; `toloo://` is the shareable text
  form; both contain envelopes directly.
- Importing a URI never auto-fetches external URLs or assets.

### QR pagination

A QR code encodes a `toloo://` string. If the URI is too long for one QR, it is
split into **transport fragments**, not envelopes:

```text
toloo://p/<transfer_id>/<page>/<total>?c=<base64url_chunk>&h=<chunk_hash>
```

- `transfer_id` is random per transfer to prevent mixing pages from different
  shares.
- `page` is 1-based; `total` bounds the number of pages.
- `h` is the BLAKE3 hash of the decoded chunk; final reassembly must match the
  complete URI/envelope hash and then validate every envelope normally.
- Duplicate pages are ignored; pages may be scanned in any order.
- Once reassembled, the result is a normal `toloo://` URI; fragments are never
  accepted as standalone envelopes.

---

## 9. Wire frames and storage boundaries

- **Wire session frame**: multiplexed request/response/sync frame with session
  and stream IDs. It is transport, not an envelope. A frame payload may carry
  one or more serialized envelopes (optionally compressed/batched).
- **Database content**: serialized envelopes, stored variable-length in
  segments/pages. A small Reaction is ~header + reaction payload, not padded to
  4 KiB. `ROOM`/`USER`/`TRUST`/`DIRECTORY` records use the compact 128-byte
  prefix; they never need the EVENT 296-byte header.
- **Cold/control objects**: stored/tested in batches; class-aware retention and
  latest-wins snapshots can replace old revisions without growing unboundedly.
- **REPORT**: stored only by its issuer/endpoint or local outbox, never in the
  room event log and never gossiped by relays.

This separation gives one conceptual data model and one serialization pipeline
without forcing every tiny metadata record to pay for event cryptography.

---

## 10. Validation rules and extensibility

Every parser must enforce:

1. `body_len` exact and within class maximum.
2. `type != 0x0000`; type is valid for that class or in the extension range.
3. Class/type domain separation in ID and signature/encryption verification.
4. Reserved bytes zero; unknown flag bits rejected unless defined.
5. Signer/authority rules for the class/type.
6. Revision monotonicity for state-like types; no silent rollback.
7. Signature/encryption verification before applying/storing.
8. Size/count/UTF-8/table/asset/entity bounds per payload schema.
9. Event depth/lifecycle rules for EVENT; Private inner class constraints.
10. Parent/child scope checks (e.g., `RoomMeta` channel ids unique; asset hashes
    and mirror limits; report payload bounds).

Unknown types:

- In `USER`, `TRUST`, `ROOM`, `DIRECTORY`: reject/ignore unknown state changes;
  never silently apply.
- In `EVENT`: unknown extension types may be stored/forwarded if signatures and
  class rules are valid, but clients display an unsupported-type placeholder.
- In `REPORT`: issuer rejects unknown report types or forwards to a human queue
  according to endpoint policy.

Reserved type range:

- `0x0000`: invalid.
- `0x0001..=0x7FFF`: standard types defined in this document or future
  revisions.
- `0x8000..=0xFFFF`: extension types, scoped to the class and included in the
  signature domain.

---

## 11. Summary of decisions in this proposal

| Decision | Choice |
| --- | --- |
| Envelope classes | `USER`, `TRUST`, `ROOM`, `EVENT`, `DIRECTORY`, `REPORT` |
| Trust / reputation | Separate `TRUST` class (`TrustVouch`, `TrustFlag`, `CuratorList`) |
| Forks | Reintroduce as `ROOM` type `RoomFork`; distinct from `RoomRotate` |
| User identity type | `USER` type `UserMeta` |
| Personal status/story | `USER` type `UserStatus`; personal broadcast channel = ordinary user-owned `ROOM` |
| Room announcements | `ROOM` type `RoomAnnounce` (room authority key, official channel) |
| CuratorList | `TRUST`, not `USER` |
| AssetMarket / AppMarket / RelayAnnounce | `DIRECTORY`, not `USER` / `TRUST` |
| Directory manifests | External UTF-8 JSON (`market.json`, `apps.json`), BLAKE3-pinned; not binary envelopes |
| Media payload | `Message` metadata + `AssetSource` references; bytes fetched externally |
| File/URI serialization | `.toloo` = raw envelope stream; `toloo://` = URL-safe serialization |
| QR pagination | Transport fragmentation of a URI, not an envelope |
| Event header | 296-byte EVENT profile only; other classes use compact signed 128-byte profile |
| Report payload | Encrypted to issuer, larger class ceiling, not gossiped |
| Global reputation/ban score | None; TRUST is local-evaluated signed input |

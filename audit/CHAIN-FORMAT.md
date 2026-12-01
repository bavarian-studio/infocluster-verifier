# The audit chain format, version 1

**This document freezes when it lands on `main`, and not before.** The verifier
replays it forever, over records written by versions of this product that no
longer exist. From the moment it lands, changing anything below is a
migration-class act: it needs a new version tag, and the verifier must keep the
old one.

The distinction is not pedantry. Field 25 (`key_wrap_id`) was appended after the
first draft, and the preamble did not change — which means a record written
under the 24-field reading and a record written under the 25-field reading
differ by exactly one trailing byte, and a verifier cannot tell that apart from
tampering. It reports a hash mismatch, correctly and unhelpfully. That was
harmless only because no export existed yet. After this lands it would not be,
and the version tag is the only thing that could carry the difference.

The split it implements is this: the database
enforces linkage, ordering and fork-freedom — `audit_event_chain_seq`,
`audit_event_chain_hash_unique`, the `prev_hash` foreign key, the append-only
trigger — and **deliberately does not compute the hash**. This is the other
half. A chain can therefore link perfectly and still not verify, which is the
exact condition the verifier exists to catch and the reason the export cannot
claim more than it does.

## What is hashed

    hash = SHA-256( canonical(event) )

`canonical` is a byte string. There is no separate concatenation of
`prev_hash` with the rest: **`prev_hash` is the first field**, framed like
every other field, and absent on the genesis record.

That is a deliberate deviation from the informal `H(prev_hash ‖ canonical(…))`
of the original design, and the reason is the whole point of the framing
below: an unframed `‖` is precisely the ambiguity that lets two different
events produce one hash. Folding `prev_hash` into the framed field list
removes both the special case for the genesis record and the concatenation
that would have had to be specified separately.

## The framing

    canonical(event) := PREAMBLE || field(f₁) || field(f₂) || … || field(f₂₅)

    PREAMBLE := "infocluster.audit.v1\n"        (21 bytes, UTF-8)

    field(f) := "-"                              when f is SQL NULL
              | "+" || decimal(len) || ":" || value_bytes    otherwise

`decimal(len)` is the byte length of `value_bytes`, base 10, no leading zeros
(`0` is written `0`), no sign. `value_bytes` is UTF-8.

**Why length-prefixed, since it is the one thing here that is not obvious.**
Concatenating `"ab"` and `"c"` gives the same bytes as `"a"` and `"bc"`. Two
different events would hash identically, and an attacker who can influence any
two adjacent text fields chooses which. Length prefixes make the encoding
injective, so distinct events have distinct canonical forms — which is the
property the whole chain rests on and the one that is silently absent from
almost every hand-rolled scheme of this shape.

**Absent is not empty.** A NULL field is `-` (one byte). An empty-string field
is `+0:` (three bytes). They must never collide: "no session was involved" and
"the session id was the empty string" are different assertions, and only one of
them is representable in the schema.

## The fields, in order

Order is fixed **here**, not by the table. `ALTER TABLE ... ADD COLUMN`
appends, and a chain whose field order followed the catalog would change
meaning the next time the schema grew.

| # | field | value form |
|---|---|---|
| 1 | `prev_hash` | hex-64 (absent on genesis) |
| 2 | `event_id` | ULID |
| 3 | `chain_key` | ULID |
| 4 | `seq` | integer |
| 5 | `occurred_at` | timestamp |
| 6 | `tenant_id` | ULID |
| 7 | `cluster_id` | ULID |
| 8 | `event_type` | enum |
| 9 | `actor_principal_id` | ULID |
| 10 | `actor_kind` | enum |
| 11 | `session_id` | ULID |
| 12 | `target_principal_id` | ULID |
| 13 | `node_id` | ULID |
| 14 | `commit_sha` | hex-40 |
| 15 | `prev_commit_sha` | hex-40 |
| 16 | `old_tier` | enum |
| 17 | `new_tier` | enum |
| 18 | `receipt_id` | ULID |
| 19 | `block_reason` | enum |
| 20 | `device_credential_id` | ULID |
| 21 | `custodian_kind` | enum |
| 22 | `dek_generation` | integer |
| 23 | `object_count` | integer |
| 24 | `shard_wrap_id` | ULID |
| 25 | `key_wrap_id` | ULID |

`key_wrap_id` (migration 0006) names the individual `cluster_key_wrap` row a
`custody.added` / `custody.removed` event describes. It is inside the chain
because a custody event that can say only *what kind* of opener was added, and
not *which one*, understates the count — two offline recovery keys added under
one event would read as one. Like `shard_wrap_id` it carries no foreign key, and
for the same reason: a removal event outlives the row it names.

**`recorded_at` is deliberately NOT in the chain.** It is `DEFAULT now()` — the
database's own arrival stamp, assigned after the writer has computed the hash,
and not knowable to the writer at all. Including it would make the hash
uncomputable rather than make the record stronger. The consequence, stated
rather than glossed: **the chain attests what the application asserted
happened, and when it says it happened — not when the row landed.** A
divergence between `occurred_at` and `recorded_at` is visible to anyone reading
both and is not a chain break. `hash` is likewise excluded, being the output.

### Which fields may be absent

| always present | may be absent |
|---|---|
| `event_id`, `chain_key`, `seq`, `occurred_at`, `tenant_id`, `event_type` | every other field, including `prev_hash` (genesis only) |

This mirrors the schema's own `NOT NULL` set and nothing more. In particular
`actor_principal_id` and `actor_kind` are **optional here** even though almost
every event has them: `audit_event` permits them to be NULL, and a verifier that
demanded them would reject records the database is willing to hold.

A verifier reports a missing always-present field as `malformed`. It does not
attempt to check any of the schema's conditional rules — that an
`egress.blocked` event carries a `block_reason`, that a custody event names its
wrap — because those are CHECK constraints, they are enforced where the row is
written, and duplicating them here would be a second copy that drifts.

### What "genesis" means

The genesis record of a chain is the one with `seq = 0`, and it is the only
record whose `prev_hash` is absent. Both directions are errors: `seq = 0`
carrying a `prev_hash`, and `seq > 0` without one. A chain always begins at 0.

### Value forms

- **ULID** — the 26 characters, as stored. Uppercase Crockford base32.
- **enum** — the label as stored, e.g. `egress.blocked`, `read-only`, `human`.
  Dots and hyphens are part of the label.
- **integer** — base 10, no leading zeros, `-` prefix only if negative (no
  field in this list can be).
- **hex-64 / hex-40** — **lowercase** hexadecimal, no `\x`, no `0x`, exactly 64
  or 40 characters. PostgreSQL renders `bytea` as `\x…`; the prefix is stripped
  and the digits lowercased before framing.
- **timestamp** — `YYYY-MM-DDTHH:MM:SS.ffffffZ`, **always UTC**, **always
  exactly six fractional digits**, trailing zeros kept.

  This one is the trap. `timestamptz` renders through the session's `TimeZone`,
  so the same row canonicalizes differently in two sessions unless it is
  normalized — and PostgreSQL's own text output drops trailing zeros from the
  fractional part, so `12:00:00.500000+00` comes back as `12:00:00.5+00`. Both
  would produce a chain that verifies on the machine that wrote it and fails
  everywhere else, which is the worst failure a verifier can have. Read the
  column as microseconds since the epoch, or format it explicitly; never trust
  the default rendering. PostgreSQL stores microseconds, so six digits is exact
  and not a rounding choice.

## The exported wire form

An export is **JSONL**: one JSON object per line, UTF-8, newline-separated.

- Keys are the field names above, verbatim, plus `hash`.
- `hash` is lowercase hex-64, like `prev_hash`. Compared case-insensitively.
- A SQL NULL is JSON `null` **or** an absent key. The two are identical and must
  stay identical — if one exporter omits nulls and another writes them, a chain
  written by one must still verify under the other.
- Integers may be JSON numbers or decimal strings. A string must already be
  canonical (`7`, never `007`): rewriting it would hash a record its writer
  never wrote.
- **`seq` must be a safe integer.** PostgreSQL's `bigint` exceeds what JSON
  parsing preserves, and a silently rounded `seq` canonicalizes to something
  nobody wrote. Beyond 2^53−1 a verifier reports `malformed` rather than
  guessing. No real chain approaches this; a corrupted export can.
- Unknown keys — `recorded_at` is the obvious one — are ignored.
- **One segment is one chain.** Every record must share a `chain_key`; sequence
  and link checks are meaningless across interleaved chains. A record with a
  different `chain_key` is `malformed`.

**No Unicode normalization, ever.** Bytes are hashed as given, so `é` as U+00E9
and as `e` + U+0301 are different records with different hashes. This is
intended — normalizing would mean the verifier hashing something other than what
it was handed — but it has a consequence worth knowing: a JSON round trip
through a stack that normalizes will produce a mismatch that looks exactly like
tampering.

**A malformed value is rejected, never repaired.** A timestamp arriving as
`…:00.5Z`, or with a `+00:00` offset, is `malformed`. Normalizing it would hash
a form the writer never produced, and would hide a writer emitting records
nobody can check — which is the failure this whole document exists to prevent.

**Enum labels are not validated.** Any string is a well-formed enum value here.
That is deliberate: a later build adding an event type must not fail an older
verifier, and "the label as stored" is an encoding rule, not a vocabulary.

## Worked example

The genesis record of a tenant chain, with every optional field absent:

    PREAMBLE                       "infocluster.audit.v1\n"
    prev_hash            absent    "-"
    event_id             ULID      "+26:01J0AEVENTVECTR00000000001"
    chain_key            ULID      "+26:01J0TENANTVECTR00000000001"
    seq                  0         "+1:0"
    occurred_at                    "+27:2026-08-19T12:00:00.000000Z"
    tenant_id            ULID      "+26:01J0TENANTVECTR00000000001"
    cluster_id           absent    "-"
    event_type                     "+17:principal.created"
    …then seventeen more absent fields, each "-"

(The identifiers above are real ULIDs: 26 characters of Crockford base32,
which excludes I, L, O and U. An earlier draft of this example used a
26-character string containing both — it is worth knowing that a ULID-shaped
string is not necessarily a ULID, because the `ulid` domain will refuse one and
the canonical form will happily hash it.)

Machine-readable vectors, including this one in full with its expected hash,
are in `audit/vectors/vectors.json`. **They are the specification's teeth**: an
independent implementation that agrees with this prose but not with the vectors
is wrong, and so is one that agrees with the vectors by accident because it was
written from the same code. `audit/src/verify.ts` was written against this
document alone, and the vectors are what proved the two agree.

## What a passing verification does and does not mean

It means: every record in the segment hashes to what it claims, each links to
its predecessor, and the sequence is unbroken from the given head.

It does not mean the segment is complete at its **start**. `expectedHead`
anchors the tail, so truncation from the end is caught. Nothing anchors the
front: an export that legitimately begins mid-chain is indistinguishable from
one whose first records were removed. A verifier therefore does not flag a
segment beginning at `seq > 0` — flagging it would fail every partial export —
and the gap is real and currently open. Closing it needs either an expected
first hash alongside the expected head, or a rule that exports always start at
`seq = 0`.

It does not mean the events are true. Nothing in a hash chain establishes that
a recorded read actually happened, only that the record has not been altered
since it was written — and since the writer and the store can be the same party,
the chain is tamper-evidence against later alteration, not evidence against the
writer. Countersigning or anchoring would change that; the format provides
neither. The export says so; so does this.

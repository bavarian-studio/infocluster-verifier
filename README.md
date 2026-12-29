# The audit chain verifier

Verifier for the audit chain of Northmeadow, https://northmeadow.ai

An exported audit segment is a claim we make about our own database. This tool
is how you check it without taking our word for anything: it recomputes every
hash from the records themselves and tells you whether they still add up.

It is deliberately small and deliberately boring. **No dependencies at all** —
not one line of third-party code, only Node's own `node:crypto` for SHA-256.
That is not minimalism for its own sake. A verifier exists so that you do not
have to trust the party who wrote the records; a verifier with a dependency
tree just moves the trust somewhere you can audit even less. Two source files,
under nine hundred lines including the comments, and you can read both.

## Running it

Node 22.18 or newer, which runs the TypeScript sources directly. Nothing to
install, nothing to build, no network access at any point.

```
node audit/src/cli.ts export.jsonl --head <hex64>
```

- `export.jsonl` — the export, one JSON record per line. Use `-` to read stdin.
- `--head <hex64>` — the head the segment must end at. **Supply it whenever you
  can.** See "Bring your own head" below; without it, a pass cannot tell you
  that nothing was cut off the end.
- `--json` — machine-readable result on stdout, for a scheduled check.
- `--no-value-forms` — check hashes and links only, skipping the ULID /
  timestamp / hex shape checks. For triaging an export from an older build.
- `--help`.

Exit code `0` if the chain verifies, `1` if it does not, `2` if the invocation
itself was wrong (unreadable file, malformed `--head`). A cron job that only
reads the exit code gets the right answer.

A failure names the first break and then everything after it:

```
FAIL - the chain does not verify.
  chain_key        01J0TENANTVECTR00000000001
  records checked  3
  head             1c8cb195...
  expected head    1c8cb195...

  1 break (hash-mismatch 1)

  first break
    seq        1
    event_id   01J0AEVENTVECTR00000000002
    reason     hash-mismatch
    detail     record claims 6ee6488f..., canonical form hashes to ece93087...
```

The tool does not stop at the first break, because "one record was altered" and
"everything after record 40 is garbage" are very different situations for
whoever is holding the export, and a verifier that stopped could not tell you
which one you have.

The five kinds of break are kept apart on purpose:

| reason | what it means |
|---|---|
| `hash-mismatch` | The record's contents do not hash to the hash it carries. Something in that record was changed after it was written. |
| `broken-link` | A record's `prev_hash` does not match the record before it — or the segment does not end at the head you supplied. |
| `sequence-gap` | Records are missing from the middle of the segment. |
| `duplicate-seq` | The same position in the chain appears twice. Usually an export assembled wrong rather than an attack. |
| `malformed` | A required field is missing, or a value is not the shape the format declares. Not a chain break as such; a record the schema could not have produced. |

## Bring your own head

Cut the last ten records off a valid export and every remaining record still
hashes correctly, still links correctly, and has no gap. Truncation is the one
alteration a segment cannot reveal about itself, and no amount of arithmetic
over the file alone will find it.

That is what `--head` is for, and it only helps if the value comes from
somewhere the file did not: the head shown in the product's UI, the head from
an export you took last month, a head you wrote down. Passing the head that
came in the same delivery as the file proves nothing about truncation, because
whoever truncated the file could set it.

Without `--head` the tool says so in its output rather than letting a clean
`PASS` imply more than it checked.

## What a pass proves

Every record in the segment hashes to the value it carries, each links to its
predecessor, the sequence has no gaps and no duplicates, and — if you supplied
a head — the segment ends where you expected it to.

In plain terms: **these records have not been altered since they were
written.**

## What a pass does not prove

It does not prove the events are true. Nothing in a hash chain establishes that
a recorded read actually happened — only that the record of it has not been
changed since it was made.

And the limit that matters most: the party that writes the records and the
party that stores them can be the same party. Then the chain is
tamper-evidence **against later alteration**, not evidence **against the
writer**. Someone who controls the writer at the moment of writing can record
whatever they like and it will verify perfectly here, forever.

Closing that gap needs a second party in the loop — countersigning, or
anchoring the head somewhere neither party controls. This tool does neither.
When someone tells you an audit chain proves a system is honest, this is the
part they left out; we would rather write it down than have you find it later.

It also does not prove the segment is complete at its **start**. `--head`
anchors the tail, so anything cut off the end is caught. Nothing anchors the
front: an export that legitimately begins part-way along a chain is
indistinguishable from one whose first records were removed. The tool does not
flag a segment starting after the beginning, because doing so would fail every
partial export — so if the start matters to you, check the first record's `seq`
yourself. This is a real open gap and `audit/CHAIN-FORMAT.md` records it as one.

One more limit, smaller but real: `recorded_at` — the database's own arrival
stamp — is deliberately not in the chain, because it is assigned after the hash
is computed and the writer cannot know it. The chain therefore attests what the
application asserted happened and when it says it happened, not when the row
landed. A divergence between the two is visible to anyone reading both columns
and is not a chain break.

## Using it as a library

```ts
import { verifyChain, recomputeHash, canonicalize } from './audit/src/verify.ts';

const result = verifyChain(records, { expectedHead: '1c8cb195…' });
if (!result.ok) console.error(result.breaks[0]);
```

- `verifyChain(records, options?)` → `VerifyResult` — `ok`, `chainKey`,
  `recordsChecked`, `head`, and `breaks` ordered by `seq`. Never throws, on any
  input: a malformed record is a finding, and a verifier that crashed on the
  first bad line would tell you nothing about the other ten thousand.
- `recomputeHash(record)` → the SHA-256 of the canonical form, lowercase hex.
- `canonicalize(record)` → the canonical bytes. Exported so that the encoding
  itself can be tested, which is where the interesting mistakes live.

## The format

`audit/CHAIN-FORMAT.md` specifies it, and is the only thing this verifier was
written from — deliberately not from the writer, so that the two are
independent readings of the same prose and can be checked against each other.
Test vectors live in `audit/vectors/`.

## Version 2 records

The verifier replays version 2 records (typed evidence added per record) as well
as version 1. The version 1 bytes and vectors never change. The byte-level
specification of version 2 is not part of this repository yet; the fixtures for
it are in `audit/vectors/vectors-v2.json`.

A second implementation replays those fixtures. It uses the Python standard
library and imports no encoder from this repository:

```sh
python3 audit/vectors/v2-independent.py
```

Its default command checks the committed known bytes and hashes and the pinned
case identities without rewriting them. Regenerating fixtures is not
validation. The setting values in those fixtures are synthetic test data, not
the defaults of any product.

## Where this copy comes from

This directory is published as its own repository. The public copy is a one-way
mirror: it is staged from the product repository by a script that refuses anything
outside a fixed list of files, any import of code that is not in this directory, and
any reference into the product repository. Changes are made in the product
repository and carried over as one commit per sync (`Sync from infocluster <commit>`);
nothing flows back, and a change made only here would be overwritten by the next sync.

## From npm

A tagged release goes to npm as `infocluster-verifier`, with the same arguments, output and exit codes:

```
npx --yes infocluster-verifier export.jsonl --head <hex64>
```

The sources above run as they are. The npm package carries compiled JavaScript because Node does not strip types from files
under `node_modules`. That JavaScript is committed nowhere: the release workflow builds it from these sources at the tag with the
pinned compiler, compares the packed command with `node audit/src/cli.ts`, and stages that same tarball with provenance.

The package's trusted publisher on npm must be set to stage only. With that setting a version staged by this workflow becomes
public only when a person approves it with a second factor. The approval depends on the setting: the workflow cannot enforce it.

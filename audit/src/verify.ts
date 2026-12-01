/**
 * Independent replay of the infocluster audit chain, versions 1 and 2.
 *
 * Written against `audit/CHAIN-FORMAT.md` (version 1) and the version 2 format,
 * independently of the writer. That is the point: the format is frozen, this code replays it over
 * records written by builds of the product that no longer exist, and a
 * verifier derived from the encoder would agree with the encoder's bugs
 * instead of catching them. Where the prose was ambiguous the reading taken is
 * written down at the site, so that a later reader can tell a decision from an
 * accident.
 *
 * The database enforces linkage, ordering and fork-freedom and deliberately
 * does not compute the hash (restated in the format
 * document). This module is the other half. A chain can link perfectly and
 * still fail here, and that condition -- rows rewritten in place, links intact
 * -- is the one this file exists to catch.
 *
 * What it does not establish is in the README, and it is not a formality: the
 * writer and the store can be the same party, so a pass is tamper-evidence
 * against later alteration, never evidence that the recorded events happened.
 *
 * No dependencies. Node's `node:crypto` and nothing else, because a customer
 * who runs this to check our claims would otherwise have to audit our
 * dependency tree to check ours.
 */
import { createHash } from 'node:crypto';

/**
 * One record as it appears in an exported JSONL segment: the 25 chained fields
 * plus `hash`, the output.
 *
 * `recorded_at` is absent by design, not by omission. It is `DEFAULT now()`,
 * assigned after the writer computed the hash and therefore not knowable to
 * the writer; including it would make the hash uncomputable. An export may
 * carry it as an extra key and this module ignores it, along with any other
 * key it does not name -- an unknown key cannot enter the hash, so it cannot
 * change the verdict.
 *
 * Requiredness below is a reading, not a quotation. CHAIN-FORMAT.md never says
 * which fields may be NULL; the worked example is the only evidence, and it
 * shows the genesis record "with every optional field absent" while still
 * carrying `event_id`, `chain_key`, `seq`, `occurred_at`, `tenant_id` and
 * `event_type`, then "seventeen more absent fields" -- which is exactly fields
 * 9 through 25. So those six are required and the other nineteen are optional,
 * as far as one genesis record can show. It is weak evidence for the tail:
 * `actor_principal_id` and `actor_kind` are plausibly NOT NULL on every event
 * that has an actor, and this module would not notice their absence.
 */
export interface ChainRecord {
  chain_format_version?: 1 | 2;
  evidence?: string | null;
  /** hex-64, absent on the genesis record. */
  prev_hash?: string | null;
  event_id: string;
  chain_key: string;
  seq: number;
  occurred_at: string;
  tenant_id: string;
  cluster_id?: string | null;
  event_type: string;
  actor_principal_id?: string | null;
  actor_kind?: string | null;
  session_id?: string | null;
  target_principal_id?: string | null;
  node_id?: string | null;
  commit_sha?: string | null;
  prev_commit_sha?: string | null;
  old_tier?: string | null;
  new_tier?: string | null;
  receipt_id?: string | null;
  block_reason?: string | null;
  device_credential_id?: string | null;
  custodian_kind?: string | null;
  dek_generation?: number | null;
  object_count?: number | null;
  shard_wrap_id?: string | null;
  /** Field 25, migration 0006: the individual `cluster_key_wrap` row a custody event names. */
  key_wrap_id?: string | null;
  /** SHA-256 of the canonical form, lowercase hex. Not itself hashed. */
  hash: string;
}

export interface Break {
  seq: number;
  eventId: string;
  reason: 'empty-chain' | 'hash-mismatch' | 'broken-link' | 'sequence-gap' | 'duplicate-seq' | 'malformed';
  detail: string;
}

export interface VerifyResult {
  ok: boolean;
  chainKey: string | null;
  recordsChecked: number;
  /** The head this segment actually ends at. */
  head: string | null;
  /** Empty when ok. Ordered by seq; the FIRST break is what a reader acts on. */
  breaks: Break[];
}

export interface VerifyOptions {
  /**
   * The head the segment is expected to end at. Supplying it is the only way
   * to catch tail truncation: cut the last n records off a valid segment and
   * every remaining link still checks out.
   */
  expectedHead?: string;
  /**
   * Check that each value matches the shape its field declares (ULID, hex-40,
   * hex-64, timestamp, integer). Default true.
   *
   * Shape and hash are independent verdicts, and CHAIN-FORMAT.md says why in
   * the note under its worked example: a ULID-shaped string is not necessarily
   * a ULID, the `ulid` domain refuses one and "the canonical form will happily
   * hash it". So a record can hash perfectly and still be a value the schema
   * could never have produced -- which is what a hand-edited export looks
   * like. Turning this off answers the narrower question "do the hashes and
   * links hold", useful when triaging an export written by an older build; a
   * customer-facing run leaves it on.
   */
  checkValueForms?: boolean;
}

/** `seq` used in a Break for a record whose own `seq` could not be read. */
const SEQ_UNKNOWN = -1;

const PREAMBLE = new TextEncoder().encode('infocluster.audit.v1\n');

type Form = 'ulid' | 'hex64' | 'hex40' | 'timestamp' | 'integer' | 'enum';

interface FieldSpec {
  name: string;
  form: Form;
  required: boolean;
}

/**
 * The 25 chained fields, in the order CHAIN-FORMAT.md fixes.
 *
 * Fixed here rather than derived from anything, exactly as the format document
 * insists: `ALTER TABLE ... ADD COLUMN` appends, so a field order that followed
 * the catalog would silently change what old records mean the next time the
 * schema grows. This array is the order. It is never sorted, never filtered,
 * and adding to it is a format version bump.
 *
 * Field 25 `key_wrap_id` arrived with migration 0006 while the format was
 * still unwritten-to. Appending it changed every hash: a 24-field record and a
 * 25-field record whose `key_wrap_id` is NULL differ by exactly one trailing
 * `-`, so they hash differently, and the difference is indistinguishable from
 * tampering. That is survivable only because no export existed. Once one does,
 * the preamble has to say `v2`, and this array has to be selected by it.
 */
const FIELDS: readonly FieldSpec[] = [
  { name: 'prev_hash', form: 'hex64', required: false },
  { name: 'event_id', form: 'ulid', required: true },
  { name: 'chain_key', form: 'ulid', required: true },
  { name: 'seq', form: 'integer', required: true },
  { name: 'occurred_at', form: 'timestamp', required: true },
  { name: 'tenant_id', form: 'ulid', required: true },
  { name: 'cluster_id', form: 'ulid', required: false },
  { name: 'event_type', form: 'enum', required: true },
  { name: 'actor_principal_id', form: 'ulid', required: false },
  { name: 'actor_kind', form: 'enum', required: false },
  { name: 'session_id', form: 'ulid', required: false },
  { name: 'target_principal_id', form: 'ulid', required: false },
  { name: 'node_id', form: 'ulid', required: false },
  { name: 'commit_sha', form: 'hex40', required: false },
  { name: 'prev_commit_sha', form: 'hex40', required: false },
  { name: 'old_tier', form: 'enum', required: false },
  { name: 'new_tier', form: 'enum', required: false },
  { name: 'receipt_id', form: 'ulid', required: false },
  { name: 'block_reason', form: 'enum', required: false },
  { name: 'device_credential_id', form: 'ulid', required: false },
  { name: 'custodian_kind', form: 'enum', required: false },
  { name: 'dek_generation', form: 'integer', required: false },
  { name: 'object_count', form: 'integer', required: false },
  { name: 'shard_wrap_id', form: 'ulid', required: false },
  { name: 'key_wrap_id', form: 'ulid', required: false },
];

/** Crockford base32: the digits and the alphabet minus I, L, O and U. */
const ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const HEX40 = /^[0-9a-f]{40}$/;
/** Exactly six fractional digits, always UTC, trailing zeros kept. */
const TIMESTAMP = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.\d{6}Z$/;
/** Base 10, no leading zeros, sign only when negative. */
const INTEGER = /^(0|-?[1-9][0-9]*)$/;

/** A value the canonical form cannot represent. Never escapes `verifyChain`. */
class CanonicalError extends Error {}

/**
 * The canonical byte string for one record, per CHAIN-FORMAT.md. Exported for
 * testing.
 *
 * The framing is the only interesting part, and the format document says why:
 * concatenating "ab" and "c" gives the same bytes as "a" and "bc", so an
 * unframed encoding lets two different events share a hash and lets whoever
 * can influence two adjacent text fields choose which. Every field is
 * `+<byte length>:<bytes>` or, when SQL NULL, the single byte `-`. Absent is
 * therefore not empty: NULL is `-`, the empty string is `+0:`, and "no session
 * was involved" never collides with "the session id was the empty string".
 *
 * Length is counted in UTF-8 bytes, not characters. No normalisation is applied
 * to the text -- CHAIN-FORMAT.md prescribes none, and normalising here would
 * map two byte strings the writer distinguished onto one hash.
 */
export function canonicalize(record: ChainRecord): Uint8Array {
  const raw = record as unknown as Record<string, unknown>;
  const encoder = new TextEncoder();
  const version = recordVersion(raw);
  if (version === 2) validateV2(raw);
  const parts: Uint8Array[] = [version === 2 ? encoder.encode('infocluster.audit.v2\n') : PREAMBLE];

  for (const field of FIELDS) {
    const value = raw[field.name];
    if (value === null || value === undefined) {
      parts.push(encoder.encode('-'));
      continue;
    }
    const text = valueText(field, value);
    const bytes = encoder.encode(text);
    parts.push(encoder.encode(`+${bytes.length}:`), bytes);
  }

  if (version === 2) {
    const evidence = raw['evidence'] as string;
    parts.push(encoder.encode(`+${evidence.length}:${evidence}`));
  }

  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/**
 * The text a value contributes, before framing.
 *
 * Everything is UTF-8 text in the canonical form, including the integers, so
 * this is where a JSON number becomes its decimal rendering. Integers arrive
 * either as JSON numbers or as strings -- an export written by a driver that
 * maps `bigint` to string is legitimate, and both must produce the same bytes
 * or the same chain would verify from one exporter and not another. A string
 * integer is required to already be in the canonical decimal form, because
 * silently rewriting `007` to `7` would make a record hash to something its
 * writer never wrote.
 */
function valueText(field: FieldSpec, value: unknown): string {
  if (field.form === 'integer') {
    if (typeof value === 'number') {
      if (!Number.isSafeInteger(value)) {
        throw new CanonicalError(`${field.name}: not a safe integer (${String(value)})`);
      }
      return String(value);
    }
    if (typeof value === 'string') {
      if (!INTEGER.test(value)) {
        throw new CanonicalError(`${field.name}: not canonical decimal (${JSON.stringify(value)})`);
      }
      return value;
    }
    throw new CanonicalError(`${field.name}: expected number or string, got ${typeof value}`);
  }
  if (typeof value !== 'string') {
    throw new CanonicalError(`${field.name}: expected string, got ${typeof value}`);
  }
  return value;
}

/** SHA-256 of the canonical form, lowercase hex. */
export function recomputeHash(record: ChainRecord): string {
  return createHash('sha256').update(canonicalize(record)).digest('hex');
}

/**
 * Recompute every hash and check every link.
 *
 * Reports the first break and keeps going, which is the difference between
 * "one record was altered" and "everything after record 40 is garbage". Those
 * are very different situations for whoever is holding the export, and a
 * verifier that stops at the first failure cannot tell them apart.
 *
 * The four structural reasons are kept apart on purpose. A gap is not a broken
 * link and a duplicate `seq` is not a broken link: collapsing them would tell
 * a reader that the chain was tampered with when what actually happened is
 * that the export was assembled wrong, and those call for different action.
 * For the same reason a record that fails one check is not also reported
 * against the checks that follow from it -- a gap suppresses the link check
 * across that gap, because a link across missing records is meaningless rather
 * than broken.
 */
export function verifyChain(records: ChainRecord[], options?: VerifyOptions): VerifyResult {
  const checkForms = options?.checkValueForms !== false;
  const breaks: Break[] = [];

  if (records.length === 0) {
    breaks.push({
      seq: SEQ_UNKNOWN,
      eventId: '',
      reason: 'empty-chain',
      detail: 'the export contains no records',
    });
  }

  /* Validate before ordering: an unreadable `seq` cannot be sorted on, and a
     record whose fields are the wrong shape must not be silently dropped. */
  const entries: Entry[] = [];
  for (let i = 0; i < records.length; i++) {
    const record = records[i];
    if (record === undefined) {
      breaks.push({
        seq: SEQ_UNKNOWN,
        eventId: '',
        reason: 'malformed',
        detail: `record at index ${i} is absent`,
      });
      continue;
    }
    entries.push(inspect(record, i, checkForms));
  }

  const chainKey = firstChainKey(entries);
  for (const entry of entries) {
    for (const problem of entry.problems) {
      breaks.push({ seq: entry.seq, eventId: entry.eventId, reason: 'malformed', detail: problem });
    }
    /* A segment is one chain. CHAIN-FORMAT.md does not say so in as many
       words, but `seq` is scoped by `chain_key` -- the ordering and gap checks
       below are meaningless across two chains, so a foreign record is reported
       rather than quietly interleaved. */
    if (chainKey !== null && entry.chainKey !== null && entry.chainKey !== chainKey) {
      breaks.push({
        seq: entry.seq,
        eventId: entry.eventId,
        reason: 'malformed',
        detail: `chain_key ${entry.chainKey} does not belong to this segment (${chainKey})`,
      });
    }
  }

  /* Sort by seq, input order preserved among equals so that a duplicated line
     is reported against the later copy rather than at random. */
  const ordered = entries
    .filter((entry) => entry.seq !== SEQ_UNKNOWN)
    .sort((a, b) => (a.seq === b.seq ? a.index - b.index : a.seq - b.seq));

  let predecessor: Entry | null = null;
  for (const entry of ordered) {
    if (predecessor !== null && entry.seq === predecessor.seq) {
      breaks.push({
        seq: entry.seq,
        eventId: entry.eventId,
        reason: 'duplicate-seq',
        detail: `seq ${entry.seq} appears more than once (also event ${predecessor.eventId})`,
      });
      continue; /* The first copy stays the predecessor; a duplicate links nothing. */
    }

    const gapped = predecessor !== null && entry.seq !== predecessor.seq + 1;
    if (gapped && predecessor !== null) {
      const missing = entry.seq - predecessor.seq - 1;
      breaks.push({
        seq: entry.seq,
        eventId: entry.eventId,
        reason: 'sequence-gap',
        detail: `expected seq ${predecessor.seq + 1}, found ${entry.seq} (${missing} record${missing === 1 ? '' : 's'} missing)`,
      });
    }

    checkHash(entry, breaks);
    if (!gapped) checkLink(entry, predecessor, breaks);

    predecessor = entry;
  }

  const last = ordered.length > 0 ? ordered[ordered.length - 1] : undefined;
  const head = last?.claimedHash ?? null;

  if (options?.expectedHead !== undefined) {
    checkHead(options.expectedHead, last, breaks);
  }

  breaks.sort((a, b) => a.seq - b.seq);

  return {
    ok: breaks.length === 0,
    chainKey,
    recordsChecked: records.length,
    head,
    breaks,
  };
}

/** A record plus what could be read off it before any chain reasoning. */
interface Entry {
  index: number;
  record: ChainRecord;
  seq: number;
  eventId: string;
  chainKey: string | null;
  /** The `hash` the record claims for itself, lowercased. */
  claimedHash: string | null;
  /** Present and hex-64, lowercased; null when SQL NULL or unreadable. */
  prevHash: string | null;
  /** Set when the record cannot be hashed at all. */
  hashable: boolean;
  problems: string[];
}

/**
 * Read one record without trusting any of it.
 *
 * The input is JSON that arrived on a disk we do not control, so every access
 * goes through `unknown`. Nothing here throws: a malformed record is a finding,
 * and a verifier that crashes on the first bad line tells the holder of the
 * export nothing about the other ten thousand.
 */
function inspect(record: ChainRecord, index: number, checkForms: boolean): Entry {
  const raw = record as unknown as Record<string, unknown>;
  const problems: string[] = [];

  const eventIdRaw = raw['event_id'];
  const eventId = typeof eventIdRaw === 'string' ? eventIdRaw : '';
  const chainKeyRaw = raw['chain_key'];
  const chainKey = typeof chainKeyRaw === 'string' ? chainKeyRaw : null;

  let hashable = true;
  for (const field of FIELDS) {
    const value = raw[field.name];
    if (value === null || value === undefined) {
      if (field.required) {
        problems.push(`${field.name} is required and absent`);
        if (field.name === 'seq') hashable = false;
      }
      continue;
    }
    /* `seq` has its own check below, which says more; two complaints about one
       value read as two problems. */
    if (field.name === 'seq') continue;
    const complaint = shapeComplaint(field, value, checkForms);
    if (complaint !== null) problems.push(complaint);
  }

  /* `hash` is not a chained field -- it is the output -- but the verifier has
     nothing to compare against without it. */
  const hashRaw = raw['hash'];
  let claimedHash: string | null = null;
  if (typeof hashRaw === 'string') {
    claimedHash = hashRaw.toLowerCase();
    if (checkForms && !HEX64.test(claimedHash)) {
      problems.push(`hash is not 64 lowercase hex digits (${describe(hashRaw)})`);
    }
  } else if (hashRaw === null || hashRaw === undefined) {
    problems.push('hash is required and absent');
  } else {
    problems.push(`hash is not a string (${typeof hashRaw})`);
  }

  const prevRaw = raw['prev_hash'];
  const prevHash = typeof prevRaw === 'string' ? prevRaw.toLowerCase() : null;

  let seq = SEQ_UNKNOWN;
  const seqRaw = raw['seq'];
  if (typeof seqRaw === 'number' && Number.isSafeInteger(seqRaw) && seqRaw >= 0) {
    seq = seqRaw;
  } else if (typeof seqRaw === 'string' && INTEGER.test(seqRaw)) {
    const parsed = Number(seqRaw);
    if (Number.isSafeInteger(parsed) && parsed >= 0) seq = parsed;
  }
  if (seq === SEQ_UNKNOWN && seqRaw !== null && seqRaw !== undefined) {
    problems.push(`seq is not a non-negative integer (${describe(seqRaw)})`);
    hashable = false;
  }

  /* Hashing is attempted even for a record with shape complaints -- a ULID
     that is one character short still has canonical bytes, and the customer is
     better served by knowing whether it also fails to hash. It is skipped only
     when a value has no canonical rendering at all. */
  if (hashable) {
    try {
      canonicalize(record);
    } catch (error) {
      hashable = false;
      problems.push(error instanceof CanonicalError ? error.message : String(error));
    }
  }

  return { index, record, seq, eventId, chainKey, claimedHash, prevHash, hashable, problems };
}

/** Null when the value matches the form its field declares. */
function shapeComplaint(field: FieldSpec, value: unknown, checkForms: boolean): string | null {
  if (field.form === 'integer') {
    if (typeof value === 'number') {
      return Number.isSafeInteger(value)
        ? null
        : `${field.name} is not a safe integer (${describe(value)})`;
    }
    if (typeof value === 'string') {
      return INTEGER.test(value)
        ? null
        : `${field.name} is not base-10 without leading zeros (${describe(value)})`;
    }
    return `${field.name} is neither number nor string (${typeof value})`;
  }
  if (typeof value !== 'string') return `${field.name} is not a string (${typeof value})`;
  if (!checkForms) return null;

  switch (field.form) {
    case 'ulid':
      return ULID.test(value)
        ? null
        : `${field.name} is not a 26-character uppercase Crockford base32 ULID (${describe(value)})`;
    case 'hex64':
      return HEX64.test(value)
        ? null
        : `${field.name} is not 64 lowercase hex digits (${describe(value)})`;
    case 'hex40':
      return HEX40.test(value)
        ? null
        : `${field.name} is not 40 lowercase hex digits (${describe(value)})`;
    case 'timestamp':
      return timestampComplaint(field.name, value);
    case 'enum':
      /* CHAIN-FORMAT.md does not enumerate the labels -- "the label as
         stored" -- so any string is a well-formed enum here. Checking a list
         this file invented would reject events from a build that added a
         label, which is exactly the failure a frozen format must not have. */
      return null;
  }
}

/**
 * `YYYY-MM-DDTHH:MM:SS.ffffffZ`, always UTC, always six fractional digits.
 *
 * The format document calls this the trap and it is right: `timestamptz`
 * renders through the session's `TimeZone`, and PostgreSQL's text output drops
 * trailing zeros, so `12:00:00.500000+00` comes back as `12:00:00.5+00`. Either
 * produces a chain that verifies on the machine that wrote it and nowhere
 * else. So this rejects rather than repairs: normalising `…:00.5Z` up to six
 * digits here would hide a writer that is emitting uncheckable records, and
 * silently hashing the repaired form would make the export unverifiable by
 * anyone who read the spec instead of this file.
 */
function timestampComplaint(name: string, value: string): string | null {
  const match = TIMESTAMP.exec(value);
  if (match === null) {
    return `${name} is not YYYY-MM-DDTHH:MM:SS.ffffffZ in UTC with six fractional digits (${describe(value)})`;
  }
  /* The pattern admits 2026-13-45T99:99:99. Round-tripping through Date is the
     cheapest check that the calendar accepts the date. */
  const asDate = new Date(value);
  if (Number.isNaN(asDate.getTime())) return `${name} is not a real instant (${describe(value)})`;
  const [, year, month, day, hour, minute, second] = match;
  const rebuilt =
    `${asDate.getUTCFullYear().toString().padStart(4, '0')}-` +
    `${(asDate.getUTCMonth() + 1).toString().padStart(2, '0')}-` +
    `${asDate.getUTCDate().toString().padStart(2, '0')}T` +
    `${asDate.getUTCHours().toString().padStart(2, '0')}:` +
    `${asDate.getUTCMinutes().toString().padStart(2, '0')}:` +
    `${asDate.getUTCSeconds().toString().padStart(2, '0')}`;
  const given = `${year}-${month}-${day}T${hour}:${minute}:${second}`;
  return rebuilt === given ? null : `${name} is not a real instant (${describe(value)})`;
}

/** The chain this segment claims to be, taken from the earliest readable record. */
function firstChainKey(entries: Entry[]): string | null {
  let best: Entry | null = null;
  for (const entry of entries) {
    if (entry.chainKey === null) continue;
    if (best === null || entry.seq < best.seq) best = entry;
  }
  return best?.chainKey ?? null;
}

function checkHash(entry: Entry, breaks: Break[]): void {
  if (!entry.hashable || entry.claimedHash === null) return;
  const recomputed = recomputeHash(entry.record);
  if (recomputed !== entry.claimedHash) {
    breaks.push({
      seq: entry.seq,
      eventId: entry.eventId,
      reason: 'hash-mismatch',
      detail: `record claims ${entry.claimedHash}, canonical form hashes to ${recomputed}`,
    });
  }
}

/**
 * The link check compares `prev_hash` against the predecessor's *claimed*
 * hash, not against its recomputed one.
 *
 * If it used the recomputed hash, a single altered record would surface twice
 * -- once as its own hash mismatch and once as the next record's broken link
 * -- and a reader could not tell "one record was edited" from "two records
 * were edited". Kept apart, a lone `hash-mismatch` means the record was
 * altered and the chain around it is intact; a `broken-link` means the links
 * themselves do not meet.
 */
function checkLink(entry: Entry, predecessor: Entry | null, breaks: Break[]): void {
  if (predecessor === null) {
    /* First record of the segment. An export may legitimately start mid-chain,
       so a present `prev_hash` here points at a record we were not given and
       cannot be checked. Only seq 0 is decidable: CHAIN-FORMAT.md says
       `prev_hash` is absent on the genesis record, and the worked example is a
       genesis record at seq 0. */
    if (entry.seq === 0 && entry.prevHash !== null) {
      breaks.push({
        seq: entry.seq,
        eventId: entry.eventId,
        reason: 'broken-link',
        detail: `genesis record (seq 0) carries prev_hash ${entry.prevHash}; genesis has none`,
      });
    }
    return;
  }
  if (entry.prevHash === null) {
    breaks.push({
      seq: entry.seq,
      eventId: entry.eventId,
      reason: 'broken-link',
      detail: `prev_hash is absent but seq ${entry.seq} is not the genesis record`,
    });
    return;
  }
  if (predecessor.claimedHash === null) return; /* Already reported as malformed. */
  if (entry.prevHash !== predecessor.claimedHash) {
    breaks.push({
      seq: entry.seq,
      eventId: entry.eventId,
      reason: 'broken-link',
      detail: `prev_hash ${entry.prevHash} does not match seq ${predecessor.seq}, whose hash is ${predecessor.claimedHash}`,
    });
  }
}

/**
 * Truncation is the one attack a self-consistent segment cannot reveal on its
 * own: drop the last n records and everything that remains still links, still
 * hashes, still has no gap. The expected head has to come from somewhere the
 * exporter does not control -- the receipt, a prior export, the UI -- and
 * without it a pass says nothing about the end of the chain.
 */
function checkHead(expected: string, last: Entry | undefined, breaks: Break[]): void {
  const want = expected.toLowerCase();
  if (last === undefined) {
    breaks.push({
      seq: SEQ_UNKNOWN,
      eventId: '',
      reason: 'broken-link',
      detail: `expected head ${want} but the segment contains no usable record`,
    });
    return;
  }
  if (last.claimedHash === null) return; /* Already reported as malformed. */
  if (last.claimedHash !== want) {
    breaks.push({
      seq: last.seq,
      eventId: last.eventId,
      reason: 'broken-link',
      detail: `segment ends at ${last.claimedHash} (seq ${last.seq}) but the expected head is ${want}; records after seq ${last.seq} are missing or the head is wrong`,
    });
  }
}

/** A value, short enough to put in a message and quoted so empty is visible. */
function describe(value: unknown): string {
  const text = typeof value === 'string' ? JSON.stringify(value) : String(value);
  return text.length > 80 ? `${text.slice(0, 77)}...` : text;
}

/** Explicit per-record dispatch; the legacy payload never absorbs evidence. */
function recordVersion(raw: Record<string, unknown>): 1 | 2 {
  const version = raw['chain_format_version'];
  if (version === undefined || version === 1) {
    if (raw['evidence'] !== undefined && raw['evidence'] !== null) {
      throw new CanonicalError('v1 refuses evidence');
    }
    return 1;
  }
  if (version !== 2) throw new CanonicalError('unknown chain_format_version');
  return 2;
}

const V2_ULID = /^[0-7][0-9ABCDEFGHJKMNPQRSTVWXYZ]{25}$/;
const COLLECTION_LABEL = 'infocluster.audit.agent-key-collection.v1\n';
const POLICY_LABEL = 'infocluster.audit.agent-key-release-policy-change.v1\n';

function demand(condition: boolean, message: string): asserts condition {
  if (!condition) throw new CanonicalError(message);
}

/** Exact Gregorian SQL instant, preserving microseconds without Date rounding. */
function sqlTime(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  const m = TIMESTAMP.exec(value);
  if (!m) return false;
  const [year, month, day, hour, minute, second] = m.slice(1).map(Number);
  if (year === undefined || month === undefined || day === undefined
    || hour === undefined || minute === undefined || second === undefined) return false;
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return year >= 1 && year <= 9999 && month >= 1 && month <= 12
    && day >= 1 && day <= (days[month - 1] ?? 0) && hour <= 23 && minute <= 59 && second <= 59;
}

function positive(value: unknown, max: number): boolean {
  return typeof value === 'string' && /^[1-9][0-9]*$/.test(value)
    && value.length <= String(max).length && BigInt(value) <= BigInt(max);
}

export interface DecodedEvidence {
  kind: 'agent-key-collection-v1' | 'agent-key-release-policy-change-v1';
  fields: readonly (string | null)[];
}

/** Decode only chained bytes, never an exported construction sidecar. */
export function decodeEvidence(hex: unknown): DecodedEvidence {
  demand(typeof hex === 'string' && /^(?:[0-9a-f]{2})+$/.test(hex), 'evidence must be nonempty even lowercase hex');
  const bytes = Buffer.from(hex, 'hex');
  const newline = bytes.indexOf(10);
  demand(newline >= 0, 'evidence label missing');
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  const label = decoder.decode(bytes.subarray(0, newline + 1));
  demand(label === COLLECTION_LABEL || label === POLICY_LABEL, 'unknown evidence kind/version');
  const count = label === COLLECTION_LABEL ? 18 : 21;
  const fields: (string | null)[] = [];
  let at = newline + 1;
  for (let i = 0; i < count; i++) {
    demand(at < bytes.length, 'truncated evidence frame population');
    if (bytes[at] === 45) { fields.push(null); at++; continue; }
    demand(bytes[at++] === 43, 'invalid evidence frame marker');
    const colon = bytes.indexOf(58, at);
    demand(colon >= at, 'missing evidence frame length');
    const lengthText = bytes.subarray(at, colon).toString('ascii');
    // ASCII conversion masks bit 7, so validate original bytes as well.
    demand(bytes.subarray(at, colon).every(b => b >= 48 && b <= 57)
      && /^(0|[1-9][0-9]*)$/.test(lengthText), 'noncanonical evidence frame length');
    const length = Number(lengthText);
    at = colon + 1;
    demand(Number.isSafeInteger(length) && length <= bytes.length - at, 'truncated evidence frame');
    fields.push(decoder.decode(bytes.subarray(at, at + length)));
    at += length;
  }
  demand(at === bytes.length, 'trailing evidence fields/bytes');
  if (label === COLLECTION_LABEL) {
    demand(fields.every(v => typeof v === 'string'), 'collection NULL field');
    demand(fields.slice(0, 9).every(v => typeof v === 'string' && V2_ULID.test(v)), 'collection ULID');
    demand(fields[6] !== fields[7], 'collection sessions must differ');
    demand([9, 12, 13, 15].every(i => typeof fields[i] === 'string' && HEX64.test(fields[i]!)), 'collection HEX32');
    demand(fields[10] === 'read-only' || fields[10] === 'read-write', 'collection tier');
    demand(sqlTime(fields[11]), 'collection SQL timestamp');
    demand(positive(fields[14], 4294967295), 'collection generation');
    demand(typeof fields[16] === 'string' && HEX40.test(fields[16]), 'collection head');
    demand(fields[17] === 'opened-reported', 'collection outcome');
    return { kind: 'agent-key-collection-v1', fields };
  }
  demand(typeof fields[0] === 'string' && V2_ULID.test(fields[0])
    && typeof fields[1] === 'string' && V2_ULID.test(fields[1]), 'policy ULIDs');
  demand(positive(fields[2], Number.MAX_SAFE_INTEGER), 'policy revision');
  let changed = false;
  for (const [i, name] of ['pairingRequestSeconds', 'releaseWindowSeconds', 'sessionRecheckSeconds'].entries()) {
    const at = 3 + i * 6;
    demand(fields[at] === name, 'policy setting order');
    const old = fields[at + 1], next = fields[at + 2], fallback = fields[at + 3];
    demand((old === null || positive(old, 2147483647)) && (next === null || positive(next, 2147483647))
      && positive(fallback, 2147483647) && positive(fields[at + 4], 2147483647)
      && positive(fields[at + 5], 2147483647), 'policy seconds');
    demand(fields[at + 4] === (old ?? fallback) && fields[at + 5] === (next ?? fallback), 'policy effective values');
    if (old !== next) changed = true;
  }
  demand(changed, 'policy no override changed');
  return { kind: 'agent-key-release-policy-change-v1', fields };
}

function validateV2(raw: Record<string, unknown>): void {
  const allowed = new Set([...FIELDS.map(f => f.name), 'hash', 'recorded_at', 'chain_format_version', 'evidence']);
  for (const key of Object.keys(raw)) demand(allowed.has(key), `unknown v2 export key: ${key}`);
  for (const field of FIELDS) {
    demand(Object.hasOwn(raw, field.name) && raw[field.name] !== undefined, `v2 field missing: ${field.name}`);
    const value = raw[field.name];
    if (value === null) { demand(!field.required, `v2 required field NULL: ${field.name}`); continue; }
    if (field.form === 'ulid') demand(typeof value === 'string' && V2_ULID.test(value), `v2 ULID: ${field.name}`);
    else if (field.form === 'timestamp') demand(sqlTime(value), `v2 SQL timestamp: ${field.name}`);
    else if (field.form === 'hex64' || field.form === 'hex40') {
      demand(typeof value === 'string' && (field.form === 'hex64' ? HEX64 : HEX40).test(value), `v2 hex: ${field.name}`);
    } else valueText(field, value);
  }
  if (raw['hash'] !== undefined) demand(typeof raw['hash'] === 'string' && HEX64.test(raw['hash']), 'v2 hash must be lowercase hex');
  const { kind, fields: f } = decodeEvidence(raw['evidence']);
  const matches = (key: string, value: unknown) => demand(raw[key] === value, `event-evidence binding: ${key}`);
  matches('tenant_id', kind === 'agent-key-collection-v1' ? f[3] : f[0]);
  const commonNull = ['target_principal_id', 'node_id', 'commit_sha', 'prev_commit_sha', 'old_tier', 'new_tier',
    'receipt_id', 'block_reason', 'device_credential_id', 'custodian_kind', 'object_count', 'shard_wrap_id', 'key_wrap_id'];
  for (const key of commonNull) matches(key, null);
  if (kind === 'agent-key-collection-v1') {
    matches('event_type', 'key.released'); matches('cluster_id', f[4]); matches('chain_key', f[4]);
    matches('actor_principal_id', f[5]); matches('actor_kind', 'agent'); matches('session_id', f[6]);
    demand(valueText(FIELDS.find(x => x.name === 'dek_generation')!, raw['dek_generation']) === f[14], 'event-evidence generation binding');
  } else {
    matches('event_type', 'workspace.agent_key_release_policy_changed'); matches('chain_key', f[0]);
    matches('cluster_id', null); matches('actor_kind', 'human'); matches('session_id', null); matches('dek_generation', null);
    demand(typeof raw['actor_principal_id'] === 'string' && V2_ULID.test(raw['actor_principal_id']), 'policy human actor required');
  }
}

/**
 * The canonical byte form of an audit event, and the hash over it.
 *
 * `audit/CHAIN-FORMAT.md` specifies version 1 and the version 2 format the additive
 * typed-evidence branch; this is one implementation
 * of it — the writer's. `audit/src/verify.ts` is the other, written from the
 * document alone without reading this file, which is the only reason the two
 * agreeing means anything. The vectors in `audit/vectors/vectors.json` are what
 * proved they agree.
 *
 * The v1 branch is frozen; the additive v2 branch follows the version 2 format
 * under its own explicit preamble. Neither version rewrites the other's bytes.
 * The independent verifier replays both over exports that already exist. V2 dispatch and its typed
 * evidence are additive; the v1 path below retains its original bytes.
 */
import { createHash } from 'node:crypto';

/** The 25 fields that are hashed, in the order they are hashed. */
export const CHAINED_FIELDS = [
  'prev_hash', 'event_id', 'chain_key', 'seq', 'occurred_at', 'tenant_id',
  'cluster_id', 'event_type', 'actor_principal_id', 'actor_kind', 'session_id',
  'target_principal_id', 'node_id', 'commit_sha', 'prev_commit_sha',
  'old_tier', 'new_tier', 'receipt_id', 'block_reason', 'device_credential_id',
  'custodian_kind', 'dek_generation', 'object_count', 'shard_wrap_id',
  // Field 25, added with migration 0006. See CHAIN-FORMAT.md: a custody event
  // that names only the KIND of opener added understates the count when two of
  // the same kind land together.
  'key_wrap_id',
] as const;

export type ChainedField = (typeof CHAINED_FIELDS)[number];

/**
 * A field's value as the chain sees it.
 *
 * `null` is absent. `undefined` is refused rather than treated as absent,
 * because the two arrive from different mistakes: a genuinely NULL column and
 * a field nobody remembered to pass. Silently conflating them would let a
 * forgotten field produce a valid-looking hash over an event that says less
 * than the row does.
 */
export type FieldValue = string | number | null;

export interface ChainFormatMetadata {
  chain_format_version?: 1 | 2;
  evidence?: string | null;
}

export type ChainFields = Record<ChainedField, FieldValue> & ChainFormatMetadata;

const PREAMBLE = new TextEncoder().encode('infocluster.audit.v1\n');
const V2_PREAMBLE = new TextEncoder().encode('infocluster.audit.v2\n');
const ULID = /^[0-7][0-9ABCDEFGHJKMNPQRSTVWXYZ]{25}$/;
const HEX32 = /^[0-9a-f]{64}$/;
const HEX20 = /^[0-9a-f]{40}$/;
const COLLECTION_LABEL = 'infocluster.audit.agent-key-collection.v1\n';
const POLICY_LABEL = 'infocluster.audit.agent-key-release-policy-change.v1\n';
const V2_KEYS = new Set<string>([...CHAINED_FIELDS, 'chain_format_version', 'evidence', 'hash', 'recorded_at']);

/** The discriminator is never inferred from the event kind or evidence. */
export function chainFormatVersion(fields: ChainFormatMetadata): 1 | 2 {
  for (const key of ['chain_format_version', 'evidence']) {
    const descriptor = Object.getOwnPropertyDescriptor(fields, key);
    if (descriptor !== undefined && !('value' in descriptor)) throw new Error(`${key} must be data`);
  }
  const version = Object.hasOwn(fields, 'chain_format_version') ? fields.chain_format_version : 1;
  if (version !== 1 && version !== 2) throw new Error('unsupported chain_format_version');
  if (version === 1 && Object.hasOwn(fields, 'evidence') && fields.evidence !== null) {
    throw new Error('v1 evidence must be absent or null');
  }
  return version;
}

/** Closed v2 data records; hash and the historical arrival stamp are metadata. */
export function assertV2RecordKeys(fields: object): void {
  if (Object.getPrototypeOf(fields) !== Object.prototype && Object.getPrototypeOf(fields) !== null) {
    throw new Error('v2 record must be a plain object');
  }
  for (const key of Reflect.ownKeys(fields)) {
    if (typeof key !== 'string' || !V2_KEYS.has(key)) throw new Error(`unknown v2 field: ${String(key)}`);
    const descriptor = Object.getOwnPropertyDescriptor(fields, key)!;
    if (!('value' in descriptor)) throw new Error(`v2 field ${key} must be data`);
  }
}

function matches(value: unknown, grammar: RegExp, name: string): asserts value is string {
  if (typeof value !== 'string' || !grammar.test(value)) throw new Error(`invalid ${name}`);
}

function positiveDecimal(value: unknown, max: bigint, name: string): asserts value is string {
  matches(value, /^[1-9][0-9]*$/, name);
  // Bound the spelling before BigInt, including on untrusted exported bytes.
  if (value.length > String(max).length || BigInt(value) > max) throw new Error(`invalid ${name}`);
}

function sqlTime(value: unknown, name: string): void {
  matches(value, /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z$/, name);
  const year = Number(value.slice(0, 4)), month = Number(value.slice(5, 7)), day = Number(value.slice(8, 10));
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (year < 1 || month < 1 || month > 12 || day < 1 || day > days[month - 1]!
      || Number(value.slice(11, 13)) > 23 || Number(value.slice(14, 16)) > 59
      || Number(value.slice(17, 19)) > 59) throw new Error(`invalid ${name}`);
}

/** Decode all frames from the byte grammar, never from an unhashed sidecar. */
function evidenceFrames(evidence: unknown): { label: string; values: (string | null)[] } {
  matches(evidence, /^(?:[0-9a-f]{2})+$/, 'evidence lowerhex');
  const bytes = Buffer.from(evidence, 'hex');
  const newline = bytes.indexOf(10);
  if (newline < 0) throw new Error('evidence label missing');
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  const label = decoder.decode(bytes.subarray(0, newline + 1));
  if (label !== COLLECTION_LABEL && label !== POLICY_LABEL) throw new Error('unknown evidence kind');
  const expected = label === COLLECTION_LABEL ? 18 : 21;
  const values: (string | null)[] = [];
  let at = newline + 1;
  for (let i = 0; i < expected; i++) {
    if (bytes[at] === 45) { values.push(null); at++; continue; }
    if (bytes[at++] !== 43) throw new Error('invalid evidence frame');
    const start = at;
    while (at < bytes.length && bytes[at]! >= 48 && bytes[at]! <= 57) at++;
    const length = bytes.subarray(start, at).toString('ascii');
    if (!/^(0|[1-9][0-9]*)$/.test(length) || bytes[at++] !== 58 || length.length > 15) {
      throw new Error('invalid evidence frame length');
    }
    const size = Number(length);
    if (!Number.isSafeInteger(size) || size > bytes.length - at) throw new Error('truncated evidence frame');
    values.push(decoder.decode(bytes.subarray(at, at + size)));
    at += size;
  }
  if (at !== bytes.length) throw new Error('trailing evidence bytes');
  return { label, values };
}

const UNUSED = [
  'target_principal_id', 'node_id', 'commit_sha', 'prev_commit_sha', 'old_tier',
  'new_tier', 'receipt_id', 'block_reason', 'device_credential_id', 'custodian_kind',
  'object_count', 'shard_wrap_id', 'key_wrap_id',
] as const;

function validateV2(fields: ChainFields): void {
  assertV2RecordKeys(fields);
  for (const field of CHAINED_FIELDS) {
    if (!Object.hasOwn(fields, field) || fields[field] === undefined) throw new Error(`missing chained field: ${field}`);
  }
  matches(fields.event_id, ULID, 'event_id');
  matches(fields.chain_key, ULID, 'chain_key');
  matches(fields.tenant_id, ULID, 'tenant_id');
  matches(fields.actor_principal_id, ULID, 'actor_principal_id');
  if (fields.seq === null) throw new Error('v2 seq is required');
  sqlTime(fields.occurred_at, 'occurred_at');
  if (fields.prev_hash !== null) matches(fields.prev_hash, HEX32, 'prev_hash');
  for (const field of UNUSED) if (fields[field] !== null) throw new Error(`v2 ${field} must be null`);
  const { label, values: v } = evidenceFrames(fields.evidence);
  const bind = (field: ChainedField, value: unknown) => {
    if (fields[field] !== value) throw new Error(`evidence ${field} mismatch`);
  };
  if (label === COLLECTION_LABEL) {
    for (let i = 0; i < 9; i++) matches(v[i], ULID, `collection field ${i + 1}`);
    if (v[6] === v[7]) throw new Error('collection sessions must differ');
    for (const i of [9, 12, 13, 15]) matches(v[i], HEX32, `collection field ${i + 1}`);
    if (v[10] !== 'read-only' && v[10] !== 'read-write') throw new Error('invalid collection tier');
    sqlTime(v[11], 'collection endsAt');
    positiveDecimal(v[14], 4294967295n, 'collection generation');
    matches(v[16], HEX20, 'collection head');
    if (v[17] !== 'opened-reported') throw new Error('invalid collection outcome');
    bind('event_type', 'key.released'); bind('tenant_id', v[3]);
    bind('cluster_id', v[4]); bind('chain_key', v[4]);
    bind('actor_principal_id', v[5]); bind('actor_kind', 'agent'); bind('session_id', v[6]);
    const generation = fields.dek_generation;
    if ((typeof generation !== 'number' || !Number.isSafeInteger(generation)) && typeof generation !== 'string') {
      throw new Error('invalid outer generation');
    }
    positiveDecimal(String(generation), 4294967295n, 'outer generation');
    if (String(generation) !== v[14]) throw new Error('evidence dek_generation mismatch');
  } else {
    matches(v[0], ULID, 'policy tenant'); matches(v[1], ULID, 'policy workspace');
    positiveDecimal(v[2], 9007199254740991n, 'policy revision');
    let changed = false;
    const names = ['pairingRequestSeconds', 'releaseWindowSeconds', 'sessionRecheckSeconds'];
    for (let i = 0; i < 3; i++) {
      const at = 3 + i * 6;
      if (v[at] !== names[i]) throw new Error('policy setting order mismatch');
      for (let j = 1; j <= 5; j++) {
        if (j <= 2 && v[at + j] === null) continue;
        positiveDecimal(v[at + j], 2147483647n, 'policy seconds');
      }
      if (v[at + 4] !== (v[at + 1] ?? v[at + 3]) || v[at + 5] !== (v[at + 2] ?? v[at + 3])) {
        throw new Error('policy effective value mismatch');
      }
      if (v[at + 1] !== v[at + 2]) changed = true;
    }
    if (!changed) throw new Error('identical policy has no event');
    bind('event_type', 'workspace.agent_key_release_policy_changed');
    bind('tenant_id', v[0]); bind('chain_key', v[0]); bind('cluster_id', null);
    bind('actor_kind', 'human'); bind('session_id', null); bind('dek_generation', null);
  }
}

/** Fields whose value form is a fixed-length lowercase hex string. */
const HEX_LENGTHS: Partial<Record<ChainedField, number>> = {
  prev_hash: 64, commit_sha: 40, prev_commit_sha: 40,
};

/** Fields written as base-10 integers. */
const INTEGERS = new Set<ChainedField>(['seq', 'dek_generation', 'object_count']);

/**
 * PostgreSQL renders `bytea` as `\x…` and `timestamptz` through the session's
 * TimeZone, and drops trailing zeros from the fractional seconds. All three
 * would produce a chain that verifies on the machine that wrote it and nowhere
 * else, so nothing here trusts a default rendering.
 */
function valueBytes(field: ChainedField, value: string | number): Uint8Array {
  const hexLength = HEX_LENGTHS[field];
  if (hexLength !== undefined) {
    // Rejected, not repaired. An earlier version stripped a `\x` prefix and
    // lowercased, which is exactly the "malformed values are repaired" rule
    // CHAIN-FORMAT.md forbids for the verifier — and having the writer repair
    // what the verifier refuses is worse than either, because the two would
    // disagree about which inputs are legal while agreeing on every input that
    // is. Normalization happens in one place, in the code that reads a chain out
    // of the database, and nowhere else.
    const hex = String(value);
    if (!new RegExp(`^[0-9a-f]{${hexLength}}$`).test(hex)) {
      throw new Error(
        `${field} must be ${hexLength} lowercase hex digits with no prefix, got `
        + `${JSON.stringify(value)}`);
    }
    return new TextEncoder().encode(hex);
  }

  if (INTEGERS.has(field)) {
    if (typeof value !== 'number' || !Number.isInteger(value)) {
      throw new Error(`${field} must be an integer, got ${JSON.stringify(value)}`);
    }
    return new TextEncoder().encode(String(value));
  }

  if (field === 'occurred_at') return new TextEncoder().encode(formatTimestamp(value));

  if (typeof value !== 'string') {
    throw new Error(`${field} must be a string, got ${JSON.stringify(value)}`);
  }
  return new TextEncoder().encode(value);
}

/**
 * `YYYY-MM-DDTHH:MM:SS.ffffffZ` — always UTC, always six fractional digits.
 *
 * Accepts a `Date`-parseable string or microseconds since the epoch. Six digits
 * is exact rather than a rounding choice: PostgreSQL stores microseconds. A
 * JavaScript `Date` only carries milliseconds, so a value that came through one
 * has already lost the last three digits — pass microseconds as a number when
 * the extra precision exists, and the string form when it does not.
 */
export function formatTimestamp(value: string | number): string {
  if (typeof value === 'number') {
    const millis = Math.floor(value / 1000);
    const micros = value - millis * 1000;
    const base = new Date(millis).toISOString().slice(0, -1); // drop the Z
    return `${base}${String(micros).padStart(3, '0')}Z`;
  }
  const parsed = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?(Z|[+-]\d{2}(?::?\d{2})?)?$/.exec(value);
  if (parsed === null) throw new Error(`occurred_at is not a timestamp: ${JSON.stringify(value)}`);
  const [, date, time, fraction, zone] = parsed;
  if (zone !== undefined && zone !== 'Z' && !/^[+-]00:?00$/.test(zone)) {
    // Refused rather than converted. A non-UTC offset here means the value came
    // out of a session whose TimeZone was not UTC, and converting it would hide
    // that the read path is producing something the format cannot round-trip.
    throw new Error(`occurred_at must be UTC, got offset ${zone}`);
  }
  return `${date}T${time}.${(fraction ?? '').padEnd(6, '0')}Z`;
}

/**
 * The canonical bytes.
 *
 * Length-prefixed per field, because concatenating "ab" and "c" gives the same
 * bytes as "a" and "bc" — two different events, one hash, and an attacker who
 * can influence any two adjacent text fields picks which.
 */
export function canonicalize(fields: ChainFields): Uint8Array {
  const version = chainFormatVersion(fields);
  if (version === 2) validateV2(fields);
  const parts: Uint8Array[] = [version === 2 ? V2_PREAMBLE : PREAMBLE];
  for (const field of CHAINED_FIELDS) {
    if (!(field in fields)) throw new Error(`missing chained field: ${field}`);
    const value = fields[field];
    if (value === undefined) throw new Error(`chained field ${field} is undefined; use null for absent`);
    if (value === null) { parts.push(new Uint8Array([0x2d])); continue; } // "-"
    let bytes: Uint8Array;
    if (version === 2 && INTEGERS.has(field)) {
      if (typeof value === 'number' && (!Number.isSafeInteger(value) || Object.is(value, -0))) {
        throw new Error(`invalid v2 integer: ${field}`);
      }
      const spelling = String(value);
      if (!/^(0|[1-9][0-9]*)$/.test(spelling) || spelling.length > 16
          || BigInt(spelling) > 9007199254740991n) throw new Error(`invalid v2 integer: ${field}`);
      bytes = new TextEncoder().encode(spelling);
    } else bytes = valueBytes(field, value);
    parts.push(new TextEncoder().encode(`+${bytes.length}:`), bytes);
  }
  if (version === 2) {
    const bytes = new TextEncoder().encode(fields.evidence!);
    parts.push(new TextEncoder().encode(`+${bytes.length}:`), bytes);
  }

  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let at = 0;
  for (const part of parts) { out.set(part, at); at += part.length; }
  return out;
}

/** SHA-256 over the canonical form, lowercase hex. */
export function hashEvent(fields: ChainFields): string {
  return createHash('sha256').update(canonicalize(fields)).digest('hex');
}

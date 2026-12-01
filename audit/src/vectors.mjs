/**
 * Generates audit/vectors/vectors.json from the writer's encoder.
 *
 * The vectors exist to catch a second implementation that agrees with the prose
 * and disagrees with the bytes. They are generated rather than hand-written
 * because a hand-written SHA-256 is a hand-written mistake — but every INPUT
 * below is chosen by hand, and the choices are the point: each case exists to
 * break a specific plausible misreading of CHAIN-FORMAT.md.
 *
 * Regenerate with:  node audit/src/vectors.mjs > audit/vectors/vectors.json
 *
 * Regenerating after changing the encoder does NOT validate the change. It
 * makes the vectors agree with whatever the encoder now does, which is the one
 * thing they must never be used for. The format is frozen; a diff in this file
 * that was not accompanied by a version bump is a defect.
 */
import { CHAINED_FIELDS, canonicalize, hashEvent } from './canonical.ts';

const T = '01J0TENANTVECTR00000000001';
const C = '01J0CSTERVECTR000000000001';
const P = '01J0PRNCPAVECTR00000000001';
const S = '01J0SESSNVECTR000000000001';
const D = '01J0DEVCEVECTR000000000001';
const R = '01J0RECPTVECTR000000000001';
const E = (n) => `01J0AEVENTVECTR0000000000${n}`;

const empty = Object.fromEntries(CHAINED_FIELDS.map((f) => [f, null]));

const CASES = [
  {
    name: 'genesis: every optional field absent',
    why: 'the shortest legal record, and the only one where prev_hash is absent',
    fields: {
      ...empty, event_id: E(1), chain_key: T, seq: 0,
      occurred_at: '2026-08-19T12:00:00.000000Z', tenant_id: T,
      event_type: 'principal.created',
    },
  },
  {
    name: 'a cluster-scoped event with a full actor',
    why: 'chain_key equals cluster_id here, not tenant_id -- the CHECK allows both',
    fields: {
      ...empty, event_id: E(2), chain_key: C, seq: 7,
      occurred_at: '2026-08-19T12:00:01.000001Z', tenant_id: T, cluster_id: C,
      event_type: 'cluster.unlocked', actor_principal_id: P, actor_kind: 'human',
      session_id: S,
      prev_hash: '0'.repeat(64),
    },
  },
  {
    name: 'every chained field populated',
    why: 'the only case that exercises all 24 encodings at once',
    fields: {
      prev_hash: 'a'.repeat(64), event_id: E(3), chain_key: C, seq: 4294967296,
      occurred_at: '2026-08-19T23:59:59.999999Z', tenant_id: T, cluster_id: C,
      event_type: 'egress.blocked', actor_principal_id: P, actor_kind: 'agent',
      session_id: S, target_principal_id: P, node_id: E(9),
      commit_sha: 'b'.repeat(40), prev_commit_sha: 'c'.repeat(40),
      old_tier: 'read-write', new_tier: 'deny', receipt_id: R,
      block_reason: 'undeclared-target', device_credential_id: D,
      custodian_kind: 'offline_key', dek_generation: 3, object_count: 0,
      shard_wrap_id: E(8), key_wrap_id: E(7),
    },
  },
  {
    name: 'seq is written without padding',
    why: 'a leading-zero or fixed-width integer encoding is a plausible misreading',
    fields: {
      ...empty, event_id: E(4), chain_key: T, seq: 10,
      occurred_at: '2026-08-19T12:00:00.000000Z', tenant_id: T,
      event_type: 'audit.exported', prev_hash: 'f'.repeat(64),
    },
  },
  {
    name: 'object_count zero is present, not absent',
    why: 'zero is falsy in most languages, and a `if (value)` guard silently drops it',
    fields: {
      ...empty, event_id: E(5), chain_key: C, seq: 1,
      occurred_at: '2026-08-19T12:00:00.000000Z', tenant_id: T, cluster_id: C,
      event_type: 'content.read', actor_principal_id: P, actor_kind: 'agent',
      node_id: E(9), object_count: 0, prev_hash: '1'.repeat(64),
    },
  },
  {
    name: 'trailing zeros in the fraction are kept',
    why: 'PostgreSQL renders .500000 as .5, which would verify only where it was written',
    fields: {
      ...empty, event_id: E(6), chain_key: T, seq: 2,
      occurred_at: '2026-08-19T12:00:00.500000Z', tenant_id: T,
      event_type: 'audit.exported', prev_hash: '2'.repeat(64),
    },
  },
  {
    name: 'a custody event naming the individual wrap',
    why: 'field 25 -- the case migration 0006 added it for',
    fields: {
      ...empty, event_id: E(8), chain_key: C, seq: 5,
      occurred_at: '2026-08-19T12:00:00.000000Z', tenant_id: T, cluster_id: C,
      event_type: 'custody.added', actor_principal_id: P, actor_kind: 'human',
      custodian_kind: 'offline_key', dek_generation: 1, key_wrap_id: E(6),
      prev_hash: '4'.repeat(64),
    },
  },
  {
    name: 'the boundary case the length prefix exists for',
    why: 'two records whose adjacent text fields split differently must not collide',
    fields: {
      ...empty, event_id: E(7), chain_key: T, seq: 3,
      occurred_at: '2026-08-19T12:00:00.000000Z', tenant_id: T,
      event_type: 'search_key.granted', target_principal_id: P,
      prev_hash: '3'.repeat(64),
    },
  },
  {
    name: 'a page of sealed notes the service answered a person with',
    why: 'migration 0045: the head at that moment and the object count are present; the note and, for a person, the session are absent',
    fields: {
      ...empty, event_id: E('A'), chain_key: C, seq: 6,
      occurred_at: '2026-10-13T12:00:00.000000Z', tenant_id: T, cluster_id: C,
      event_type: 'content.served', actor_principal_id: P, actor_kind: 'human',
      commit_sha: 'ab'.repeat(20), object_count: 4, prev_hash: '5'.repeat(64),
    },
  },
  {
    name: 'a delayed disclosure notice keeps the original act time',
    why: 'only existing v1 fields are used; private order metadata remains outside the public chain',
    fields: {
      ...empty, event_id: E('B'), chain_key: C, seq: 7,
      occurred_at: '2026-10-14T10:00:00.123000Z', tenant_id: T, cluster_id: C,
      event_type: 'disclosure.recorded', actor_principal_id: P, actor_kind: 'human',
      prev_hash: '6'.repeat(64),
    },
  },
  {
    name: 'a person marks a mandate record seen through its immediate predecessor',
    why: 'seq - 1 and prev_hash identify the acknowledged boundary; no additional v1 field or payload is used',
    fields: {
      ...empty,
      event_id: '01ARZ3NDEKTSV4RRFFQ69G5FAV',
      chain_key: '01ARZ3NDEKTSV4RRFFQ69G5FAW', seq: 8,
      occurred_at: '2026-10-19T12:00:00.123000Z',
      tenant_id: '01ARZ3NDEKTSV4RRFFQ69G5FAX',
      cluster_id: '01ARZ3NDEKTSV4RRFFQ69G5FAW',
      event_type: 'record.seen',
      actor_principal_id: '01ARZ3NDEKTSV4RRFFQ69G5FAY', actor_kind: 'human',
      prev_hash: '7'.repeat(64),
    },
  },
];

const out = {
  format: 'infocluster.audit.v1',
  spec: 'audit/CHAIN-FORMAT.md',
  note: 'Generated by audit/src/vectors.mjs. An implementation that reproduces '
    + 'every canonical string and every hash below is byte-compatible with the '
    + 'writer. One that does not is wrong, whatever the prose seemed to say.',
  vectors: CASES.map((c) => ({
    name: c.name,
    why: c.why,
    fields: Object.fromEntries(CHAINED_FIELDS.map((f) => [f, c.fields[f] ?? null])),
    canonical: new TextDecoder().decode(canonicalize(c.fields)),
    canonicalBytes: canonicalize(c.fields).length,
    hash: hashEvent(c.fields),
  })),
};

console.log(JSON.stringify(out, null, 2));

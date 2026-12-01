#!/usr/bin/env node
/**
 * The two implementations of the frozen format must agree, byte for byte.
 *
 * `canonical.ts` (the writer) and `verify.ts` (the verifier) were written
 * independently from `CHAIN-FORMAT.md` and its additive v2 specification —
 * the second without reading the first.
 * That is the only reason their agreement means anything: two implementations
 * derived from one another agree by construction and prove nothing about
 * whether the prose says what it means.
 *
 * The first run of this check was the moment the specification was actually
 * tested. It also produced eleven ambiguities in the document, every one of
 * them found by the second implementer hitting a sentence that admitted two
 * readings — which is worth more than the agreement itself.
 *
 * This runs in CI because the two will drift the first time someone edits one
 * of them, and drift in a frozen format is not a bug that shows up in tests. It
 * shows up in a customer's export failing to verify.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalize as writerCanonical, hashEvent } from './canonical.ts';
import { canonicalize as verifierCanonical, recomputeHash, verifyChain, decodeEvidence } from './verify.ts';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';

const here = dirname(fileURLToPath(import.meta.url));
const doc = JSON.parse(readFileSync(join(here, '..', 'vectors', 'vectors.json'), 'utf8'));

let failed = 0;
const executed = [];
const decoder = new TextDecoder();
for (const vector of doc.vectors) {
  const problems = [];

  const writerBytes = decoder.decode(writerCanonical(vector.fields));
  if (writerBytes !== vector.canonical) {
    problems.push(`writer canonical drifted from the committed vector`);
  }
  if (hashEvent(vector.fields) !== vector.hash) {
    problems.push(`writer hash drifted from the committed vector`);
  }

  let verifierBytes;
  try { verifierBytes = decoder.decode(verifierCanonical(vector.fields)); }
  catch (error) { problems.push(`verifier canonicalize threw: ${error.message}`); }
  if (verifierBytes !== undefined && verifierBytes !== vector.canonical) {
    problems.push('verifier canonical differs:'
      + `\n        vector   ${JSON.stringify(vector.canonical.slice(0, 120))}`
      + `\n        verifier ${JSON.stringify(verifierBytes.slice(0, 120))}`);
  }

  let verifierHash;
  try { verifierHash = recomputeHash(vector.fields); }
  catch (error) { problems.push(`verifier recomputeHash threw: ${error.message}`); }
  if (verifierHash !== undefined && verifierHash !== vector.hash) {
    problems.push(`verifier hash ${verifierHash} != vector ${vector.hash}`);
  }

  if (problems.length === 0) {
    console.log(`  ok    ${vector.name}`);
  } else {
    failed++;
    console.log(`  FAIL  ${vector.name}`);
    for (const problem of problems) console.log(`          ${problem}`);
  }
  executed.push(vector.name);
}

// Every identity is recorded only after its assertions executed.
const v2 = JSON.parse(readFileSync(join(here, '..', 'vectors', 'vectors-v2.json'), 'utf8'));
function runCase(id, run) {
  try { run(); console.log(`  ok    ${id}`); }
  catch (error) { failed++; console.error(`  FAIL  ${id}: ${error.message}`); }
  executed.push(id);
}
for (const v of v2.records) runCase(`v2-record:${v.name}`, () => {
  assert.equal(Buffer.from(writerCanonical(v.record)).toString('hex'), v.canonicalHex, 'writer bytes');
  assert.equal(hashEvent(v.record), v.hash, 'writer hash');
  assert.equal(Buffer.from(verifierCanonical(v.record)).toString('hex'), v.canonicalHex, 'verifier bytes');
  assert.equal(recomputeHash(v.record), v.hash, 'verifier hash');
  assert.equal(verifyChain([v.record]).ok, true, 'verifier record');
});
for (const v of v2.evidence) runCase(`v2-evidence:${v.name}`, () => {
  const decoded = decodeEvidence(v.evidence);
  assert.equal(decoded.kind, v.input.kind);
  assert.equal(Buffer.from(v.evidence, 'hex').toString(), v.canonical);
});
for (const c of v2.chains) runCase(`v2-chain:${c.name}`, () => {
  const result = verifyChain(c.records, { expectedHead: c.expectedHead });
  assert.equal(result.ok, true, JSON.stringify(result.breaks));
  assert.equal(result.recordsChecked, 3);
});
for (const n of v2.negatives) {
  if (n.operation === 'record') runCase(`v2-negative:${n.name}`, () => {
    assert.equal(verifyChain([n.input]).ok, false, 'verifier must refuse');
    assert.equal(verifyChain([n.input], { checkValueForms: false }).ok, false, 'v2 validation cannot be disabled');
    // Stale hashes are a verifier concern; typed bad inputs must also refuse at the writer port.
    if (n.expectedError !== 'hash-mismatch') assert.throws(() => writerCanonical(n.input));
  });
  else if (n.operation === 'evidence-hex') runCase(`v2-negative:${n.name}`, () => {
    assert.throws(() => decodeEvidence(n.input));
  });
  else if (n.operation === 'chain') runCase(`v2-negative:${n.name}`, () => {
    assert.equal(verifyChain(n.input.records, { expectedHead: n.input.expectedHead }).ok, false);
  });
}

const collection = v2.records.find(v => v.name === 'v2-collection').record;
const policy = v2.records.find(v => v.name === 'v2-policy-nullable').record;
runCase('v2-mutation:changed-field26', () => {
  const altered = { ...collection, evidence: collection.evidence.replace('6364', '6464') };
  assert.notEqual(altered.evidence, collection.evidence, 'plant must land');
  assert.equal(verifyChain([altered]).ok, false);
});
runCase('v2-mutation:wrong-kind', () => {
  assert.throws(() => verifierCanonical({ ...collection, evidence: policy.evidence }));
  for (const [record, event_type] of [[collection, policy.event_type], [policy, collection.event_type]]) {
    assert.throws(() => verifierCanonical({ ...record, event_type }));
    assert.throws(() => writerCanonical({ ...record, event_type }));
  }
});
runCase('v2-mutation:version-downgrade', () => {
  const { chain_format_version, evidence, ...prefix } = collection;
  assert.equal(chain_format_version, 2);
  assert.equal(verifyChain([prefix]).ok, false);
});
runCase('v2-cli:typed-evidence', () => {
  const c = v2.chains[0];
  const result = spawnSync(process.execPath, ['--experimental-strip-types', join(here, 'cli.ts'), '-', '--json', '--head', c.expectedHead],
    { input: c.records.map(r => JSON.stringify(r)).join('\n'), encoding: 'utf8', timeout: 10000 });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).recordsChecked, 3);
  const bad = spawnSync(process.execPath, ['--experimental-strip-types', join(here, 'cli.ts'), '-', '--json', '--no-value-forms'],
    { input: JSON.stringify({ ...collection, chain_format_version: '2' }), encoding: 'utf8', timeout: 10000 });
  assert.equal(bad.status, 1, bad.stderr);
  assert.equal(JSON.parse(bad.stdout).ok, false);
});
// Plants operate on decoded payload frames, so a stale event hash cannot hide
// a decoder that stopped enforcing the typed grammar.
const rawFrames = (kind, fields) => Buffer.from(`infocluster.audit.${kind === 'agent-key-collection-v1'
  ? 'agent-key-collection.v1' : 'agent-key-release-policy-change.v1'}\n`
  + fields.map(v => v === null ? '-' : `+${Buffer.byteLength(v)}:${v}`).join('')).toString('hex');
const collectionPayload = decodeEvidence(collection.evidence);
const policyPayload = decodeEvidence(policy.evidence);
const grammarPlants = [
  ['collection-ulid-overflow', collectionPayload, 0, '80000000000000000000000000'],
  ['collection-null', collectionPayload, 0, null],
  ['collection-empty', collectionPayload, 0, ''],
  ['collection-same-sessions', collectionPayload, 7, collectionPayload.fields[6]],
  ['collection-uppercase-digest', collectionPayload, 9, 'AB'.repeat(32)],
  ['collection-wrong-tier', collectionPayload, 10, 'owner'],
  ['collection-millisecond-time', collectionPayload, 11, '2028-02-29T12:34:56.123Z'],
  ['collection-invalid-calendar', collectionPayload, 11, '2027-02-29T12:34:56.123456Z'],
  ['collection-year-zero', collectionPayload, 11, '0000-01-01T12:34:56.123456Z'],
  ['collection-leap-second', collectionPayload, 11, '2028-02-29T12:34:60.123456Z'],
  ['collection-generation-zero', collectionPayload, 14, '0'],
  ['collection-generation-overflow', collectionPayload, 14, '4294967296'],
  ['collection-generation-leading-zero', collectionPayload, 14, '01'],
  ['collection-generation-exponent', collectionPayload, 14, '1e2'],
  ['collection-head-length', collectionPayload, 16, '12'],
  ['collection-outcome', collectionPayload, 17, 'opened'],
  ['policy-revision-zero', policyPayload, 2, '0'],
  ['policy-revision-overflow', policyPayload, 2, '9007199254740992'],
  ['policy-setting-order', policyPayload, 3, 'releaseWindowSeconds'],
  ['policy-empty-override', policyPayload, 4, ''],
  ['policy-string-null', policyPayload, 4, 'null'],
  ['policy-seconds-overflow', policyPayload, 6, '2147483648'],
  ['policy-null-default', policyPayload, 6, null],
  ['policy-effective-mismatch', policyPayload, 7, '18'],
];
for (const [name, payload, at, value] of grammarPlants) runCase(`v2-grammar:${name}`, () => {
  const fields = [...payload.fields];
  assert.notEqual(fields[at], value, 'plant must change the intended frame');
  fields[at] = value;
  const hex = rawFrames(payload.kind, fields);
  assert.throws(() => decodeEvidence(hex));
  const record = payload.kind === 'agent-key-collection-v1' ? collection : policy;
  assert.throws(() => writerCanonical({ ...record, evidence: hex }));
});
runCase('v2-grammar:policy-identical-overrides', () => {
  const fields = [...policyPayload.fields];
  for (const at of [3, 9, 15]) {
    fields[at + 2] = fields[at + 1];
    fields[at + 5] = fields[at + 4];
  }
  const evidence = rawFrames(policyPayload.kind, fields);
  assert.throws(() => decodeEvidence(evidence));
  assert.throws(() => writerCanonical({ ...policy, evidence }));
});
runCase('v2-grammar:invalid-utf8', () => {
  const bytes = Buffer.from(collection.evidence, 'hex');
  const at = bytes.indexOf(Buffer.from('opened-reported'));
  assert(at >= 0, 'plant outcome fixture must exist');
  bytes[at] = 255;
  assert.throws(() => decodeEvidence(bytes.toString('hex')));
});

// Frozen v1 byte grammar, retained locally as the old reader's 25-field hash.
// Actual pre-change verifier refusal is separately captured during red-first execution.
const oldFields = ['prev_hash', 'event_id', 'chain_key', 'seq', 'occurred_at', 'tenant_id', 'cluster_id', 'event_type',
  'actor_principal_id', 'actor_kind', 'session_id', 'target_principal_id', 'node_id', 'commit_sha', 'prev_commit_sha',
  'old_tier', 'new_tier', 'receipt_id', 'block_reason', 'device_credential_id', 'custodian_kind', 'dek_generation',
  'object_count', 'shard_wrap_id', 'key_wrap_id'];
function oldHash(record) {
  const frames = oldFields.map(k => record[k] == null ? '-' : `+${Buffer.byteLength(String(record[k]))}:${record[k]}`);
  return createHash('sha256').update('infocluster.audit.v1\n' + frames.join('')).digest('hex');
}
runCase('v2-old-reader:prefix-refusal', () => {
  for (const v of doc.vectors) assert.equal(oldHash(v.fields), v.hash, 'old reader control');
  for (const v of v2.records.filter(v => v.record.chain_format_version === 2)) assert.notEqual(oldHash(v.record), v.hash);
});

// Record identities inside the executed loop, not from the input vector count.
function checkPopulation() {
  const population = JSON.parse(readFileSync(new URL('./population.json', import.meta.url), 'utf8'));
  const identity = value => typeof value === 'string' && value.length > 0;
  assert.equal(population.version, 1, 'AUDIT_CASE_POPULATION_VERSION');
  assert(Array.isArray(population.cases) && population.cases.length > 0
    && population.cases.every(identity), 'AUDIT_CASE_POPULATION_MANIFEST');
  assert(executed.length > 0, 'AUDIT_CASE_POPULATION_ZERO');
  assert(executed.every(identity), 'AUDIT_CASE_POPULATION_IDENTITY');
  const expectedSet = new Set(population.cases), actualSet = new Set(executed);
  assert.equal(expectedSet.size, population.cases.length, 'AUDIT_CASE_POPULATION_MANIFEST_DUPLICATE');
  assert.equal(actualSet.size, executed.length, 'AUDIT_CASE_POPULATION_DUPLICATE');
  assert.deepEqual(population.cases.filter(id => !actualSet.has(id)), [], 'AUDIT_CASE_POPULATION_MISSING');
  assert.deepEqual(executed.filter(id => !expectedSet.has(id)), [], 'AUDIT_CASE_POPULATION_EXTRA');
  console.log(`case population verified: ${executed.length} pinned identities.`);
}
try { checkPopulation(); }
catch (error) {
  if (!(error instanceof assert.AssertionError)) throw error;
  console.error(`FAILED: ${error.message}`);
  process.exit(1);
}

console.log(`\n${executed.length} case(s), ${failed} disagreement(s).`);
if (failed > 0) {
  console.error('FAILED — writer/verifier frozen vectors or typed rejection checks disagree.');
  process.exit(1);
}
console.log('PASSED — both implementations agree on every vector.');

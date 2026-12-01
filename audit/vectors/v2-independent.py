#!/usr/bin/env python3
"""Independent, standard-library KS-1 format fixture construction and replay.

Serves the independent-replay claim of the verifier. No production encoder is imported
or invoked. Default mode only reads frozen bytes; --write explicitly replaces
vectors-v2.json and is not qualification. Replay after writing.

Population contract: U is the named EXPECTED_* tuples below, frozen from the
slice-A case inventory; S is each JSON section's `name` projection. Identity is
compared in both directions, with duplicate/empty rejection, before case loops.
The generator is not U. A reviewer can plant U-only by extending a tuple and
S-only by adding a JSON case, without changing the other population.

This is a bounded fixture/replay tool, not a production verifier. It can compare
encoded fields with outer event fields, but cannot establish SQL workspace
ownership, principal role, receipt uniqueness, retained-store or liveness facts.
All durations (including defaults 17/29/43) are synthetic test data, not product
settings choices. Historic vectors.json and its producer are never rewritten.
"""

import argparse
import copy
import datetime
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
MAX_FILE_BYTES = 2_000_000
EXPECTED_ENVELOPES = (
    'envelope-canonical-hex-text', 'envelope-reordered-json-equivalent',
)
EXPECTED_EVIDENCE = (
    'collection-sql-microseconds', 'collection-generation-uint32-max',
    'policy-nullable-overrides', 'policy-explicit-to-equal-default',
    'policy-changed-default-snapshot',
)
EXPECTED_RECORDS = (
    'v2-collection', 'v2-collection-uint32-max', 'v2-policy-nullable',
    'v2-policy-provenance-change', 'v2-policy-changed-default',
    'historical-v1-key-released-absent-version',
    'historical-v1-key-released-explicit-version',
    'historical-v1-key-released-null-evidence',
)
EXPECTED_CHAINS = ('mixed-v1-v2-v1',)
EXPECTED_NEGATIVES = (
    'collection-kind-on-policy-event', 'policy-kind-on-collection-event',
    'v2-evidence-missing', 'v2-evidence-null', 'v2-evidence-empty',
    'v1-with-evidence', 'version-unknown', 'version-string', 'version-null',
    'version-downgrade-retaining-evidence', 'version-downgrade-dropping-evidence',
    'v2-dropped-field26-prefix-hash', 'v2-changed-evidence-stale-hash',
    'v2-changed-hash', 'collection-tenant-mismatch', 'collection-chain-mismatch',
    'collection-mandate-mismatch', 'collection-actor-mismatch',
    'collection-actor-kind-mismatch', 'collection-session-mismatch',
    'collection-generation-mismatch', 'collection-repurposed-receipt-slot',
    'collection-repurposed-head-slot', 'policy-chain-mismatch',
    'policy-actor-kind-mismatch', 'policy-mandate-slot-present',
    'collection-missing-field', 'collection-surplus-field',
    'collection-equal-sessions', 'collection-generation-zero',
    'collection-generation-overflow', 'collection-generation-leading-zero',
    'collection-generation-number', 'collection-end-millisecond-only',
    'collection-end-invalid-calendar', 'collection-uppercase-digest',
    'collection-null-field', 'collection-empty-field', 'collection-invalid-ulid',
    'collection-wrong-outcome', 'policy-missing-override', 'policy-empty-override',
    'policy-string-null-override', 'policy-zero-default',
    'policy-effective-mismatch', 'policy-identical-tuple',
    'policy-revision-overflow', 'policy-revision-leading-zero',
    'policy-surplus-setting', 'policy-setting-order',
    'evidence-uppercase-hex', 'evidence-odd-hex', 'evidence-prefixed-hex',
    'evidence-unknown-label', 'evidence-trailing-field',
    'evidence-leading-zero-frame', 'evidence-truncated-frame',
    'envelope-surplus-stage', 'envelope-missing-field', 'envelope-uppercase-enc',
    'envelope-wrong-ciphertext-length', 'envelope-wrong-purpose',
    'envelope-wrong-suite', 'envelope-string-version', 'envelope-empty-context',
    'envelope-decoded-bytes-instead-of-hex-text-digest',
    'collection-envelope-digest-mismatch', 'v2-unknown-field',
    'mixed-chain-broken-link', 'mixed-chain-empty',
)
EXPECTED_OLD_V1 = (
    'genesis: every optional field absent',
    'a cluster-scoped event with a full actor', 'every chained field populated',
    'seq is written without padding', 'object_count zero is present, not absent',
    'trailing zeros in the fraction are kept',
    'a custody event naming the individual wrap',
    'the boundary case the length prefix exists for',
    'a page of sealed notes the service answered a person with',
    'a delayed disclosure notice keeps the original act time',
    'a person marks a mandate record seen through its immediate predecessor',
)
# Literal known-byte sentinels live outside the fixture factory and --write.
# Changing framing/order/hex-text representation cannot be blessed by rewriting
# the JSON: replay must still agree with these frozen length/hash pairs.
KNOWN_SENTINELS = {
    'envelope-canonical-hex-text': (440, '7908f2ef5be241b921e8be9e335b82a6715732e7e9219eec0d94e61cb8f1819f'),
    'collection-sql-microseconds': (694, '2e2cf6c0bb9e29418768b6542e7218896f88770f7ef52966e957d0ce1579ff8e'),
    'collection-generation-uint32-max': (706, 'c345b35f28074065716d363c35d894063b3c53f5eaf4d961969163036d53f287'),
    'policy-nullable-overrides': (250, '49b099a81193ce6c5ba0f633b59d457f7fa452ee4eb8b2576f9613d770f12152'),
    'policy-explicit-to-equal-default': (246, '4a5cc0f816534f601d1ed8f44925b13b86ce6f41e56da3148b7b38e26a377e98'),
    'policy-changed-default-snapshot': (262, 'cc6a816c707fe7f15d41e08679f6a5d370a6076d66dbb48f0d40cc78abb231b4'),
    'v2-collection': (1672, '66a689abfb6022c0ec440cb1f76dfda22325262649a091cb3d15a33e4e579997'),
    'v2-policy-nullable': (752, 'ba632d628a4e9c400c3dd3994ad9a8576826b8775bfdf2128f86a0d9f65e5d3e'),
}
FIELDS = (
    'prev_hash', 'event_id', 'chain_key', 'seq', 'occurred_at', 'tenant_id',
    'cluster_id', 'event_type', 'actor_principal_id', 'actor_kind', 'session_id',
    'target_principal_id', 'node_id', 'commit_sha', 'prev_commit_sha', 'old_tier',
    'new_tier', 'receipt_id', 'block_reason', 'device_credential_id',
    'custodian_kind', 'dek_generation', 'object_count', 'shard_wrap_id',
    'key_wrap_id',
)
COLLECTION_FIELDS = (
    'receiptId', 'collectionId', 'releaseId', 'tenantId', 'mandateId', 'agentId',
    'agentSessionId', 'admittingSessionId', 'pairingId', 'recipientKeyDigest',
    'tier', 'endsAt', 'contextHash', 'envelopeDigest', 'dekGeneration', 'keyId',
    'head', 'outcome',
)
SETTINGS = ('pairingRequestSeconds', 'releaseWindowSeconds', 'sessionRecheckSeconds')
SNAPSHOT_FIELDS = ('oldOverride', 'newOverride', 'deploymentDefault', 'oldEffective', 'newEffective')
COLLECTION_LABEL = b'infocluster.audit.agent-key-collection.v1\n'
POLICY_LABEL = b'infocluster.audit.agent-key-release-policy-change.v1\n'
ENVELOPE_LABEL = b'infocluster.agent-key-release.envelope.v1\n'
COLLECTION_KIND = 'agent-key-collection-v1'
POLICY_KIND = 'agent-key-release-policy-change-v1'
ENVELOPE_FIELDS = ('v', 'purpose', 'suite', 'contextHash', 'enc', 'ciphertext')
ULID = re.compile(r'[0-7][0-9ABCDEFGHJKMNPQRSTVWXYZ]{25}\Z')
OLD_ULID = re.compile(r'[0-9ABCDEFGHJKMNPQRSTVWXYZ]{26}\Z')
DECIMAL = re.compile(r'(0|-?[1-9][0-9]*)\Z')
POSITIVE = re.compile(r'[1-9][0-9]*\Z')
TIMESTAMP = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z\Z')


class Reject(ValueError):
    def __init__(self, code, detail=''):
        super().__init__(code + (': ' + detail if detail else ''))
        self.code = code


def require(condition, code, detail=''):
    if not condition:
        raise Reject(code, detail)


def closed(value, names, code='closed-shape'):
    require(type(value) is dict, code, 'expected object')
    require(set(value) == set(names), code,
            'missing=' + repr(sorted(set(names) - set(value))) +
            ' surplus=' + repr(sorted(set(value) - set(names))))


def population(expected, rows, section):
    require(type(rows) is list and len(rows) > 0, 'population', section + ' empty/non-list')
    names = [row.get('name') if type(row) is dict else None for row in rows]
    require(all(type(name) is str for name in names), 'population', section + ' unnamed member')
    require(len(set(expected)) == len(expected), 'population', section + ' duplicate authority')
    require(len(set(names)) == len(names), 'population', section + ' duplicate selected member')
    missing, surplus = set(expected) - set(names), set(names) - set(expected)
    require(not missing and not surplus, 'population',
            section + ' missing=' + repr(sorted(missing)) + ' surplus=' + repr(sorted(surplus)))


def frame(value):
    if value is None:
        return b'-'
    require(type(value) is str, 'frame-value', 'text or SQL NULL required')
    raw = value.encode('utf-8')
    return b'+' + str(len(raw)).encode('ascii') + b':' + raw


def unframe(raw, label, count):
    require(raw.startswith(label), 'evidence-label')
    at, values = len(label), []
    while at < len(raw):
        if raw[at:at + 1] == b'-':
            values.append(None)
            at += 1
            continue
        require(raw[at:at + 1] == b'+', 'evidence-frame')
        colon = raw.find(b':', at + 1)
        require(colon >= 0, 'evidence-frame')
        digits = raw[at + 1:colon]
        require(re.fullmatch(rb'0|[1-9][0-9]*', digits) is not None, 'evidence-frame')
        require(len(digits) <= 7, 'evidence-frame', 'fixture frame too large')
        size = int(digits)
        end = colon + 1 + size
        require(end <= len(raw), 'evidence-frame', 'truncated value')
        try:
            values.append(raw[colon + 1:end].decode('utf-8', errors='strict'))
        except UnicodeDecodeError as error:
            raise Reject('evidence-frame', 'invalid UTF-8') from error
        at = end
    require(len(values) == count, 'evidence-field-count', str(len(values)))
    return values


def hextext(value, size, code='hex-form'):
    require(type(value) is str and re.fullmatch('[0-9a-f]{' + str(size) + '}', value) is not None, code)
    return value


def positive(value, maximum, code='positive-decimal'):
    require(type(value) is str and POSITIVE.fullmatch(value) is not None, code)
    require(int(value) <= maximum, code, 'overflow')
    return value


def timestamp(value, code='timestamp'):
    require(type(value) is str and TIMESTAMP.fullmatch(value) is not None, code)
    try:
        # datetime preserves all six SQL microsecond digits; no JS Date path.
        datetime.datetime.strptime(value, '%Y-%m-%dT%H:%M:%S.%fZ')
    except ValueError as error:
        raise Reject(code, 'invalid Gregorian instant') from error
    return value


def collection_values(fields):
    closed(fields, COLLECTION_FIELDS)
    for key in COLLECTION_FIELDS[:9]:
        require(type(fields[key]) is str and ULID.fullmatch(fields[key]) is not None, 'collection-ulid', key)
    for key in ('recipientKeyDigest', 'contextHash', 'envelopeDigest', 'keyId'):
        hextext(fields[key], 64)
    hextext(fields['head'], 40)
    require(fields['tier'] in ('read-only', 'read-write'), 'collection-tier')
    timestamp(fields['endsAt'])
    positive(fields['dekGeneration'], 4294967295)
    require(fields['agentSessionId'] != fields['admittingSessionId'], 'collection-sessions')
    require(fields['outcome'] == 'opened-reported', 'collection-outcome')
    return [fields[key] for key in COLLECTION_FIELDS]


def policy_values(fields):
    closed(fields, ('tenantId', 'workspaceId', 'policyRevision', 'settings'))
    for key in ('tenantId', 'workspaceId'):
        require(type(fields[key]) is str and ULID.fullmatch(fields[key]) is not None, 'policy-ulid')
    positive(fields['policyRevision'], 9007199254740991)
    closed(fields['settings'], SETTINGS)
    values = [fields[key] for key in ('tenantId', 'workspaceId', 'policyRevision')]
    changed = False
    for name in SETTINGS:
        snapshot = fields['settings'][name]
        closed(snapshot, SNAPSHOT_FIELDS)
        for key in SNAPSHOT_FIELDS:
            value = snapshot[key]
            if key in ('oldOverride', 'newOverride') and value is None:
                continue
            positive(value, 2147483647)
        for prefix in ('old', 'new'):
            override = snapshot[prefix + 'Override']
            effective = snapshot['deploymentDefault'] if override is None else override
            require(snapshot[prefix + 'Effective'] == effective, 'policy-effective', name)
        changed = changed or snapshot['oldOverride'] != snapshot['newOverride']
        values.extend([name] + [snapshot[key] for key in SNAPSHOT_FIELDS])
    require(changed, 'policy-no-change', 'identical PUT creates no event')
    return values


def encode_evidence(value):
    closed(value, ('kind', 'fields'))
    if value['kind'] == COLLECTION_KIND:
        return COLLECTION_LABEL + b''.join(map(frame, collection_values(value['fields'])))
    require(value['kind'] == POLICY_KIND, 'evidence-kind')
    return POLICY_LABEL + b''.join(map(frame, policy_values(value['fields'])))


def decode_evidence(value):
    require(type(value) is str and len(value) > 0 and len(value) % 2 == 0 and
            re.fullmatch(r'[0-9a-f]+', value) is not None, 'evidence-hex')
    raw = bytes.fromhex(value)
    if raw.startswith(COLLECTION_LABEL):
        values = unframe(raw, COLLECTION_LABEL, 18)
        fields = dict(zip(COLLECTION_FIELDS, values))
        collection_values(fields)
        return {'kind': COLLECTION_KIND, 'fields': fields}
    require(raw.startswith(POLICY_LABEL), 'evidence-label')
    values = unframe(raw, POLICY_LABEL, 21)
    fields = dict(zip(('tenantId', 'workspaceId', 'policyRevision'), values[:3]))
    settings = {}
    for index, name in enumerate(SETTINGS):
        start = 3 + index * 6
        require(values[start] == name, 'policy-setting-order')
        settings[name] = dict(zip(SNAPSHOT_FIELDS, values[start + 1:start + 6]))
    fields['settings'] = settings
    policy_values(fields)
    return {'kind': POLICY_KIND, 'fields': fields}


def envelope_bytes(value):
    closed(value, ENVELOPE_FIELDS)
    require(type(value['v']) is int and value['v'] == 1, 'envelope-version')
    require(value['purpose'] == 'human-present-release', 'envelope-purpose')
    require(value['suite'] == '0020-0001-0002', 'envelope-suite')
    for key, size in (('contextHash', 64), ('enc', 64), ('ciphertext', 210)):
        hextext(value[key], size, 'envelope-hex')
    return ENVELOPE_LABEL + b''.join(frame(str(value[key])) for key in ENVELOPE_FIELDS)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def check_envelope_binding(evidence, envelope):
    fields = evidence['fields']
    require(evidence['kind'] == COLLECTION_KIND, 'evidence-kind')
    require(fields['contextHash'] == envelope['contextHash'] and
            fields['envelopeDigest'] == sha(envelope_bytes(envelope)), 'envelope-binding')


def event_value(key, value):
    if value is None:
        return None
    if key in ('seq', 'dek_generation', 'object_count'):
        require(type(value) in (int, str), 'event-integer', key)
        if type(value) is int:
            require(abs(value) <= 9007199254740991, 'event-integer', 'unsafe JSON number')
            return str(value)
        require(DECIMAL.fullmatch(value) is not None, 'event-integer', key)
        return value
    require(type(value) is str, 'event-string', key)
    if key in ('prev_hash',):
        hextext(value, 64)
    elif key in ('commit_sha', 'prev_commit_sha'):
        hextext(value, 40)
    elif key == 'occurred_at':
        timestamp(value)
    elif key not in ('event_type', 'actor_kind', 'old_tier', 'new_tier', 'block_reason', 'custodian_kind'):
        require(OLD_ULID.fullmatch(value) is not None, 'event-ulid', key)
    return value


def event_bytes(event):
    require(type(event) is dict, 'event-shape')
    version = event.get('chain_format_version', 1)
    require(type(version) is int and version in (1, 2), 'event-version')
    values = {key: event_value(key, event.get(key)) for key in FIELDS}
    for key in ('event_id', 'chain_key', 'seq', 'occurred_at', 'tenant_id', 'event_type'):
        require(values[key] is not None, 'event-required', key)
    require(0 <= int(values['seq']) <= 9007199254740991, 'event-seq')
    require((int(values['seq']) == 0) == (values['prev_hash'] is None), 'event-genesis')
    raw = ('infocluster.audit.v' + str(version) + '\n').encode() + b''.join(frame(values[key]) for key in FIELDS)
    if version == 1:
        require(event.get('evidence') is None, 'v1-evidence', 'historical v1 has no non-NULL evidence')
        return raw
    require(set(event) <= set(FIELDS) | {'chain_format_version', 'evidence', 'hash', 'recorded_at'}, 'v2-unknown-field')
    require('evidence' in event and event['evidence'] is not None and event['evidence'] != '', 'v2-evidence-required')
    decoded = decode_evidence(event['evidence'])
    fields = decoded['fields']
    if decoded['kind'] == COLLECTION_KIND:
        require(event['event_type'] == 'key.released', 'event-evidence-pair')
        bindings = {'tenant_id': 'tenantId', 'cluster_id': 'mandateId', 'chain_key': 'mandateId',
                    'actor_principal_id': 'agentId', 'session_id': 'agentSessionId', 'dek_generation': 'dekGeneration'}
        require(event.get('actor_kind') == 'agent', 'event-evidence-binding', 'actor_kind')
    else:
        require(event['event_type'] == 'workspace.agent_key_release_policy_changed', 'event-evidence-pair')
        bindings = {'tenant_id': 'tenantId', 'chain_key': 'tenantId'}
        require(event.get('actor_kind') == 'human' and event.get('actor_principal_id') is not None,
                'event-evidence-binding', 'human actor')
        require(event.get('cluster_id') is None, 'event-evidence-binding', 'policy cluster')
    for outer, inner in bindings.items():
        require(values[outer] == fields[inner], 'event-evidence-binding', outer)
    meaningful = set(bindings) | {'actor_kind', 'actor_principal_id', 'prev_hash', 'event_id', 'seq', 'occurred_at', 'event_type'}
    for key in FIELDS:
        if key not in meaningful:
            require(values[key] is None, 'event-unrelated-slot', key)
    return raw + frame(event['evidence'])


def verify_event(event):
    raw = event_bytes(event)
    hextext(event.get('hash'), 64)
    require(sha(raw) == event['hash'], 'hash-mismatch')
    return raw


def verify_chain(records, expected_head):
    require(type(records) is list and len(records) > 0, 'chain-empty')
    previous = None
    for event in records:
        verify_event(event)
        if previous is not None:
            require(event['chain_key'] == previous['chain_key'] and int(event['seq']) == int(previous['seq']) + 1,
                    'chain-order')
            require(event['prev_hash'] == previous['hash'], 'chain-link')
        previous = event
    require(previous['hash'] == expected_head, 'chain-head')


def no_duplicate_keys(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, 'json-duplicate-key', key)
        value[key] = item
    return value


def load_json(text):
    return json.loads(text, object_pairs_hook=no_duplicate_keys,
                      parse_constant=lambda value: (_ for _ in ()).throw(Reject('json-nonfinite', value)))


def load_path(path):
    require(path.stat().st_size <= MAX_FILE_BYTES, 'fixture-too-large')
    return load_json(path.read_text(encoding='utf-8'))


def known(raw):
    return {'canonical': raw.decode('utf-8'), 'canonicalHex': raw.hex(), 'canonicalBytes': len(raw), 'hash': sha(raw)}


def compare_known(case, raw):
    for key, value in known(raw).items():
        require(case.get(key) == value, 'known-byte-mismatch', case['name'] + ' ' + key)


def make_fixtures():
    """Explicit fixture writer. Never called by ordinary replay."""
    def uid(number):
        return '000000000000000000000000' + f'{number:02d}'

    envelope = {'v': 1, 'purpose': 'human-present-release', 'suite': '0020-0001-0002',
                'contextHash': 'ab' * 32, 'enc': bytes(range(32)).hex(),
                'ciphertext': bytes(range(105)).hex()}
    envelopes = [dict(name='envelope-canonical-hex-text', input=envelope, **known(envelope_bytes(envelope)))]
    reordered = dict(reversed(list(envelope.items())))
    equivalent_json = json.dumps(reordered, indent=2).replace('human-present-release', 'human-present-\\u0072elease')
    envelopes.append(dict(name='envelope-reordered-json-equivalent', inputJson=equivalent_json,
                          **known(envelope_bytes(envelope))))
    collection = {'receiptId': uid(1), 'collectionId': uid(2), 'releaseId': uid(3), 'tenantId': uid(4),
                  'mandateId': uid(5), 'agentId': uid(6), 'agentSessionId': uid(7),
                  'admittingSessionId': uid(8), 'pairingId': uid(9), 'recipientKeyDigest': 'cd' * 32,
                  'tier': 'read-only', 'endsAt': '2028-02-29T12:34:56.123456Z',
                  'contextHash': envelope['contextHash'], 'envelopeDigest': sha(envelope_bytes(envelope)),
                  'dekGeneration': '1', 'keyId': 'ef' * 32, 'head': '12' * 20, 'outcome': 'opened-reported'}
    collection_max = dict(collection, dekGeneration='4294967295', tier='read-write',
                          endsAt='2028-02-29T12:34:56.500000Z')
    def snapshot(old, new, default):
        return {'oldOverride': old, 'newOverride': new, 'deploymentDefault': default,
                'oldEffective': default if old is None else old, 'newEffective': default if new is None else new}
    policy = {'tenantId': uid(4), 'workspaceId': uid(10), 'policyRevision': '1', 'settings': {
        SETTINGS[0]: snapshot(None, '19', '17'), SETTINGS[1]: snapshot(None, None, '29'),
        SETTINGS[2]: snapshot('47', None, '43')}}
    provenance = copy.deepcopy(policy)
    provenance['policyRevision'] = '2'
    provenance['settings'] = {SETTINGS[0]: snapshot('17', None, '17'),
                              SETTINGS[1]: snapshot(None, None, '29'), SETTINGS[2]: snapshot(None, None, '43')}
    changed_default = copy.deepcopy(policy)
    changed_default['policyRevision'] = '9007199254740991'
    changed_default['settings'] = {SETTINGS[0]: snapshot(None, '23', '19'),
                                  SETTINGS[1]: snapshot(None, None, '31'), SETTINGS[2]: snapshot(None, None, '47')}
    evidence_inputs = [
        ('collection-sql-microseconds', COLLECTION_KIND, collection),
        ('collection-generation-uint32-max', COLLECTION_KIND, collection_max),
        ('policy-nullable-overrides', POLICY_KIND, policy),
        ('policy-explicit-to-equal-default', POLICY_KIND, provenance),
        ('policy-changed-default-snapshot', POLICY_KIND, changed_default),
    ]
    evidence = []
    for name, kind, fields in evidence_inputs:
        value = {'kind': kind, 'fields': fields}
        raw = encode_evidence(value)
        evidence.append(dict(name=name, input=value, evidence=raw.hex(), **known(raw)))

    def event(payload=None, serial=20, seq=0, previous=None):
        result = dict.fromkeys(FIELDS)
        result.update(event_id=uid(serial), chain_key=uid(5), seq=seq, prev_hash=previous,
                      tenant_id=uid(4), occurred_at='2028-02-29T12:34:55.987654Z',
                      cluster_id=uid(5), event_type='key.released', actor_kind='agent',
                      actor_principal_id=uid(6), session_id=uid(7), dek_generation=1)
        if payload:
            result['chain_format_version'] = 2
            result['evidence'] = encode_evidence(payload).hex()
            if payload['kind'] == COLLECTION_KIND:
                result['dek_generation'] = payload['fields']['dekGeneration']
            else:
                result.update(chain_key=uid(4), cluster_id=None, event_type='workspace.agent_key_release_policy_changed',
                              actor_kind='human', actor_principal_id=uid(11), session_id=None, dek_generation=None)
        result['hash'] = sha(event_bytes(result))
        return result
    records = []
    record_names = ('v2-collection', 'v2-collection-uint32-max', 'v2-policy-nullable',
                    'v2-policy-provenance-change', 'v2-policy-changed-default')
    for index, evidence_case in enumerate(evidence):
        value = event(evidence_case['input'], 20 + index)
        records.append(dict(name=record_names[index], record=value, **known(event_bytes(value))))
    historical = event()
    records.append(dict(name='historical-v1-key-released-absent-version', record=historical,
                        **known(event_bytes(historical))))
    explicit = dict(historical, chain_format_version=1)
    records.append(dict(name='historical-v1-key-released-explicit-version', record=explicit,
                        **known(event_bytes(explicit))))
    first = event(serial=30)
    first.update(event_type='cluster.created', actor_kind='human', actor_principal_id=uid(11), session_id=None,
                 dek_generation=None)
    first['hash'] = sha(event_bytes(first))
    second = event(evidence[0]['input'], serial=31, seq=1, previous=first['hash'])
    third = event(serial=32, seq=2, previous=second['hash'])
    third.update(event_type='audit.exported', actor_kind='human', actor_principal_id=uid(11), session_id=None,
                 dek_generation=None, chain_format_version=1)
    third['hash'] = sha(event_bytes(third))
    historical_null = dict(historical, evidence=None)
    records.append(dict(name='historical-v1-key-released-null-evidence', record=historical_null,
                        **known(event_bytes(historical_null))))
    chains = [{'name': 'mixed-v1-v2-v1', 'records': [first, second, third], 'expectedHead': third['hash']}]
    negatives = []
    def negative(name, operation, value, error):
        negatives.append({'name': name, 'operation': operation, 'input': copy.deepcopy(value), 'expectedError': error})
    def bad_event(name, source, changes, error, drop=()):
        value = copy.deepcopy(source)
        value.update(changes)
        for key in drop:
            del value[key]
        negative(name, 'record', value, error)
    c, p = records[0]['record'], records[2]['record']
    bad_event('collection-kind-on-policy-event', c, {'event_type': p['event_type']}, 'event-evidence-pair')
    bad_event('policy-kind-on-collection-event', p, {'event_type': c['event_type']}, 'event-evidence-pair')
    bad_event('v2-evidence-missing', c, {}, 'v2-evidence-required', ('evidence',))
    for value, suffix in ((None, 'null'), ('', 'empty')):
        bad_event('v2-evidence-' + suffix, c, {'evidence': value}, 'v2-evidence-required')
    bad_event('v1-with-evidence', c, {'chain_format_version': 1}, 'v1-evidence')
    for value, suffix in ((3, 'unknown'), ('2', 'string'), (None, 'null')):
        bad_event('version-' + suffix, c, {'chain_format_version': value}, 'event-version')
    bad_event('version-downgrade-retaining-evidence', c, {'chain_format_version': 1}, 'v1-evidence')
    bad_event('version-downgrade-dropping-evidence', c, {'chain_format_version': 1}, 'hash-mismatch', ('evidence',))
    prefix = b'infocluster.audit.v2\n' + b''.join(frame(event_value(key, c.get(key))) for key in FIELDS)
    bad_event('v2-dropped-field26-prefix-hash', c, {'hash': sha(prefix)}, 'hash-mismatch')
    changed = copy.deepcopy(evidence[0]['input'])
    changed['fields']['head'] = '34' * 20
    bad_event('v2-changed-evidence-stale-hash', c, {'evidence': encode_evidence(changed).hex()}, 'hash-mismatch')
    bad_event('v2-changed-hash', c, {'hash': '00' * 32}, 'hash-mismatch')
    for name, key, value in (
        ('tenant', 'tenant_id', uid(12)), ('chain', 'chain_key', uid(12)),
        ('mandate', 'cluster_id', uid(12)), ('actor', 'actor_principal_id', uid(12)),
        ('actor-kind', 'actor_kind', 'human'), ('session', 'session_id', uid(12)),
        ('generation', 'dek_generation', 2)):
        bad_event('collection-' + name + '-mismatch', c, {key: value}, 'event-evidence-binding')
    bad_event('collection-repurposed-receipt-slot', c, {'receipt_id': collection['receiptId']}, 'event-unrelated-slot')
    bad_event('collection-repurposed-head-slot', c, {'commit_sha': collection['head']}, 'event-unrelated-slot')
    bad_event('policy-chain-mismatch', p, {'chain_key': uid(12)}, 'event-evidence-binding')
    bad_event('policy-actor-kind-mismatch', p, {'actor_kind': 'agent'}, 'event-evidence-binding')
    bad_event('policy-mandate-slot-present', p, {'cluster_id': uid(5)}, 'event-evidence-binding')
    def bad_fields(name, source, changes, error, drop=()):
        value = copy.deepcopy(source)
        value['fields'].update(changes)
        for key in drop:
            del value['fields'][key]
        negative(name, 'evidence-object', value, error)
    base = evidence[0]['input']
    bad_fields('collection-missing-field', base, {}, 'closed-shape', ('receiptId',))
    bad_fields('collection-surplus-field', base, {'extra': 'x'}, 'closed-shape')
    bad_fields('collection-equal-sessions', base, {'admittingSessionId': collection['agentSessionId']}, 'collection-sessions')
    for value, suffix in (('0', 'zero'), ('4294967296', 'overflow'), ('01', 'leading-zero'), (1, 'number')):
        bad_fields('collection-generation-' + suffix, base, {'dekGeneration': value}, 'positive-decimal')
    bad_fields('collection-end-millisecond-only', base, {'endsAt': '2028-02-29T12:34:56.123Z'}, 'timestamp')
    bad_fields('collection-end-invalid-calendar', base, {'endsAt': '2027-02-29T12:34:56.123456Z'}, 'timestamp')
    bad_fields('collection-uppercase-digest', base, {'contextHash': 'AB' * 32}, 'hex-form')
    bad_fields('collection-null-field', base, {'releaseId': None}, 'collection-ulid')
    bad_fields('collection-empty-field', base, {'releaseId': ''}, 'collection-ulid')
    bad_fields('collection-invalid-ulid', base, {'releaseId': '8' + uid(3)[1:]}, 'collection-ulid')
    bad_fields('collection-wrong-outcome', base, {'outcome': 'collected'}, 'collection-outcome')
    policy_base = evidence[2]['input']
    def bad_policy(name, change, error):
        value = copy.deepcopy(policy_base)
        change(value['fields'])
        negative(name, 'evidence-object', value, error)
    bad_policy('policy-missing-override', lambda f: f['settings'][SETTINGS[0]].pop('oldOverride'), 'closed-shape')
    for value, suffix in (('', 'empty'), ('null', 'string-null')):
        bad_policy('policy-' + suffix + '-override', lambda f, v=value: f['settings'][SETTINGS[0]].update(oldOverride=v), 'positive-decimal')
    bad_policy('policy-zero-default', lambda f: f['settings'][SETTINGS[0]].update(deploymentDefault='0'), 'positive-decimal')
    bad_policy('policy-effective-mismatch', lambda f: f['settings'][SETTINGS[0]].update(newEffective='18'), 'policy-effective')
    identical = copy.deepcopy(evidence[3]['input'])
    identical['fields']['settings'][SETTINGS[0]] = snapshot(None, None, '17')
    negative('policy-identical-tuple', 'evidence-object', identical, 'policy-no-change')
    bad_policy('policy-revision-overflow', lambda f: f.update(policyRevision='9007199254740992'), 'positive-decimal')
    bad_policy('policy-revision-leading-zero', lambda f: f.update(policyRevision='01'), 'positive-decimal')
    bad_policy('policy-surplus-setting', lambda f: f['settings'].update(cleanupSeconds=snapshot(None, None, '13')), 'closed-shape')
    policy_raw = encode_evidence(policy_base)
    policy_swapped = policy_raw.replace(b'pairingRequestSeconds', b'xxxxxxRequestSecondsx', 1)
    negative('policy-setting-order', 'evidence-hex', policy_swapped.hex(), 'policy-setting-order')
    raw = encode_evidence(base)
    for value, suffix in ((raw.hex().upper(), 'uppercase-hex'), (raw.hex()[:-1], 'odd-hex'), ('0x' + raw.hex(), 'prefixed-hex')):
        negative('evidence-' + suffix, 'evidence-hex', value, 'evidence-hex')
    negative('evidence-unknown-label', 'evidence-hex', raw.replace(COLLECTION_LABEL, b'unknown\n', 1).hex(), 'evidence-label')
    negative('evidence-trailing-field', 'evidence-hex', (raw + frame('extra')).hex(), 'evidence-field-count')
    negative('evidence-leading-zero-frame', 'evidence-hex', raw.replace(b'+26:', b'+026:', 1).hex(), 'evidence-frame')
    negative('evidence-truncated-frame', 'evidence-hex', raw[:-1].hex(), 'evidence-frame')
    def bad_envelope(name, changes, error, drop=()):
        value = dict(envelope, **changes)
        for key in drop:
            del value[key]
        negative(name, 'envelope', value, error)
    bad_envelope('envelope-surplus-stage', {'stage': 'release'}, 'closed-shape')
    bad_envelope('envelope-missing-field', {}, 'closed-shape', ('enc',))
    bad_envelope('envelope-uppercase-enc', {'enc': envelope['enc'].upper()}, 'envelope-hex')
    bad_envelope('envelope-wrong-ciphertext-length', {'ciphertext': '00' * 104}, 'envelope-hex')
    bad_envelope('envelope-wrong-purpose', {'purpose': 'agent-release'}, 'envelope-purpose')
    bad_envelope('envelope-wrong-suite', {'suite': '0020-0001-0001'}, 'envelope-suite')
    bad_envelope('envelope-string-version', {'v': '1'}, 'envelope-version')
    bad_envelope('envelope-empty-context', {'contextHash': ''}, 'envelope-hex')
    # Wrong transcript: framing decoded hex bytes, rather than the mandated hex TEXT.
    wrong = ENVELOPE_LABEL + frame('1') + frame('human-present-release') + frame('0020-0001-0002')
    for key in ('contextHash', 'enc', 'ciphertext'):
        value = bytes.fromhex(envelope[key])
        wrong += b'+' + str(len(value)).encode() + b':' + value
    negative('envelope-decoded-bytes-instead-of-hex-text-digest', 'envelope-digest',
             {'envelope': envelope, 'claimedDigest': sha(wrong)}, 'envelope-digest')
    mismatch = copy.deepcopy(base)
    mismatch['fields']['envelopeDigest'] = '00' * 32
    negative('collection-envelope-digest-mismatch', 'envelope-binding',
             {'evidence': mismatch, 'envelope': envelope}, 'envelope-binding')
    bad_event('v2-unknown-field', c, {'unknown': 'extra'}, 'v2-unknown-field')
    broken = copy.deepcopy(chains[0])
    broken['records'][2]['prev_hash'] = '00' * 32
    broken['records'][2]['hash'] = sha(event_bytes(broken['records'][2]))
    broken['expectedHead'] = broken['records'][2]['hash']
    negative('mixed-chain-broken-link', 'chain', broken, 'chain-link')
    negative('mixed-chain-empty', 'chain', {'records': [], 'expectedHead': third['hash']}, 'chain-empty')
    return {'format': 'infocluster.audit.v2.independent-fixtures.v1', 'scopeKey': '#2293',
            'note': 'Synthetic fixed test inputs. Deployment defaults 17/29/43 and changed snapshots are test data, not product choices. Frozen v1 vectors are separately replayed, never rewritten.',
            'envelopes': envelopes, 'evidence': evidence, 'records': records, 'chains': chains, 'negatives': negatives}


def run_negative(case):
    value, operation = case['input'], case['operation']
    if operation == 'record':
        verify_event(value)
    elif operation == 'evidence-object':
        encode_evidence(value)
    elif operation == 'evidence-hex':
        decode_evidence(value)
    elif operation == 'envelope':
        envelope_bytes(value)
    elif operation == 'envelope-digest':
        require(sha(envelope_bytes(value['envelope'])) == value['claimedDigest'], 'envelope-digest')
    elif operation == 'envelope-binding':
        encode_evidence(value['evidence'])
        check_envelope_binding(value['evidence'], value['envelope'])
    elif operation == 'chain':
        verify_chain(value['records'], value['expectedHead'])
    else:
        raise Reject('negative-operation', repr(operation))


def population_controls():
    # Independent literal names; do not call the case factory or its selector.
    authority = ('control-alpha', 'control-beta')
    selected = [{'name': 'control-alpha'}, {'name': 'control-beta'}]
    plants = (
        ('U-only', authority + ('control-missing',), selected),
        ('S-only', authority, selected + [{'name': 'control-surplus'}]),
        ('empty', authority, []),
        ('missing', authority, [{'name': 'control-alpha'}]),
        ('duplicate', authority, selected + [{'name': 'control-alpha'}]),
    )
    observed = []
    for name, expected, rows in plants:
        try:
            population(expected, rows, name)
        except Reject as error:
            require(error.code == 'population', 'population-control', str(error))
            observed.append(name)
        else:
            raise Reject('population-control-accepted', name)
    require(set(observed) == {'U-only', 'S-only', 'empty', 'missing', 'duplicate'}, 'population-control-count')
    return len(observed)


def replay(document, old):
    require(document.get('format') == 'infocluster.audit.v2.independent-fixtures.v1', 'fixture-format')
    sections = (('envelopes', EXPECTED_ENVELOPES), ('evidence', EXPECTED_EVIDENCE),
                ('records', EXPECTED_RECORDS), ('chains', EXPECTED_CHAINS), ('negatives', EXPECTED_NEGATIVES))
    for section, expected in sections:
        population(expected, document.get(section), section)
    population(EXPECTED_OLD_V1, old.get('vectors'), 'frozen-v1')
    executed = {section: [] for section, _ in sections}
    for case in document['envelopes']:
        value = case['input'] if 'input' in case else load_json(case['inputJson'])
        compare_known(case, envelope_bytes(value))
        executed['envelopes'].append(case['name'])
    first_envelope = next(case['input'] for case in document['envelopes']
                          if case['name'] == 'envelope-canonical-hex-text')
    for case in document['evidence']:
        raw = encode_evidence(case['input'])
        compare_known(case, raw)
        require(raw.hex() == case['evidence'], 'evidence-byte-mismatch', case['name'])
        require(decode_evidence(case['evidence']) == case['input'], 'evidence-roundtrip', case['name'])
        if case['input']['kind'] == COLLECTION_KIND:
            check_envelope_binding(case['input'], first_envelope)
        executed['evidence'].append(case['name'])
    for case in document['records']:
        compare_known(case, verify_event(case['record']))
        executed['records'].append(case['name'])
    for case in document['chains']:
        verify_chain(case['records'], case['expectedHead'])
        require([record.get('chain_format_version', 1) for record in case['records']] == [1, 2, 1], 'mixed-chain-versions')
        executed['chains'].append(case['name'])
    for case in document['negatives']:
        try:
            run_negative(case)
        except Reject as error:
            require(error.code == case['expectedError'], 'negative-wrong-rejection',
                    case['name'] + ' expected=' + case['expectedError'] + ' actual=' + str(error))
        else:
            raise Reject('negative-accepted', case['name'])
        executed['negatives'].append(case['name'])
    sentinel_rows = [case for section in ('envelopes', 'evidence', 'records')
                     for case in document[section] if case['name'] in KNOWN_SENTINELS]
    population(tuple(KNOWN_SENTINELS), sentinel_rows, 'known-sentinels')
    for case in sentinel_rows:
        require((case['canonicalBytes'], case['hash']) == KNOWN_SENTINELS[case['name']],
                'literal-sentinel-mismatch', case['name'])
    old_executed = []
    for case in old['vectors']:
        raw = event_bytes(case['fields'])
        require(raw.decode('utf-8') == case['canonical'] and len(raw) == case['canonicalBytes'] and sha(raw) == case['hash'],
                'historical-v1-mismatch', case['name'])
        old_executed.append(case['name'])
    # Execution identities are asserted outside the individual selected loops.
    for section, expected in sections:
        population(expected, [{'name': name} for name in executed[section]], section + '-executed')
    population(EXPECTED_OLD_V1, [{'name': name} for name in old_executed], 'frozen-v1-executed')
    count = sum(len(names) for names in executed.values()) + len(old_executed)
    controls = population_controls()
    print('PASS independent replay: ' + ', '.join(section + '=' + str(len(executed[section])) for section, _ in sections) +
          ', frozen-v1=' + str(len(old_executed)) + ', cases=' + str(count) + ', population-plants=' + str(controls))
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='explicitly replace fixture file; does not qualify/replay it')
    parser.add_argument('--fixtures', type=Path, default=HERE / 'vectors-v2.json', help='frozen fixture path to replay')
    args = parser.parse_args()
    if args.write:
        require(args.fixtures.resolve() == HERE / 'vectors-v2.json', 'write-path', 'only the adjacent fixture may be written')
        args.fixtures.write_text(json.dumps(make_fixtures(), indent=2, ensure_ascii=True) + '\n', encoding='utf-8')
        print('WROTE ' + str(args.fixtures) + '; not qualification: run replay without --write')
        return
    replay(load_path(args.fixtures), load_path(HERE / 'vectors.json'))


if __name__ == '__main__':
    try:
        main()
    except (Reject, OSError, json.JSONDecodeError) as error:
        print('FAIL independent replay: ' + str(error), file=sys.stderr)
        sys.exit(1)

"""Native bounded TokenStore with actual IDs, owners and complete policy sets.

All collection operations and metadata live in HIA bytes. The published
`token_transition` performs every per-record lifecycle decision. HIA supplies
exact-size owned request/record buffers, and only commits successful results.
The full store is admitted before mutation, including revoke_entity scans.

Store = 16-byte HTS1 header + capacity bytes. Header: magic at 0, capacity:u32
at 4, used:u32 at 8, count:u32 at 12 (all LE). Capacity is 0..1048560 bytes;
count is at most 128. Used packed records are in strict TokenId byte order;
all unused bytes are zero. Each record has an 8-byte metadata header:
token_id_len:u8, entity_id_len:u8, policy_count:u16, policy_bytes:u32; the next
40 bytes are exactly the existing token record wire (present/revoked/renewable,
reserved:5, issued_at/expires_at/generation/revoked_at:u64). Token and entity
ID bytes follow at 48, then policy entries (length:u8 + ID bytes). Policy sets
have 0..64 IDs, each at most 64 bytes, in strict lexical order with no repeats.
Every stored record is present; generation is nonzero; absent revocation has
zero timestamp. The original code permits earlier clocks and expires<issued.

Request = 4320 bytes. Header: operation:u8 (issue/validate/renew/revoke/
revoke_entity = 1..5), renewable:u8, token_id_len:u8, entity_id_len:u8,
policy_count:u16, reserved:2, now:u64, ttl:u64, policy_bytes:u32, reserved:4.
Token ID[64] starts at 32, entity ID[64] at 96, policy bytes[4160] at 160.
Padding and unused metadata are zero. Token ID is used by ops 1..4; entity by
ops 1 and 5; policy set by op 1. The bool/ttl values for operations without
those parameters are accepted but ignored, matching the existing kernel.
Required IDs and policies use original domain validation. Domain errors are
4096 | (DomainError ordinal + 1); a noncanonical policy set is InvalidWire.

Output = 4352 bytes. Kind:u8 at 0 (unit=0, view=1, count=2), zeros at 1..7,
payload_len:u32 at 8, zeros at 12..15. View payload is the complete selected
record wire, including its correlated TokenId, full entity/policy metadata and
all lifecycle bytes (successful views are unrevoked). Count payload is u64.
Success zero-pads the output; failure preserves both store and output.
Original errors are 1 InvalidTtl, 2 DuplicateToken, 3 MissingToken, 4 Revoked,
5 Expired, 6 NotRenewable. Profile errors are 7 InvalidWire and 8 Capacity.
Capacity is considered only after the original lifecycle result succeeds.
This explicitly bounded profile does not replace unbounded BTreeMap/BTreeSet
capacity, TokenId debug formatting, or the production service integration.
"""
from __future__ import annotations

from pathlib import Path
import struct
import unittest

from hia.tests.test_token import record as lifecycle_record
from hia.tools.native import NativeModule

ROOT = Path(__file__).resolve().parents[2]
SOURCES = [ROOT / 'hia/src' / name for name in ('domain.hepta', 'token.hepta', 'token_store.hepta')]
REQUEST_SIZE, OUTPUT_SIZE, MAX_CAPACITY = 4320, 4352, 1048560
MAX_U64 = (1 << 64) - 1
SENTINEL = bytes([0xA5]) * OUTPUT_SIZE


def raw(value):
    return value.encode() if isinstance(value, str) else bytes(value)


def policies_wire(policies=(), *, canonical=True):
    values = [raw(value) for value in policies]
    if canonical:
        values.sort()
    return values, b''.join(bytes([len(value)]) + value for value in values)


def request(op, token_id=b'', entity_id=b'', policies=(), *, now=0, ttl=0, renewable=False, canonical=True):
    token_id, entity_id = map(raw, (token_id, entity_id))
    policies, payload = policies_wire(policies, canonical=canonical)
    if len(token_id) > 64 or len(entity_id) > 64 or len(payload) > 4160:
        raise ValueError('Request field exceeds its byte extent')
    out = bytearray(REQUEST_SIZE)
    struct.pack_into('<BBBBH2xQQI4x', out, 0, op, int(renewable), len(token_id), len(entity_id),
                     len(policies), now, ttl, len(payload))
    for offset, value in ((32, token_id), (96, entity_id), (160, payload)):
        out[offset:offset + len(value)] = value
    return bytes(out)


def record(token_id='t', entity_id='alice', policies=(), *, issued=10, expires=20, generation=1,
           renewable=True, revoked_at=None, canonical=True):
    token_id, entity_id = map(raw, (token_id, entity_id))
    policies, payload = policies_wire(policies, canonical=canonical)
    return (struct.pack('<BBHI', len(token_id), len(entity_id), len(policies), len(payload))
            + lifecycle_record(issued, expires, generation, renewable, revoked_at)
            + token_id + entity_id + payload)


def store_wire(records=(), capacity=8192, *, canonical=True):
    records = list(records)
    if canonical:
        records.sort(key=lambda row: row[48:48 + row[0]])
    body = b''.join(records)
    if len(body) > capacity:
        raise ValueError('Records exceed body capacity')
    return b'HTS1' + struct.pack('<III', capacity, len(body), len(records)) + body + bytes(capacity - len(body))


def decode_record(data, pos=0):
    il, el, count, size = struct.unpack_from('<BBHI', data, pos)
    present, revoked, renewable, issued, expires, generation, revoked_at = struct.unpack_from('<BBB5xQQQQ', data, pos + 8)
    start = pos + 48
    token_id, entity_id = data[start:start + il], data[start + il:start + il + el]
    p, policies = start + il + el, []
    for _ in range(count):
        n = data[p]
        policies.append(data[p + 1:p + 1 + n])
        p += n + 1
    return {'token_id': token_id, 'entity_id': entity_id, 'policy_ids': policies,
            'issued_at': issued, 'expires_at': expires, 'renewable': bool(renewable),
            'generation': generation, 'revoked_at': revoked_at if revoked else None,
            'present': bool(present)}, start + il + el + size


def unpack_store(store):
    count = struct.unpack_from('<I', store, 12)[0]
    rows, pos = [], 16
    for _ in range(count):
        row, pos = decode_record(store, pos)
        rows.append(row)
    return rows


def unpack_output(output):
    kind, length = output[0], struct.unpack_from('<I', output, 8)[0]
    if kind == 0:
        value = None
    elif kind == 1:
        value, end = decode_record(output[16:16 + length])
        if end != length:
            raise ValueError('Trailing view payload')
    elif kind == 2:
        value = struct.unpack_from('<Q', output, 16)[0]
    else:
        raise ValueError('Unknown output kind')
    return kind, length, value


class TokenStoreNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=('token_store_transition',))
        cls.addClassCleanup(cls.native.close)

    def call(self, q, before, output=SENTINEL, expected=0):
        observed = self.native.call('token_store_transition', [q, bytearray(before), bytearray(output)])
        self.assertEqual(observed['abi_status'], 0)
        self.assertEqual(observed['result'], expected)
        self.assertEqual(observed['arguments'][0], q)
        after, answer = observed['arguments'][1:]
        if expected:
            self.assertEqual(after, before)
            self.assertEqual(answer, output)
        else:
            kind, length, value = unpack_output(answer)
            self.assertEqual(answer[1:8], bytes(7))
            self.assertEqual(answer[12:16], bytes(4))
            self.assertEqual(answer[16 + length:], bytes(OUTPUT_SIZE - 16 - length))
            used = struct.unpack_from('<I', after, 8)[0]
            self.assertEqual(after[16 + used:], bytes(len(after) - 16 - used))
        return after, answer

    def test_original_lifecycle_with_complete_metadata(self):
        policies = ['writer', 'reader', 'reader0', 'reader_a']
        state, output = self.call(request(1, 'token_alpha', 'alice', policies, now=10, ttl=10, renewable=True), store_wire())
        expected = record('token_alpha', 'alice', policies)
        self.assertEqual(state, store_wire([expected]))
        self.assertEqual(unpack_output(output)[2], decode_record(expected)[0])
        after, output = self.call(request(2, 'token_alpha', now=19), state)
        self.assertEqual(after, state)
        self.assertEqual(unpack_output(output)[2]['policy_ids'], [b'reader', b'reader0', b'reader_a', b'writer'])
        state, output = self.call(request(3, 'token_alpha', now=15, ttl=20), state)
        self.assertEqual(state, store_wire([record('token_alpha', 'alice', policies, expires=35, generation=2)]))
        self.assertEqual(unpack_output(output)[2]['generation'], 2)
        state, output = self.call(request(4, 'token_alpha', now=16), state)
        self.assertEqual(output, bytes(OUTPUT_SIZE))
        self.assertEqual(state, store_wire([record('token_alpha', 'alice', policies, expires=35, generation=3, revoked_at=16)]))
        self.call(request(2, 'token_alpha', now=17), state, expected=4)

    def test_issue_orders_real_token_ids_and_keeps_independent_owners_and_policies(self):
        state, rows = store_wire(), []
        for token_id, entity, policies in [('z', 'alice', ['a']), ('aa', 'bob', []), ('a', 'alice', ['reader', 'writer']),
                                           ('a0', 'carol', ['admin']), ('zz', 'bob', ['one', 'two'])]:
            state, output = self.call(request(1, token_id, entity, policies, now=1, ttl=10), state)
            row = record(token_id, entity, policies, issued=1, expires=11, renewable=False)
            rows.append(row)
            self.assertEqual(state, store_wire(rows))
            self.assertEqual(unpack_output(output)[2], decode_record(row)[0])
        self.assertEqual([r['token_id'] for r in unpack_store(state)], [b'a', b'a0', b'aa', b'z', b'zz'])

    def test_expiration_is_nonsticky_and_failed_renewal_is_atomic(self):
        state = store_wire([record('t', 'alice', ['reader'])])
        for now in (20, 21, MAX_U64):
            self.call(request(2, 't', now=now), state, expected=5)
            self.call(request(3, 't', now=now, ttl=1), state, expected=5)
            after, output = self.call(request(2, 't', now=19), state)
            self.assertEqual(after, state)
            self.assertEqual(unpack_output(output)[2]['generation'], 1)
        state, output = self.call(request(3, 't', now=0, ttl=1), state)
        self.assertEqual(state, store_wire([record('t', 'alice', ['reader'], expires=1, generation=2)]))
        self.assertEqual(unpack_output(output)[2]['issued_at'], 10)

    def test_all_original_lifecycle_priorities_survive_lookup_and_metadata(self):
        states = [store_wire(), store_wire([record()]), store_wire([record(revoked_at=0)]),
                  store_wire([record(renewable=False)])]
        for state in states:
            self.call(request(1, 't', 'alice', now=MAX_U64, ttl=0), state, expected=1)
            self.call(request(3, 'missing', now=MAX_U64, ttl=0), state, expected=1)
        self.call(request(1, 't', 'alice', now=MAX_U64, ttl=1), states[0], expected=1)
        self.call(request(1, 't', 'alice', now=MAX_U64, ttl=1), states[1], expected=2)
        for op in (2, 3, 4):
            self.call(request(op, 'missing', now=MAX_U64, ttl=MAX_U64), states[1], expected=3)
            self.call(request(op, 't', now=MAX_U64, ttl=MAX_U64), states[2], expected=4)
        self.call(request(3, 't', now=20, ttl=MAX_U64), states[3], expected=5)
        self.call(request(3, 't', now=19, ttl=MAX_U64), states[3], expected=6)
        before = store_wire([record(issued=0, expires=MAX_U64)])
        self.call(request(3, 't', now=MAX_U64 - 1, ttl=2), before, expected=1)
        self.call(request(3, 't', now=MAX_U64, ttl=2), before, expected=5)

    def test_revoke_and_renew_saturate_without_losing_full_ticks(self):
        for generation in (MAX_U64 - 1, MAX_U64):
            state = store_wire([record('t', 'alice', ['p'], issued=0, expires=MAX_U64, generation=generation)])
            after, output = self.call(request(3, 't', now=MAX_U64 - 2, ttl=2), state)
            self.assertEqual(after, store_wire([record('t', 'alice', ['p'], issued=0, expires=MAX_U64, generation=MAX_U64)]))
            self.assertEqual(unpack_output(output)[2]['expires_at'], MAX_U64)
            for now in (0, 1, MAX_U64):
                after, _ = self.call(request(4, 't', now=now), state)
                self.assertEqual(after, store_wire([record('t', 'alice', ['p'], issued=0, expires=MAX_U64,
                                                         generation=MAX_U64, revoked_at=now)]))

    def test_revoke_entity_scans_all_actual_ids_and_skips_previously_revoked(self):
        rows = [record('a', 'alice', ['reader'], expires=0),
                record('b', 'bob', ['admin'], generation=8),
                record('c', 'alice', [], generation=9, revoked_at=7),
                record('d', 'alice', ['p', 'q'], issued=MAX_U64, expires=MAX_U64, generation=MAX_U64, renewable=False),
                record('e', 'alice', ['last'], issued=MAX_U64, expires=1, generation=MAX_U64 - 1)]
        before = store_wire(rows)
        state, output = self.call(request(5, entity_id='alice', now=0), before)
        self.assertEqual(unpack_output(output), (2, 8, 3))
        expected = [record('a', 'alice', ['reader'], expires=0, generation=2, revoked_at=0), rows[1], rows[2],
                    record('d', 'alice', ['p', 'q'], issued=MAX_U64, expires=MAX_U64,
                           generation=MAX_U64, renewable=False, revoked_at=0),
                    record('e', 'alice', ['last'], issued=MAX_U64, expires=1, generation=MAX_U64, revoked_at=0)]
        self.assertEqual(state, store_wire(expected))
        after, output = self.call(request(5, entity_id='alice', now=MAX_U64), state)
        self.assertEqual(after, state)
        self.assertEqual(unpack_output(output)[2], 0)
        after, output = self.call(request(5, entity_id='missing', now=17), state)
        self.assertEqual(after, state)
        self.assertEqual(unpack_output(output)[2], 0)
        after, output = self.call(request(5, entity_id='bob', now=MAX_U64), state)
        self.assertEqual(unpack_output(output)[2], 1)
        self.assertEqual(unpack_store(after)[1]['revoked_at'], MAX_U64)

    def test_empty_policy_sets_and_largest_complete_policy_view(self):
        state, output = self.call(request(1, 'empty', 'alice', now=0, ttl=1), store_wire())
        self.assertEqual(unpack_output(output)[2]['policy_ids'], [])
        policies = [(f'p{i:02d}' + 'x' * 61).encode() for i in range(64)]
        q = request(1, b't' * 64, b'e' * 64, reversed(policies), now=1, ttl=MAX_U64 - 1, renewable=True)
        row = record(b't' * 64, b'e' * 64, policies, issued=1, expires=MAX_U64)
        state, output = self.call(q, store_wire(capacity=len(row)))
        self.assertEqual(len(row), 4336)
        self.assertEqual(unpack_output(output)[1], 4336)
        self.assertEqual(unpack_output(output)[2], decode_record(row)[0])
        self.assertEqual(state, store_wire([row], len(row)))
        after, output = self.call(request(2, b't' * 64, now=MAX_U64 - 1), state)
        self.assertEqual(after, state)
        self.assertEqual(unpack_output(output)[2]['policy_ids'], policies)

    def test_capacity_follows_original_ttl_duplicate_and_overflow_errors(self):
        row = record('t', 'alice', ['reader'])
        state = store_wire([row], len(row))
        self.call(request(1, 'fresh', 'alice', now=10, ttl=10), state, expected=8)
        self.call(request(1, 't', 'alice', now=10, ttl=10), state, expected=2)
        self.call(request(1, 't', 'alice', now=MAX_U64, ttl=0), state, expected=1)
        self.call(request(1, 'fresh', 'alice', now=MAX_U64, ttl=1), state, expected=1)
        self.call(request(1, 't', 'alice', now=MAX_U64, ttl=1), state, expected=2)
        state, _ = self.call(request(4, 't', now=0), state)
        self.call(request(1, 't', 'alice', now=0, ttl=1), state, expected=2)
        self.call(request(1, 'fresh', 'alice', now=0, ttl=1), state, expected=8)
        self.call(request(1, 't', 'alice', now=0, ttl=1), store_wire(capacity=0), expected=8)
        self.call(request(2, 'missing'), store_wire(capacity=0), expected=3)

    def test_count_limit_is_independent_and_entity_revoke_does_not_remove_records(self):
        rows = [record(f't{i:03d}', 'alice' if i % 2 else 'bob', [f'p{i:03d}']) for i in range(128)]
        state = store_wire(rows, 32768)
        self.call(request(1, 'fresh', 'alice', now=1, ttl=1), state, expected=8)
        self.call(request(1, 't000', 'alice', now=1, ttl=1), state, expected=2)
        state, output = self.call(request(5, entity_id='alice', now=MAX_U64), state)
        self.assertEqual(unpack_output(output)[2], 64)
        self.assertEqual(len(unpack_store(state)), 128)
        for index, row in enumerate(unpack_store(state)):
            self.assertEqual(row['revoked_at'], MAX_U64 if index % 2 else None)
            self.assertEqual(row['generation'], 2 if index % 2 else 1)
        self.call(request(1, 'fresh', 'alice', now=1, ttl=1), state, expected=8)

    def test_full_state_admission_precedes_every_mutation_including_entity_scan(self):
        good = [record('a', 'alice', ['p']), record('z', 'alice', ['q'])]
        malformed = [record('z', 'alice', ['q'], generation=0), record('z', 'Alice', ['q']),
                     record('z', 'alice', ['b', 'a'], canonical=False), record('z', 'alice', ['q', 'q']),
                     record('z', 'alice', ['bad!']), record('z', 'alice', ['']), record('a', 'alice')]
        bad_states = [store_wire([good[0], row]) for row in malformed]
        bad_states.append(store_wire(list(reversed(good)), canonical=False))
        source = store_wire(good)
        for offset, value in [(16 + 8, 0), (16 + 9, 2), (16 + 10, 2), (16 + 11, 1),
                              (16 + 40, 1), (len(source) - 1, 1)]:
            bad = bytearray(source)
            bad[offset] = value
            bad_states.append(bytes(bad))
        for before in bad_states:
            for q in [request(1, 'new', 'alice', now=1, ttl=1), request(2, 'a', now=15),
                      request(3, 'a', now=15, ttl=1), request(4, 'a', now=0),
                      request(5, entity_id='alice', now=0)]:
                self.call(q, before, expected=7)

    def test_header_lengths_capacity_and_used_bytes_are_strict(self):
        state = store_wire([record()])
        for before in [b'', state[:15], state[:-1], state + b'\x00']:
            self.call(request(2, 't'), before, expected=7)
        for offset, value in [(4, MAX_CAPACITY + 1), (4, 0), (8, 8193), (12, 129)]:
            before = bytearray(state)
            struct.pack_into('<I', before, offset, value)
            self.call(request(2, 't'), bytes(before), expected=7)
        used = struct.unpack_from('<I', state, 8)[0]
        for new_used in (0, 1, used - 1, used + 1):
            before = bytearray(state)
            struct.pack_into('<I', before, 8, new_used)
            self.call(request(5, entity_id='alice'), bytes(before), expected=7)

    def test_request_domain_errors_and_policy_set_admission(self):
        state = store_wire([record()])
        for q, error in [(request(2), 4097), (request(2, '-bad'), 4100), (request(2, 'Upper'), 4099),
                         (request(1, 'new', '', now=0, ttl=1), 4097),
                         (request(5, entity_id='Bad'), 4099),
                         (request(1, 'new', 'alice', [''], ttl=1), 4097),
                         (request(1, 'new', 'alice', ['p' * 65], ttl=1), 4098),
                         (request(1, 'new', 'alice', ['bad!'], ttl=1), 4099),
                         (request(1, 'new', 'alice', ['b', 'a'], ttl=1, canonical=False), 7),
                         (request(1, 'new', 'alice', ['a', 'a'], ttl=1), 7),
                         (request(1, 'new', 'alice', [f'p{i}' for i in range(65)], ttl=1), 7)]:
            self.call(q, state, expected=error)
        for q in [request(2, 't', 'alice'), request(3, 't', policies=['reader'], ttl=1),
                  request(5, 't', 'alice'), request(4, 't')[:-1], request(4, 't') + b'\x00']:
            self.call(q, state, expected=7)
        good = request(2, 't', now=15)
        for offset, value in [(0, 0), (0, 6), (1, 2), (2, 65), (3, 65), (6, 1), (28, 1),
                              (34, 1), (96, 1), (160, 1)]:
            bad = bytearray(good)
            bad[offset] = value
            self.call(bytes(bad), state, expected=7)
        after, output = self.call(request(2, 't', now=15, ttl=MAX_U64, renewable=True), state)
        self.assertEqual(after, state)
        self.assertEqual(unpack_output(output)[2]['expires_at'], 20)
        for size in (0, OUTPUT_SIZE - 1, OUTPUT_SIZE + 1):
            self.call(good, state, output=bytes(size), expected=7)

    def test_maximum_body_capacity_checks_the_last_unused_byte(self):
        state = store_wire([record()], MAX_CAPACITY)
        after, output = self.call(request(5, entity_id='alice', now=0), state)
        self.assertEqual(unpack_output(output)[2], 1)
        self.assertEqual(after, store_wire([record(generation=2, revoked_at=0)], MAX_CAPACITY))
        bad = bytearray(state)
        bad[-1] = 1
        self.call(request(4, 't', now=0), bytes(bad), expected=7)

    def test_full_token_and_policy_limits_preserve_all_metadata_on_entity_scan(self):
        policies = [(f'p{i:02d}' + 'x' * 61).encode() for i in range(64)]
        rows = [record((f't{i:03d}' + 'y' * 60).encode(), b'e' * 64, policies,
                       issued=MAX_U64, expires=0, generation=MAX_U64) for i in range(128)]
        capacity = sum(map(len, rows))
        state, output = self.call(request(5, entity_id=b'e' * 64, now=MAX_U64), store_wire(rows, capacity))
        self.assertEqual(unpack_output(output)[2], 128)
        for row in unpack_store(state):
            self.assertEqual(row['policy_ids'], policies)
            self.assertEqual(row['entity_id'], b'e' * 64)
            self.assertEqual(row['issued_at'], MAX_U64)
            self.assertEqual(row['expires_at'], 0)
            self.assertEqual(row['generation'], MAX_U64)
            self.assertEqual(row['revoked_at'], MAX_U64)
        after, output = self.call(request(5, entity_id=b'e' * 64, now=0), state)
        self.assertEqual(after, state)
        self.assertEqual(unpack_output(output)[2], 0)

    def test_core_vm_matches_native_and_owns_no_leaked_record_snapshots(self):
        before = store_wire([record('a', 'alice', ['p']), record('b', 'alice', [], revoked_at=0)], 256)
        cases = [request(1, 'new', 'bob', ['reader'], now=1, ttl=3), request(2, 'a', now=19),
                 request(2, 'a', now=20), request(3, 'a', now=15, ttl=20), request(4, 'a', now=0),
                 request(5, entity_id='alice', now=MAX_U64)]
        for q in cases:
            args = [q, bytearray(before), bytearray(SENTINEL)]
            native = self.native.call('token_store_transition', args)
            reference = self.native.reference('token_store_transition', args, max_steps=1_000_000)
            self.assertEqual(native['result'], reference['result'])
            self.assertEqual(native['arguments'], reference['arguments'])
            self.assertEqual(reference['observation']['resources']['live_owners'], 0)
            self.assertEqual(reference['observation']['resources']['live_local_loans'], 0)


if __name__ == '__main__':
    unittest.main()

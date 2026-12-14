"""Bounded native HIA LeaseStore, retaining the Rust method-specific mutations.

Original public store methods are issue, validate, renew, renew_bounded, revoke
and revoke_prefix. The published lease `transition` kernel decides every
single-record lifecycle change; this module supplies exact 32-byte owned
requests and records and performs ID/scope lookup and collection metadata work.

Store = HLS1 header (16 bytes): capacity:u32 at 4, used:u32 at 8, count:u32 at
12. Body capacity is 0..1048560 bytes, count <=512. Records are strictly sorted
by lease ID and all unused capacity is zero. Record metadata header (8 bytes):
id_len:u8, owner_len:u8, kind:u8 (Secret=0, Authentication=1), reserved:u8,
scope_len:u16, reserved:u16. Then the unchanged 32-byte lifecycle record wire
(present/state/renewable, reserved:5, issued_at/expires_at/generation:u64),
followed by ID, owner ID and scope bytes at 40. IDs <=64, canonical scope <=1024,
generation nonzero, state 0 Active/1 Revoked/2 Expired. Scope duplicates are
valid; only IDs are unique. Earlier clocks and expires<issued remain admitted.

Request = exactly 1184 bytes. Header: op:u8 (1 issue, 2 validate, 3 renew,
4 renew_bounded, 5 revoke, 6 revoke_prefix), renewable:u8, id_len:u8,
owner_len:u8, kind:u8, reserved:u8, scope_len:u16, now:u64, ttl:u64,
max_ttl:u64. ID[64] at 32, owner[64] at 96, scope[1024] at 160. IDs are used
by ops 1..5; owner/kind by issue; scope by issue/revoke_prefix. Padding and
unused metadata are zero. Bool/time inputs unused by a method are accepted
and ignored like the published lifecycle kernel. Metadata uses domain parsing.

Output = exactly 1216 bytes. Kind:u8 at 0 (unit=0, LeaseView=1, count=2),
zeros at 1..7, payload length:u32 at 8, zeros at 12..15. View payload is the
complete record above, containing all actual LeaseView fields; count is u64.
Successful output is zero padded. Every error preserves output. Expired can
mutate the stored lifecycle exactly as Rust does: validate increments once;
legacy renew marks Expired without increment; renew_bounded increments on its
first current/policy deadline transition. Other failures preserve state.
Snapshot admission uses isolated lifecycle copies and never persists expiry.
The complete snapshot/tail validates before a prefix scan can mutate any row.

Original status 1..6 = InvalidTtl, DuplicateLease, MissingLease, Revoked,
Expired, NotRenewable. Profile status 7 InvalidWire, 8 Capacity; domain request
errors are 4096 | (DomainError ordinal + 1). Capacity follows the original
lifecycle result. This bounded profile is not unbounded BTreeMap capacity or
proof that production services have switched to this implementation.
"""
from __future__ import annotations

from pathlib import Path
import struct
import unittest

from hia.tests.test_lease import record as lifecycle_record
from hia.tools.native import NativeModule

ROOT = Path(__file__).resolve().parents[2]
SOURCES = [ROOT / 'hia/src' / name for name in ('domain.hepta', 'lease.hepta', 'lease_store.hepta')]
REQUEST_SIZE, OUTPUT_SIZE, MAX_CAPACITY = 1184, 1216, 1048560
MAX_U64 = (1 << 64) - 1
SENTINEL = bytes([0xA5]) * OUTPUT_SIZE


def raw(value):
    return value.encode() if isinstance(value, str) else bytes(value)


def request(op, identifier=b'', owner=b'', scope=b'', *, kind=0, now=0, ttl=0, max_ttl=0, renewable=False):
    identifier, owner, scope = map(raw, (identifier, owner, scope))
    if len(identifier) > 64 or len(owner) > 64 or len(scope) > 1024:
        raise ValueError('Request field exceeds byte extent')
    out = bytearray(REQUEST_SIZE)
    struct.pack_into('<5BxHQQQ', out, 0, op, int(renewable), len(identifier), len(owner), kind,
                     len(scope), now, ttl, max_ttl)
    for offset, value in ((32, identifier), (96, owner), (160, scope)):
        out[offset:offset + len(value)] = value
    return bytes(out)


def record(identifier='l', owner='alice', scope='/secret/app', *, kind=0, issued=5, expires=15,
           generation=1, state=0, renewable=True):
    identifier, owner, scope = map(raw, (identifier, owner, scope))
    return (struct.pack('<BBBxH2x', len(identifier), len(owner), kind, len(scope))
            + lifecycle_record(issued, expires, generation, state, renewable) + identifier + owner + scope)


def store_wire(records=(), capacity=8192, *, canonical=True):
    records = list(records)
    if canonical:
        records.sort(key=lambda row: row[40:40 + row[0]])
    body = b''.join(records)
    if len(body) > capacity:
        raise ValueError('Records exceed body capacity')
    return b'HLS1' + struct.pack('<III', capacity, len(body), len(records)) + body + bytes(capacity - len(body))


def decode_record(data, pos=0):
    il, ol, kind, sl = struct.unpack_from('<BBBxH2x', data, pos)
    present, state, renewable, issued, expires, generation = struct.unpack_from('<BBB5xQQQ', data, pos + 8)
    start = pos + 40
    return {'id': data[start:start + il], 'owner_entity': data[start + il:start + il + ol],
            'scope': data[start + il + ol:start + il + ol + sl], 'kind': kind, 'state': state,
            'issued_at': issued, 'expires_at': expires, 'renewable': bool(renewable),
            'generation': generation, 'present': bool(present)}, start + il + ol + sl


def unpack_store(store):
    rows, pos = [], 16
    for _ in range(struct.unpack_from('<I', store, 12)[0]):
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
            raise ValueError('Trailing LeaseView bytes')
    elif kind == 2:
        value = struct.unpack_from('<Q', output, 16)[0]
    else:
        raise ValueError('Unknown output kind')
    return kind, length, value


class LeaseStoreNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=('lease_store_transition',))
        cls.addClassCleanup(cls.native.close)

    def call(self, q, before, output=SENTINEL, expected=0, expected_after=None):
        observed = self.native.call('lease_store_transition', [q, bytearray(before), bytearray(output)])
        self.assertEqual(observed['abi_status'], 0)
        self.assertEqual(observed['result'], expected)
        self.assertEqual(observed['arguments'][0], q)
        after, answer = observed['arguments'][1:]
        if expected:
            self.assertEqual(after, before if expected_after is None else expected_after)
            self.assertEqual(answer, output)
        else:
            _, length, _ = unpack_output(answer)
            self.assertEqual(answer[1:8], bytes(7))
            self.assertEqual(answer[12:16], bytes(4))
            self.assertEqual(answer[16 + length:], bytes(OUTPUT_SIZE - 16 - length))
            used = struct.unpack_from('<I', after, 8)[0]
            self.assertEqual(after[16 + used:], bytes(len(after) - 16 - used))
            if expected_after is not None:
                self.assertEqual(after, expected_after)
        return after, answer

    def test_original_lease_lifecycle_with_every_view_field(self):
        state, output = self.call(request(1, 'lease_one', 'alice', '/secret/app', kind=1,
                                           now=5, ttl=10, renewable=True), store_wire())
        row = record('lease_one', 'alice', '/secret/app', kind=1)
        self.assertEqual(state, store_wire([row]))
        self.assertEqual(unpack_output(output)[2], decode_record(row)[0])
        after, output = self.call(request(2, 'lease_one', now=10), state)
        self.assertEqual(after, state)
        self.assertEqual(unpack_output(output)[2]['kind'], 1)
        state, output = self.call(request(3, 'lease_one', now=10, ttl=20), state)
        self.assertEqual(state, store_wire([record('lease_one', 'alice', '/secret/app', kind=1, expires=30, generation=2)]))
        self.assertEqual(unpack_output(output)[2]['scope'], b'/secret/app')
        state, output = self.call(request(5, 'lease_one', now=MAX_U64), state)
        self.assertEqual(output, bytes(OUTPUT_SIZE))
        self.assertEqual(state, store_wire([record('lease_one', 'alice', '/secret/app', kind=1, expires=30, generation=3, state=1)]))
        self.call(request(2, 'lease_one', now=11), state, expected=4)

    def test_sorted_ids_duplicate_scopes_and_both_kinds_preserve_metadata(self):
        state, rows = store_wire(), []
        for identifier, owner, scope, kind in [('z', 'alice', '/same', 0), ('aa', 'bob', '/same', 1),
                                               ('a', 'alice', '/', 0), ('a0', 'carol', '/same', 1),
                                               ('zz', 'bob', '/x:y.A_1', 0)]:
            state, output = self.call(request(1, identifier, owner, scope, kind=kind, now=1, ttl=10), state)
            row = record(identifier, owner, scope, kind=kind, issued=1, expires=11, renewable=False)
            rows.append(row)
            self.assertEqual(state, store_wire(rows))
            self.assertEqual(unpack_output(output)[2], decode_record(row)[0])
        self.assertEqual([r['id'] for r in unpack_store(state)], [b'a', b'a0', b'aa', b'z', b'zz'])
        state, output = self.call(request(6, scope='/same'), state)
        self.assertEqual(unpack_output(output)[2], 3)

    def test_validate_sticky_expiry_commits_once_even_though_return_is_error(self):
        before = store_wire([record(generation=9)])
        expired = store_wire([record(generation=10, state=2)])
        state, _ = self.call(request(2, 'l', now=15), before, expected=5, expected_after=expired)
        for now in (0, 14, 15, MAX_U64):
            self.call(request(2, 'l', now=now), state, expected=5)
        self.call(request(5, 'l'), state, expected=5)
        # Admission's isolated validation copy must not double-increment.
        before = store_wire([record(expires=0, generation=7)])
        self.call(request(2, 'l', now=0), before, expected=5,
                  expected_after=store_wire([record(expires=0, generation=8, state=2)]))

    def test_legacy_and_bounded_expiration_keep_the_original_generation_difference(self):
        before = store_wire([record(generation=9)])
        legacy = store_wire([record(generation=9, state=2)])
        bounded = store_wire([record(generation=10, state=2)])
        self.call(request(3, 'l', now=15, ttl=10), before, expected=5, expected_after=legacy)
        self.call(request(4, 'l', now=15, ttl=10, max_ttl=20), before, expected=5, expected_after=bounded)
        for state in (legacy, bounded):
            self.call(request(3, 'l', now=6, ttl=10), state, expected=5)
            self.call(request(4, 'l', now=6, ttl=10, max_ttl=20), state, expected=5)
            self.call(request(2, 'l', now=6), state, expected=5)

    def test_bounded_lifetime_cap_and_reduced_policy_expiry(self):
        state = store_wire([record()])
        for now, ttl, expiry, generation in [(10, 5, 15, 2), (14, 50, 25, 3), (24, 50, 25, 4)]:
            state, output = self.call(request(4, 'l', now=now, ttl=ttl, max_ttl=20), state)
            self.assertEqual(state, store_wire([record(expires=expiry, generation=generation)]))
            self.assertEqual(unpack_output(output)[2]['expires_at'], expiry)
        state, _ = self.call(request(4, 'l', now=25, ttl=50, max_ttl=20), state, expected=5,
                             expected_after=store_wire([record(expires=25, generation=5, state=2)]))
        self.call(request(4, 'l', now=24, ttl=50, max_ttl=20), state, expected=5)
        before = store_wire([record(expires=105)])
        self.call(request(4, 'l', now=25, ttl=MAX_U64, max_ttl=20), before, expected=5,
                  expected_after=store_wire([record(expires=105, generation=2, state=2)]))

    def test_exact_ttl_missing_duplicate_and_overflow_priority_is_preserved(self):
        empty, active = store_wire(), store_wire([record()])
        for before in (empty, active, store_wire([record(state=1)]), store_wire([record(state=2)])):
            self.call(request(1, 'l', 'alice', '/', now=MAX_U64, ttl=0), before, expected=1)
            self.call(request(3, 'missing', now=MAX_U64, ttl=0), before, expected=1)
            self.call(request(4, 'missing', now=MAX_U64, ttl=1, max_ttl=0), before, expected=1)
        self.call(request(1, 'l', 'alice', '/', now=MAX_U64, ttl=1), empty, expected=1)
        self.call(request(1, 'l', 'alice', '/', now=MAX_U64, ttl=1), active, expected=2)
        for op in (2, 3, 4, 5):
            self.call(request(op, 'missing', now=MAX_U64, ttl=1, max_ttl=1), active, expected=3)
        for ttl, max_ttl in ((0, 20), (1, 0), (1, MAX_U64), (MAX_U64, 20)):
            self.call(request(4, 'l', now=6, ttl=ttl, max_ttl=max_ttl), active, expected=1)
        self.call(request(3, 'l', now=6, ttl=MAX_U64), active, expected=1)
        earlier, _ = self.call(request(3, 'l', now=0, ttl=1), active)
        self.assertEqual(earlier, store_wire([record(expires=1, generation=2)]))

    def test_nonrenewable_revoked_and_expired_precedence_and_mutations(self):
        before = store_wire([record(renewable=False)])
        for op in (3, 4):
            self.call(request(op, 'l', now=6, ttl=MAX_U64, max_ttl=MAX_U64), before, expected=6)
            expected = store_wire([record(renewable=False, state=2, generation=1 if op == 3 else 2)])
            self.call(request(op, 'l', now=15, ttl=1, max_ttl=20), before, expected=5, expected_after=expected)
        for state, code in ((1, 4), (2, 5)):
            before = store_wire([record(state=state, renewable=False)])
            for op in (2, 3, 4, 5):
                self.call(request(op, 'l', now=MAX_U64, ttl=MAX_U64, max_ttl=MAX_U64), before, expected=code)

    def test_generation_saturation_comes_from_published_kernel(self):
        before = store_wire([record(generation=MAX_U64)])
        self.call(request(2, 'l', now=15), before, expected=5,
                  expected_after=store_wire([record(generation=MAX_U64, state=2)]))
        self.call(request(4, 'l', now=15, ttl=10, max_ttl=20), before, expected=5,
                  expected_after=store_wire([record(generation=MAX_U64, state=2)]))
        for q in (request(3, 'l', now=6, ttl=10), request(4, 'l', now=6, ttl=10, max_ttl=20)):
            state, _ = self.call(q, before)
            self.assertEqual(state, store_wire([record(expires=16, generation=MAX_U64)]))
        state, _ = self.call(request(5, 'l', now=MAX_U64), before)
        self.assertEqual(state, store_wire([record(state=1, generation=MAX_U64)]))

    def test_prefix_uses_full_scope_bytes_and_segment_boundaries(self):
        rows = [record('a', 'alice', '/secret/app/config', kind=0, expires=0),
                record('b', 'bob', '/secret/application', kind=1),
                record('c', 'carol', '/secret/app', kind=1, state=1, generation=9),
                record('d', 'dan', '/secret/app/x', state=2, generation=7),
                record('e', 'eve', '/secret/app', generation=MAX_U64), record('f', 'frank', '/')]
        state, output = self.call(request(6, scope='/secret/app'), store_wire(rows))
        self.assertEqual(unpack_output(output), (2, 8, 2))
        expected = [record('a', 'alice', '/secret/app/config', kind=0, expires=0, state=1, generation=2),
                    rows[1], rows[2], rows[3], record('e', 'eve', '/secret/app', state=1, generation=MAX_U64), rows[5]]
        self.assertEqual(state, store_wire(expected))
        after, output = self.call(request(6, scope='/secret/app'), state)
        self.assertEqual(after, state)
        self.assertEqual(unpack_output(output)[2], 0)
        state, output = self.call(request(6, scope='/'), state)
        self.assertEqual(unpack_output(output)[2], 2)
        self.assertEqual([r['state'] for r in unpack_store(state)], [1, 1, 1, 2, 1, 1])

    def test_snapshot_admission_never_persists_its_own_expiration_probe(self):
        before = store_wire([record('a', 'alice', '/x', expires=0, generation=17)])
        after, output = self.call(request(6, scope='/no_match'), before)
        self.assertEqual(after, before)
        self.assertEqual(unpack_output(output)[2], 0)
        self.call(request(2, 'missing', now=MAX_U64), before, expected=3)
        after, output = self.call(request(6, scope='/x'), before)
        self.assertEqual(after, store_wire([record('a', 'alice', '/x', expires=0, generation=18, state=1)]))
        self.assertEqual(unpack_output(output)[2], 1)

    def test_byte_and_record_capacity_follow_original_errors_and_do_not_free_on_revoke(self):
        row = record()
        state = store_wire([row], len(row))
        self.call(request(1, 'fresh', 'alice', '/', now=1, ttl=1), state, expected=8)
        self.call(request(1, 'l', 'alice', '/', now=MAX_U64, ttl=1), state, expected=2)
        self.call(request(1, 'l', 'alice', '/', now=MAX_U64, ttl=0), state, expected=1)
        self.call(request(1, 'fresh', 'alice', '/', now=MAX_U64, ttl=1), state, expected=1)
        state, _ = self.call(request(5, 'l'), state)
        self.call(request(1, 'fresh', 'alice', '/', now=1, ttl=1), state, expected=8)
        self.call(request(1, 'l', 'alice', '/', now=1, ttl=1), state, expected=2)
        self.call(request(1, 'l', 'alice', '/', now=1, ttl=1), store_wire(capacity=0), expected=8)
        rows = [record(f'l{i:03d}', 'alice', '/same') for i in range(512)]
        state = store_wire(rows, 65536)
        self.call(request(1, 'fresh', 'alice', '/', now=1, ttl=1), state, expected=8)
        state, output = self.call(request(6, scope='/same'), state)
        self.assertEqual(unpack_output(output)[2], 512)
        self.assertEqual(len(unpack_store(state)), 512)

    def test_full_count_combined_with_maximal_ids_owners_and_scopes(self):
        scope, owner = b'/' + b'x' * 1023, b'e' * 64
        rows = [record((f'l{i:03d}' + 'y' * 60).encode(), owner, scope, kind=i % 2,
                       issued=MAX_U64, expires=0, generation=MAX_U64) for i in range(512)]
        capacity = sum(map(len, rows))
        before = store_wire(rows, capacity)
        state, output = self.call(request(6, scope=scope), before)
        self.assertEqual(unpack_output(output)[2], 512)
        for index, row in enumerate(unpack_store(state)):
            self.assertEqual(row['scope'], scope)
            self.assertEqual(row['owner_entity'], owner)
            self.assertEqual(row['kind'], index % 2)
            self.assertEqual(row['issued_at'], MAX_U64)
            self.assertEqual(row['expires_at'], 0)
            self.assertEqual(row['generation'], MAX_U64)
            self.assertEqual(row['state'], 1)
        row = record('a' * 64, owner, scope, kind=1, issued=0, expires=MAX_U64)
        state, output = self.call(request(1, 'a' * 64, owner, scope, kind=1, now=0,
                                           ttl=MAX_U64, renewable=True), store_wire(capacity=len(row)))
        self.assertEqual(unpack_output(output)[1], 1192)
        self.assertEqual(unpack_output(output)[2], decode_record(row)[0])

    def test_every_record_and_unused_tail_validate_before_prefix_scan(self):
        first = record('a', 'alice', '/x', expires=0)
        badrows = [record('z', 'alice', '/x', generation=0), record('z', 'Alice', '/x'),
                   record('z', 'alice', '/x/'), record('z', 'alice', '/x', kind=2),
                   record('z', 'alice', '/x', state=3), record('a', 'alice', '/x')]
        badstates = [store_wire([first, row]) for row in badrows]
        good = store_wire([first, record('z', 'alice', '/x')])
        badstates.append(store_wire([record('z'), first], canonical=False))
        for offset, value in [(16 + 3, 1), (16 + 6, 1), (16 + 8, 0), (16 + 10, 2),
                              (16 + 11, 1), (len(good) - 1, 1)]:
            bad = bytearray(good)
            bad[offset] = value
            badstates.append(bytes(bad))
        for before in badstates:
            for q in [request(1, 'new', 'alice', '/', now=1, ttl=1), request(2, 'a', now=MAX_U64),
                      request(3, 'a', now=MAX_U64, ttl=1), request(4, 'a', now=MAX_U64, ttl=1, max_ttl=1),
                      request(5, 'a'), request(6, scope='/')]:
                self.call(q, before, expected=7)

    def test_header_extent_used_and_maximum_tail_are_strict(self):
        state = store_wire([record()])
        for before in [b'', state[:15], state[:-1], state + b'\x00']:
            self.call(request(5, 'l'), before, expected=7)
        for offset, value in [(4, MAX_CAPACITY + 1), (4, 0), (8, 8193), (12, 513)]:
            before = bytearray(state)
            struct.pack_into('<I', before, offset, value)
            self.call(request(6, scope='/'), bytes(before), expected=7)
        used = struct.unpack_from('<I', state, 8)[0]
        for new_used in (0, 1, used - 1, used + 1):
            before = bytearray(state)
            struct.pack_into('<I', before, 8, new_used)
            self.call(request(6, scope='/'), bytes(before), expected=7)
        state = store_wire([record()], MAX_CAPACITY)
        after, output = self.call(request(6, scope='/'), state)
        self.assertEqual(unpack_output(output)[2], 1)
        self.assertEqual(after, store_wire([record(state=1, generation=2)], MAX_CAPACITY))
        bad = bytearray(state)
        bad[-1] = 1
        self.call(request(5, 'l'), bytes(bad), expected=7)

    def test_request_domains_unused_fields_and_output_failures_are_atomic(self):
        state = store_wire([record()])
        for q, error in [(request(2), 4097), (request(2, '-bad'), 4100), (request(2, 'Upper'), 4099),
                         (request(1, 'new', '', '/', ttl=1), 4097), (request(6), 4101),
                         (request(6, scope='relative'), 4103), (request(6, scope='/a//b'), 4104),
                         (request(1, 'new', 'alice', '/a!', ttl=1), 4105)]:
            self.call(q, state, expected=error)
        good = request(2, 'l', now=10)
        for q in [good[:-1], good + b'\x00', request(2, 'l', 'alice'), request(2, 'l', scope='/'),
                  request(6, 'l', scope='/'), request(3, 'l', kind=1, ttl=1)]:
            self.call(q, state, expected=7)
        for offset, value in [(0, 0), (0, 7), (1, 2), (2, 65), (3, 65), (4, 2), (5, 1),
                              (34, 1), (96, 1), (160, 1)]:
            q = bytearray(good)
            q[offset] = value
            self.call(bytes(q), state, expected=7)
        after, _ = self.call(request(2, 'l', now=10, ttl=MAX_U64, max_ttl=MAX_U64, renewable=True), state)
        self.assertEqual(after, state)
        for size in (0, OUTPUT_SIZE - 1, OUTPUT_SIZE + 1):
            self.call(good, state, output=bytes(size), expected=7)

    def test_core_vm_preserves_sticky_mutations_and_cleans_owned_snapshots(self):
        before = store_wire([record('a', 'alice', '/x'), record('b', 'bob', '/xy', state=2)], 256)
        cases = [request(1, 'new', 'bob', '/x/y', now=1, ttl=3), request(2, 'a', now=14),
                 request(2, 'a', now=15), request(3, 'a', now=15, ttl=1),
                 request(4, 'a', now=15, ttl=1, max_ttl=20), request(5, 'a'), request(6, scope='/x')]
        for q in cases:
            args = [q, bytearray(before), bytearray(SENTINEL)]
            native = self.native.call('lease_store_transition', args)
            reference = self.native.reference('lease_store_transition', args, max_steps=1_000_000)
            self.assertEqual(native['result'], reference['result'])
            self.assertEqual(native['arguments'], reference['arguments'])
            self.assertEqual(reference['observation']['resources']['live_owners'], 0)
            self.assertEqual(reference['observation']['resources']['live_local_loans'], 0)


if __name__ == '__main__':
    unittest.main()

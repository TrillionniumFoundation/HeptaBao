"""Bounded NamespaceStore implemented by native HIA byte-buffer operations.

This profile preserves all eight original operations for canonical stores with
1..32 insertion-ordered slots. It does not claim the unbounded BTreeMap capacity.
There are no Python business decisions in execution: helpers only pack/unpack.

Request (1160 bytes): op u8 at 0 (bootstrap/create/get/disable/seal/resolve/
strict/qualify = 1..8), id length u8 at 1, parent length u8 at 2, path length
u16 LE at 4; IDs in 64-byte fields at 8 and 72, path in 1024-byte field at 136.
Reserved bytes, unused fields and padding must be zero. Required strings pass
the original domain validators; their errors are 4096 | DomainError.

Store: 16-byte header (HBN1, capacity u16, count u16, eight reserved zeros),
followed by capacity slots of 1168 bytes. Each slot has id_len u8 at 0,
parent_len u8 at 1, disabled flag at 2, parent slot at 3, path_len u16 at 4,
reserved u16 at 6, generation u64 at 8, ID[64] at 16, parent ID[64] at 80,
path[1024] at 144. Used slots precede zero-filled unused slots. Generation
must be nonzero. Root is active, first, parentless and path '/'. Child parent
indices precede children; IDs are unique and paths exactly parent.child(id).
A disabled ancestor may have active descendants, as the Rust store permits.

Output: exactly 4096 bytes. Header kind u8 (unit=0, namespace=1, path=2,
sorted seal ID list=3), reserved u8, count u16, payload length u16, reserved
u16; payload starts at 8. Namespace payload copies the complete 1168-byte
slot. Path payload is actual path bytes. Seal entries are (id_len u8, ID[64])
in bytewise lexical order. Successful output is zero padded. Every failure
preserves both store and output. Status codes 1..10 follow NamespaceError,
Domain is 4096 | error; profile errors are 12 InvalidWire and 13 Capacity.
"""
from __future__ import annotations

from pathlib import Path
import struct
import unittest

from hia.tools.native import NativeModule

ROOT = Path(__file__).resolve().parents[2]
SOURCES = [ROOT / 'hia/src/domain.hepta', ROOT / 'hia/src/namespace.hepta']
REQUEST_SIZE, SLOT_SIZE, OUTPUT_SIZE, MAX_CAPACITY = 1160, 1168, 4096, 32
SENTINEL = bytes([0xA5]) * OUTPUT_SIZE
MAX_U64 = (1 << 64) - 1


def raw(value):
    return value.encode() if isinstance(value, str) else bytes(value)


def request(op, identifier=b'', parent=b'', path=b''):
    identifier, parent, path = map(raw, (identifier, parent, path))
    if len(identifier) > 64 or len(parent) > 64 or len(path) > 1024:
        raise ValueError('String exceeds its packet field')
    out = bytearray(REQUEST_SIZE)
    struct.pack_into('<BBB x H', out, 0, op, len(identifier), len(parent), len(path))
    out[8:8 + len(identifier)] = identifier
    out[72:72 + len(parent)] = parent
    out[136:136 + len(path)] = path
    return bytes(out)


def empty_store(capacity=8):
    out = bytearray(16 + capacity * SLOT_SIZE)
    out[:4] = b'HBN1'
    struct.pack_into('<H', out, 4, capacity)
    return bytes(out)


def slot(identifier, parent=b'', parent_index=0, path=b'/', disabled=False, generation=1):
    identifier, parent, path = map(raw, (identifier, parent, path))
    if len(identifier) > 64 or len(parent) > 64 or len(path) > 1024:
        raise ValueError('String exceeds its slot field')
    out = bytearray(SLOT_SIZE)
    struct.pack_into('<BBBBH2xQ', out, 0, len(identifier), len(parent), int(disabled),
                     parent_index, len(path), generation)
    out[16:16 + len(identifier)] = identifier
    out[80:80 + len(parent)] = parent
    out[144:144 + len(path)] = path
    return bytes(out)


def packed_store(records=(), capacity=8):
    if len(records) > capacity:
        raise ValueError('Too many records for bounded store')
    out = bytearray(empty_store(capacity))
    struct.pack_into('<H', out, 6, len(records))
    for index, record in enumerate(records):
        out[16 + index * SLOT_SIZE:16 + (index + 1) * SLOT_SIZE] = record
    return bytes(out)


def unpack_slot(data):
    il, pl, disabled, parent_index, path_len, generation = struct.unpack_from('<BBBBH2xQ', data)
    return {'id': data[16:16 + il], 'parent': data[80:80 + pl] if pl else None,
            'parent_index': parent_index, 'path': data[144:144 + path_len],
            'disabled': bool(disabled), 'generation': generation}


def unpack_store(data):
    count = struct.unpack_from('<H', data, 6)[0]
    return [unpack_slot(data[16 + i * SLOT_SIZE:16 + (i + 1) * SLOT_SIZE]) for i in range(count)]


def unpack_output(data):
    kind, count, length = data[0], struct.unpack_from('<H', data, 2)[0], struct.unpack_from('<H', data, 4)[0]
    payload = data[8:8 + length]
    if kind == 0:
        value = None
    elif kind == 1:
        value = unpack_slot(payload)
    elif kind == 2:
        value = payload
    elif kind == 3:
        value = [payload[i * 65 + 1:i * 65 + 1 + payload[i * 65]] for i in range(count)]
    else:
        raise ValueError('Unknown output kind')
    return kind, count, length, value


class NamespaceNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=('namespace_transition',), maximum_bytes=65536)

    @classmethod
    def tearDownClass(cls):
        cls.native.close()

    def call(self, q, before, output=SENTINEL, expected=0):
        result = self.native.call('namespace_transition', [q, bytearray(before), bytearray(output)])
        self.assertEqual(result['abi_status'], 0)
        self.assertEqual(result['result'], expected)
        self.assertEqual(result['arguments'][0], q)
        after, answer = result['arguments'][1:]
        if expected:
            self.assertEqual(after, before)
            self.assertEqual(answer, output)
        else:
            _, _, length, _ = unpack_output(answer)
            self.assertEqual(answer[1], 0)
            self.assertEqual(answer[6:8], bytes(2))
            self.assertEqual(answer[8 + length:], bytes(OUTPUT_SIZE - 8 - length))
        return after, answer

    def tree(self, capacity=8):
        state, _ = self.call(request(1, 'root'), empty_store(capacity))
        state, _ = self.call(request(2, 'team', 'root'), state)
        state, _ = self.call(request(2, 'app', 'team'), state)
        state, _ = self.call(request(2, 'other', 'root'), state)
        return state

    def test_bootstrap_and_full_metadata(self):
        state, output = self.call(request(1, 'root'), empty_store())
        self.assertEqual(output, bytes(OUTPUT_SIZE))
        self.assertEqual(state, packed_store([slot('root')]))
        state, output = self.call(request(2, 'team', 'root'), state)
        self.assertEqual(unpack_output(output), (1, 1, SLOT_SIZE,
            {'id': b'team', 'parent': b'root', 'parent_index': 0, 'path': b'/team',
             'disabled': False, 'generation': 1}))
        same, output = self.call(request(3, 'team'), state)
        self.assertEqual(same, state)
        self.assertEqual(output[8:8 + SLOT_SIZE], state[16 + SLOT_SIZE:16 + SLOT_SIZE * 2])

    def test_all_original_error_priorities_and_failure_atomicity(self):
        state = self.tree()
        self.call(request(1, 'new'), state, expected=1)
        self.call(request(2, 'team', 'missing'), state, expected=2)
        self.call(request(2, 'fresh', 'missing'), state, expected=5)
        self.call(request(3, 'missing'), state, expected=4)
        self.call(request(4, 'missing'), state, expected=4)
        self.call(request(5, 'missing'), state, expected=4)
        self.call(request(4, 'root'), state, expected=8)
        self.call(request(5, 'root'), state, expected=8)
        state, _ = self.call(request(4, 'team'), state)
        self.call(request(4, 'team'), state, expected=9)
        self.call(request(5, 'team'), state, expected=9)
        self.call(request(2, 'new', 'team'), state, expected=6)
        self.call(request(2, 'app', 'team'), state, expected=2)
        self.call(request(8, 'team', path='/'), state, expected=7)
        self.call(request(8, 'missing', path='/'), state, expected=4)

    def test_legacy_fallback_strict_ancestors_and_local_qualify(self):
        state = self.tree()
        state, _ = self.call(request(4, 'team'), state)
        _, output = self.call(request(6, path='/team/unknown'), state)
        self.assertEqual(unpack_output(output)[3]['id'], b'root')
        self.call(request(7, path='/team/unknown'), state, expected=7)
        _, output = self.call(request(6, path='/team/app/secret'), state)
        self.assertEqual(unpack_output(output)[3]['id'], b'app')
        self.call(request(7, path='/team/app/secret'), state, expected=7)
        _, output = self.call(request(8, 'app', path='/secret'), state)
        self.assertEqual(unpack_output(output)[3], b'/team/app/secret')
        state, _ = self.call(request(2, 'child', 'app'), state)
        self.assertEqual(unpack_store(state)[-1]['path'], b'/team/app/child')
        self.call(request(7, path='/team/app/child'), state, expected=7)

    def test_longest_prefix_and_segment_boundaries(self):
        state = self.tree()
        state, _ = self.call(request(2, 'team2', 'root'), state)
        for op in (6, 7):
            for path, expected in [('/', 'root'), ('/team', 'team'), ('/team/app', 'app'),
                                   ('/team/application', 'team'), ('/team/app/x', 'app'),
                                   ('/team2/x', 'team2'), ('/team23/x', 'root')]:
                with self.subTest(op=op, path=path):
                    after, output = self.call(request(op, path=path), state)
                    self.assertEqual(after, state)
                    self.assertEqual(unpack_output(output)[3]['id'], expected.encode())

    def test_empty_store_resolution_get_and_create(self):
        state = empty_store()
        for q, error in [(request(3, 'root'), 4), (request(2, 'child', 'root'), 5),
                         (request(6, path='/'), 4), (request(7, path='/'), 4),
                         (request(8, 'root', path='/'), 4)]:
            self.call(q, state, expected=error)

    def test_seal_sorted_ids_skips_already_disabled_and_other_subtrees(self):
        state, _ = self.call(request(1, 'root'), empty_store())
        for identifier, parent in [('z', 'root'), ('b', 'z'), ('a', 'b'), ('x', 'z'),
                                   ('za', 'root'), ('disabled', 'z')]:
            state, _ = self.call(request(2, identifier, parent), state)
        state, _ = self.call(request(4, 'disabled'), state)
        before = unpack_store(state)
        state, output = self.call(request(5, 'z'), state)
        self.assertEqual(unpack_output(output), (3, 4, 260, [b'a', b'b', b'x', b'z']))
        for old, new in zip(before, unpack_store(state)):
            sealed = old['id'] in (b'a', b'b', b'x', b'z')
            self.assertEqual(new['disabled'], old['disabled'] or sealed)
            self.assertEqual(new['generation'], old['generation'] + int(sealed))
        _, output = self.call(request(7, path='/za/resource'), state)
        self.assertEqual(unpack_output(output)[3]['id'], b'za')
        self.call(request(7, path='/z/a'), state, expected=7)
        self.call(request(5, 'z'), state, expected=9)

    def test_generation_saturates_for_disable_and_seal(self):
        records = [slot('root', generation=MAX_U64),
                   slot('team', 'root', 0, '/team', generation=MAX_U64),
                   slot('app', 'team', 1, '/team/app', generation=MAX_U64 - 1)]
        state = packed_store(records)
        one, _ = self.call(request(4, 'team'), state)
        self.assertEqual(unpack_store(one)[1]['generation'], MAX_U64)
        state, output = self.call(request(5, 'team'), state)
        self.assertEqual(unpack_output(output)[3], [b'app', b'team'])
        self.assertTrue(all(row['generation'] == MAX_U64 for row in unpack_store(state)))

    def test_capacity_applies_after_duplicate_and_parent_errors(self):
        state, _ = self.call(request(1, 'root'), empty_store(2))
        state, _ = self.call(request(2, 'team', 'root'), state)
        self.call(request(2, 'other', 'root'), state, expected=13)
        self.call(request(2, 'team', 'missing'), state, expected=2)
        self.call(request(2, 'other', 'missing'), state, expected=5)
        state, _ = self.call(request(4, 'team'), state)
        self.call(request(2, 'other', 'team'), state, expected=6)
        self.call(request(1, 'other'), state, expected=1)
        self.call(request(3, 'team'), state)
        self.call(request(8, 'root', path='/x'), state)

    def test_maximum_capacity_and_seal_output_extent(self):
        state, _ = self.call(request(1, 'root'), empty_store(MAX_CAPACITY))
        state, _ = self.call(request(2, 'zz', 'root'), state)
        for i in range(30):
            state, _ = self.call(request(2, f'n{29-i:02d}', 'zz'), state)
        self.call(request(2, 'overflow', 'root'), state, expected=13)
        state, output = self.call(request(5, 'zz'), state)
        self.assertEqual(unpack_output(output)[3], [f'n{i:02d}'.encode() for i in range(30)] + [b'zz'])
        self.assertEqual(unpack_output(output)[2], 31 * 65)

    def test_exact_path_limit_and_overflow_are_atomic(self):
        state, _ = self.call(request(1, 'root'), empty_store(MAX_CAPACITY))
        parent = 'root'
        for i in range(15):
            identifier = chr(97 + i) * 64
            state, _ = self.call(request(2, identifier, parent), state)
            parent = identifier
        self.call(request(2, 'z' * 64, parent), state, expected=4102)
        state, output = self.call(request(2, 'q' * 48, parent), state)
        self.assertEqual(len(unpack_output(output)[3]['path']), 1024)
        self.call(request(2, 'x', 'q' * 48), state, expected=4102)
        self.call(request(8, 'q' * 48, path='/x'), state, expected=4102)
        _, output = self.call(request(8, 'q' * 48, path='/'), state)
        self.assertEqual(len(unpack_output(output)[3]), 1024)
        _, output = self.call(request(8, 'root', path='/' + 'r' * 1023), state)
        self.assertEqual(unpack_output(output)[3], b'/' + b'r' * 1023)

    def test_qualify_root_and_nested_paths(self):
        state = self.tree()
        for identifier, path, expected in [('root', '/', '/'), ('root', '/a/b', '/a/b'),
                                            ('team', '/', '/team'), ('app', '/a/b', '/team/app/a/b')]:
            after, output = self.call(request(8, identifier, path=path), state)
            self.assertEqual(after, state)
            self.assertEqual(unpack_output(output)[3], expected.encode())

    def test_request_domain_validation_and_wire_priority(self):
        state = self.tree()
        for q, error in [(request(3, ''), 4097), (request(3, 'bad!'), 4099),
                         (request(3, '-edge'), 4100), (request(2, 'new', ''), 4097),
                         (request(6, path=''), 4101), (request(6, path='relative'), 4103),
                         (request(7, path='/a//b'), 4104), (request(8, 'app', path='/a!'), 4105),
                         (request(3, b'\xff'), 4099)]:
            self.call(q, state, expected=error)
        self.call(request(3, 'team')[:-1], state, expected=12)
        self.call(request(3, 'team') + b'\x00', state, expected=12)
        for offset, value in [(0, 0), (0, 9), (1, 65), (2, 65), (3, 1), (6, 1), (7, 1),
                              (20, 1), (72, 1), (136, 1)]:
            q = bytearray(request(3, 'team'))
            q[offset] = value
            self.call(bytes(q), state, expected=12)
        self.call(request(3, 'team', 'root'), state, expected=12)
        self.call(request(6, 'team', path='/'), state, expected=12)
        self.call(request(3, 'team', path='/'), state, expected=12)
        self.call(request(3, ''), state, output=b'short', expected=12)

    def test_store_extent_header_unused_and_slot_wire_rejection(self):
        state = self.tree()
        for bad in [state[:-1], state + b'\x00', b'', b'HBN1', empty_store(0), empty_store(33)]:
            self.call(request(3, 'team'), bad, expected=12)
        mutations = [(0, 1), (4, 0), (6, 9), (8, 1), (15, 1), (16 + SLOT_SIZE * 4, 1),
                     (16, 65), (16 + 2, 1), (16 + 3, 1), (16 + 4, 2), (16 + 6, 1),
                     (16 + 8, 0), (16 + 80, 1), (16 + 145, 1),
                     (16 + SLOT_SIZE + 1, 0), (16 + SLOT_SIZE + 2, 2),
                     (16 + SLOT_SIZE + 3, 1), (16 + SLOT_SIZE + 80, 88),
                     (16 + SLOT_SIZE + 144, 88), (16 + SLOT_SIZE + 150, 1)]
        for offset, value in mutations:
            with self.subTest(offset=offset, value=value):
                bad = bytearray(state)
                bad[offset] = value
                self.call(request(3, 'team'), bytes(bad), expected=12)
        duplicates = packed_store([slot('root'), slot('root', 'root', 0, '/root')])
        self.call(request(3, 'root'), duplicates, expected=12)
        badpath = packed_store([slot('root'), slot('team', 'root', 0, '/different')])
        self.call(request(3, 'team'), badpath, expected=12)

    def test_failed_seal_disabled_target_leaves_active_descendant(self):
        state = self.tree()
        state, _ = self.call(request(4, 'team'), state)
        self.call(request(5, 'team'), state, expected=9)
        self.assertFalse(unpack_store(state)[2]['disabled'])

    def test_reference_vm_matches_native_for_all_operations(self):
        state = self.tree(4)
        cases = [request(1, 'r'), request(2, 'x', 'root'), request(3, 'app'), request(4, 'app'),
                 request(5, 'team'), request(6, path='/team/app/x'), request(7, path='/team/app/x'),
                 request(8, 'app', path='/leaf')]
        for q in cases:
            native = self.native.call('namespace_transition', [q, bytearray(state), bytearray(SENTINEL)])
            reference = self.native.reference('namespace_transition', [q, bytearray(state), bytearray(SENTINEL)],
                                              max_steps=2_000_000)
            self.assertEqual(native['result'], reference['result'])
            self.assertEqual(native['arguments'], reference['arguments'])


if __name__ == '__main__':
    unittest.main()

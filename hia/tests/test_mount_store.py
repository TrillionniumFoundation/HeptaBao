"""Native HIA mutations over a bounded, complete MountRouter snapshot.

The original crate has mount, set_enabled, unmount and route, and no get method.
Their IDs, namespace IDs, path, backend/plugin, enabled flag and generation all
live in HIA-managed bytes. Python helpers below only serialize and observe.

Store = 16-byte HMS1 header + body_capacity bytes. Header fields are magic at 0,
body_capacity:u32 LE at 4, used:u32 at 8, reserved-zero:u32 at 12. The used body
is exactly the published HBM1 sorted packed table; all remaining body bytes
must be zero. Capacity is 8..1048560 bytes, table count is at most 512. The
complete state, including every row and the unused tail, validates before any
operation. HIA copies the used table into an owned buffer and calls the
published mount_route for validation and routing; no Python routing decision
and no copied/modified route implementation is involved.

Request = exactly 1224 bytes. Eight-byte header: operation:u8 (1 mount,
2 set_enabled, 3 unmount, 4 route), id_len:u8, namespace_len:u8, backend:u8
(0 KV, 1 Plugin), plugin_len:u8, enabled:u8, path_len:u16 LE. Fixed fields are
ID[64] at 8, namespace[64] at 72, path[1024] at 136, plugin ID[64] at 1160.
Padding and unused fields are zero. The enabled field is only used by op 2;
new mounts are always enabled. Backend/plugin are only used by op 1. Domain
errors are encoded as 4096 | DomainError (original declaration order + 1).

Output = exactly 1280 bytes. Kind:u8 at 0 (unit=0, mount=1, route=2), reserved
zeros at 1..7, payload_len:u32 LE at 8, reserved zeros at 12..15. Mount payload
is the complete original HBM1 row (16-byte header plus ID/namespace/path/plugin).
Route payload has id_len:u8, plugin_len:u8, backend:u8, zero:u8,
relative_len:u16, zero:u16, generation:u64, then ID/plugin/relative bytes.
Success zero-pads output; all failures preserve both store and output.

Original errors: 1 DuplicateMount, 2 DuplicatePath, 3 MissingMount, 4 NoRoute,
5 NoStateChange. Profile errors: 6 InvalidWire, 7 Capacity. Duplicate ID/path
checks precede Capacity. This bounded profile does not claim unbounded BTreeMap
capacity or that production callers have already switched to this store.
"""
from __future__ import annotations

from pathlib import Path
import struct
import unittest

from hia.tests.test_mount import mount_table_wire, decode_route
from hia.tools.native import NativeModule

ROOT = Path(__file__).resolve().parents[2]
SOURCES = [ROOT / 'hia/src' / name for name in ('domain.hepta', 'mount.hepta', 'mount_store.hepta')]
REQUEST_SIZE, OUTPUT_SIZE, MAX_CAPACITY = 1224, 1280, 1048560
MAX_U64 = (1 << 64) - 1
SENTINEL = bytes([0xA5]) * OUTPUT_SIZE


def raw(value):
    return value.encode() if isinstance(value, str) else bytes(value)


def request(op, identifier=b'', namespace=b'', path=b'', plugin=None, enabled=False):
    identifier, namespace, path = map(raw, (identifier, namespace, path))
    tag = int(plugin is not None)
    plugin = b'' if plugin is None else raw(plugin)
    if any(len(v) > limit for v, limit in ((identifier, 64), (namespace, 64), (path, 1024), (plugin, 64))):
        raise ValueError('String exceeds request field')
    result = bytearray(REQUEST_SIZE)
    struct.pack_into('<6BH', result, 0, op, len(identifier), len(namespace), tag, len(plugin), int(enabled), len(path))
    for offset, value in ((8, identifier), (72, namespace), (136, path), (1160, plugin)):
        result[offset:offset + len(value)] = value
    return bytes(result)


def store_wire(rows=(), capacity=4096, *, canonical=True):
    body = mount_table_wire(rows, canonical=canonical)
    if capacity < len(body):
        raise ValueError('Packed table exceeds body capacity')
    return b'HMS1' + struct.pack('<III', capacity, len(body), 0) + body + bytes(capacity - len(body))


def table_bytes(store):
    used = struct.unpack_from('<I', store, 8)[0]
    return store[16:16 + used]


def decode_row(data, pos=0):
    il, nl, tag, pl, enabled, zero, path_len, generation = struct.unpack_from('<6BHQ', data, pos)
    pos += 16
    identifier, namespace = data[pos:pos + il], data[pos + il:pos + il + nl]
    pos += il + nl
    path, plugin = data[pos:pos + path_len], data[pos + path_len:pos + path_len + pl]
    return (identifier, namespace, path, plugin if tag else None, bool(enabled), generation), pos + path_len + pl


def unpack_store(store):
    table = table_bytes(store)
    count = struct.unpack_from('<I', table, 4)[0]
    rows, pos = [], 8
    for _ in range(count):
        row, pos = decode_row(table, pos)
        rows.append(row)
    return rows


def unpack_output(output):
    kind, length = output[0], struct.unpack_from('<I', output, 8)[0]
    payload = output[16:16 + length]
    if kind == 0:
        value = None
    elif kind == 1:
        value, end = decode_row(payload)
        if end != len(payload):
            raise ValueError('Mount payload has trailing data')
    elif kind == 2:
        il, pl, tag, zero, rl, generation = struct.unpack_from('<4BH2xQ', payload)
        value = {'mount_id': payload[16:16 + il], 'backend': tag,
                 'plugin_id': payload[16 + il:16 + il + pl],
                 'relative_path': payload[16 + il + pl:16 + il + pl + rl], 'generation': generation}
    else:
        raise ValueError('Unknown response kind')
    return kind, length, value


class MountStoreNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=('mount_store_transition', 'mount_route'))
        cls.addClassCleanup(cls.native.close)

    def call(self, q, before, output=SENTINEL, expected=0):
        observed = self.native.call('mount_store_transition', [q, bytearray(before), bytearray(output)])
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

    def test_mount_returns_every_field_and_inserts_in_id_order(self):
        state, rows = store_wire(), []
        for identifier, namespace, path, plugin in [('z', 'root', '/z', None), ('aa', 'root', '/aa', 'plug_a'),
                                                  ('a', 'other', '/', None), ('a0', 'root', '/a0', 'plug_0'),
                                                  ('zz', 'third', '/deep/path', 'plug_z')]:
            state, output = self.call(request(1, identifier, namespace, path, plugin), state)
            row = (raw(identifier), raw(namespace), raw(path), None if plugin is None else raw(plugin), True, 1)
            rows.append(row)
            self.assertEqual(unpack_output(output)[2], row)
            self.assertEqual(state, store_wire(rows))

    def test_duplicate_id_precedes_path_and_disabled_rows_keep_their_path(self):
        rows = [('a', 'root', '/a', None, True, 1), ('b', 'root', '/b', 'plugin', False, 9)]
        state = store_wire(rows)
        self.call(request(1, 'a', 'root', '/b', 'replacement'), state, expected=1)
        self.call(request(1, 'a', 'other', '/new'), state, expected=1)
        self.call(request(1, 'new', 'root', '/b'), state, expected=2)
        self.call(request(1, 'new', 'root', '/a'), state, expected=2)
        state, output = self.call(request(1, 'new', 'other', '/b'), state)
        self.assertEqual(unpack_output(output)[2], (b'new', b'other', b'/b', None, True, 1))

    def test_set_enabled_exact_change_nochange_and_saturation(self):
        for generation in (1, MAX_U64 - 1, MAX_U64):
            rows = [('a', 'root', '/a', 'plugin', True, generation)]
            state = store_wire(rows)
            self.call(request(2, 'missing'), state, expected=3)
            self.call(request(2, 'a', enabled=True), state, expected=5)
            state, output = self.call(request(2, 'a'), state)
            self.assertEqual(output, bytes(OUTPUT_SIZE))
            gen1 = min(MAX_U64, generation + 1)
            self.assertEqual(state, store_wire([('a', 'root', '/a', 'plugin', False, gen1)]))
            self.call(request(2, 'a'), state, expected=5)
            state, _ = self.call(request(2, 'a', enabled=True), state)
            self.assertEqual(state, store_wire([('a', 'root', '/a', 'plugin', True, min(MAX_U64, gen1 + 1))]))

    def test_unmount_first_middle_last_and_empty_clears_released_bytes(self):
        rows = [('a', 'root', '/', None, True, 4), ('b', 'root', '/b', 'plugin_b', False, MAX_U64),
                ('c', 'other', '/deep/path', 'plugin_c', True, 9), ('z', 'root', '/z', None, True, 1)]
        state = store_wire(rows)
        for identifier in ('b', 'a', 'z', 'c'):
            expected = next(row for row in rows if row[0] == identifier)
            state, output = self.call(request(3, identifier), state)
            actual = unpack_output(output)[2]
            self.assertEqual(actual, (*map(raw, expected[:3]), None if expected[3] is None else raw(expected[3]), *expected[4:]))
            rows = [row for row in rows if row[0] != identifier]
            self.assertEqual(state, store_wire(rows))
        self.assertEqual(state, store_wire())
        self.call(request(3, 'missing'), state, expected=3)

    def test_unmount_releases_id_path_and_resets_new_mount_generation(self):
        state = store_wire([('m', 'root', '/p', 'old', False, MAX_U64)])
        state, output = self.call(request(3, 'm'), state)
        self.assertEqual(unpack_output(output)[2], (b'm', b'root', b'/p', b'old', False, MAX_U64))
        state, output = self.call(request(1, 'm', 'root', '/p', 'new'), state)
        self.assertEqual(unpack_output(output)[2], (b'm', b'root', b'/p', b'new', True, 1))
        self.assertEqual(state, store_wire([('m', 'root', '/p', 'new', True, 1)]))

    def test_route_uses_published_native_kernel_and_returns_actual_bytes(self):
        rows = [('fallback', 'root', '/', None, True, 1), ('secret', 'root', '/secret', 'specific', True, 7),
                ('database', 'root', '/secret/database', 'database_plugin', True, MAX_U64),
                ('other', 'other', '/secret', 'other_plugin', True, 8),
                ('disabled', 'root', '/secret/private', 'disabled_plugin', False, 3)]
        state = store_wire(rows)
        for namespace in ('root', 'other', 'missing'):
            for path in ('/', '/secret', '/secret/item', '/secret/database/creds/read',
                         '/secret/databases', '/secret/private/x', '/secrets', '/other'):
                with self.subTest(namespace=namespace, path=path):
                    baseline = self.native.call('mount_route', [table_bytes(state), raw(namespace), raw(path), bytearray(40)])
                    expected = 0 if baseline['result'] == 0 else 4
                    after, output = self.call(request(4, namespace=namespace, path=path), state, expected=expected)
                    self.assertEqual(after, state)
                    if expected == 0:
                        route = decode_route(table_bytes(state), raw(path), baseline['arguments'][3])
                        route.pop('row')
                        self.assertEqual(unpack_output(output)[2], route)

    def test_disabling_and_removing_route_changes_live_selection(self):
        state = store_wire([('a', 'root', '/', None, True, 1), ('b', 'root', '/secret', 'plugin', True, 8)])
        _, output = self.call(request(4, namespace='root', path='/secret/item'), state)
        self.assertEqual(unpack_output(output)[2]['mount_id'], b'b')
        state, _ = self.call(request(2, 'b'), state)
        _, output = self.call(request(4, namespace='root', path='/secret/item'), state)
        self.assertEqual(unpack_output(output)[2]['mount_id'], b'a')
        state, _ = self.call(request(2, 'a'), state)
        self.call(request(4, namespace='root', path='/secret/item'), state, expected=4)
        state, _ = self.call(request(2, 'b', enabled=True), state)
        _, output = self.call(request(4, namespace='root', path='/secret/item'), state)
        self.assertEqual(unpack_output(output)[2]['generation'], 10)
        state, _ = self.call(request(3, 'b'), state)
        self.call(request(4, namespace='root', path='/secret/item'), state, expected=4)

    def test_byte_capacity_exact_fit_and_original_error_precedence(self):
        row = ('a', 'root', '/a', None, True, 1)
        capacity = len(mount_table_wire([row]))
        state, _ = self.call(request(1, 'a', 'root', '/a'), store_wire(capacity=capacity))
        self.assertEqual(state, store_wire([row], capacity))
        self.call(request(1, 'b', 'root', '/b'), state, expected=7)
        self.call(request(1, 'a', 'root', '/a'), state, expected=1)
        self.call(request(1, 'b', 'root', '/a'), state, expected=2)
        state, _ = self.call(request(3, 'a'), state)
        state, _ = self.call(request(1, 'b', 'root', '/b'), state)
        self.assertEqual(state, store_wire([('b', 'root', '/b', None, True, 1)], capacity))
        self.call(request(1, 'a', 'root', '/a'), store_wire(capacity=capacity - 1), expected=7)
        self.call(request(1, 'a', 'root', '/a'), store_wire(capacity=8), expected=7)

    def test_row_count_capacity_is_independent_of_available_bytes(self):
        rows = [(f'm{i:03d}', 'root', f'/p{i:03d}', None, True, 1) for i in range(512)]
        state = store_wire(rows, 32768)
        self.call(request(1, 'new', 'root', '/new'), state, expected=7)
        self.call(request(1, 'm000', 'root', '/new'), state, expected=1)
        self.call(request(1, 'new', 'root', '/p000'), state, expected=2)
        state, output = self.call(request(3, 'm255'), state)
        self.assertEqual(unpack_output(output)[2][0], b'm255')
        state, output = self.call(request(1, 'new', 'root', '/new', 'plugin'), state)
        self.assertEqual(len(unpack_store(state)), 512)
        _, output = self.call(request(4, namespace='root', path='/new/item'), state)
        self.assertEqual(unpack_output(output)[2]['mount_id'], b'new')

    def test_maximal_identifier_namespace_plugin_path_and_relative_bytes(self):
        identifier, namespace, plugin = 'a' * 64, 'n' * 64, 'p' * 64
        path = '/' + 'X' * 1023
        state, output = self.call(request(1, identifier, namespace, path, plugin), store_wire(capacity=1240))
        self.assertEqual(unpack_output(output)[1], 1232)
        self.assertEqual(unpack_output(output)[2], tuple(map(raw, (identifier, namespace, path, plugin))) + (True, 1))
        _, output = self.call(request(4, namespace=namespace, path=path), state)
        self.assertEqual(unpack_output(output)[2]['relative_path'], b'')
        state, _ = self.call(request(3, identifier), state)
        state, _ = self.call(request(1, identifier, namespace, '/', plugin), state)
        _, output = self.call(request(4, namespace=namespace, path=path), state)
        self.assertEqual(unpack_output(output)[2], {'mount_id': raw(identifier), 'backend': 1,
                         'plugin_id': raw(plugin), 'relative_path': b'X' * 1023, 'generation': 1})

    def test_maximum_byte_capacity_and_zero_tail_are_real_native_inputs(self):
        state = store_wire([('m', 'root', '/', None, True, 1)], MAX_CAPACITY)
        after, _ = self.call(request(2, 'm'), state)
        self.assertEqual(after, store_wire([('m', 'root', '/', None, False, 2)], MAX_CAPACITY))
        bad = bytearray(state)
        bad[-1] = 1
        self.call(request(4, namespace='root', path='/'), bytes(bad), expected=6)

    def test_every_row_and_unused_tail_validate_before_all_operations(self):
        rows = [('a', 'root', '/', None, True, 1), ('b', 'other', '/x', 'plugin', True, 1)]
        good = store_wire(rows)
        malformed = []
        for replacement in [('', 'other', '/x', 'plugin', True, 1), ('b', 'Other', '/x', 'plugin', True, 1),
                            ('b', 'other', '/x/', 'plugin', True, 1), ('b', 'other', '/x', '', True, 1),
                            ('b', 'other', '/x', 'plugin', True, 0), ('a', 'other', '/x', None, True, 1),
                            ('b', 'root', '/', None, False, 1)]:
            malformed.append(store_wire([rows[0], replacement]))
        malformed.append(store_wire(list(reversed(rows)), canonical=False))
        for offset in [12, 15, len(good) - 1, 16, 29]:
            value = bytearray(good)
            value[offset] ^= 1
            malformed.append(bytes(value))
        for bad in malformed:
            for q in [request(1, 'new', 'root', '/new'), request(2, 'a'), request(3, 'a'),
                      request(4, namespace='root', path='/')]:
                self.call(q, bad, expected=6)

    def test_store_header_extent_and_internal_used_must_match_exactly(self):
        state = store_wire([('m', 'root', '/', None, True, 1)])
        for bad in [b'', state[:15], state[:-1], state + b'\x00']:
            self.call(request(2, 'm'), bad, expected=6)
        for offset, value in [(4, 7), (4, MAX_CAPACITY + 1), (8, 0), (8, 7), (8, 4097), (20, 513)]:
            bad = bytearray(state)
            struct.pack_into('<I', bad, offset, value)
            self.call(request(2, 'm'), bytes(bad), expected=6)
        used = struct.unpack_from('<I', state, 8)[0]
        for n in (used - 1, used + 1):
            bad = bytearray(state)
            struct.pack_into('<I', bad, 8, n)
            self.call(request(4, namespace='root', path='/'), bytes(bad), expected=6)

    def test_request_domain_errors_unused_fields_and_atomic_output_extent(self):
        state = store_wire([('m', 'root', '/', None, True, 1)])
        for q, status in [(request(2, ''), 4097), (request(3, '-bad'), 4100), (request(3, 'Bad'), 4099),
                          (request(1, 'new', '', '/'), 4097), (request(4, namespace='root'), 4101),
                          (request(4, namespace='root', path='relative'), 4103),
                          (request(4, namespace='root', path='/a//b'), 4104),
                          (request(1, 'new', 'root', '/', ''), 4097),
                          (request(1, 'new', 'root', '/', 'Upper'), 4099)]:
            self.call(q, state, expected=status)
        good = request(2, 'm')
        for bad in [good[:-1], good + b'\x00', request(2, 'm', namespace='root'),
                    request(3, 'm', enabled=True), request(4, 'm', 'root', '/'),
                    request(1, 'new', 'root', '/', enabled=True)]:
            self.call(bad, state, expected=6)
        for offset, value in [(0, 0), (0, 5), (1, 65), (3, 2), (4, 65), (5, 2), (10, 1),
                              (72, 1), (136, 1), (1160, 1)]:
            bad = bytearray(good)
            bad[offset] = value
            self.call(bytes(bad), state, expected=6)
        for size in (0, 1, OUTPUT_SIZE - 1, OUTPUT_SIZE + 1):
            self.call(good, state, output=bytes(size), expected=6)

    def test_full_count_with_maximum_fields_moves_and_routes_large_owned_snapshots(self):
        namespace, plugin = b'n' * 64, b'q' * 64
        rows = [((f'm{i:03d}' + 'a' * 60).encode(), namespace,
                 b'/' + b'p' * 1019 + f'{i:04d}'.encode(), plugin, True, MAX_U64)
                for i in range(512)]
        capacity = len(mount_table_wire(rows))
        state = store_wire(rows, capacity)
        state, output = self.call(request(3, rows[0][0]), state)
        self.assertEqual(unpack_output(output)[2], rows[0])
        new = (b'z' * 64, namespace, b'/' + b'p' * 1019 + b'0512', plugin, True, 1)
        state, output = self.call(request(1, *new[:4]), state)
        self.assertEqual(unpack_output(output)[2], new)
        self.assertEqual(state, store_wire(rows[1:] + [new], capacity))
        _, output = self.call(request(4, namespace=namespace, path=new[2]), state)
        self.assertEqual(unpack_output(output)[2], {'mount_id': new[0], 'backend': 1,
                         'plugin_id': plugin, 'relative_path': b'', 'generation': 1})

    def test_core_vm_matches_native_and_owned_snapshot_loans_close(self):
        state = store_wire([('m', 'root', '/', 'plugin', True, 1)], 256)
        for q in [request(1, 'n', 'root', '/new'), request(2, 'm'), request(3, 'm'),
                  request(4, namespace='root', path='/secret/item'), request(4, namespace='missing', path='/')]:
            args = [q, bytearray(state), bytearray(SENTINEL)]
            native = self.native.call('mount_store_transition', args)
            reference = self.native.reference('mount_store_transition', args, max_steps=1_000_000)
            self.assertEqual(native['result'], reference['result'])
            self.assertEqual(native['arguments'], reference['arguments'])
            resources = reference['observation']['resources']
            self.assertEqual(resources['live_owners'], 0)
            self.assertEqual(resources['live_local_loans'], 0)


if __name__ == '__main__':
    unittest.main()

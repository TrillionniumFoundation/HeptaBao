"""Native pure plugin-host manifest, operation and environment construction.

Original surfaces: PluginLimits::validate; SandboxBinding::new;
PluginManifest::new and all five getters; PluginOperation::tag/as_str;
SecretEnvironment::new/default/insert and its complete name/value iteration.
No provider admission, host invocation, reconciliation or process execution is
performed or claimed. The server's service_plugin/service_external_kms consume
these constructors and use the resulting environment in PluginHost::invoke.

Limits are exactly <QQQ> request bytes, response bytes, timeout ms. The original
limits are 1..1048576, 1..1048576, 1..60000. Operation input is original enum
ordinal 0..4; output 16 bytes: wire tag at 0, name length at 1, zero 2..7,
actual read/write/issue/renew/revoke bytes at 8, then zeros.

Sandbox wire is 1200 bytes. Header 48: provider ID length:u8, profile ID
length:u8, command length:u16, reserved:4, real checksum:32, reserved:8.
Provider ID[64] at 48, profile ID[64] at 112, command[1024] at 176, zero
padded. Constructor returns this complete wire and rejects all-zero checksum.
SandboxBinding has public fields: PluginManifest::new does not recheck its
checksum, so manifest construction faithfully admits a typed zero-checksum
binding. Neither operation verifies executable contents.

Manifest new arguments: descriptor:readbuf (published plugin_contracts wire),
sandbox:readbuf, config:readbuf, output:mutbuf[6656]. Config header <IIIIQQQ>:
operation bitmask, reserved zero, environment-name count, reserved zero, limits.
Then count entries <H> byte length + actual UTF-8 name, strictly byte sorted
and unique. Wire capacity is 1 MiB, count<=4096, each name<=65535; business
admission is the original <=64 names of 1..64 ASCII uppercase/digit/underscore.
The larger wire range makes original InvalidEnvironment and priority observable.
Operation bits map Read=1, Write=2, Issue=4, Renew=8, Revoke=16.
Output HPM1 header: used:u32 at 4, config length:u32 at 8, zero at 12;
descriptor at 16, sandbox at 1152, config at 2352, zero remainder. This
contains every original getter field; no identity or name hashes are used.

Environment uses two mutable buffers to preserve the full original 64 x 16KiB
value capacity within the native ABI's per-buffer 1MiB limit. Index is exactly
4624 bytes: HPE1 + pool capacity:u32 + used:u32 + count:u32. Then 64 sorted
72-byte slots: name length:u8, zero:u8, value length:u16, pool offset:u32,
name[64]. Unused slots and name padding are zero. The separate value pool is
0..1MiB bytes, packed in name order, with a zero unused tail. Names and values
are actual bytes; values are nonempty UTF-8, <=16384, without NUL. Initializer
overwrites supplied buffers with the empty representation. Insert request is
<HHI> name length, zero, value length, followed by name/value UTF-8 bytes;
wire <=1MiB. Existing names may be replaced at count 64. Pool shortage is an
explicit additional capacity failure, after original field/count admission.
Snapshot admission checks every slot, value, offset and both unused tails.
All failed operations preserve all mutable inputs byte for byte. Successful
replacement clears unused value bytes; Rust Zeroizing drop behavior is not a
claim about arbitrary HIA host copies or provider memory.

Statuses retain original PluginHostError ordinal+1 for represented variants:
2 InvalidLimits, 3 InvalidSandboxBinding, 4 InvalidEnvironment,
5 PluginNotEnabled, 7 CapabilityDenied. 256 InvalidWire, 257 PoolCapacity;
Sandbox constructor domain parse errors are 4096|(DomainError ordinal+1).
Manifest error order: PluginNotEnabled -> CapabilityDenied -> InvalidEnvironment
-> InvalidLimits, after typed wire admission. Success is 0.
"""
from __future__ import annotations

from pathlib import Path
import struct
import unittest

from hia.tests.test_plugin_contracts import descriptor, DIGEST
from hia.tools.native import NativeModule

ROOT = Path(__file__).resolve().parents[2]
SOURCES = [ROOT / 'hia/src' / name for name in
           ('domain.hepta', 'plugin_contracts.hepta', 'server_acl.hepta', 'plugin_manifest.hepta')]
EXPORTS = tuple('plugin_manifest_' + name for name in
                ('limits', 'sandbox', 'new', 'operation', 'environment_new', 'environment_insert', 'environment_validate'))
LIMIT = 1 << 20
INDEX_SIZE, MANIFEST_SIZE = 4624, 6656
SENTINEL = b'\xa5' * MANIFEST_SIZE


def raw(value):
    return value.encode() if isinstance(value, str) else bytes(value)


def limits(request=1048576, response=1048576, timeout=60000):
    return struct.pack('<QQQ', request, response, timeout)


def sandbox(provider='provider', profile='profile', command='/sandbox', checksum=DIGEST):
    provider, profile, command = map(raw, (provider, profile, command))
    if len(provider) > 64 or len(profile) > 64 or len(command) > 1024 or len(checksum) != 32:
        raise ValueError('Sandbox field extent')
    out = bytearray(1200)
    struct.pack_into('<BBH4x32s8x', out, 0, len(provider), len(profile), len(command), checksum)
    for offset, value in ((48, provider), (112, profile), (176, command)):
        out[offset:offset + len(value)] = value
    return bytes(out)


def config(operations=31, names=(), request=1048576, response=1048576, timeout=60000, *, canonical=True):
    names = list(map(raw, names))
    if canonical:
        names = sorted(set(names))
    header = struct.pack('<IIII', operations, 0, len(names), 0) + limits(request, response, timeout)
    return header + b''.join(struct.pack('<H', len(name)) + name for name in names)


def manifest_wire(d, binding, q):
    out = bytearray(MANIFEST_SIZE)
    struct.pack_into('<4sIII', out, 0, b'HPM1', 2352 + len(q), len(q), 0)
    out[16:1152], out[1152:2352] = d, binding
    out[2352:2352 + len(q)] = q
    return bytes(out)


def environment_wire(values=(), capacity=4096, *, canonical=True):
    values = list(values.items()) if isinstance(values, dict) else list(values)
    values = [(raw(name), raw(value)) for name, value in values]
    if canonical:
        values.sort()
    index = bytearray(INDEX_SIZE)
    used = sum(len(value) for _, value in values)
    if used > capacity or len(values) > 64:
        raise ValueError('Environment extent')
    struct.pack_into('<4sIII', index, 0, b'HPE1', capacity, used, len(values))
    pool, offset = bytearray(capacity), 0
    for i, (name, value) in enumerate(values):
        if len(name) > 64:
            raise ValueError('Environment name extent')
        struct.pack_into('<BBHI64s', index, 16 + 72 * i, len(name), 0, len(value), offset, name)
        pool[offset:offset + len(value)] = value
        offset += len(value)
    return bytes(index), bytes(pool)


def environment_request(name, value):
    name, value = raw(name), raw(value)
    return struct.pack('<HHI', len(name), 0, len(value)) + name + value


def unpack_environment(index, pool):
    result = []
    for i in range(struct.unpack_from('<I', index, 12)[0]):
        length, _, value_len, offset, name = struct.unpack_from('<BBHI64s', index, 16 + 72 * i)
        result.append((name[:length], pool[offset:offset + value_len]))
    return result


class PluginManifestNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)

    def invoke(self, name, arguments, expected=0):
        before = [bytes(a) if isinstance(a, (bytes, bytearray)) else a for a in arguments]
        result = self.native.call('plugin_manifest_' + name, arguments)
        self.assertEqual(result['abi_status'], 0)
        self.assertEqual(result['result'], expected)
        for i, argument in enumerate(arguments):
            if not isinstance(argument, bytearray) or expected:
                self.assertEqual(result['arguments'][i], before[i])
        return result['arguments']

    def make_manifest(self, d=None, binding=None, q=None, expected=0):
        d = descriptor(status=1) if d is None else d
        binding = sandbox() if binding is None else binding
        q = config() if q is None else q
        result = self.invoke('new', [d, binding, q, bytearray(SENTINEL)], expected)
        if not expected:
            self.assertEqual(result[3], manifest_wire(d, binding, q))
        return result[3]

    def insert(self, state, name, value, expected=0):
        q = environment_request(name, value)
        result = self.invoke('environment_insert', [q, bytearray(state[0]), bytearray(state[1])], expected)
        after = tuple(result[1:])
        if not expected:
            self.invoke('environment_validate', list(after))
        return after

    def test_all_operation_tags_names_and_wire_bounds(self):
        for ordinal, name in enumerate(('read', 'write', 'issue', 'renew', 'revoke')):
            result = self.invoke('operation', [ordinal, bytearray(b'\xa5' * 16)])
            self.assertEqual(result[1], bytes([ordinal + 1, len(name)]) + bytes(6) + name.encode() + bytes(8 - len(name)))
        self.invoke('operation', [5, bytearray(16)], 256)
        self.invoke('operation', [0, bytearray(15)], 256)

    def test_original_resource_limits_all_boundaries(self):
        for request in (1, 1048576):
            for response in (1, 1048576):
                for timeout in (1, 60000):
                    self.invoke('limits', [limits(request, response, timeout)])
        for values in ((0, 1, 1), (1048577, 1, 1), ((1 << 64) - 1, 1, 1),
                       (1, 0, 1), (1, 1048577, 1), (1, 1, 0), (1, 1, 60001)):
            self.invoke('limits', [limits(*values)], 2)
        for size in (0, 23, 25):
            self.invoke('limits', [bytes(size)], 256)

    def test_sandbox_constructor_preserves_real_ids_path_and_checksum(self):
        binding = sandbox('provider_1', 'profile-2', '/sandbox/Command', bytes(reversed(DIGEST)))
        result = self.invoke('sandbox', [binding, bytearray(b'\xa5' * 1200)])
        self.assertEqual(result[1], binding)
        self.invoke('sandbox', [sandbox(checksum=bytes(32)), bytearray(1200)], 3)
        self.invoke('sandbox', [sandbox(provider=''), bytearray(1200)], 4097)
        self.invoke('sandbox', [sandbox(profile='bad id'), bytearray(1200)], 4099)
        self.invoke('sandbox', [sandbox(command='relative'), bytearray(1200)], 4103)
        for position in (4, 40, 111, 175, 1199):
            bad = bytearray(binding)
            bad[position] = 1
            self.invoke('sandbox', [bytes(bad), bytearray(1200)], 256)

    def test_manifest_constructor_complete_getters_and_public_sandbox_fields(self):
        binding = sandbox('runner', 'profile', '/opt/sandbox', bytes(32))
        d = descriptor('auth', '/opt/plugin', kind=1, status=1, generation=(1 << 64) - 1,
                       protocol=65535, checksum=bytes(reversed(DIGEST)))
        q = config(3, ('TOKEN', '_', '0', 'AAA', 'Z' * 64), request=1, response=17, timeout=10)
        self.make_manifest(d, binding, q)
        self.invoke('sandbox', [binding, bytearray(1200)], 3)

    def test_all_five_kind_operation_sets_match_original_admission(self):
        for kind in range(5):
            allowed = (31, 3, 31, 1, 2)[kind]
            for mask in range(32):
                expected = 0 if mask and mask & allowed == mask else 7
                self.make_manifest(descriptor(kind=kind, status=1), q=config(mask), expected=expected)

    def test_manifest_original_error_order(self):
        for status in (0, 2, 3):
            self.make_manifest(descriptor(kind=3, status=status), q=config(0, ('bad',), request=0), expected=5)
        self.make_manifest(descriptor(kind=3, status=1), q=config(31, ('bad',), request=0), expected=7)
        self.make_manifest(q=config(1, ('bad',), request=0), expected=4)
        self.make_manifest(q=config(1, ('GOOD',), request=0), expected=2)
        self.make_manifest(q=config(1, ('GOOD',), request=1))

    def test_environment_names_exact_grammar_count_and_unicode(self):
        names = [f'N{i:02d}' + 'X' * 61 for i in range(64)]
        self.make_manifest(q=config(31, names))
        self.make_manifest(q=config(31, names + ['MORE']), expected=4)
        for name in ('', 'a', 'A-B', 'A.B', 'A=B', 'A B', 'A\x00B', 'A' * 65, 'É', '用户'):
            self.make_manifest(q=config(31, [name]), expected=4)
        for name in ('0', '_', 'A_09', 'A' * 64):
            self.make_manifest(q=config(31, [name]))

    def test_manifest_typed_wire_admission_is_complete(self):
        for q in (b'', config(32), config(1, ['Z', 'A'], canonical=False),
                  config(1, ['A', 'A'], canonical=False), config(1, [b'\xff'])):
            self.make_manifest(q=q, expected=256)
        for offset in (4, 12):
            q = bytearray(config())
            q[offset] = 1
            self.make_manifest(q=bytes(q), expected=256)
        for d in (descriptor(generation=0, status=1), descriptor(status=1, checksum=bytes(32)),
                  descriptor(status=1, protocol=0), b''):
            self.make_manifest(d=d, expected=256)
        self.invoke('new', [descriptor(status=1), sandbox(), config(), bytearray(6655)], 256)

    def test_environment_empty_constructor_resets_both_buffers(self):
        for capacity in (0, 1, 4096, LIMIT):
            result = self.invoke('environment_new', [bytearray(b'\xa5' * INDEX_SIZE), bytearray(b'\xa5' * capacity)])
            self.assertEqual(tuple(result), environment_wire(capacity=capacity))
        self.invoke('environment_new', [bytearray(INDEX_SIZE - 1), bytearray(1)], 256)

    def test_environment_insert_replaces_sorted_names_and_actual_utf8_values(self):
        state = environment_wire(capacity=128)
        expected = {}
        for name, value in (('Z', 'last'), ('A', 'first'), ('M', 'middle'), ('M', '用户é\n\t'),
                            ('A', 'x' * 64), ('A', 'short'), ('Z', 'z'), ('_', 'underscore')):
            state = self.insert(state, name, value)
            expected[name.encode()] = value.encode()
            self.assertEqual(state, environment_wire(expected, capacity=128))

    def test_environment_original_invalid_fields_are_atomic(self):
        state = environment_wire({'A': 'old'})
        for name, value in (('', 'v'), ('a', 'v'), ('A-B', 'v'), ('É', 'v'), ('A' * 65, 'v'),
                            ('A', ''), ('A', '\x00'), ('A', 'x\x00y'), ('A', 'v' * 16385)):
            self.insert(state, name, value, 4)
        self.invoke('environment_insert', [environment_request('A', b'\xff'), bytearray(state[0]), bytearray(state[1])], 256)

    def test_full_original_64_by_16k_capacity_and_replacement_at_count_limit(self):
        values = [(f'N{i:02d}' + 'X' * 61, bytes([65 + i % 26]) * 16384) for i in range(64)]
        state = environment_wire(values, LIMIT)
        self.invoke('environment_validate', list(state))
        self.insert(state, 'NEW', 'v', 4)
        name = values[31][0]
        state = self.insert(state, name, 'é' * 8192)
        self.assertEqual(dict(unpack_environment(*state))[name.encode()], ('é' * 8192).encode())
        state = self.insert(state, name, 'short')
        expected = dict(values)
        expected[name] = 'short'
        self.assertEqual(state, environment_wire(expected, LIMIT))

    def test_pool_capacity_is_explicit_after_original_field_admission(self):
        state = environment_wire({'A': 'abcd'}, capacity=4)
        self.insert(state, 'B', 'z', 257)
        self.insert(state, 'A', 'longer', 257)
        self.insert(state, 'a', 'longer', 4)
        state = self.insert(state, 'A', 'a')
        state = self.insert(state, 'B', 'bbb')
        self.assertEqual(state, environment_wire({'A': 'a', 'B': 'bbb'}, capacity=4))
        self.insert(environment_wire(capacity=0), 'A', 'v', 257)

    def test_environment_snapshot_checks_both_buffers_and_later_records(self):
        state = environment_wire({'A': 'first', 'Z': 'last'}, capacity=64)
        for position, value in ((0, 0), (4, 63), (8, 65), (12, 65), (16 + 72, 65),
                                (16 + 72 + 1, 1), (16 + 72 + 4, 0), (INDEX_SIZE - 1, 1)):
            index = bytearray(state[0])
            index[position] = value
            self.invoke('environment_insert', [environment_request('A', 'x'), index, bytearray(state[1])], 256)
        for position, value in ((0, 0), (5, 255), (63, 1)):
            pool = bytearray(state[1])
            pool[position] = value
            self.invoke('environment_insert', [environment_request('A', 'x'), bytearray(state[0]), pool], 256)
        for bad in (environment_wire([('Z', 'last'), ('A', 'first')], canonical=False),
                    environment_wire([('A', 'one'), ('A', 'two')], canonical=False)):
            self.invoke('environment_validate', list(bad), 256)

    def test_environment_request_extent_and_reserved_fields(self):
        state = environment_wire({'A': 'first'})
        q = environment_request('A', 'v')
        for size in (0, 1, 7, len(q) - 1, len(q) + 1):
            self.invoke('environment_insert', [(q + b'\x00')[:size], bytearray(state[0]), bytearray(state[1])], 256)
        q = bytearray(q)
        q[2] = 1
        self.invoke('environment_insert', [bytes(q), bytearray(state[0]), bytearray(state[1])], 256)

    def test_independent_core_vm_matches_construction_and_collection(self):
        index, pool = environment_wire({'A': 'one', 'Z': 'two'}, capacity=16)
        cases = [('new', [descriptor(status=1), sandbox(), config(31, ['A']), bytearray(SENTINEL)]),
                 ('environment_insert', [environment_request('M', '用户'), bytearray(index), bytearray(pool)])]
        for name, args in cases:
            actual = self.native.call('plugin_manifest_' + name, args)
            reference = self.native.reference('plugin_manifest_' + name, args, max_steps=1000000)
            self.assertEqual(reference['result'], actual['result'])
            self.assertEqual(reference['arguments'], actual['arguments'])
            self.assertEqual(reference['observation']['resources']['live_owners'], 0)
            self.assertEqual(reference['observation']['resources']['live_local_loans'], 0)


if __name__ == '__main__':
    unittest.main()

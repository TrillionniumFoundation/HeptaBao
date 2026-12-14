"""Actual native PluginDescriptor and complete bounded PluginRegistry contracts.

These are the original lib.rs surfaces consumed by server service_plugin.rs,
service_external_kms.rs and PluginManifest::new in plugin-host. All seven
descriptor getters are represented in the returned bytes. SDK path contracts,
PluginManifest operation/environment admission, executable verification,
provider transport and plugin execution are separate surfaces.

Descriptor wire: exactly 1136 bytes. Header (48): id_len:u8, kind:u8
(Secrets=0, Authentication=1, Database=2, Kms=3, Audit=4), status:u8
(Registered=0, Enabled=1, Disabled=2, Revoked=3), reserved:u8, command_len:u16,
protocol_version:u16, generation:u64, checksum:[u8;32]. ID[64] at 48 and
command[1024] at 112 are zero padded. Generation/protocol/checksum are nonzero.

plugin_contracts_descriptor(request:readbuf, source:readbuf, output:mutbuf)
constructs candidates. Request is descriptor-shaped with op at byte 3 (1 new,
2 replacement), status/generation zero; checksum/protocol may be zero so the
original errors remain observable. New uses ID/kind and an empty source.
Replacement uses a valid source descriptor and zero request ID/kind; it keeps
source ID/kind, checks generation overflow, and always returns Registered.
All inputs remain unchanged; every failure preserves output exactly.

plugin_contracts_registry(request:readbuf, store:mutbuf, output:mutbuf) covers
register/get/enable/disable/revoke/upgrade (ops 1..6). Request is exactly 1216:
op:u8, target_id_len:u8, reserved:[u8;14], target_id:[u8;64], then a full
descriptor at 80. Register has no target; upgrade has target and candidate;
get/enable/disable/revoke have an all-zero candidate. Output is a descriptor
for get, otherwise all zeros on success; every failure preserves store/output.

Store is HPC1, capacity:u32 at 4, used:u32 at 8, count:u32 at 12, then packed
descriptors (same 48-byte header followed by ID and command bytes). Capacity
0..1048560, count <=512, exact total length 16+capacity, strict ID order and
zero unused tail. A full snapshot is validated before any business operation.
This is a bounded profile of the original BTreeMap, not an unbounded or wired
production replacement. Register accepts all valid descriptor statuses as the
original does. Upgrade accepts any greater generation, commits Enabled without
an extra increment, and may replace the command/digest/protocol completely.

Original errors 1..6: InvalidChecksum, InvalidProtocolVersion, DuplicatePlugin,
MissingPlugin, InvalidTransition, GenerationOverflow. Profile errors 7
InvalidWire, 8 Capacity; request domain errors 4096 | (DomainError ordinal+1).
Lifecycle changes saturate generation; replacement uses checked addition.
"""
from __future__ import annotations

from pathlib import Path
import struct
import unittest

from hia.tools.native import NativeModule

ROOT = Path(__file__).resolve().parents[2]
SOURCES = [ROOT / 'hia/src' / name for name in ('domain.hepta', 'plugin_contracts.hepta')]
EXPORTS = ('plugin_contracts_descriptor', 'plugin_contracts_registry')
MAX_U64 = (1 << 64) - 1
DESCRIPTOR_SIZE, REGISTRY_REQUEST_SIZE, MAX_CAPACITY = 1136, 1216, 1048560
SENTINEL = bytes([0xA5]) * DESCRIPTOR_SIZE
DIGEST = bytes(range(32))


def raw(value):
    return value.encode() if isinstance(value, str) else bytes(value)


def descriptor(identifier='plugin', command='/opt/plugin', *, kind=0, status=0,
               protocol=1, generation=1, checksum=DIGEST):
    identifier, command = raw(identifier), raw(command)
    if len(identifier) > 64 or len(command) > 1024 or len(checksum) != 32:
        raise ValueError('Descriptor field extent')
    out = bytearray(DESCRIPTOR_SIZE)
    struct.pack_into('<BBBBHHQ32s', out, 0, len(identifier), kind, status, 0,
                     len(command), protocol, generation, checksum)
    out[48:48 + len(identifier)] = identifier
    out[112:112 + len(command)] = command
    return bytes(out)


def descriptor_request(op, identifier='plugin', command='/opt/plugin', *, kind=0,
                       protocol=1, checksum=DIGEST):
    out = bytearray(descriptor(identifier if op == 1 else b'', command, kind=kind,
                               protocol=protocol, generation=0, checksum=checksum))
    out[3] = op
    return bytes(out)


def registry_request(op, identifier=b'', candidate=None):
    identifier = raw(identifier)
    if len(identifier) > 64:
        raise ValueError('Target ID extent')
    out = bytearray(REGISTRY_REQUEST_SIZE)
    out[0:2] = bytes([op, len(identifier)])
    out[16:16 + len(identifier)] = identifier
    if candidate is not None:
        if len(candidate) != DESCRIPTOR_SIZE:
            raise ValueError('Candidate extent')
        out[80:] = candidate
    return bytes(out)


def packed(value):
    il, cl = value[0], struct.unpack_from('<H', value, 4)[0]
    return value[:48] + value[48:48 + il] + value[112:112 + cl]


def store_wire(values=(), capacity=8192, *, canonical=True):
    values = list(values)
    if canonical:
        values.sort(key=lambda v: v[48:48 + v[0]])
    body = b''.join(packed(value) for value in values)
    if len(body) > capacity:
        raise ValueError('Descriptor body exceeds capacity')
    return b'HPC1' + struct.pack('<III', capacity, len(body), len(values)) + body + bytes(capacity - len(body))


def unpack_store(data):
    values, pos = [], 16
    for _ in range(struct.unpack_from('<I', data, 12)[0]):
        il, cl = data[pos], struct.unpack_from('<H', data, pos + 4)[0]
        out = bytearray(DESCRIPTOR_SIZE)
        out[:48] = data[pos:pos + 48]
        out[48:48 + il] = data[pos + 48:pos + 48 + il]
        out[112:112 + cl] = data[pos + 48 + il:pos + 48 + il + cl]
        values.append(bytes(out))
        pos += 48 + il + cl
    return values


def decode(value):
    il, kind, status, _, cl, protocol, generation, checksum = struct.unpack_from('<BBBBHHQ32s', value)
    return dict(id=value[48:48 + il], kind=kind, status=status, command=value[112:112 + cl],
                checksum=checksum, protocol_version=protocol, generation=generation)


class PluginContractsNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)

    def new_call(self, request, source=b'', expected=0, output=SENTINEL):
        result = self.native.call(EXPORTS[0], [request, source, bytearray(output)])
        self.assertEqual(result['abi_status'], 0)
        self.assertEqual(result['result'], expected)
        self.assertEqual(result['arguments'][:2], [request, source])
        if expected:
            self.assertEqual(result['arguments'][2], output)
        return result['arguments'][2]

    def registry_call(self, request, before, expected=0, output=SENTINEL):
        result = self.native.call(EXPORTS[1], [request, bytearray(before), bytearray(output)])
        self.assertEqual(result['abi_status'], 0)
        self.assertEqual(result['result'], expected)
        self.assertEqual(result['arguments'][0], request)
        after, output_after = result['arguments'][1:]
        if expected:
            self.assertEqual(after, before)
            self.assertEqual(output_after, output)
        else:
            used = struct.unpack_from('<I', after, 8)[0]
            self.assertEqual(after[16 + used:], bytes(len(after) - 16 - used))
            if request[0] != 2:
                self.assertEqual(output_after, bytes(DESCRIPTOR_SIZE))
        return after, output_after

    def test_constructor_preserves_all_fields_and_five_kinds(self):
        for kind in range(5):
            q = descriptor_request(1, 'plugin_z-1', '/opt/Plugin_v1/run', kind=kind, protocol=65535)
            actual = self.new_call(q)
            self.assertEqual(actual, descriptor('plugin_z-1', '/opt/Plugin_v1/run', kind=kind, protocol=65535))
        for index in range(32):
            checksum = bytes(index) + b'\x80' + bytes(31 - index)
            actual = self.new_call(descriptor_request(1, checksum=checksum))
            self.assertEqual(actual[16:48], checksum)

    def test_constructor_and_replacement_original_error_precedence(self):
        for op, source in ((1, b''), (2, descriptor(generation=MAX_U64))):
            self.new_call(descriptor_request(op, checksum=bytes(32), protocol=0), source, expected=1)
            self.new_call(descriptor_request(op, protocol=0), source, expected=2)
        self.new_call(descriptor_request(2), descriptor(generation=MAX_U64), expected=6)

    def test_replacement_accepts_every_source_status_and_preserves_identity(self):
        for status in range(4):
            source = descriptor('kms_plugin', '/old', kind=3, status=status, protocol=65535, generation=37)
            q = descriptor_request(2, command='/new/path', protocol=2, checksum=bytes(reversed(DIGEST)))
            actual = self.new_call(q, source)
            self.assertEqual(actual, descriptor('kms_plugin', '/new/path', kind=3, protocol=2,
                                               generation=38, checksum=bytes(reversed(DIGEST))))
        actual = self.new_call(descriptor_request(2), descriptor(generation=MAX_U64 - 1))
        self.assertEqual(decode(actual)['generation'], MAX_U64)

    def test_lifecycle_monotonic_revocation_returns_complete_getters(self):
        value = self.new_call(descriptor_request(1, kind=2))
        state, _ = self.registry_call(registry_request(1, candidate=value), store_wire())
        _, view = self.registry_call(registry_request(2, 'plugin'), state)
        self.assertEqual(view, value)
        for op, status, generation in ((3, 1, 2), (4, 2, 3), (3, 1, 4), (5, 3, 5)):
            state, _ = self.registry_call(registry_request(op, 'plugin'), state)
            _, view = self.registry_call(registry_request(2, 'plugin'), state)
            self.assertEqual(view, descriptor(kind=2, status=status, generation=generation))
        for op in (3, 4, 5):
            self.registry_call(registry_request(op, 'plugin'), state, expected=5)
        candidate = self.new_call(descriptor_request(2), view)
        self.registry_call(registry_request(6, 'plugin', candidate), state, expected=5)

    def test_lifecycle_status_matrix_and_generation_saturation(self):
        for status in range(4):
            for op in (3, 4, 5):
                valid = (op == 3 and status in (0, 2)) or (op == 4 and status == 1) or (op == 5 and status != 3)
                for generation in (1, MAX_U64 - 1, MAX_U64):
                    state = store_wire([descriptor(status=status, generation=generation)])
                    after, _ = self.registry_call(registry_request(op, 'plugin'), state, expected=0 if valid else 5)
                    if valid:
                        self.assertEqual(unpack_store(after), [descriptor(status=op - 2,
                                                                         generation=min(generation + 1, MAX_U64))])

    def test_register_accepts_descriptor_clones_and_sorted_full_ids(self):
        values = [descriptor('plugin_z', '/same', status=3, generation=MAX_U64),
                  descriptor('plugin_a', '/same', status=1, kind=4), descriptor('plugin', '/other', status=2)]
        state = store_wire()
        for value in values:
            state, _ = self.registry_call(registry_request(1, candidate=value), state)
        self.assertEqual(unpack_store(state), sorted(values, key=lambda v: decode(v)['id']))
        self.registry_call(registry_request(1, candidate=values[0]), state, expected=3)

    def test_missing_and_duplicate_precede_lifecycle_and_capacity(self):
        state = store_wire([descriptor(status=3)], capacity=len(packed(descriptor())))
        self.registry_call(registry_request(1, candidate=descriptor()), state, expected=3)
        self.registry_call(registry_request(1, candidate=descriptor('other')), state, expected=8)
        for op in (2, 3, 4, 5):
            self.registry_call(registry_request(op, 'missing'), state, expected=4)
        candidate = descriptor('wrong', kind=4, status=3, generation=1)
        self.registry_call(registry_request(6, 'missing', candidate), state, expected=4)

    def test_upgrade_checks_all_original_admission_fields_atomically(self):
        valid = descriptor('plugin', '/new', kind=2, generation=11)
        for current_status in (0, 2, 3):
            before = store_wire([descriptor(kind=2, status=current_status, generation=10)])
            self.registry_call(registry_request(6, 'plugin', valid), before, expected=5)
        before = store_wire([descriptor(kind=2, status=1, generation=10)])
        candidates = [descriptor('other', kind=2, generation=11), descriptor(kind=1, generation=11),
                      descriptor(kind=2, generation=10), descriptor(kind=2, generation=9)]
        candidates += [descriptor(kind=2, status=status, generation=11) for status in (1, 2, 3)]
        for candidate in candidates:
            self.registry_call(registry_request(6, 'plugin', candidate), before, expected=5)

    def test_upgrade_keeps_arbitrary_greater_generation_and_new_metadata(self):
        state = store_wire([descriptor(kind=3, status=1, generation=10)])
        candidate = descriptor(command='/different/command', kind=3, generation=MAX_U64,
                               protocol=65535, checksum=bytes(reversed(DIGEST)))
        state, _ = self.registry_call(registry_request(6, 'plugin', candidate), state)
        _, value = self.registry_call(registry_request(2, 'plugin'), state)
        expected = bytearray(candidate)
        expected[2] = 1
        self.assertEqual(value, bytes(expected))
        self.registry_call(registry_request(6, 'plugin', candidate), state, expected=5)

    def test_upgrade_grows_and_shrinks_every_position_without_neighbor_damage(self):
        for target in ('a', 'b', 'c'):
            values = [descriptor(name, '/old/path', status=1, generation=2) for name in ('a', 'b', 'c')]
            state = store_wire(values, capacity=2048)
            for command, generation in (('/' + 'x' * 1023, 3), ('/', 4), ('/new/path', 9)):
                candidate = descriptor(target, command, generation=generation, checksum=bytes([generation]) * 32)
                state, _ = self.registry_call(registry_request(6, target, candidate), state)
                values = [descriptor(target, command, status=1, generation=generation,
                                     checksum=bytes([generation]) * 32) if decode(v)['id'] == target.encode() else v
                          for v in values]
                self.assertEqual(state, store_wire(values, capacity=2048))

    def test_capacity_checks_follow_original_upgrade_and_register_results(self):
        old = descriptor(command='/', status=1, generation=2)
        state = store_wire([old], capacity=len(packed(old)))
        candidate = descriptor(command='/longer', generation=3)
        self.registry_call(registry_request(6, 'plugin', candidate), state, expected=8)
        invalid = descriptor(command='/longer', generation=2)
        self.registry_call(registry_request(6, 'plugin', invalid), state, expected=5)
        self.registry_call(registry_request(1, candidate=old), state, expected=3)
        self.registry_call(registry_request(1, candidate=old), store_wire(capacity=0), expected=8)
        exact, _ = self.registry_call(registry_request(1, candidate=old),
                                     store_wire(capacity=len(packed(old))))
        self.assertEqual(exact, state)

    def test_maximum_collection_full_metadata_and_count_capacity(self):
        command = b'/' + b'x' * 1023
        values = [descriptor(f'p{i:03d}' + 'y' * 60, command, kind=i % 5, status=1,
                             generation=MAX_U64 - 1, protocol=65535) for i in range(512)]
        state = store_wire(values, capacity=MAX_CAPACITY)
        identifier = decode(values[-1])['id']
        _, result = self.registry_call(registry_request(2, identifier), state)
        self.assertEqual(result, values[-1])
        self.registry_call(registry_request(1, candidate=descriptor('new')), state, expected=8)
        candidate = descriptor(identifier, command, kind=511 % 5, generation=MAX_U64,
                               protocol=1, checksum=bytes([255]) * 32)
        state, _ = self.registry_call(registry_request(6, identifier, candidate), state)
        state, _ = self.registry_call(registry_request(5, identifier), state)
        self.assertEqual(decode(unpack_store(state)[-1])['status'], 3)
        self.assertEqual(decode(unpack_store(state)[-1])['generation'], MAX_U64)
        self.assertEqual(unpack_store(state)[:-1], values[:-1])

    def test_complete_snapshot_admission_prevents_partial_mutation(self):
        first, last = descriptor('a'), descriptor('z')
        pristine = store_wire([first, last])
        offset = 16 + len(packed(first))
        for location, value in ((offset + 1, 5), (offset + 2, 4), (offset + 3, 1),
                                (offset, 65), (offset + 48, ord(' ')), (len(pristine) - 1, 1)):
            bad = bytearray(pristine)
            bad[location] = value
            self.registry_call(registry_request(3, 'a'), bytes(bad), expected=7)
        for start, size in ((offset + 6, 2), (offset + 8, 8), (offset + 16, 32)):
            bad = bytearray(pristine)
            bad[start:start + size] = bytes(size)
            self.registry_call(registry_request(3, 'a'), bytes(bad), expected=7)
        for values in ((last, first), (first, first)):
            self.registry_call(registry_request(3, 'a'), store_wire(values, canonical=False), expected=7)

    def test_wire_extents_headers_and_request_padding_are_enforced(self):
        q, state = registry_request(2, 'plugin'), store_wire([descriptor()])
        for size in (0, 1, 15, 79, 80, 1215, 1217):
            self.registry_call((q + b'\x00')[:size], state, expected=7)
        for size in (0, 15, 16, len(state) - 1, len(state) + 1):
            self.registry_call(q, (state + b'\x00')[:size], expected=7)
        for size in (0, 1135, 1137):
            self.registry_call(q, state, output=bytes(size), expected=7)
        for offset, value in ((0, 0), (0, 7), (1, 65), (2, 1), (79, 1), (80, 1)):
            bad = bytearray(q)
            bad[offset] = value
            self.registry_call(bytes(bad), state, expected=7)
        for offset, value in ((0, 0), (4, 255), (8, 255), (12, 255)):
            bad = bytearray(state)
            bad[offset] = value
            self.registry_call(q, bytes(bad), expected=7)

    def test_descriptor_wire_and_typed_source_admission_are_complete(self):
        q = descriptor_request(1)
        for size in (0, 47, 112, 1135, 1137):
            self.new_call((q + b'\x00')[:size], expected=7)
        self.new_call(q, b'\x00', expected=7)
        q = descriptor_request(2)
        for size in (0, 47, 112, 1135, 1137):
            self.new_call(q, (descriptor() + b'\x00')[:size], expected=7)
        for offset, value in ((0, 65), (1, 5), (2, 4), (3, 1), (111, 1), (1135, 1)):
            source = bytearray(descriptor())
            source[offset] = value
            self.new_call(q, bytes(source), expected=7)
        for start, length in ((6, 2), (8, 8), (16, 32)):
            source = bytearray(descriptor())
            source[start:start + length] = bytes(length)
            self.new_call(q, bytes(source), expected=7)
        q = bytearray(descriptor_request(2))
        q[1] = 1
        self.new_call(bytes(q), descriptor(), expected=7)

    def test_original_domain_errors_are_returned_for_request_fields(self):
        self.new_call(descriptor_request(1, identifier=''), expected=4097)
        self.new_call(descriptor_request(1, identifier='bad id'), expected=4099)
        self.new_call(descriptor_request(1, command='relative'), expected=4103)
        self.registry_call(registry_request(2), store_wire(), expected=4097)
        self.registry_call(registry_request(2, 'bad id'), store_wire(), expected=4099)

    def test_independent_core_vm_agrees_and_has_no_resource_leaks(self):
        cases = [(EXPORTS[0], [descriptor_request(2, command='/new'), descriptor(status=3), bytearray(SENTINEL)]),
                 (EXPORTS[1], [registry_request(6, 'plugin', descriptor(command='/', generation=9)),
                               bytearray(store_wire([descriptor(status=1), descriptor('z')])), bytearray(SENTINEL)])]
        for name, args in cases:
            actual = self.native.call(name, args)
            reference = self.native.reference(name, args, max_steps=1000000)
            self.assertEqual(reference['result'], actual['result'])
            self.assertEqual(reference['arguments'], actual['arguments'])
            self.assertEqual(reference['observation']['resources']['live_owners'], 0)
            self.assertEqual(reference['observation']['resources']['live_local_loans'], 0)


if __name__ == '__main__':
    unittest.main()

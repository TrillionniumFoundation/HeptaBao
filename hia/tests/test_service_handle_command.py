"""Execute complete framed ServiceCore state transitions and original Rust traces."""
from pathlib import Path
from hashlib import sha256
import struct
import time
import unittest
from unittest.mock import patch
from hia.tests import service_core_support as support
from hia.tests import test_service_core as original
from hia.tests.test_service_core_rust_differential import ServiceCoreRustDifferentialTests as _RustTests
from hia.tools.native import NativeModule
from hia.tools.toolchain import REPOSITORY_ROOT

MAX = 1 << 20
ENTRY = 'service_core_handle_command'
SOURCE = REPOSITORY_ROOT / 'hia/src/service_handle_command.hepta'
SMALL = dict(tokens=2048, identities=8, namespaces=2, policies=2048,
             mounts=2048, kv=4096, telemetry=8, registry=4096,
             reconciliation=4, control=4, output=256)
framed_observations = []
core_observations = []
frame_observations = []
source_files = {str(p): sha256(p.read_bytes()).hexdigest()
                for p in [SOURCE, *support.SOURCES]}


def packet(arguments):
    query, now, configuration, *states = arguments
    blobs = [bytes(query), bytes(configuration), *(bytes(b) for b in states)]
    data = struct.pack('<4s9IQ', b'HHQ1', *(len(b) for b in blobs), 0, now)
    data += b''.join(blobs)
    if len(data) > MAX:
        raise AssertionError('Original case exceeds declared combined framing domain')
    return data


def response(baseline, arguments):
    return (struct.pack('<4s7I', b'HHP1', baseline['result'],
                        *(len(b) for b in arguments[3:]))
            + b''.join(bytes(b) for b in baseline['arguments'][3:]))


class HandleAdapter:
    def __init__(self, native, framed, context):
        self.native, self.framed, self.context = native, framed, context

    def __getattr__(self, name):
        return getattr(self.native, name)

    def call(self, name, arguments, *call_args, **call_kwargs):
        baseline = self.native.call(name, arguments, *call_args, **call_kwargs)
        if name != 'service_core_handle':
            return baseline
        data = packet(arguments)
        expected = response(baseline, arguments)
        guard = min(23, MAX - len(expected))
        initial = bytearray(b'\xA5' * (len(expected) + guard))
        begin = time.monotonic_ns()
        actual = self.framed.call(ENTRY, [data, initial, bytearray()])
        assert (actual['status'], actual['abi_status']) == ('returned', 0)
        assert actual['arguments'][0] == data and actual['arguments'][2] == b''
        assert actual['result'] == len(expected)
        returned = actual['arguments'][1]
        assert returned[:len(expected)] == expected, self.context
        assert returned[len(expected):] == b'\xA5' * guard
        lengths = struct.unpack_from('<6I', returned, 8)
        offset, states = 32, []
        for length in lengths:
            states.append(returned[offset:offset + length])
            offset += length
        assert offset == actual['result']
        answer = dict(baseline)
        answer['result'] = struct.unpack_from('<I', returned, 4)[0]
        answer['arguments'] = [bytes(arguments[0]), arguments[1],
                               bytes(arguments[2]), *states]
        assert answer['arguments'] == baseline['arguments']
        framed_observations.append({
            'context': self.context, 'status': answer['result'],
            'input_bytes': len(data), 'input_sha256': sha256(data).hexdigest(),
            'response_bytes': len(expected),
            'response_sha256': sha256(returned[:offset]).hexdigest(),
            'elapsed_ns': time.monotonic_ns() - begin,
            'complete_native_state_equal': True,
            'framer_returned_state_used_for_next_action': True})
        return answer


native = None
framer = None


def setUpModule():
    global native, framer
    native = NativeModule(support.SOURCES, exports=support.EXPORTS)
    unittest.addModuleCleanup(native.close)
    framer = NativeModule([SOURCE, *support.SOURCES], exports=(ENTRY,))
    unittest.addModuleCleanup(framer.close)


class OriginalHandleStateTests(original.ServiceCoreNativeTests):
    @classmethod
    def setUpClass(cls):
        cls.native = HandleAdapter(native, framer, 'original-HIA-state-regression')


class FramerTests(unittest.TestCase):
    def test_malformed_frames_short_outputs_and_zero_length_owners(self):
        zero = struct.pack('<4s9IQ', b'HHQ1', *([0] * 9), 0)
        malformed = [b'', b'HHQ1', bytes(47), bytes(48), zero[:-1], zero + b'X']
        for position, value in [(0, 0), (4, 1), (8, 0xFFFFFFFF),
                                (12, 0xFFFFFFFF), (32, 1), (36, 1)]:
            data = bytearray(zero)
            struct.pack_into('<I', data, position, value)
            malformed.append(bytes(data))
        malformed.append(b'X' * MAX)
        expected = b'HHE1' + struct.pack('<I', 0x8003FFFF)
        for data in malformed:
            result = framer.call(ENTRY, [data, bytearray(b'\xA5' * 64), bytearray()])
            self.assertEqual((result['abi_status'], result['result']), (0, 8))
            self.assertEqual(result['arguments'],
                             [data, expected + b'\xA5' * 56, b''])
            frame_observations.append({'kind': 'invalid-frame',
                                       'input_bytes': len(data),
                                       'input_sha256': sha256(data).hexdigest()})
        for size in range(8):
            values = [zero, bytearray(b'\xA5' * size), bytearray()]
            result = framer.call(ENTRY, values)
            self.assertEqual((result['result'], result['arguments']), (0, values))
        with self.assertRaises(ValueError):
            framer.call(ENTRY, [b'X' * (MAX + 1), bytearray(64), bytearray()])
        result = framer.call(ENTRY, [zero, bytearray(b'\xA5' * 55), bytearray()])
        direct = native.call('service_core_handle',
                             [b'', 0, b'', *[bytearray() for _ in range(6)]])
        self.assertEqual(result['result'], 32)
        self.assertEqual(result['arguments'][1],
                         response(direct, direct['arguments']) + b'\xA5' * 23)

    def test_exact_combined_packet_boundary_and_success_tail(self):
        service = support.NativeService(native, limits=SMALL)
        self.assertEqual((service.init_status, service.fixture_statuses), (0, [0] * 6))
        query = support.request_wire({'op': 'list', 'request_id': 'maximum',
                                      'path': '/secret'})
        configuration = support.configuration_wire(service.states)
        buffers = [bytes(service.states[name]) for name in support.MUTABLE_NAMES]
        capacity = MAX - 48 - len(query) - len(configuration) - sum(map(len, buffers))
        self.assertGreater(capacity, 16)
        arguments = [query, 1, configuration, *(bytearray(b) for b in buffers),
                     bytearray(b'\xA5' * capacity)]
        self.assertEqual(len(packet(arguments)), MAX)
        result = HandleAdapter(native, framer, 'exact-combined-1MiB').call(
            'service_core_handle', arguments)
        self.assertEqual(result['result'], 0)
        service_output = result['arguments'][-1]
        end = 16 + struct.unpack_from('<I', service_output, 8)[0]
        self.assertEqual(service_output[end:], bytes(len(service_output) - end))
        bad = bytearray(packet(arguments))
        struct.pack_into('<I', bad, 32, capacity + 1)
        observed = framer.call(ENTRY, [bytes(bad), bytearray(64), bytearray()])
        self.assertEqual(observed['arguments'][1][:8],
                         b'HHE1' + struct.pack('<I', 0x8003FFFF))

    def test_whole_framer_core_state_and_drop_observations(self):
        from hepta.hia_program_runtime import _Machine, _underlying
        secret_marker = b'HIA_FRAMER_SECRET_001\x00\xff'
        service = support.NativeService(native, limits=SMALL)
        self.assertEqual((service.init_status, service.fixture_statuses), (0, [0] * 6))
        snapshots = [bytes(service.states[n]) for n in support.MUTABLE_NAMES]
        config = support.configuration_wire(service.states)
        cases = [
            ('list', support.request_wire({'op': 'list', 'request_id': 'list',
                                           'path': '/secret'}), 1, config, 256),
            ('write', support.request_wire(original.write(value=secret_marker)), 1, config, 256),
            ('expired', support.request_wire(original.write()), 1000, config, 256),
            ('output-short', support.request_wire(original.write()), 1, config, 15),
            ('request-empty', b'', 1, config, 256),
        ]
        raw_cases = [(label, [query, now, configuration,
                             *(bytearray(b) for b in snapshots),
                             bytearray(b'\xA5' * size)])
                     for label, query, now, configuration, size in cases]
        raw_cases.append(('zero-owner', [b'', 0, b'',
                                        *[bytearray() for _ in range(6)]]))
        for label, original_arguments in raw_cases:
            direct = native.call('service_core_handle', original_arguments)
            data = packet(original_arguments)
            expected = response(direct, original_arguments)
            values = [data, bytearray(b'\xA5' * (len(expected) + 11)), bytearray()]
            observed = framer.call(ENTRY, values)
            captured, stack, origins = [], [], {}
            drop, invoke, allocate = _Machine.drop, _Machine.invoke, _Machine.allocate
            def observe_invoke(machine, fn, values, depth=0):
                stack.append(fn['name'])
                try:
                    return invoke(machine, fn, values, depth)
                finally:
                    stack.pop()
            def observe_allocate(machine, size, optional):
                owner, ok = allocate(machine, size, optional)
                origins[owner.ident] = stack[-1]
                return owner, ok
            def observe_drop(machine, owner):
                value = bytes(_underlying(owner).data)
                captured.append({'origin': origins.pop(_underlying(owner).ident),
                                 'bytes': len(value), 'zero': not any(value),
                                 'sha256': sha256(value).hexdigest(),
                                 'fixture_secret_present': secret_marker in value})
                return drop(machine, owner)
            with patch.object(_Machine, 'invoke', observe_invoke), \
                 patch.object(_Machine, 'allocate', observe_allocate), \
                 patch.object(_Machine, 'drop', observe_drop):
                core = framer.reference(ENTRY, values, max_steps=8000000)
            self.assertEqual((observed['result'], observed['arguments']),
                             (core['result'], core['arguments']))
            self.assertEqual(observed['arguments'][1], expected + b'\xA5' * 11)
            core_observations.append({'case': label,
                                      'resources': core['observation']['resources'],
                                      'drop_observations': captured,
                                      'framer_core_and_native_equal': True})
            self.assertFalse(origins)
            self.assertGreaterEqual(len(captured), 8)
            framer_owned = [row for row in captured if row['origin'] == ENTRY]
            service_owned = [row for row in captured
                             if row['origin'].startswith('service_core_')]
            input_blobs = [original_arguments[0], original_arguments[2],
                           *original_arguments[3:]]
            self.assertEqual([row['bytes'] for row in framer_owned],
                             [len(value) for value in reversed(input_blobs)])
            self.assertTrue(all(row['zero'] for row in service_owned),
                            [row for row in service_owned if not row['zero']])
            resources = core['observation']['resources']
            self.assertEqual(resources['allocations'], resources['frees'])
            self.assertEqual(tuple(resources[k] for k in
                                   ('live_owners', 'live_bytes', 'live_local_loans')),
                             (0, 0, 0))
            if label == 'zero-owner':
                self.assertEqual(len(captured), 8)
                self.assertEqual((resources['allocations'], resources['frees']), (0, 0))


    def test_full_width_clock_admission_and_exact_response_capacity(self):
        from hepta.hia_program_runtime import _Machine
        maximum = (1 << 64) - 1
        error = b'HHE1' + struct.pack('<I', 0x8003FFFF)
        zero_arguments = [b'', maximum - 0x12345678, b'',
                          *[bytearray() for _ in range(6)]]
        zero = packet(zero_arguments)
        cases = [('output-seven', zero, 7, None),
                 ('output-eight', zero, 8, None),
                 ('output-thirty-one', zero, 31, None),
                 ('full-width-now', zero, 32, zero_arguments[1]),
                 ('full-u64-now', packet([b'', maximum, b'',
                                         *[bytearray() for _ in range(6)]]), 39, maximum)]
        huge = struct.pack('<4s9IQ', b'HHQ1', *([0xFFFFFFFF] * 8), 0, maximum)
        reserved = bytearray(zero)
        struct.pack_into('<I', reserved, 36, 0xFFFFFFFF)
        cases.extend([('all-u32-lengths-max', huge, 64, None),
                      ('reserved-max', bytes(reserved), 64, None),
                      ('trailing-byte', zero + b'X', 64, None)])
        service = support.NativeService(native, limits=SMALL)
        self.assertEqual((service.init_status, service.fixture_statuses), (0, [0] * 6))
        valid = [support.request_wire({'op': 'list', 'request_id': 'capacity',
                                       'path': '/secret'}), 1,
                 support.configuration_wire(service.states),
                 *(bytearray(service.states[name]) for name in support.MUTABLE_NAMES),
                 bytearray(b'\xA5' * 256)]
        needed = len(response(native.call('service_core_handle', valid), valid))
        cases.extend([('valid-state-output-one-short', packet(valid), needed - 1, None),
                      ('valid-state-exact-output', packet(valid), needed, 1)])
        for name, data, size, expected_now in cases:
            with self.subTest(case=name):
                before = b'\xA5' * size
                arguments = [data, bytearray(before), bytearray()]
                actual = framer.call(ENTRY, arguments)
                calls = []
                invoke = _Machine.invoke
                def capture(machine, fn, values, depth=0):
                    if fn['name'] == 'service_core_handle':
                        calls.append({'now': values[1], 'argument_count': len(values)})
                    return invoke(machine, fn, values, depth)
                with patch.object(_Machine, 'invoke', capture):
                    core = framer.reference(ENTRY, arguments, max_steps=8000000)
                self.assertEqual((actual['result'], actual['arguments']),
                                 (core['result'], core['arguments']))
                self.assertEqual((actual['arguments'][0], actual['arguments'][2]),
                                 (data, b''))
                resources = core['observation']['resources']
                for opened, closed in [('allocations', 'frees'),
                                       ('owners_created', 'owners_dropped'),
                                       ('loans_started', 'loans_ended')]:
                    self.assertEqual(resources[opened], resources[closed])
                self.assertEqual(tuple(resources[key] for key in
                                       ('live_owners', 'live_bytes', 'live_local_loans')),
                                 (0, 0, 0))
                if expected_now is None:
                    self.assertEqual(calls, [])
                    self.assertEqual(resources['owners_created'], 0)
                    expected_result = (0, before) if size < 8 else (8, error + before[8:])
                    self.assertEqual((actual['result'], actual['arguments'][1]), expected_result)
                else:
                    self.assertEqual(calls, [{'now': expected_now, 'argument_count': 9}])
                    direct = valid if name == 'valid-state-exact-output' else [
                        b'', expected_now, b'', *[bytearray() for _ in range(6)]]
                    expected = response(native.call('service_core_handle', direct), direct)
                    self.assertEqual((actual['result'], actual['arguments'][1]),
                                     (len(expected), expected + before[len(expected):]))
                core_observations.append({'case': name, 'resources': resources,
                                          'business_calls': calls,
                                          'framer_core_and_native_equal': True})


class OriginalRustHandleTests(_RustTests):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.native = HandleAdapter(cls.native, framer, 'original-Rust-complete-traces')


def load_tests(loader, discovered, pattern):
    # The original independent-configuration maximum remains in test_service_core.
    # Its separate ABI extents cannot fit this command's combined 1 MiB packet.
    # FramerTests executes the exact combined maximum instead; no test is skipped.
    names = [name for name in loader.getTestCaseNames(OriginalHandleStateTests)
             if name != 'test_configuration_bundle_admission_and_joint_maximum']
    suite = unittest.TestSuite(OriginalHandleStateTests(name) for name in names)
    suite.addTests(loader.loadTestsFromTestCase(FramerTests))
    suite.addTests(loader.loadTestsFromTestCase(OriginalRustHandleTests))
    return suite


if __name__ == '__main__':
    unittest.main()

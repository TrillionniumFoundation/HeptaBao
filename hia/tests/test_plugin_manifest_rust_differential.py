"""Native pure plugin manifest and full environment versus original Rust."""
from __future__ import annotations

from hashlib import sha256
import random
import struct
import unittest

from hia.tests.plugin_manifest_rust_oracle import PluginManifestRustOracle
from hia.tests.test_plugin_manifest import (ROOT, SOURCES, EXPORTS, LIMIT, INDEX_SIZE, MANIFEST_SIZE, SENTINEL,
    descriptor, DIGEST, limits, sandbox, config, environment_wire, environment_request, unpack_environment)
from hia.tools.native import NativeModule

CORPUS_CASES = {'manifest': 2048, 'constructors': 1024, 'environment': 2048, 'trace_steps': 2048, 'wire': 1024}
MUTABLE = {'limits': (), 'sandbox': (1,), 'new': (3,), 'operation': (1,),
           'environment_new': (0, 1), 'environment_insert': (1, 2), 'environment_validate': ()}
BOUNDARIES = (0, 1, 2, 60000, 60001, 1048576, 1048577, (1 << 64) - 1)


def native_case(command):
    name, *arguments = command
    short = name.removeprefix('plugin_manifest_')
    arguments = [bytearray(v) if i in MUTABLE[short] else v for i, v in enumerate(arguments)]
    return {'function': name, 'arguments': arguments}


def original_arguments(command, result):
    return [int(value) if isinstance(argument, int) else bytes.fromhex(value)
            for argument, value in zip(command[1:], result[1:])]


class PluginManifestRustDifferentialTests(unittest.TestCase):
    maxDiff = 3000

    @classmethod
    def setUpClass(cls):
        cls.oracle = PluginManifestRustOracle()
        cls.addClassCleanup(cls.oracle.close)
        cls.native = NativeModule(SOURCES, exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)

    def compare(self, commands):
        for start in range(0, len(commands), 32):
            batch = commands[start:start + 32]
            expected = self.oracle.batch(batch)
            actual = self.native.call_many([native_case(command) for command in batch], timeout=20)
            self.assertEqual(len(actual), len(batch))
            self.assertEqual(len(expected), len(batch))
            for index, (command, observed, reference) in enumerate(zip(batch, actual, expected), start):
                context = (index, command[0], tuple(sha256(v).hexdigest() if isinstance(v, bytes) else v for v in command[1:]))
                self.assertEqual(observed['abi_status'], 0, context)
                self.assertEqual(observed['result'], int(reference[0]), context)
                self.assertEqual(observed['arguments'], original_arguments(command, reference), context)
                if observed['result']:
                    self.assertEqual(observed['arguments'], list(command[1:]), context)

    def test_original_business_sources_real_zeroizing_and_receipt_are_bound(self):
        identity = self.oracle.identity
        for name, crate in (('plugin_host', 'heptabao-plugin-host'), ('plugin_contracts', 'heptabao-plugin-contracts'),
                            ('domain', 'heptabao-domain'), ('durable_service', 'heptabao-durable-service')):
            self.assertEqual(identity['source_sha256'][name], sha256((ROOT / 'crates' / crate / 'src/lib.rs').read_bytes()).hexdigest())
        self.assertFalse(identity['business_functions_modified'])
        self.assertTrue(identity['real_zeroizing_string'])
        self.assertFalse(identity['execution_or_provider_transport_included'])
        dependency = identity['dependencies']['zeroize']
        self.assertEqual((dependency['version'], dependency['features']), ('1.8.1', ['alloc']))
        self.assertEqual(dependency['commit'], '7050a8402b44344023cd8d27fe6e0e4055d6bdde')
        calls = {operation['attrs']['function'] for function in self.native.program.as_dict()['functions']
                 if function['name'].startswith('plugin_manifest_') for block in function['blocks']
                 for operation in block['ops'] if operation['op'] == 'call'}
        self.assertIn('plugin_contracts_descriptor_valid', calls)
        self.assertIn('server_acl_utf8', calls)

    def test_2048_complete_manifest_values_and_original_error_order(self):
        rng = random.Random(0xBA0FA001)
        cases = []
        for kind in range(5):
            for status in range(4):
                for mask in range(32):
                    cases.append(('plugin_manifest_new', descriptor(kind=kind, status=status), sandbox(), config(mask), SENTINEL))
        names = ((), ('TOKEN',), ('0', '_', 'A_Z09'), ('A' * 64,), ('',), ('bad',), ('é',), ('A\x00B',), ('A' * 65,))
        while len(cases) < CORPUS_CASES['manifest']:
            kind = rng.randrange(5)
            d = descriptor(rng.choice(('plugin', 'plugin_2', 'p' * 64)), rng.choice(('/', '/opt/plugin', '/' + 'x' * 1023)),
                           kind=kind, status=rng.randrange(4), generation=rng.choice((1, 2, (1 << 64) - 1)), protocol=rng.choice((1, 65535)))
            binding = sandbox('provider_' + str(rng.randrange(4)), 'profile', rng.choice(('/', '/sandbox', '/' + 'y' * 1023)),
                              bytes(32) if rng.randrange(3) == 0 else rng.randbytes(32))
            chosen_names = rng.choice(names)
            if rng.randrange(8) == 0:
                chosen_names = tuple(f'N{i:03d}' for i in range(rng.choice((63, 64, 65))))
            if rng.randrange(2):
                resource = rng.choice((limits(), limits(1, 1, 1)))
                request, response, timeout = struct.unpack('<QQQ', resource)
            else:
                request, response, timeout = (rng.choice(BOUNDARIES) for _ in range(3))
            q = config(rng.randrange(32), chosen_names, request=request, response=response, timeout=timeout)
            cases.append(('plugin_manifest_new', d, binding, q, SENTINEL))
        self.compare(cases)

    def test_1024_limits_sandbox_and_operation_original_methods(self):
        rng = random.Random(0xBA0FA002)
        cases = []
        for request in BOUNDARIES:
            for response in BOUNDARIES:
                for timeout in BOUNDARIES:
                    cases.append(('plugin_manifest_limits', limits(request, response, timeout)))
        for op in (*range(8), (1 << 32) - 1):
            for size in (0, 15, 16, 17):
                cases.append(('plugin_manifest_operation', op, b'\xa5' * size))
        for byte in range(256):
            cases.append(('plugin_manifest_sandbox', sandbox(provider=bytes([byte])), b'\xa5' * 1200))
        while len(cases) < CORPUS_CASES['constructors']:
            binding = sandbox(rng.choice(('provider', '', 'bad id', 'p' * 64)),
                              rng.choice(('profile', '', '-bad', 'f' * 64)),
                              rng.choice(('/', '/sandbox', 'relative', '/a//b', '/' + 'x' * 1023)),
                              bytes(32) if rng.randrange(3) == 0 else rng.randbytes(32))
            cases.append(('plugin_manifest_sandbox', binding, b'\xa5' * 1200))
        self.compare(cases)

    def test_2048_full_environment_snapshots_and_actual_values(self):
        rng = random.Random(0xBA0FA003)
        fixtures = []
        for _ in range(96):
            values = [(f'N{i:02d}', rng.choice(('value', '用户é', 'a\n\tZ', 'z' * 64))) for i in range(rng.randrange(17))]
            used = sum(len(v.encode()) for _, v in values)
            fixtures.append(environment_wire(values, capacity=used + rng.choice((0, 1, 64, 4096))))
        full_values = [(f'N{i:02d}' + 'X' * 61, bytes([65 + i % 26]) * 16384) for i in range(64)]
        full_index, full_pool = environment_wire(full_values, LIMIT)
        name = full_values[32][0]
        cases = [('plugin_manifest_environment_validate', full_index, full_pool),
                 ('plugin_manifest_environment_insert', environment_request(name, 'é' * 8192), full_index, full_pool),
                 ('plugin_manifest_environment_insert', environment_request(name, 'short'), full_index, full_pool),
                 ('plugin_manifest_environment_insert', environment_request('NEW', 'value'), full_index, full_pool)]
        while len(cases) < CORPUS_CASES['environment']:
            index, pool = rng.choice(fixtures)
            names = [key for key, _ in unpack_environment(index, pool)] + [b'NEW', b'_', b'0', b'', b'bad', b'A' * 65, 'é'.encode()]
            value = rng.choice((b'value', b'', b'x\x00y', '用户é'.encode(), b'Z' * 64, b'v' * 16384, b'v' * 16385))
            q = environment_request(rng.choice(names), value)
            cases.append(('plugin_manifest_environment_insert', q, index, pool))
        self.compare(cases)

    def test_2048_environment_trace_steps_compare_entire_both_buffer_state(self):
        rng = random.Random(0xBA0FA004)
        rust_states = [environment_wire(capacity=(0, 1, 8, 64, 4096)[i % 5]) for i in range(32)]
        native_states = list(rust_states)
        prefix = [('Z', 'last'), ('A', 'first'), ('M', 'middle'), ('A', 'x'), ('M', '用户é'), ('A', 'v' * 64),
                  ('M', 'm'), ('_', 'value'), ('0', 'zero'), ('a', 'bad'), ('A', ''), ('A', 'x\x00y'), ('Z', 'z')]
        count = 0
        for step in range(64):
            commands, native = [], []
            for i in range(32):
                if step < len(prefix):
                    name, value = prefix[step]
                else:
                    name = rng.choice([name for name, _ in unpack_environment(*rust_states[i])] + [b'NEW', b'X', b'Y', b'bad'])
                    value = rng.choice((b'v', b'V' * 64, 'é'.encode(), b'', b'zero\x00'))
                q = environment_request(name, value)
                commands.append(('plugin_manifest_environment_insert', q, *rust_states[i]))
                native.append(native_case(('plugin_manifest_environment_insert', q, *native_states[i])))
            expected = self.oracle.batch(commands)
            actual = self.native.call_many(native, timeout=15)
            self.assertEqual(len(expected), 32)
            self.assertEqual(len(actual), 32)
            for i, (command, reference, observed) in enumerate(zip(commands, expected, actual)):
                self.assertEqual(observed['abi_status'], 0)
                self.assertEqual(observed['result'], int(reference[0]), (step, i))
                args = original_arguments(command, reference)
                self.assertEqual(observed['arguments'], args, (step, i))
                rust_states[i] = tuple(args[1:])
                native_states[i] = tuple(observed['arguments'][1:])
                count += 1
        self.assertEqual(count, CORPUS_CASES['trace_steps'])

    def test_1024_typed_wire_cases_and_invalid_later_snapshots(self):
        rng = random.Random(0xBA0FA005)
        index, pool = environment_wire({'A': 'first', 'Z': '用户'}, capacity=64)
        q = environment_request('A', 'new')
        cases = []
        for byte in range(256):
            cases.append(('plugin_manifest_environment_insert', environment_request(bytes([byte]), 'v'), index, pool))
            cases.append(('plugin_manifest_new', descriptor(status=1), sandbox(), config(31, [bytes([byte])]), SENTINEL))
        for size in (0, 1, 7, 8, len(q) - 1, len(q), len(q) + 1):
            cases.append(('plugin_manifest_environment_insert', (q + b'\x00')[:size], index, pool))
        for size in (0, 15, 16, INDEX_SIZE - 1, INDEX_SIZE, INDEX_SIZE + 1):
            cases.append(('plugin_manifest_environment_new', b'\xa5' * size, b'\xa5' * 64))
        while len(cases) < CORPUS_CASES['wire']:
            if rng.randrange(2):
                args = [bytearray(q), bytearray(index), bytearray(pool)]
                fn = 'plugin_manifest_environment_insert'
            else:
                args = [bytearray(descriptor(status=1)), bytearray(sandbox()), bytearray(config(31, ['A', 'Z'])), bytearray(SENTINEL)]
                fn = 'plugin_manifest_new'
            target = rng.choice(args[:-1] if fn == 'plugin_manifest_new' else args)
            for _ in range(rng.randrange(1, 4)):
                target[rng.randrange(len(target))] = rng.randrange(256)
            cases.append((fn, *map(bytes, args)))
        self.compare(cases)


if __name__ == '__main__':
    unittest.main()

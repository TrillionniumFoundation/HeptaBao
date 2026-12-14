"""Product tests for complete handle and recovery snapshot executables.

Handle and resolve calls use their ELF's returned state. Shared HIA supplies
comparisons and setup. Variable output capacity remains a shared/Core scope.
"""
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
from hia.tools import build_service_handle_cli as builder
from hia.tools import build_service_recovery_cli as recovery_builder
from hia.tools import service_modules
from hia.tools.native import NativeModule
from hia.tests import service_core_support as support
from hia.tests import test_service_handle_command as command
from hia.tests import test_service_recovery_cli as recovery_wire
LIMIT = 1 << 20
HANDLE = 'service_core_handle'
RESOLVE = 'service_core_resolve_unknown'
_resources = None
_elf = _recovery_elf = None
_image = _recovery_image = None
_build = _recovery_build = None
_build_bytes = _recovery_build_bytes = None
_mapping = None
_native = _framer = _oracle = None
original_rust_test_output = None
build_observation = {}
handle_observations = []
resolve_observations = []
framer_observations = []
core_observations = []
fixture_observations = []
shared_native_calls = Counter()
shared_setup_calls = Counter()


def run(path, data, extra=()):
    return subprocess.run([str(path), *extra], input=data, capture_output=True,
                          env={'PATH': '', 'LC_ALL': 'C'}, timeout=5)


def checked_stdout(path, data, expected, context):
    start = time.monotonic_ns()
    result = run(path, data)
    if (result.returncode, result.stderr, result.stdout) != (0, b'', expected):
        raise AssertionError(
            f'{context}: ELF differs: exit={result.returncode}, stderr={result.stderr!r}, '
            f'actual_bytes={len(result.stdout)}, expected_bytes={len(expected)}, '
            f'actual_sha256={sha256(result.stdout).hexdigest()}, '
            f'expected_sha256={sha256(expected).hexdigest()}')
    return result.stdout, time.monotonic_ns() - start


class RecordingNative:
    def __init__(self, native):
        self.native = native

    def __getattr__(self, name):
        return getattr(self.native, name)

    def call(self, name, arguments, *args, **kwargs):
        result = self.native.call(name, arguments, *args, **kwargs)
        shared_native_calls[name] += 1
        return result


class CompleteOperationAdapter:
    """Both operations return ELF snapshots; setup is explicitly shared."""
    def __init__(self, native, framed=None, context='complete-operation'):
        self.native, self.context = native, context

    def __getattr__(self, name):
        return getattr(self.native, name)

    def call(self, name, arguments, *args, **kwargs):
        baseline = self.native.call(name, arguments, *args, **kwargs)
        if name not in (HANDLE, RESOLVE):
            shared_setup_calls[name] += 1
            return baseline
        if name == HANDLE:
            data = command.packet(arguments)
            expected = command.response(baseline, arguments)
            shared = _framer.call(command.ENTRY, [data, bytearray(len(expected)), bytearray()])
            if (shared['abi_status'], shared['result'], shared['arguments'][1]) != (0, len(expected), expected):
                raise AssertionError('Mapped framer differs from original shared HIA')
            returned, elapsed = checked_stdout(_elf, data, expected, self.context)
            lengths = struct.unpack_from('<6I', returned, 8)
            offset, states = 32, []
            for size in lengths:
                states.append(returned[offset:offset + size])
                offset += size
            answer = dict(baseline)
            answer['result'] = struct.unpack_from('<I', returned, 4)[0]
            answer['arguments'] = [bytes(arguments[0]), arguments[1], bytes(arguments[2]), *states]
            observations, backend = handle_observations, 'handle_elf'
        else:
            data = recovery_wire.packet(arguments)
            expected = recovery_wire.response(baseline, arguments)
            returned, elapsed = checked_stdout(_recovery_elf, data, expected, self.context)
            lengths = struct.unpack_from('<4I', returned, 8)
            offset, states = 24, []
            for size in lengths:
                states.append(returned[offset:offset + size])
                offset += size
            answer = dict(baseline)
            answer['result'] = struct.unpack_from('<I', returned, 4)[0]
            answer['arguments'] = [bytes(arguments[0]), arguments[1], *states]
            observations, backend = resolve_observations, 'recovery_elf'
        if offset != len(returned) or answer['arguments'] != baseline['arguments']:
            raise AssertionError('ELF returned an incomplete or different state')
        observations.append({'context': self.context, 'entry': name, 'backend': backend,
                             'status': answer['result'], 'input_bytes': len(data),
                             'input_sha256': sha256(data).hexdigest(),
                             'output_bytes': len(returned), 'output_sha256': sha256(returned).hexdigest(),
                             'elapsed_ns': elapsed, 'complete_shared_native_state_equal': True,
                             'elf_state_used_for_next_operation': True})
        return answer


class FixedStdioComparison:
    """Preserve variable-capacity results and separately compare fixed stdio."""
    def __getattr__(self, name):
        return getattr(_framer, name)

    def call(self, name, arguments, *args, **kwargs):
        result = _framer.call(name, arguments, *args, **kwargs)
        if name != command.ENTRY:
            return result
        fixed = result
        if result['result'] <= 8:
            fixed = _framer.call(name, [bytes(arguments[0]), bytearray(LIMIT), bytearray()])
        expected = fixed['arguments'][1][:fixed['result']]
        returned, elapsed = checked_stdout(_elf, bytes(arguments[0]), expected, 'fixed-stdio-framer')
        framer_observations.append({
            'input_bytes': len(arguments[0]), 'input_sha256': sha256(arguments[0]).hexdigest(),
            'variable_shared_output_capacity': len(arguments[1]),
            'variable_shared_result': result['result'],
            'stdio_output_capacity': LIMIT, 'stdio_result_bytes': len(returned),
            'output_sha256': sha256(returned).hexdigest(), 'elapsed_ns': elapsed,
            'fixed_stdio_compared_to_real_hia': True,
            'variable_output_capacity_observation_backend': 'shared/Core'})
        return result


def setUpModule():
    global _resources, _elf, _recovery_elf, _image, _recovery_image
    global _build, _recovery_build, _build_bytes, _recovery_build_bytes
    global _mapping, _native, _framer, _oracle, original_rust_test_output
    from hia.tests.service_core_rust_oracle import ServiceCoreRustOracle

    _resources = ExitStack()
    unittest.addModuleCleanup(_resources.close)
    temporary = tempfile.TemporaryDirectory(prefix='heptabao-complete-handle-cli-test-')
    _resources.callback(temporary.cleanup)
    work = Path(temporary.name)
    # Both builders use the explicit compiler and matching complete cold report.
    _elf = builder.build_service_handle_cli(work / 'handle')
    _recovery_elf = recovery_builder.build_service_recovery_cli(work / 'recovery')
    _image, _recovery_image = _elf.read_bytes(), _recovery_elf.read_bytes()
    _build_bytes = (_elf.parent / 'build.json').read_bytes()
    _recovery_build_bytes = (_recovery_elf.parent / 'build.json').read_bytes()
    _build, _recovery_build = json.loads(_build_bytes), json.loads(_recovery_build_bytes)
    _mapping = json.loads((_elf.parent / 'mapping.json').read_bytes())
    shared = NativeModule(support.SOURCES, exports=support.EXPORTS)
    _resources.callback(shared.close)
    _native = RecordingNative(shared)
    mapped_sources = [_elf.parent / 'sources' / (name + '.hepta') for name in builder.SOURCE_NAMES]
    _framer = NativeModule(mapped_sources, exports=(command.ENTRY,))
    _resources.callback(_framer.close)
    _oracle = ServiceCoreRustOracle()
    _resources.callback(_oracle.close)
    original_rust_test_output = _oracle.run_original_tests()
    if 'test result: ok. 14 passed;' not in original_rust_test_output:
        raise AssertionError('The complete original Rust regressions changed or failed')
    build_observation.update(
        handle_build=_build, recovery_build=_recovery_build,
        handle_build_sha256=sha256(_build_bytes).hexdigest(),
        recovery_build_sha256=sha256(_recovery_build_bytes).hexdigest(),
        backend_scope={HANDLE: 'handle ELF', RESOLVE: 'recovery ELF',
                       'constructor_and_setup': 'shared HIA',
                       'variable_outer_output_capacity': 'shared/Core',
                       'fixed_stdio_output_capacity': 'handle ELF'},
        full_cold_builders_used=True, runtime_timeout_seconds=5,
        runtime_empty_path=True, elf_pre_unmap_erasure_observed=False)


def tearDownModule():
    try:
        for path, expected in ((_elf, _image), (_recovery_elf, _recovery_image),
                               (_elf.parent / 'build.json', _build_bytes),
                               (_recovery_elf.parent / 'build.json', _recovery_build_bytes)):
            if path.read_bytes() != expected:
                raise AssertionError('An admitted executable or receipt changed during tests')
        for identity in [*_build['application_sources'], *_recovery_build['application_sources']]:
            if sha256(Path(identity['path']).read_bytes()).hexdigest() != identity['sha256']:
                raise AssertionError('A captured application source changed during tests')
        for name, identity in _build['artifacts'].items():
            raw = (_elf.parent / name).read_bytes()
            if len(raw) != identity['bytes'] or sha256(raw).hexdigest() != identity['sha256']:
                raise AssertionError('A published handle build artifact changed')
        build_observation.update(
            handle_elf_executions=len(handle_observations),
            recovery_elf_executions=len(resolve_observations),
            fixed_stdio_framer_executions=len(framer_observations),
            shared_native_entry_counts=dict(shared_native_calls),
            shared_setup_entry_counts=dict(shared_setup_calls),
            fixture_methods_executed=[row['fixture'] for row in fixture_observations],
            complete_original_fixture_inventory_executed=
                {row['fixture'] for row in fixture_observations} == {key for _, _, key in _FIXTURES},
            executables_and_sources_unchanged=True)
    finally:
        _resources.close()


class ServiceHandleCliTests(unittest.TestCase):
    def composed_fixture(self, fixture_class, name, key):
        adapter = CompleteOperationAdapter(_native, context=key)
        case = fixture_class(methodName=name)
        case.native = adapter
        case.oracle = _oracle
        case.original_test_output = original_rust_test_output
        start = len(command.core_observations)
        starts = len(handle_observations), len(resolve_observations), len(framer_observations)
        with ExitStack() as stack:
            for target, attribute, value in (
                    (command, 'native', _native),
                    (command, 'framer', FixedStdioComparison()),
                    (command, 'HandleAdapter', CompleteOperationAdapter),
                    (fixture_class, 'native', adapter),
                    (fixture_class, 'oracle', _oracle),
                    (fixture_class, 'original_test_output', original_rust_test_output)):
                stack.enter_context(patch.object(target, attribute, value, create=True))
            result = unittest.TestResult()
            case.run(result)
        core_observations.extend(command.core_observations[start:])
        details = '\n'.join(detail for _, detail in result.failures + result.errors)
        self.assertEqual(result.testsRun, 1)
        self.assertFalse(result.skipped, result.skipped)
        self.assertTrue(result.wasSuccessful(), details)
        fixture_observations.append({'fixture': key, 'original_module': command.__name__,
                                     'handle_elf_executions': len(handle_observations) - starts[0],
                                     'recovery_elf_executions': len(resolve_observations) - starts[1],
                                     'fixed_stdio_executions': len(framer_observations) - starts[2],
                                     'setup_backend': 'shared HIA'})

    def test_product_custody_complete_graph_and_exact_reversal(self):
        from hepta.hia_agent_assembly import _parse_assembly_document
        from hepta.hia_program import verify_program
        self.assertEqual(_build['status'], 'NATIVE_SERVICE_HANDLE_CLI_BUILT')
        self.assertEqual(len(_build['modules']), 14)
        self.assertEqual(_build['full_source_graph']['functions'], _build['transformed_graph']['functions'])
        self.assertTrue(_build['claims']['ordinary_native_producer_and_linker_builders_used'])
        self.assertTrue(_build['claims']['full_cold_contract_admitted'])
        self.assertFalse(_build['claims']['fallback_used'])
        self.assertFalse(_build['claims']['prototype_image_used'])
        self.assertFalse(_build['claims']['compiler_limits_changed'])
        for feature in ('object', 'linker'):
            path = 'examples/hia_bootstrap/core_loan_module_' + feature + '.hepta'
            self.assertIn(path, _build['complete_cold_source_manifest'])
        artifacts = {name: (_elf.parent / name).read_bytes() for name in _build['artifacts']}
        checked = service_modules.verify_reconstruction(artifacts, _mapping, _parse_assembly_document, verify_program)
        self.assertEqual(checked, _build['mapping']['reconstruction'])
        for identity in _build['application_sources']:
            label = 'framer' if identity['name'] == 'service_handle_command' else identity['name']
            row = _mapping['sources'][label]
            before = service_modules.reverse_source(artifacts[row['transformed_path']], row['source_reverse'])
            self.assertEqual(before, Path(identity['path']).read_bytes())
        self.assertEqual(_build['executable']['sha256'], sha256(_image).hexdigest())
        self.assertFalse(_build['executable']['dynamic_loader'])
        self.assertFalse(_build['executable']['libc'])
        self.assertIsNone(_build['executable']['interpreter'])

    def test_stdio_capacity_and_argument_refusal(self):
        service = support.NativeService(CompleteOperationAdapter(_native, context='valid-wide-clock'),
                                        limits=command.SMALL)
        self.assertEqual((service.init_status, service.fixture_statuses), (0, [0] * 6))
        low = service.step({'op': 'list', 'request_id': 'low_clock', 'path': '/secret', 'now': 1})
        high = service.step({'op': 'list', 'request_id': 'high_clock', 'path': '/secret',
                             'now': (1 << 63) + 1})
        self.assertEqual(low['status'], 0)
        self.assertNotEqual(high['status'], 0)
        oversized = run(_elf, b'X' * (LIMIT + 1))
        self.assertEqual((oversized.returncode, oversized.stdout, oversized.stderr), (3, b'', b''))
        extra = run(_elf, b'', ('unexpected',))
        self.assertEqual((extra.returncode, extra.stdout, extra.stderr), (64, b'', b''))
        with self.assertRaises(FileExistsError):
            builder.build_service_handle_cli(_elf.parent)
        self.assertEqual(_elf.read_bytes(), _image)


_FIXTURES = tuple(
    (type(case), case._testMethodName, case.id())
    for case in command.load_tests(unittest.defaultTestLoader, unittest.TestSuite(), None))


def _fixture_method(fixture_class, name, key):
    def test(self):
        self.composed_fixture(fixture_class, name, key)
    return test


for _index, (_class, _name, _key) in enumerate(_FIXTURES):
    setattr(ServiceHandleCliTests, 'test_command_' + format(_index, '02d') + '_' + _name.removeprefix('test_'),
            _fixture_method(_class, _name, _key))



def qualification_observation():
    """Snapshot actual executions; the outer runner owns the suite outcome."""
    declared = [key for _, _, key in _FIXTURES]
    executed = [row['fixture'] for row in fixture_observations]
    result = {
        'schema': 'heptabao.hia.service-handle-cli-execution.v1',
        'build_observation': build_observation,
        'entry_execution_counts': {
            HANDLE: {'backend': 'handle ELF', 'count': len(handle_observations)},
            RESOLVE: {'backend': 'recovery ELF', 'count': len(resolve_observations)},
            command.ENTRY: {'backend': 'handle ELF with fixed stdio output',
                            'count': len(framer_observations)}},
        'shared_native_entry_counts': dict(shared_native_calls),
        'shared_setup_entry_counts': dict(shared_setup_calls),
        'fixture_inventory': {'declared': declared, 'executed': executed,
                              'complete': set(declared) == set(executed)},
        'handle_observations': handle_observations,
        'resolve_observations': resolve_observations,
        'framer_observations': framer_observations,
        'core_observations': core_observations,
        'fixture_observations': fixture_observations,
        'original_rust_test_output': original_rust_test_output,
        'original_rust_identity': getattr(_oracle, 'identity', None),
        'scope': {'handle_and_resolve_state_source': 'actual ELF stdout',
                  'constructor_and_setup': 'shared HIA',
                  'variable_outer_output_capacity': 'shared/Core',
                  'fixed_stdio_output_capacity': 'handle ELF',
                  'owner_drop_observation': 'Core',
                  'elf_pre_unmap_erasure_observed': False,
                  'production_server_activated': False}}
    return json.loads(json.dumps(result, sort_keys=True))


def load_tests(loader, discovered, pattern):
    return loader.loadTestsFromTestCase(ServiceHandleCliTests)


if __name__ == '__main__':
    unittest.main()

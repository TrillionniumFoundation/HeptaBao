"""Complete finish-policy Core/native matrix under its unchanged module budget."""
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch
import gzip
import json
import os
import sys
import tempfile
import unittest

from hia.journal import build_durable_restore_cli as builder
from hia.journal import verify_finish_restore_policy as phases

ROOT = Path(__file__).resolve().parents[2]
SOURCE_SHA = '5b267a81233234415ce6c314147ee2f83303009875d72bec2332729a51713d4b'
EXPECTED_COUNTS = {'case_count': 1460, 'native_comparison_count': 1460, 'scenario_count': 204, 'private_abi_count': 343, 'legacy_delegation_count': 120, 'borrowed_equality_count': 35, 'function_count': 35, 'legacy_function_count': 128}
STATE, PINS, SELECTED = {}, {}, []
_FINAL_OBSERVATION = None


def _check_pins():
    same = all(path.read_bytes() == raw for path, raw in PINS.items())
    STATE['source_and_executables_unchanged'] = same
    if not same:
        raise RuntimeError('Finish policy or ordinary native build input changed')


def setUpModule():
    global _FINAL_OBSERVATION
    STATE.clear(); PINS.clear(); SELECTED.clear(); _FINAL_OBSERVATION = None
    for name in ('HEPTABAO_HIA_TOOLCHAIN', 'HEPTABAO_HIA_COMPILER', 'HEPTABAO_HIA_COLD_REPORT'):
        if not os.environ.get(name):
            raise RuntimeError('Ordinary finish native build requires ' + name)
    temporary = tempfile.TemporaryDirectory(prefix='heptabao-finish-policy-qualified-')
    work = Path(temporary.name); STATE.update(temporary=temporary, work=work)
    try:
        source = ROOT / 'hia/journal/durable_finish_restore_policy.hepta'
        if sha256(source.read_bytes()).hexdigest() != SOURCE_SHA:
            raise RuntimeError('Complete finish policy gate is pinned to the reviewed generation')
        native = builder.build(work / 'build', toolchain=Path(os.environ['HEPTABAO_HIA_TOOLCHAIN']),
            compiler=Path(os.environ['HEPTABAO_HIA_COMPILER']),
            cold_report=Path(os.environ['HEPTABAO_HIA_COLD_REPORT']), repo=ROOT,
            policy_root=ROOT / 'hia/journal', restore_policy_root=ROOT / 'hia/journal',
            transport_root=ROOT / 'hia/journal', restore_profile='finish')
        receipt = json.loads((work / 'build/build.json').read_bytes())
        if receipt['status'] != 'NATIVE_JOURNAL_RESTORE_SESSION_BUILT' or receipt.get('restore_profile') != 'finish' or receipt.get('restore_entry') != 'durable_restore_finish_step':
            raise RuntimeError('The complete ordinary two-image native builder did not succeed')
        paths = {Path(path) for path in receipt['application_inputs']}
        paths.update((Path(__file__).resolve(), Path(phases.__file__).resolve(),
                      Path(builder.__file__).resolve(), native, work / 'build/build.json'))
        paths.update(ROOT / relative for relative in phases.ORIGINAL)
        for name, expected in receipt['artifacts'].items():
            path = work / 'build' / name; raw = path.read_bytes()
            if len(raw) != expected['bytes'] or sha256(raw).hexdigest() != expected['sha256']:
                raise RuntimeError('Complete native build artifact changed: ' + name)
            paths.add(path)
        for path in paths:
            PINS[path] = path.read_bytes()
        STATE.update(build_receipt=receipt, source_and_executable_identities={str(path): {
            'bytes': len(raw), 'sha256': sha256(raw).hexdigest()} for path, raw in PINS.items()})
        _check_pins()
    except BaseException as error:
        STATE['setup_error'] = repr(error)
        _FINAL_OBSERVATION = _snapshot_observation()
        temporary.cleanup(); raise


def tearDownModule():
    global _FINAL_OBSERVATION
    try:
        _check_pins()
    finally:
        _FINAL_OBSERVATION = _snapshot_observation()
        STATE['temporary'].cleanup()


class JournalFinishRestorePolicyTests(unittest.TestCase):
    def test_01_complete_core_native_policy_and_atomic_private_boundary_matrix(self):
        SELECTED.append(self._testMethodName)
        _check_pins()
        output = STATE['work'] / 'finish-policy.json.gz'
        argv = [str(Path(phases.__file__).resolve()), '--repository', str(ROOT),
            '--toolchain', os.environ['HEPTABAO_HIA_TOOLCHAIN'],
            '--source', str(ROOT / 'hia/journal/durable_finish_restore_policy.hepta'),
            '--generator', str(ROOT / 'hia/journal/generate_finish_restore.py'),
            '--legacy-source', str(ROOT / 'hia/journal/durable_journal_policy.hepta'),
            '--native-build', str(STATE['work'] / 'build'), '--suite', 'full', '--output', str(output)]
        try:
            with patch.object(sys, 'argv', argv):
                phases.main()
        finally:
            if output.is_file():
                with gzip.open(output, 'rt') as stream:
                    STATE['complete_phase_observations'] = json.load(stream)
                STATE['phase_report_sha256'] = sha256(output.read_bytes()).hexdigest()
        report = STATE['complete_phase_observations']
        self.assertEqual(report['status'], 'PASS')
        self.assertEqual(report['suite'], 'full')
        self.assertEqual(report['source_sha256'], SOURCE_SHA)
        for name, count in EXPECTED_COUNTS.items():
            self.assertEqual(report[name], count, name)
        self.assertTrue(all(row['native_compared'] for row in report['cases']))
        self.assertEqual(report['native']['image_sha256'], STATE['build_receipt']['restore_policy_image_sha256'])
        self.assertEqual(report['complete_core_sha256'], STATE['build_receipt']['restore_original_core_sha256'])
        _check_pins()


def _snapshot_observation():
    state = {key: value for key, value in STATE.items() if key not in ('temporary', 'work')}
    return json.loads(json.dumps({'schema': 'heptabao.hia.journal-finish-policy-execution.v1',
        'profile': 'durable-journal-finish-policy', 'selected_methods': SELECTED,
        'build_and_source_observation': state, 'expected_counts': EXPECTED_COUNTS,
        'scope': {'complete_core_native_policy_matrix': True,
            'ordinary_two_image_native_builder': True, 'unchanged_module_deadline_seconds': 180,
            'native_step_inputs_are_injected_observations': True,
            'byte_equality_private_state_and_legacy_delegation_compared': True,
            'actual_maximum_payload_and_syscall_matrix_qualified_separately': True,
            'real_original_rust_differential_claimed_by_this_module': False,
            'whole_restore_protocol_replaced': False, 'production_server_activated': False,
            'suite_pass_claimed_by_this_snapshot': False}}, sort_keys=True))


def qualification_observation():
    return json.loads(json.dumps(_FINAL_OBSERVATION)) if _FINAL_OBSERVATION is not None else _snapshot_observation()

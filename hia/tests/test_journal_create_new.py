"""Permanent native/original-Rust create_new constructor gates."""
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import json
import os
import sys

from hia.tests import test_durable_journal_cli as session_gate
from hia.journal import verify_create_new as sessions
from hia.journal import verify_create_policy as phases

ROOT = Path(__file__).resolve().parents[2]
SELECTED, PHASE_CASES = [], []
STATE = {'source_and_executables_unchanged': None}
PINS = {}
_FINAL_OBSERVATION = None


def _check_pins():
    try:
        unchanged = all(path.read_bytes() == raw for path, raw in PINS.items())
    except BaseException as error:
        STATE['source_and_executables_unchanged'] = False
        STATE['source_read_error'] = repr(error)
        raise
    STATE['source_and_executables_unchanged'] = unchanged
    if not unchanged:
        raise RuntimeError('Create_new source or executable changed during qualification')


def setUpModule():
    global _FINAL_OBSERVATION
    _FINAL_OBSERVATION = None
    STATE.clear(); STATE['source_and_executables_unchanged'] = None
    PINS.clear()
    SELECTED.clear(); PHASE_CASES.clear(); sessions.ROWS.clear(); sessions.TRACES.clear()
    session_gate.fixtures.OBSERVATIONS.clear(); session_gate.fixtures.TRACES.clear()
    session_gate.setUpModule()
    try:
        config = session_gate.fixtures.CONFIG
        output = session_gate._STATE['work'] / 'create-new-cases'
        output.mkdir(mode=0o700); (output / 'fixtures').mkdir(mode=0o700)
        sessions.CONFIG = SimpleNamespace(native=config.native, rust=config.rust,
                                         output=output, strace=config.strace)
        sessions.FIXTURES = session_gate.fixtures
        receipt = session_gate.JOURNAL_EXECUTION_OBSERVATIONS['build_receipt']
        paths = {Path(path) for path in receipt['application_inputs']}
        paths.update((Path(__file__).resolve(), Path(sessions.__file__).resolve(),
                      Path(phases.__file__).resolve(),
                      Path(session_gate.__file__).resolve(),
                      Path(session_gate.fixtures.__file__).resolve(), config.native, config.rust))
        phase_directory = Path(phases.__file__).resolve().parent
        paths.update((phase_directory / 'create_policy_std_oracle.rs',
                      phase_directory / 'baseline-policy.hepta'))
        paths.update((phase_directory / 'original-library-sources').glob('*.rs'))
        PINS.clear(); PINS.update({path: path.read_bytes() for path in paths})
        STATE.update(build_receipt=receipt, source_and_executables_unchanged=True,
                     source_and_executables={str(path): {'bytes': len(raw),
                         'sha256': sha256(raw).hexdigest()} for path, raw in PINS.items()})
    except BaseException:
        session_gate.tearDownModule()
        raise


def tearDownModule():
    global _FINAL_OBSERVATION
    try:
        _check_pins()
    finally:
        try:
            session_gate.tearDownModule()
        except BaseException as error:
            STATE['final_native_and_original_oracle_binding_verified'] = False
            STATE['final_binding_error'] = repr(error)
            raise
        else:
            STATE['final_native_and_original_oracle_binding_verified'] = True
        finally:
            _FINAL_OBSERVATION = _snapshot_observation()


class JournalCreateNewTests(sessions.CreateNewTests):
    def setUp(self):
        SELECTED.append(self._testMethodName)
        _check_pins()

    def tearDown(self):
        _check_pins()

    def test_13_creation_and_enumeration_phases_match_core_native_and_rust_std(self):
        output = sessions.CONFIG.output / 'create-policy.json'
        command = [str(Path(phases.__file__).resolve()),
                   '--repository', str(ROOT),
                   '--toolchain', os.environ['HEPTABAO_HIA_TOOLCHAIN'],
                   '--source', str(ROOT / 'hia/journal/durable_journal_policy.hepta'),
                   '--rustc', os.environ['HEPTABAO_JOURNAL_RUSTC'],
                   '--original-library-sources', str(ROOT / 'hia/journal/original-library-sources'),
                   '--native-build', str(session_gate._STATE['work'] / 'build'),
                   '--output', str(output)]
        try:
            with patch.object(sys, 'argv', command):
                phases.main()
        finally:
            if output.is_file():
                actual = json.loads(output.read_text())
                PHASE_CASES.extend(actual.get('cases', []))
                STATE['phase_identity'] = {key: value for key, value in actual.items()
                                           if key != 'cases'}
        self.assertEqual(actual['status'], 'PASS')
        self.assertEqual(actual['case_count'], 1168)
        self.assertEqual(actual['injected_phase_case_count'], 329)
        self.assertEqual(actual['native_comparison_count'], 329)
        self.assertEqual(actual['original_path_helper_call_count'], 827)
        self.assertEqual(actual['original_vector_case_count'], 12)
        self.assertTrue(all(row['native_compared'] for row in actual['cases']
                            if row['category'] == 'injected_phase'))



def _snapshot_observation():
    """Preserve completed and partial observations; the qualifier decides PASS."""
    base = session_gate.JOURNAL_EXECUTION_OBSERVATIONS
    events = session_gate.fixtures.OBSERVATIONS
    result = {
        'schema': 'heptabao.hia.journal-create-new-execution.v1',
        'profile': 'durable-journal-create-new',
        'selected_methods': SELECTED,
        'paired_observations': sessions.ROWS,
        'raw_session_events': events,
        'syscall_evidence': sessions.TRACES,
        'injected_phase_cases': PHASE_CASES,
        'build_and_source_observation': STATE,
        'rust_oracle_identity': base.get('rust_oracle_identity'),
        'rust_oracle_manifest_sha256': base.get('rust_oracle_manifest_sha256'),
        'actual_rustc_verbose_version': base.get('actual_rustc_verbose_version'),
        'counts': {
            'selected_methods': len(SELECTED),
            'real_response_and_filesystem_snapshot_comparisons': sum(row.get('full_response_equal') is True for row in sessions.ROWS),
            'live_fence_observations': sum(row.get('actual_parent_flock_after_close') is True for row in sessions.ROWS),
            'injected_phase_core_native_comparisons': sum(row['native_compared'] for row in PHASE_CASES),
            'hia_process_handshakes': sum(row.get('backend') == 'hia-elf' and row.get('operation') == 'handshake'
                                          for row in events),
            'original_rust_process_handshakes': sum(row.get('backend') == 'original-rust' and row.get('operation') == 'handshake'
                                                   for row in events)},
        'scope': {
            'reserved_cleanup_names': sessions.NAMES,
            'runtime_timeout_seconds': 5, 'runtime_PATH': '',
            'python_implements_creation_cleanup_or_enumeration': False,
            'injected_faults_are_not_physical_disk_failures': True,
            'partial_observations_preserved': True,
            'suite_pass_claimed_by_this_snapshot': False,
            'create_new_fixed_platform_profile': True,
            'original_directory_iterator_order_preserved': True,
            'full_directory_inventory_claimed': False,
            'generic_linear_fd_ownership_claimed': False,
            'whole_durable_backend_replaced': False}}
    return json.loads(json.dumps(result, sort_keys=True))


def qualification_observation():
    if _FINAL_OBSERVATION is not None:
        return json.loads(json.dumps(_FINAL_OBSERVATION))
    return _snapshot_observation()

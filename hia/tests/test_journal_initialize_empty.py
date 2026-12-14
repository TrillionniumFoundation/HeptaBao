"""Permanent original-Rust/native initialize_empty and injected-policy gates."""
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import gzip
import json
import os
import sys
from hia.tests import test_durable_journal_cli as session_gate
from hia.journal import verify_initialize_empty as sessions
from hia.journal import verify_initialize_policy as phases
from hia.journal import verify_create_policy as reference_phases

ROOT = Path(__file__).resolve().parents[2]
SELECTED, PHASE_CASES = [], []
STATE = {'source_and_executables_unchanged': None}
PINS = {}
_FINAL_OBSERVATION = None

def _check_pins():
    try:
        unchanged = all(path.read_bytes() == raw for path, raw in PINS.items())
    except BaseException as error:
        STATE.update(source_and_executables_unchanged=False, source_read_error=repr(error))
        raise
    STATE['source_and_executables_unchanged'] = unchanged
    if not unchanged:
        raise RuntimeError('Initialize_empty source or executable changed during qualification')
    sessions.check_pins()

def setUpModule():
    global _FINAL_OBSERVATION
    _FINAL_OBSERVATION = None
    STATE.clear(); STATE['source_and_executables_unchanged'] = None
    PINS.clear(); SELECTED.clear(); PHASE_CASES.clear()
    sessions.ROWS.clear(); sessions.TRACES.clear(); sessions.SELECTED.clear()
    sessions.PIN_BYTES.clear(); sessions.SERIAL = 0
    sessions.BINDING.clear()
    sessions.BINDING.update(source_and_executables_unchanged=None, admission_complete=False)
    session_gate.fixtures.OBSERVATIONS.clear(); session_gate.fixtures.TRACES.clear()
    session_gate.setUpModule()
    try:
        config = session_gate.fixtures.CONFIG
        output = session_gate._STATE['work'] / 'initialize-empty-cases'
        output.mkdir(mode=0o700); (output / 'fixtures').mkdir(mode=0o700)
        sessions.CONFIG = SimpleNamespace(native=config.native, rust=config.rust,
                                         output=output, strace=config.strace)
        sessions.FIXTURES = session_gate.fixtures
        if sessions.TIMEOUT != 5 or sessions.FIXTURES.TIMEOUT != 5:
            raise RuntimeError('The original five-second session budget changed')
        if sessions.MAXIMUM != 64 << 20 or sessions.FIXTURES.MAXIMUM != 64 << 20:
            raise RuntimeError('The per-artifact capacity changed')
        base = session_gate.JOURNAL_EXECUTION_OBSERVATIONS
        receipt = base['build_receipt']
        paths = {Path(path) for path in receipt['application_inputs']}
        paths.update((Path(__file__).resolve(), Path(sessions.__file__).resolve(),
                      Path(phases.__file__).resolve(), Path(reference_phases.__file__).resolve(),
                      Path(session_gate.__file__).resolve(), Path(session_gate.fixtures.__file__).resolve(),
                      config.native, config.rust, config.strace,
                      ROOT / 'hia/journal/baseline-create-new-policy.hepta',
                      ROOT / 'hia/tests/fixtures/journal_wire_oracle.rs'))
        paths.update(ROOT / relative for relative in sessions.SOURCE_IDENTITIES)
        for path in paths:
            PINS[path] = sessions.pin(path)
        for relative, digest in sessions.SOURCE_IDENTITIES.items():
            if sha256(PINS[ROOT / relative]).hexdigest() != digest:
                raise RuntimeError('Original initialize source changed: ' + relative)
        if sha256(PINS[ROOT / 'hia/journal/baseline-create-new-policy.hepta']).hexdigest() != phases.BASELINE_SHA:
            raise RuntimeError('Initialize comparison baseline changed')
        if sha256(PINS[Path(reference_phases.__file__).resolve()]).hexdigest() != phases.ENGINE_SHA:
            raise RuntimeError('The checked phase engine changed')
        sessions.BINDING.update(
            admission='strict candidate-bound original producer/consumer and ordinary cold-qualified builder',
            admission_complete=True, native_build=receipt,
            original_rust_identity=base['rust_oracle_identity'],
            original_rust_manifest_sha256=base['rust_oracle_manifest_sha256'],
            actual_rustc_verbose_version=base['actual_rustc_verbose_version'])
        _check_pins()
        STATE.update(build_receipt=receipt, source_and_executables_unchanged=True,
                     source_and_executables={str(path): {'bytes': len(raw),
                         'sha256': sha256(raw).hexdigest()} for path, raw in PINS.items()})
    except BaseException as error:
        STATE['setup_error'] = repr(error)
        try:
            session_gate.tearDownModule()
        except BaseException as cleanup_error:
            STATE['setup_cleanup_error'] = repr(cleanup_error)
        raise

def tearDownModule():
    global _FINAL_OBSERVATION
    failure = None
    try:
        _check_pins()
    except BaseException as error:
        failure = error
    try:
        session_gate.tearDownModule()
    except BaseException as error:
        STATE['final_native_and_original_oracle_binding_verified'] = False
        STATE['final_binding_error'] = repr(error)
        failure = failure or error
    else:
        STATE['final_native_and_original_oracle_binding_verified'] = True
    finally:
        _FINAL_OBSERVATION = _snapshot_observation()
    if failure is not None:
        raise failure

class JournalInitializeEmptyTests(sessions.InitializeTests):
    def setUp(self):
        SELECTED.append(self._testMethodName)
        _check_pins()
        super().setUp()

    def tearDown(self):
        try:
            super().tearDown()
        finally:
            _check_pins()

    def test_18_complete_initialize_policy_matches_core_native_and_legacy(self):
        output = sessions.CONFIG.output / 'initialize-policy.json.gz'
        command = [str(Path(phases.__file__).resolve()),
                   '--repository', str(ROOT),
                   '--toolchain', os.environ['HEPTABAO_HIA_TOOLCHAIN'],
                   '--source', str(ROOT / 'hia/journal/durable_journal_policy.hepta'),
                   '--baseline', str(ROOT / 'hia/journal/baseline-create-new-policy.hepta'),
                   '--generator', str(ROOT / 'hia/journal/generate_durable_journal.py'),
                   '--reference-fixture', str(Path(reference_phases.__file__).resolve()),
                   '--native-build', str(session_gate._STATE['work'] / 'build'),
                   '--output', str(output)]
        try:
            with patch.object(sys, 'argv', command):
                phases.main()
        finally:
            if output.is_file():
                with gzip.open(output, 'rt') as stream:
                    actual = json.load(stream)
                PHASE_CASES.extend(actual.get('cases', []))
                STATE['phase_identity'] = {key: value for key, value in actual.items()
                                          if key not in ('cases', 'scenarios', 'baseline_cases')}
                STATE['phase_scenarios'] = actual.get('scenarios', [])
                STATE['legacy_baseline_cases'] = actual.get('baseline_cases', [])
        self.assertEqual(actual['status'], 'PASS')
        self.assertEqual(actual['case_count'], 1811)
        self.assertEqual(actual['candidate_step_calls'], 1783)
        self.assertEqual(actual['direct_helper_calls'], 28)
        self.assertEqual(actual['native_comparison_count'], 1783)
        self.assertEqual(actual['baseline_core_calls'], 30)
        self.assertEqual(actual['legacy_phase10_complete_state_comparisons'], 30)
        self.assertEqual(actual['scenario_count'], 240)
        self.assertEqual(actual['injected_observation_count'], 258)
        self.assertTrue(all(row['native_compared'] for row in actual['cases']
                            if row['function'] == 'durable_journal_step'))

def _snapshot_observation():
    """Report completed/partial evidence; only the qualifier decides suite PASS."""
    base = session_gate.JOURNAL_EXECUTION_OBSERVATIONS
    events = session_gate.fixtures.OBSERVATIONS
    result = {
        'schema': 'heptabao.hia.journal-initialize-empty-execution.v1',
        'profile': 'durable-journal-initialize-empty',
        'selected_methods': SELECTED,
        'paired_observations': sessions.ROWS,
        'raw_session_events': events,
        'syscall_evidence': sessions.TRACES,
        'injected_phase_cases': PHASE_CASES,
        'build_and_source_observation': STATE,
        'session_source_binding': sessions.BINDING,
        'rust_oracle_identity': base.get('rust_oracle_identity'),
        'rust_oracle_manifest_sha256': base.get('rust_oracle_manifest_sha256'),
        'actual_rustc_verbose_version': base.get('actual_rustc_verbose_version'),
        'counts': {
            'selected_methods': len(SELECTED),
            'real_response_and_filesystem_snapshot_comparisons': sum(
                row.get('complete_response_equal') is True and
                row.get('complete_recursive_filesystem_equal') is True for row in sessions.ROWS),
            'backend_method_fence_observations': sum(
                sum(value is True for value in row.get('method_keeps_fence', {}).values())
                for row in sessions.ROWS),
            'injected_phase_core_native_comparisons': sum(row['native_compared'] for row in PHASE_CASES),
            'pure_hia_helper_core_calls': sum(row['category'] == 'pure_initialize_helper' for row in PHASE_CASES),
            'legacy_baseline_core_calls': len(STATE.get('legacy_baseline_cases', [])),
            'hia_process_handshakes': sum(row.get('backend') == 'hia-elf' and row.get('operation') == 'handshake'
                                          for row in events),
            'original_rust_process_handshakes': sum(row.get('backend') == 'original-rust' and row.get('operation') == 'handshake'
                                                   for row in events)},
        'scope': {
            'active_artifacts': sessions.LEAVES,
            'temporary_artifacts': sessions.TEMPS,
            'runtime_timeout_seconds': 5, 'runtime_PATH': '',
            'per_artifact_limit_bytes': 64 << 20,
            'maximum_total_body_bytes': 3 * (64 << 20),
            'python_implements_initialization_or_publication': False,
            'injected_faults_are_not_physical_disk_failures': True,
            'injected_phase_payloads_are_length_observations_only': True,
            'partial_observations_preserved': True,
            'suite_pass_claimed_by_this_snapshot': False,
            'initialize_empty_fixed_platform_profile': True,
            'generic_linear_fd_ownership_claimed': False,
            'whole_durable_backend_replaced': False,
            'production_server_activated': False}}
    return json.loads(json.dumps(result, sort_keys=True))

def qualification_observation():
    if _FINAL_OBSERVATION is not None:
        return json.loads(json.dumps(_FINAL_OBSERVATION))
    return _snapshot_observation()

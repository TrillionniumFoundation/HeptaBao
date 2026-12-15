"""Permanent original-Rust/native restore-profile and checked-policy gates."""
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import gzip
import json
import os
import sys

from hia.tests import test_durable_journal_cli as session_gate
from hia.journal import verify_restore_profile as sessions
from hia.journal import verify_checkpoint as checkpoint_support
from hia.journal import verify_initialize_empty as initialize_support
from hia.journal import verify_restore_profile_policy as phases
from hia.journal import verify_create_policy as reference_phases

ROOT = Path(__file__).resolve().parents[2]
SELECTED, PHASE_CASES = [], []
EXPECTED_COUNTS = {
    'case_count': 665,
    'candidate_step_calls': 665,
    'native_comparison_count': 665,
    'root_observation_count': 301,
    'private_abi_case_count': 52,
    'scenario_count': 98,
    'injected_observation_count': 301,
    'baseline_core_calls': 43,
    'legacy_complete_state_comparisons': 43,
    'function_count': 128,
    'baseline_function_count': 127,
    'baseline_functions_byte_unchanged': 125,
    'load_baseline_functions_byte_unchanged': 115,
}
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
        raise RuntimeError('Restore-profile source or executable changed during qualification')
    sessions.check_pins()


def setUpModule():
    global _FINAL_OBSERVATION
    _FINAL_OBSERVATION = None
    STATE.clear(); STATE['source_and_executables_unchanged'] = None
    PINS.clear(); SELECTED.clear(); PHASE_CASES.clear()
    sessions.ROWS.clear(); sessions.TRACES.clear(); sessions.SELECTED.clear()
    sessions.PINS.clear(); sessions.CUSTODY_BEFORE.clear(); sessions.CUSTODY_PATHS.clear()
    sessions.SERIAL = 0
    sessions.BINDING.clear()
    sessions.BINDING.update(source_and_executables_unchanged=None, admission_complete=False)
    checkpoint_support.PIN_BYTES.clear(); checkpoint_support.TRACES.clear()
    session_gate.fixtures.OBSERVATIONS.clear(); session_gate.fixtures.TRACES.clear()
    session_gate.setUpModule()
    try:
        config = session_gate.fixtures.CONFIG
        output = session_gate._STATE['work'] / 'restore-profile-cases'
        output.mkdir(mode=0o700); (output / 'fixtures').mkdir(mode=0o700)
        sessions.CONFIG = SimpleNamespace(native=config.native, rust=config.rust,
                                         output=output, strace=config.strace,
                                         original_only=False)
        sessions.configure_support(checkpoint_support, session_gate.fixtures, initialize_support)
        if any(module.TIMEOUT != 5 for module in (
                sessions, checkpoint_support, session_gate.fixtures, initialize_support)):
            raise RuntimeError('The original five-second exchange budget changed')
        if any(module.MAXIMUM != 64 << 20 for module in (
                sessions, checkpoint_support, session_gate.fixtures, initialize_support)):
            raise RuntimeError('The retained per-artifact capacity changed')
        base = session_gate.JOURNAL_EXECUTION_OBSERVATIONS
        receipt = base['build_receipt']
        paths = {Path(path) for path in receipt['application_inputs']}
        paths.update((Path(__file__).resolve(), Path(sessions.__file__).resolve(),
                      Path(phases.__file__).resolve(), Path(reference_phases.__file__).resolve(),
                      Path(checkpoint_support.__file__).resolve(),
                      Path(session_gate.__file__).resolve(), Path(session_gate.fixtures.__file__).resolve(),
                      Path(initialize_support.__file__).resolve(), config.native, config.rust, config.strace,
                      ROOT / 'hia/journal/baseline-checkpoint-policy.hepta',
                      ROOT / 'hia/journal/baseline-load-policy.hepta',
                      ROOT / 'hia/tests/fixtures/journal_wire_oracle.rs'))
        original = dict(checkpoint_support.SOURCE_IDENTITIES)
        for relative, expected in phases.ORIGINAL.items():
            if relative in original and original[relative] != expected:
                raise RuntimeError('Original source pins disagree: ' + relative)
            original[relative] = expected
        paths.update(ROOT / relative for relative in original)
        for path in paths:
            PINS[path] = sessions.pin(path)
        for relative, expected in original.items():
            if sha256(PINS[ROOT / relative]).hexdigest() != expected:
                raise RuntimeError('Original restore-profile source changed: ' + relative)
        baseline = ROOT / 'hia/journal/baseline-checkpoint-policy.hepta'
        if sha256(PINS[baseline]).hexdigest() != phases.BASELINE_SHA:
            raise RuntimeError('Restore-profile comparison baseline changed')
        if sha256(PINS[Path(reference_phases.__file__).resolve()]).hexdigest() != phases.ENGINE_SHA:
            raise RuntimeError('The checked phase engine changed')
        wire = PINS[ROOT / 'hia/tests/fixtures/journal_wire_oracle.rs']
        if (b'backend.restore_profile()' not in wire or b'std::fs::File::from_raw_fd(1)' not in wire
                or b'io::stdout()' in wire or b'output.write_all(&header)?;' not in wire):
            raise RuntimeError('The original public-method bridge requires explicit unbuffered framing')
        producer = base['rust_oracle_identity']['producer']
        if 'FileBackend::restore_profile' not in producer['methods']:
            raise RuntimeError('The prepared original oracle lacks restore_profile')
        sessions.BINDING.update(
            admission='strict candidate-bound original producer/consumer and ordinary cold-qualified builder',
            admission_complete=True, native_build=receipt,
            original_rust_identity=base['rust_oracle_identity'],
            original_rust_manifest_sha256=base['rust_oracle_manifest_sha256'],
            actual_rustc_verbose_version=base['actual_rustc_verbose_version'],
            original_backend_unchanged=True, unbuffered_test_adapter=True,
            per_root_actual_device_inode_bytes_checked_before_normalization=True,
            strict_terminal_output_prefixes=True)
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


class JournalRestoreProfileTests(sessions.RestoreProfileTests):
    def setUp(self):
        SELECTED.append(self._testMethodName)
        _check_pins()
        super().setUp()

    def tearDown(self):
        try:
            super().tearDown()
        finally:
            _check_pins()

    def test_17_complete_restore_profile_policy_matches_core_native_and_legacy(self):
        output = sessions.CONFIG.output / 'restore-profile-policy.json.gz'
        command = [str(Path(phases.__file__).resolve()),
                   '--repository', str(ROOT),
                   '--toolchain', os.environ['HEPTABAO_HIA_TOOLCHAIN'],
                   '--source', str(ROOT / 'hia/journal/durable_journal_policy.hepta'),
                   '--baseline', str(ROOT / 'hia/journal/baseline-checkpoint-policy.hepta'),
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
        for key, expected in EXPECTED_COUNTS.items():
            self.assertEqual(actual[key], expected, key)
        self.assertTrue(all(row['native_compared'] for row in actual['cases']))


def _snapshot_observation():
    """Keep complete or partial observations; the qualifier decides suite PASS."""
    base = session_gate.JOURNAL_EXECUTION_OBSERVATIONS
    events = session_gate.fixtures.OBSERVATIONS
    result = {
        'schema': 'heptabao.hia.journal-restore-profile-execution.v1',
        'profile': 'durable-journal-restore-profile',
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
                row.get('normalized_response_equal') is True and
                row.get('complete_recursive_filesystem_equal') is True for row in sessions.ROWS),
            'actual_profile_success_bodies_checked_against_own_root': sum(
                row.get('operation') == 8 and row.get('exact_reply_matches_this_opened_root') is True
                for row in events),
            'strict_terminal_output_prefix_pairs': sum(
                row.get('complete_terminal_output_prefix_equal') is True for row in sessions.ROWS),
            'actual_linefeed_identity_cases': sum(
                'actual_linefeed_identity_fixture' in row for row in sessions.ROWS),
            'backend_method_fence_observations': sum(
                len(row.get('fence_observations', [])) for row in sessions.ROWS),
            'injected_phase_core_native_comparisons': sum(row['native_compared'] for row in PHASE_CASES),
            'legacy_baseline_core_calls': len(STATE.get('legacy_baseline_cases', [])),
            'hia_process_handshakes': sum(row.get('backend') == 'hia-elf' and row.get('operation') == 'handshake'
                                          for row in events),
            'original_rust_process_handshakes': sum(row.get('backend') == 'original-rust' and row.get('operation') == 'handshake'
                                                   for row in events)},
        'scope': {
            'public_method': 'FileBackend::restore_profile',
            'wire_operation': 8, 'wire_request_bytes': 32,
            'success_body_bytes': 16, 'success_wire_bytes': 32,
            'device_inode_encoding': 'two complete little-endian u64 values',
            'every_success_body_checked_against_its_actual_opened_root': True,
            'physical_identities_not_assumed_equal_between_distinct_fixture_roots': True,
            'normalization_applied_only_after_exact_per_root_byte_assertions': True,
            'strict_terminal_prefix_comparison_without_exit_time_stdout_retry': True,
            'unbuffered_original_test_adapter_correction': True,
            'original_backend_method_modified': False,
            'runtime_timeout_seconds': 5, 'runtime_PATH': '',
            'per_artifact_limit_bytes': 64 << 20,
            'python_implements_profile_or_filesystem_policy': False,
            'injected_faults_are_not_physical_disk_failures': True,
            'phase_observations_distinct_from_real_filesystem_sessions': True,
            'partial_observations_preserved': True,
            'suite_pass_claimed_by_this_snapshot': False,
            'generic_linear_fd_ownership_claimed': False,
            'whole_restore_protocol_replaced': False,
            'whole_durable_backend_replaced': False,
            'production_server_activated': False}}
    return json.loads(json.dumps(result, sort_keys=True))


def qualification_observation():
    if _FINAL_OBSERVATION is not None:
        return json.loads(json.dumps(_FINAL_OBSERVATION))
    return _snapshot_observation()

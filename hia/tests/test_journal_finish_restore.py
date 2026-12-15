"""Permanent candidate-bound original/native finish_restore session qualification."""
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
import json
import os
import tempfile

from hia.tests import test_durable_journal_cli as original_gate
from hia.journal import build_durable_restore_cli as builder
from hia.journal import verify_finish_restore as sessions
from hia.journal import verify_staged_restore as staged_support
from hia.journal import verify_restore_profile as profile_support
from hia.journal import verify_checkpoint as checkpoint_support
from hia.journal import verify_initialize_empty as initialize_support

ROOT = Path(__file__).resolve().parents[2]
STATE, PINS = {}, {}
SELECTED = []
_FINAL_OBSERVATION = None


def _check_pins():
    unchanged = all(path.read_bytes() == raw for path, raw in PINS.items())
    STATE['source_and_executables_unchanged'] = unchanged
    if not unchanged:
        raise RuntimeError('finish_restore qualification source or executable changed')
    sessions.check_pins()


def setUpModule():
    global _FINAL_OBSERVATION
    _FINAL_OBSERVATION = None
    STATE.clear(); PINS.clear(); SELECTED.clear()
    shared, manifest_raw, oracle, verbose = original_gate._prepared_oracle()
    for name in ('HEPTABAO_HIA_TOOLCHAIN', 'HEPTABAO_HIA_COMPILER', 'HEPTABAO_HIA_COLD_REPORT'):
        if not os.environ.get(name):
            raise RuntimeError('finish_restore native build requires ' + name)
    temporary = tempfile.TemporaryDirectory(prefix='heptabao-finish-restore-qualified-')
    work = Path(temporary.name)
    STATE.update(temporary=temporary, work=work, oracle_manifest=manifest_raw,
                 rust_oracle_identity=oracle, actual_rustc_verbose_version=verbose)
    try:
        # Independent executable custody avoids touching another qualification worker's inode.
        expected = oracle['producer']['executable']
        raw = original_gate._file_identity(shared, expected)
        private = work / 'original-rust-oracle'
        with private.open('xb') as stream:
            stream.write(raw)
        private.chmod(0o500)
        original_gate._file_identity(private, expected)
        native = builder.build(work / 'build',
            toolchain=Path(os.environ['HEPTABAO_HIA_TOOLCHAIN']),
            compiler=Path(os.environ['HEPTABAO_HIA_COMPILER']),
            cold_report=Path(os.environ['HEPTABAO_HIA_COLD_REPORT']), repo=ROOT,
            policy_root=ROOT / 'hia/journal', restore_policy_root=ROOT / 'hia/journal',
            transport_root=ROOT / 'hia/journal', restore_profile='finish')
        output = work / 'cases'; output.mkdir(mode=0o700); (output / 'fixtures').mkdir(mode=0o700)
        tracer = Path(os.environ.get('HEPTABAO_JOURNAL_STRACE', '/usr/bin/strace')).resolve()
        if not os.access(tracer, os.X_OK):
            raise RuntimeError('Actual finish_restore fault qualification requires strace')
        sessions.CONFIG = SimpleNamespace(native=native, rust=private, output=output,
                                         strace=tracer, original_only=False)
        sessions.configure_support(staged_support, profile_support, checkpoint_support,
                                   original_gate.fixtures, initialize_support)
        sessions.reset()
        build_path = work / 'build/build.json'
        receipt = sessions.admit_native(native, build_path, sha256(build_path.read_bytes()).hexdigest())
        if receipt.get('restore_profile') != 'finish' or receipt.get('restore_entry') != 'durable_restore_finish_step':
            raise RuntimeError('Native build does not bind the finish_restore policy entry')
        methods = oracle['producer']['methods']
        if 'FileBackend::finish_restore' not in methods:
            raise RuntimeError('Prepared original lacks public FileBackend::finish_restore')
        paths = {Path(path) for path in receipt['application_inputs']}
        paths.update((Path(__file__).resolve(), Path(sessions.__file__).resolve(),
            Path(staged_support.__file__).resolve(), Path(profile_support.__file__).resolve(),
            Path(checkpoint_support.__file__).resolve(),
            Path(initialize_support.__file__).resolve(), Path(original_gate.__file__).resolve(),
            Path(original_gate.fixtures.__file__).resolve(), Path(builder.__file__).resolve(),
            ROOT / 'hia/tests/journal_rust_oracle.py', ROOT / 'hia/tests/fixtures/journal_wire_oracle.rs',
            private, native, tracer))
        original = dict(checkpoint_support.SOURCE_IDENTITIES)
        original['crates/heptabao-durable-service/src/backend/restore.rs'] = (
            '74c1276b3178143f415d7a6c94e6079c103999f1f8c882c704aad954fb80b29c')
        paths.update(ROOT / relative for relative in original)
        for path in paths:
            PINS[path] = sessions.pin(path)
        for relative, expected_sha in original.items():
            if sha256(PINS[ROOT / relative]).hexdigest() != expected_sha:
                raise RuntimeError('Pinned original source changed: ' + relative)
        wire = PINS[ROOT / 'hia/tests/fixtures/journal_wire_oracle.rs']
        for fragment in (b'backend.finish_restore(&intent, &replacement)',
                         b'if &header[..4] == b"HJQ1" && op == 11 {',
                         b'std::fs::File::from_raw_fd(1)', b'output.write_all(&header)?;'):
            if fragment not in wire:
                raise RuntimeError('Original bridge lost required public call or unbuffered framing')
        if b'io::stdout()' in wire:
            raise RuntimeError('Original bridge must not use global buffered stdout')
        sessions.BINDING.update(admission_complete=True,
            admission='strict candidate-bound original producer and ordinary complete cold-qualified two-image builder',
            native_build=receipt, original_rust_identity=oracle,
            original_rust_manifest_sha256=sha256(manifest_raw).hexdigest(),
            original_backend_method_modified=False, original_wire_unbuffered=True,
            original_public_finish_restore_call=True, wire_operation=11,
            actual_rustc_verbose_version=verbose)
        STATE.update(private_rust=private, private_rust_bytes=raw, native=native,
                     build_receipt=receipt, source_and_executables_unchanged=True,
                     original_rust_manifest_sha256=sha256(manifest_raw).hexdigest(),
                     source_and_executable_identities={str(path): {'bytes': len(data),
                         'sha256': sha256(data).hexdigest()} for path, data in PINS.items()})
        _check_pins()
    except BaseException as error:
        STATE['setup_error'] = repr(error)
        _FINAL_OBSERVATION = _snapshot_observation()
        temporary.cleanup()
        raise


def tearDownModule():
    global _FINAL_OBSERVATION
    failure = None
    try:
        _check_pins()
        if STATE['private_rust'].read_bytes() != STATE['private_rust_bytes']:
            raise RuntimeError('Private original oracle changed during finish_restore')
        _, manifest_raw, _, _ = original_gate._prepared_oracle()
        if manifest_raw != STATE['oracle_manifest']:
            raise RuntimeError('Candidate-bound original producer receipt changed')
        STATE['final_native_and_original_oracle_binding_verified'] = True
    except BaseException as error:
        STATE.update(final_native_and_original_oracle_binding_verified=False, final_binding_error=repr(error))
        failure = error
    finally:
        _FINAL_OBSERVATION = _snapshot_observation()
        STATE['temporary'].cleanup()
    if failure is not None:
        raise failure


class JournalFinishRestoreTests(sessions.FinishRestoreTests):
    def setUp(self):
        SELECTED.append(self._testMethodName)
        _check_pins()
        super().setUp()

    def tearDown(self):
        try:
            super().tearDown()
        finally:
            _check_pins()


def _snapshot_observation():
    state = {key: value for key, value in STATE.items()
             if key not in ('temporary', 'work', 'private_rust', 'private_rust_bytes', 'native', 'oracle_manifest')}
    result = {
        'schema': 'heptabao.hia.journal-finish-restore-execution.v1',
        'profile': 'durable-journal-finish-restore', 'selected_methods': SELECTED,
        'paired_observations': sessions.ROWS, 'raw_session_events': original_gate.fixtures.OBSERVATIONS,
        'syscall_evidence': sessions.TRACES, 'owned_process_cleanup': sessions.CLEANUPS,
        'build_and_source_observation': state, 'session_source_binding': sessions.BINDING,
        'counts': {
            'selected_methods': len(SELECTED),
            'complete_reply_and_filesystem_pairs': sum(row.get('complete_response_equal') is True
                and row.get('complete_recursive_filesystem_equal') is True for row in sessions.ROWS),
            'strict_terminal_output_prefix_pairs': sum(row.get('complete_terminal_output_prefix_equal') is True
                for row in sessions.ROWS),
            'backend_method_fence_observations': sum(len(row.get('fence_observations', [])) for row in sessions.ROWS),
            'actual_physical_mutation_pairs': sum('physical_mutations' in row for row in sessions.ROWS)},
        'scope': {
            'public_methods': ['FileBackend::finish_restore'],
            'wire_operations': [11], 'request_header_bytes': 32, 'intent_length_bytes': 8,
            'capture_order': ['intent', 'snapshot', 'ledger', 'journal'],
            'response_header_bytes': 16, 'response_body_bytes': 0,
            'intent_wire_limit_bytes': 64 << 20, 'method_intent_limit_bytes': 8192,
            'publication_order': ['ledger.hbl', 'journal.hbj', 'state.hbs'],
            'runtime_timeout_seconds': 5, 'cleanup_timeout_seconds': 3, 'runtime_PATH': '',
            'maximum_parallel_oracles': 2, 'per_artifact_limit_bytes': 64 << 20,
            'strict_terminal_output_prefixes': True, 'original_test_adapter_unbuffered': True,
            'original_backend_method_modified': False, 'python_implements_backend_policy': False,
            'injected_faults_are_not_physical_disk_failures': True,
            'partial_observations_preserved': True, 'suite_pass_claimed_by_this_snapshot': False,
            'generic_linear_fd_ownership_claimed': False, 'whole_restore_protocol_replaced': False,
            'whole_durable_backend_replaced': False, 'production_server_activated': False}}
    return json.loads(json.dumps(result, sort_keys=True))


def qualification_observation():
    if _FINAL_OBSERVATION is not None:
        return json.loads(json.dumps(_FINAL_OBSERVATION))
    return _snapshot_observation()

"""Permanent real journal ELF, original Rust and separately injected Core gates."""
from pathlib import Path
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import patch
import json
import os
import re
import stat
import struct
import subprocess
import sys
import tempfile

from hia.journal import build_durable_journal_cli as builder
from hia.tests import journal_rust_oracle as rust_builder
from hia.journal import verify_journal as fixtures
from hia.journal import verify_policy as phase_matrix

ROOT = Path(__file__).resolve().parents[2]
JOURNAL_EXECUTION_OBSERVATIONS = {
    'schema': 'heptabao.hia.journal-execution-observations.v1',
    'selected_methods': [], 'real_file_comparisons': [], 'injected_phase_cases': [],
    'session_events': fixtures.OBSERVATIONS, 'syscall_evidence': fixtures.TRACES,
    'runtime_timeout_seconds': 5, 'runtime_PATH': '',
    'injected_faults_are_not_physical_disk_failures': True,
    'generic_linear_fd_ownership_claimed': False,
    'whole_durable_backend_replaced': False,
}
_ORIGINAL_SESSION = fixtures.Session
_STATE = {}
_FINAL_OBSERVATION = None


def _sha(raw): return sha256(raw).hexdigest()


def _regular_bytes(path):
    path = Path(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise RuntimeError('Prepared Rust artifact must be a regular single-link file: ' + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fields = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    if any(getattr(before, field) != getattr(after, field) for field in fields):
        raise RuntimeError('Prepared Rust artifact changed while being read: ' + str(path))
    return raw


def _file_identity(path, expected):
    raw = _regular_bytes(path)
    if len(raw) != expected['bytes'] or _sha(raw) != expected['sha256']:
        raise RuntimeError('Prepared Rust artifact changed: ' + str(path))
    return raw


def _portable_artifact(manifest, record):
    relative = Path(record['path'])
    if relative.is_absolute() or '..' in relative.parts:
        raise RuntimeError('Portable journal artifact must stay inside its archive')
    unresolved = manifest.parent / relative
    if unresolved.is_symlink():
        raise RuntimeError('Portable journal artifact is a symlink')
    path = unresolved.resolve()
    if manifest.parent != path and manifest.parent not in path.parents:
        raise RuntimeError('Portable journal artifact escaped its archive')
    return path, _file_identity(path, record)


def _prepared_oracle():
    names = ('HEPTABAO_JOURNAL_RUST_ORACLE', 'HEPTABAO_JOURNAL_RUST_ORACLE_IDENTITY', 'HEPTABAO_JOURNAL_RUSTC')
    digest_name = 'HEPTABAO_JOURNAL_MANIFEST_SHA256'
    if any(not os.environ.get(name) for name in (*names, digest_name)):
        raise RuntimeError('Prepare the pinned Rust 1.98 journal oracle and set ' + ', '.join((*names, digest_name)))
    expected_manifest_sha = os.environ[digest_name]
    if not re.fullmatch('[0-9a-f]{64}', expected_manifest_sha):
        raise RuntimeError('Expected an external lowercase SHA-256 for the journal portable manifest')
    paths = [Path(os.environ[name]).absolute() for name in names]
    if any(path.is_symlink() for path in paths):
        raise RuntimeError('Journal oracle, manifest and compiler paths must be regular files')
    executable, manifest, compiler = [path.resolve() for path in paths]
    raw = _regular_bytes(manifest)
    if _sha(raw) != expected_manifest_sha:
        raise RuntimeError('Journal portable manifest differs from the externally bound SHA-256')
    portable = json.loads(raw)
    if portable.get('schema') != 'heptabao.journal.rust-oracle-portable.v1':
        raise RuntimeError('Journal requires a source-bound portable oracle receipt')
    checkout = portable.get('checkout', {})
    if set(checkout) != {'commit', 'tree'} or any(
            not isinstance(value, str) or not re.fullmatch('[0-9a-f]{40}', value)
            for value in checkout.values()):
        raise RuntimeError('Journal portable oracle requires complete checkout commit and tree identities')
    actual_checkout = {name: subprocess.check_output(
        ['git', '-C', str(ROOT), 'rev-parse', ref], text=True, timeout=15).strip()
        for name, ref in (('commit', 'HEAD'), ('tree', 'HEAD^{tree}'))}
    if actual_checkout != checkout:
        raise RuntimeError('Journal portable oracle belongs to another candidate checkout')
    _, producer_raw = _portable_artifact(manifest, portable['producer_identity'])
    data = json.loads(producer_raw)
    if data.get('status') != 'ORIGINAL_RUST_METHODS_COMPILED_AND_REGRESSIONS_PASSED':
        raise RuntimeError('Original Rust journal preparation did not succeed')
    if _sha(Path(rust_builder.__file__).read_bytes()) != data['builder']['sha256']:
        raise RuntimeError('Prepared oracle builder differs from this source')
    if _sha((ROOT / 'hia/tests/fixtures/journal_wire_oracle.rs').read_bytes()) != data['wire_adapter']['sha256']:
        raise RuntimeError('Prepared oracle wire adapter differs from this source')
    original = rust_builder.source_identities(ROOT)
    if original != data['original_source_identities']:
        raise RuntimeError('Prepared oracle original source closure differs from this repository')
    relative = 'crates/heptabao-durable-service/src/backend.rs'
    backend = (ROOT / relative).read_bytes(); combined = backend + rust_builder.BRIDGE
    if data['appended_test_bridge'].encode() != rust_builder.BRIDGE:
        raise RuntimeError('Prepared oracle observation bridge differs')
    relocated = {}
    for name in ('executable', 'rlib', 'compiled_backend', 'wire_adapter', 'builder'):
        record = portable['artifacts'][name]
        if any(record[field] != data[name][field] for field in ('bytes', 'sha256')):
            raise RuntimeError('Portable artifact differs from unchanged producer identity: ' + name)
        relocated[name] = _portable_artifact(manifest, record)
    if relocated['compiled_backend'][1] != combined:
        raise RuntimeError('Original backend prefix or appended private-read bridge changed')
    if relocated['executable'][0] != executable:
        raise RuntimeError('Prepared oracle executable identity points elsewhere')
    _file_identity(compiler, data['rustc'])
    version = subprocess.check_output([str(compiler), '--version'], text=True, timeout=5).strip()
    if version != data['rustc_version'] or not version.startswith('rustc 1.98.0 '):
        raise RuntimeError('Journal requires its separately pinned Rust 1.98.0 compiler')
    if data['original_backend_tests_passed'] != 3:
        raise RuntimeError('The three original backend regressions did not pass')
    verbose = subprocess.check_output([str(compiler), '-vV'], text=True, timeout=5)
    if verbose != data['rustc_verbose_version']:
        raise RuntimeError('Journal compiler verbose identity differs from its producer')
    # The prepared artifact is shared by concurrent module workers. Admission
    # must remain read-only, including when ZIP transport removed execute bits.
    _file_identity(executable, data['executable'])
    return executable, raw, {'portable': portable, 'producer': data,
        'producer_identity_sha256': _sha(producer_raw)}, verbose


def _private_oracle(source, destination, expected):
    """Give one module its own verified executable without mutating the archive."""
    source, destination = Path(source), Path(destination)
    raw = _file_identity(source, expected)
    with destination.open('xb') as stream:
        stream.write(raw)
    destination.chmod(0o500)
    _file_identity(destination, expected)
    return destination.resolve()


class _ObservedSession(_ORIGINAL_SESSION):
    def __init__(self, executable, root, **kwargs):
        self._observed_backend = ('hia-elf' if Path(executable).resolve() == _STATE['native'] else 'original-rust')
        self._observed_executable = str(Path(executable).resolve())
        before = len(fixtures.OBSERVATIONS)
        try: super().__init__(executable, root, **kwargs)
        finally: self._tag(before)

    def _tag(self, before):
        for row in fixtures.OBSERVATIONS[before:]:
            row.update({'backend': self._observed_backend, 'executable': self._observed_executable})

    def receive(self, operation):
        before = len(fixtures.OBSERVATIONS)
        try: return super().receive(operation)
        finally: self._tag(before)

    def finish(self, expected=0):
        before = len(fixtures.OBSERVATIONS)
        try: return super().finish(expected)
        finally: self._tag(before)


def setUpModule():
    global _FINAL_OBSERVATION
    _FINAL_OBSERVATION = None
    for name in ('selected_methods', 'real_file_comparisons', 'injected_phase_cases'):
        JOURNAL_EXECUTION_OBSERVATIONS[name].clear()
    fixtures.OBSERVATIONS.clear(); fixtures.TRACES.clear()
    for name in ('build_receipt', 'rust_oracle_identity', 'rust_oracle_manifest_sha256',
                 'actual_rustc_verbose_version', 'phase_source_identity'):
        JOURNAL_EXECUTION_OBSERVATIONS.pop(name, None)
    executable, manifest_raw, oracle, verbose = _prepared_oracle()
    for name in ('HEPTABAO_HIA_TOOLCHAIN', 'HEPTABAO_HIA_COMPILER', 'HEPTABAO_HIA_COLD_REPORT'):
        if not os.environ.get(name): raise RuntimeError('Journal native build requires ' + name)
    temporary = tempfile.TemporaryDirectory(prefix='heptabao-journal-qualified-')
    work = Path(temporary.name)
    _STATE.update({'temporary': temporary, 'work': work, 'oracle_manifest': manifest_raw})
    try:
        shared_executable = executable
        executable = _private_oracle(shared_executable, work / 'durable-journal-rust-oracle',
                                     oracle['producer']['executable'])
        _STATE.update({'private_rust': executable,
                       'private_rust_identity': oracle['producer']['executable']})
        native = builder.build(work / 'build', toolchain=Path(os.environ['HEPTABAO_HIA_TOOLCHAIN']),
            compiler=Path(os.environ['HEPTABAO_HIA_COMPILER']), cold_report=Path(os.environ['HEPTABAO_HIA_COLD_REPORT']),
            repo=ROOT, policy_root=ROOT / 'hia/journal')
        _STATE.update({'native': native.resolve(), 'native_bytes': native.read_bytes()})
        cases = work / 'cases'; cases.mkdir(mode=0o700); (cases / 'fixtures').mkdir(mode=0o700)
        tracer = Path(os.environ.get('HEPTABAO_JOURNAL_STRACE', '/usr/bin/strace')).resolve()
        if not os.access(tracer, os.X_OK): raise RuntimeError('The real syscall failure matrix requires strace')
        fixtures.CONFIG = SimpleNamespace(native=native.resolve(), rust=executable, output=cases, strace=tracer)
        fixtures.Session = _ObservedSession
        JOURNAL_EXECUTION_OBSERVATIONS.update({'build_receipt': json.loads((work / 'build/build.json').read_text()),
            'rust_oracle_identity': oracle, 'rust_oracle_manifest_sha256': _sha(manifest_raw),
            'actual_rustc_verbose_version': verbose,
            'private_original_executable': {'path': str(executable),
                'source': str(shared_executable), 'source_permission_mutated': False,
                'bytes': oracle['producer']['executable']['bytes'],
                'sha256': oracle['producer']['executable']['sha256']}})
    except BaseException:
        temporary.cleanup(); raise


def tearDownModule():
    global _FINAL_OBSERVATION
    try:
        if _STATE['native'].read_bytes() != _STATE['native_bytes']:
            raise RuntimeError('Journal executable changed during its matrix')
        _file_identity(_STATE['private_rust'], _STATE['private_rust_identity'])
        _, manifest_raw, _, _ = _prepared_oracle()
        if manifest_raw != _STATE['oracle_manifest']:
            raise RuntimeError('Prepared oracle receipt changed during its matrix')
    finally:
        try:
            fixtures.Session = _ORIGINAL_SESSION
            _STATE['temporary'].cleanup()
        finally:
            _FINAL_OBSERVATION = _snapshot_observation()


def _leaf_snapshot(path, root):
    try: info = path.lstat()
    except FileNotFoundError: return {'kind': 'missing'}, None
    kind = stat.S_IFMT(info.st_mode)
    description = {'kind': kind, 'links': info.st_nlink}
    if stat.S_ISREG(info.st_mode):
        raw = path.read_bytes()
        description.update({'bytes': len(raw), 'sha256': _sha(raw)})
        return description, raw
    if stat.S_ISLNK(info.st_mode):
        target = os.readlink(path)
        prefix = str(root) + '/'
        description['target'] = '${ROOT}/' + target[len(prefix):] if target.startswith(prefix) else target
    return description, None


class DurableJournalCLITests(fixtures.JournalTests):
    def setUp(self):
        JOURNAL_EXECUTION_OBSERVATIONS['selected_methods'].append(self._testMethodName)

    def compare(self, a, b, op, expected=0, target=0, payload=b''):
        answer = super().compare(a, b, op, expected, target, payload)
        left, left_bytes = _leaf_snapshot(Path(a.root) / 'journal.hbj', Path(a.root))
        right, right_bytes = _leaf_snapshot(Path(b.root) / 'journal.hbj', Path(b.root))
        self.assertEqual(left, right); self.assertEqual(left_bytes, right_bytes)
        response = struct.pack('<4sIQ', b'HJR1', answer[0], answer[1]) + answer[2]
        JOURNAL_EXECUTION_OBSERVATIONS['real_file_comparisons'].append({
            'method': self._testMethodName, 'operation': op, 'expected': expected, 'target': target,
            'request_sha256': _sha(fixtures.packet(op, expected, target, payload)),
            'response_sha256': _sha(response), 'response_bytes': len(response),
            'status': answer[0], 'length': answer[1], 'observed_leaf': left,
            'full_response_equal': True, 'complete_regular_file_bytes_equal': left_bytes is not None,
            'actual_filesystem_leaf_state_equal': True})
        return answer

    def test_24_policy_phase_core_native_equivalence(self):
        report = _STATE['work'] / 'policy-core.json'
        args = ['verify_policy', '--repository', str(ROOT), '--toolchain', os.environ['HEPTABAO_HIA_TOOLCHAIN'],
            '--build', str(_STATE['work'] / 'build'), '--source', str(ROOT / 'hia/journal/durable_journal_policy.hepta'),
            '--output', str(report)]
        with patch.object(sys, 'argv', args): phase_matrix.main()
        actual = json.loads(report.read_bytes())
        self.assertEqual(actual['status'], 'PASS'); self.assertEqual(actual['case_count'], 116)
        self.assertEqual(actual['case_count'], len(actual['cases']))
        JOURNAL_EXECUTION_OBSERVATIONS['injected_phase_cases'].extend(actual['cases'])
        JOURNAL_EXECUTION_OBSERVATIONS['phase_source_identity'] = {
            k: value for k, value in actual.items() if k != 'cases'}


def _snapshot_observation():
    result = json.loads(json.dumps(JOURNAL_EXECUTION_OBSERVATIONS))
    result['counts'] = {
        'selected_methods': len(result['selected_methods']),
        'real_response_and_leaf_state_comparisons': len(result['real_file_comparisons']),
        'complete_regular_file_byte_comparisons': sum(
            row['complete_regular_file_bytes_equal'] for row in result['real_file_comparisons']),
        'injected_phase_core_native_comparisons': len(result['injected_phase_cases']),
        'hia_process_handshakes': sum(row.get('backend') == 'hia-elf' and row.get('operation') == 'handshake'
                                      for row in result['session_events']),
        'original_rust_process_handshakes': sum(row.get('backend') == 'original-rust' and row.get('operation') == 'handshake'
                                               for row in result['session_events']),
    }
    result['scope'] = 'real HIA ELF journal sessions versus original Rust; phase observations are separately injected'
    result['source_scope_boundaries'] = ['create_new root creation and empty-directory inventory', 'barrier sealing/authentication',
        'ledger/replay', 'authorized incomplete-tail recovery', 'generation/CURRENT publication',
        'generic linear FD type', 'production server integration']
    return result


def qualification_observation():
    if _FINAL_OBSERVATION is not None:
        return json.loads(json.dumps(_FINAL_OBSERVATION))
    return _snapshot_observation()

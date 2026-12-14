"""Real constructor cleanup versus the unchanged original FileBackend::open.

Private synthetic filesystem fixtures only. The HIA executable performs every
cleanup; Python drives pipes and observes paths. Injected syscall failures are
labelled separately from real EISDIR and actual descriptor/fence behaviour.
"""
from pathlib import Path
from hashlib import sha256
from contextlib import contextmanager
from types import SimpleNamespace
import argparse
import fcntl
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

NAMES = ['state.tmp', 'ledger.tmp', 'journal.tmp', 'native-v6-object.tmp'] + [f'native-v6-batch-{i}.tmp' for i in range(32)]
CONFIG = None
FIXTURES = None
ROWS, TRACES = [], []


def sha(raw): return sha256(raw).hexdigest()


def identity(path):
    raw = Path(path).read_bytes()
    return {'path': str(path), 'bytes': len(raw), 'sha256': sha(raw)}


def tree_bytes(root):
    result = {}
    for path in sorted(root.iterdir()):
        info = path.lstat()
        entry = {'type': stat.S_IFMT(info.st_mode), 'links': info.st_nlink}
        if stat.S_ISREG(info.st_mode): entry['raw'] = path.read_bytes()
        elif stat.S_ISLNK(info.st_mode): entry['target'] = os.readlink(path).replace(str(root), '${ROOT}')
        elif stat.S_ISDIR(info.st_mode): entry['children'] = sorted(p.name for p in path.iterdir())
        result[path.name] = entry
    return result


def describe(tree):
    return {name: {**{k: v for k, v in entry.items() if k != 'raw'},
                   **({'bytes': len(entry['raw']), 'sha256': sha(entry['raw'])} if 'raw' in entry else {})}
            for name, entry in tree.items()}


@contextmanager
def pair():
    with tempfile.TemporaryDirectory(prefix='constructor-', dir=CONFIG.output / 'fixtures') as directory:
        roots = [Path(directory) / name for name in ('native', 'rust')]
        for root in roots:
            root.mkdir(mode=0o700)
            (root / 'journal.hbj').write_bytes(b'opaque-journal-\x00\xff')
            (root / 'sentinel').write_bytes(b'unrelated-sentinel')
        yield roots


def populate(root, *, kind='regular', exclude=()):
    for index, name in enumerate(NAMES):
        if index in exclude: continue
        path = root / name
        if kind == 'regular': path.write_bytes(b'stale-\x00\xff' + bytes([index]))
        elif kind == 'symlink': path.symlink_to(root / 'sentinel')
        elif kind == 'hardlink': os.link(root / 'sentinel', path)
        elif kind == 'fifo': os.mkfifo(path, 0o600)
        else: raise AssertionError(kind)


def prefix(label, injection=None):
    path = CONFIG.output / (label + '.strace')
    if path.exists(): raise FileExistsError(path)
    command = [str(CONFIG.strace), '-qq', '-yy', '-o', str(path), '-e',
               'trace=read,write,close,fsync,unlinkat,fstat,newfstatat,statx,flock,nanosleep,clock_nanosleep']
    if injection: command += ['-e', 'inject=' + injection]
    return command, path


def trace(path, category, **detail):
    raw = path.read_bytes(); text = raw.decode(errors='replace')
    TRACES.append({**identity(path), 'category': category, **detail})
    return text


def syscall_lines(text, name):
    return [line for line in text.splitlines() if line.startswith(name + '(')]


class ConstructorTests(unittest.TestCase):
    def run_pair(self, roots, label, expected, *, injection=None, traces=True):
        snapshots, answers, observed_traces = [], [], []
        for role, executable, root in zip(('hia', 'original-rust'), (CONFIG.native, CONFIG.rust), roots):
            selected_injection = injection.get(role) if isinstance(injection, dict) else injection
            command, path = prefix(label+'-'+role, selected_injection) if traces else ([], None)
            with FIXTURES.Session(executable, root, role=role, prefix=command) as session:
                self.assertEqual(session.initial, (expected, 0, b''))
                answers.append(session.initial)
                snapshots.append(tree_bytes(root))
                if expected == 0: self.assertEqual(session.request(4), (0, 0, b''))
            if path:
                observed_traces.append(trace(path, 'syscall-injection' if injection else 'actual-syscalls',
                                             injection=selected_injection, expected_status=expected))
                if expected:
                    lines = observed_traces[-1].splitlines()
                    closed = [i for i, line in enumerate(lines) if line.startswith('close(') and '<'+str(root)+'>' in line]
                    replies = [i for i, line in enumerate(lines) if line.startswith('write(1') and 'HJR1' in line]
                    self.assertTrue(closed and replies)
                    self.assertLess(closed[-1], replies[0])
        self.assertEqual(answers[0], answers[1]); self.assertEqual(snapshots[0], snapshots[1])
        ROWS.append({'method': self._testMethodName, 'label': label, 'status': expected,
                     'full_response_equal': True, 'complete_filesystem_snapshot_equal': True,
                     'filesystem_snapshot': describe(snapshots[0]), 'injection': injection})
        return snapshots[0], observed_traces

    def test_01_all_reserved_regular_leaves_and_unrelated_names(self):
        with pair() as roots:
            for root in roots:
                populate(root)
                for name in ('native-v6-batch-32.tmp', 'native-v6-batch-00.tmp', 'other.tmp', 'state.tmp.extra'):
                    (root / name).write_bytes(b'must-remain')
            snapshot, texts = self.run_pair(roots, 'all-present', 0)
            self.assertFalse(set(NAMES) & snapshot.keys())
            self.assertEqual(snapshot['journal.hbj']['raw'], b'opaque-journal-\x00\xff')
            for text in texts:
                unlinks = syscall_lines(text, 'unlinkat')
                self.assertEqual([re.search(r'"([^"]+)"', line)[1] for line in unlinks], NAMES)
                self.assertTrue(all('= 0' in line for line in unlinks))
                self.assertEqual(len(syscall_lines(text, 'fsync')), 33)

    def test_02_absent_leaves_do_not_fsync(self):
        with pair() as roots:
            _, texts = self.run_pair(roots, 'all-absent', 0)
            for text in texts:
                unlinks = syscall_lines(text, 'unlinkat')
                self.assertEqual([re.search(r'"([^"]+)"', line)[1] for line in unlinks], NAMES)
                self.assertTrue(all('ENOENT' in line for line in unlinks))
                self.assertEqual(syscall_lines(text, 'fsync'), [])

    def test_03_symlink_hardlink_and_fifo_leaves(self):
        for kind in ('symlink', 'hardlink', 'fifo'):
            with self.subTest(kind=kind), pair() as roots:
                for root in roots: populate(root, kind=kind)
                snapshot, _ = self.run_pair(roots, kind, 0)
                self.assertFalse(set(NAMES) & snapshot.keys())
                self.assertEqual(snapshot['sentinel']['raw'], b'unrelated-sentinel')
                self.assertEqual(snapshot['sentinel']['links'], 1)

    def test_04_real_directory_error_at_each_name_preserves_exact_prefix(self):
        for index, name in enumerate(NAMES):
            with self.subTest(index=index), pair() as roots:
                for root in roots:
                    populate(root, exclude=(index,)); (root / name).mkdir()
                snapshot, texts = self.run_pair(roots, 'directory-'+str(index), 5 if index < 3 else 11)
                self.assertEqual(set(NAMES) & snapshot.keys(), set(NAMES[index:]))
                for text in texts:
                    unlinks = syscall_lines(text, 'unlinkat')
                    self.assertEqual(len(unlinks), index+1)
                    self.assertTrue('EISDIR' in unlinks[-1] or 'EPERM' in unlinks[-1])
                    self.assertEqual(len(syscall_lines(text, 'fsync')), max(0, index-3))

    def test_05_unlink_eintr_and_eio_have_original_no_retry_semantics(self):
        for index in (0, 2, 3, 17, 35):
            for errno in ('EINTR', 'EIO'):
                with self.subTest(index=index, errno=errno), pair() as roots:
                    for root in roots: populate(root)
                    snapshot, texts = self.run_pair(roots, 'unlink-'+str(index)+'-'+errno,
                        5 if index < 3 else 11, injection=f'unlinkat:error={errno}:when={index+1}')
                    self.assertEqual(set(NAMES) & snapshot.keys(), set(NAMES[index:]))
                    for text in texts:
                        unlinks = syscall_lines(text, 'unlinkat')
                        self.assertEqual(len(unlinks), index+1)
                        self.assertIn('(INJECTED)', unlinks[-1]); self.assertIn(errno, unlinks[-1])

    def test_06_directory_fsync_failure_retains_actual_deletion(self):
        for call in (1, 17, 33):
            with self.subTest(call=call), pair() as roots:
                for root in roots: populate(root)
                snapshot, texts = self.run_pair(roots, 'fsync-eio-'+str(call), 11,
                    injection=f'fsync:error=EIO:when={call}')
                self.assertEqual(set(NAMES) & snapshot.keys(), set(NAMES[3+call:]))
                for text in texts:
                    self.assertEqual(len(syscall_lines(text, 'unlinkat')), 3+call)
                    syncs = syscall_lines(text, 'fsync'); self.assertEqual(len(syncs), call)
                    self.assertIn('(INJECTED)', syncs[-1])

    def test_07_directory_fsync_eintr_retries_original_action(self):
        for call in (1, 17, 33):
            with self.subTest(call=call), pair() as roots:
                for root in roots: populate(root)
                snapshot, texts = self.run_pair(roots, 'fsync-eintr-'+str(call), 0,
                    injection=f'fsync:error=EINTR:when={call}')
                self.assertFalse(set(NAMES) & snapshot.keys())
                for text in texts:
                    syncs = syscall_lines(text, 'fsync'); self.assertEqual(len(syncs), 34)
                    self.assertIn('EINTR', syncs[call-1]); self.assertIn('(INJECTED)', syncs[call-1])
                    self.assertIn('= 0', syncs[call])

    @staticmethod
    def metadata_fault(text, name, stage, errno):
        lines = text.splitlines()
        at = next(i for i, line in enumerate(lines) if line.startswith('unlinkat(') and '"'+name+'"' in line)
        metadata = lambda line: re.match(r'(fstat|newfstatat|statx)\(', line) is not None
        if stage == 'pre': selected = max(i for i in range(at) if metadata(lines[i]))
        elif stage in ('sync-pre', 'absent-post'):
            selected = next(i for i in range(at+1, len(lines)) if metadata(lines[i]))
        elif stage == 'sync-post':
            barrier = next(i for i in range(at+1, len(lines)) if lines[i].startswith('fsync('))
            selected = next(i for i in range(barrier+1, len(lines)) if metadata(lines[i]))
        else: raise AssertionError(stage)
        syscall = lines[selected].split('(', 1)[0]
        ordinal = sum(line.startswith(syscall+'(') for line in lines[:selected+1])
        return f'{syscall}:error={errno}:when={ordinal}', {'syscall': syscall, 'ordinal': ordinal,
            'original_line': lines[selected], 'stage': stage, 'leaf': name}

    def assert_metadata_stage(self, text, root, selected, errno, original_index):
        lines = text.splitlines()
        injected = [i for i, line in enumerate(lines) if '(INJECTED)' in line]
        self.assertEqual(len(injected), 1)
        at = injected[0]; line = lines[at]
        syscall = selected['syscall']
        self.assertTrue(line.startswith(syscall+'(')); self.assertIn(errno, line)
        self.assertIn('<'+str(root)+'>', line)
        self.assertEqual(sum(row.startswith(syscall+'(') for row in lines[:at+1]), selected['ordinal'])
        target = [i for i, row in enumerate(lines) if row.startswith('unlinkat(') and '"'+selected['leaf']+'"' in row]
        if selected['stage'] == 'pre':
            self.assertEqual(target, [])
            preceding = [row for row in lines[:at] if row.startswith('unlinkat(')]
            self.assertEqual([re.search(r'"([^"]+)"', row)[1] for row in preceding], NAMES[:original_index])
        else:
            self.assertEqual(len(target), 1); self.assertLess(target[0], at)
            intervening = lines[target[0]+1:at]
            self.assertFalse(any(row.startswith('unlinkat(') for row in intervening))
            barriers = [row for row in intervening if row.startswith('fsync(')]
            if selected['stage'] == 'sync-post':
                self.assertEqual(len(barriers), 1); self.assertIn('= 0', barriers[0])
            else: self.assertEqual(barriers, [])
            if selected['stage'] == 'absent-post': self.assertIn('ENOENT', lines[target[0]])
            else: self.assertIn('= 0', lines[target[0]])
        self.assertFalse(any(re.match(r'(fstat|newfstatat|statx|unlinkat|fsync)\(', row) for row in lines[at+1:]))

    def test_08_actual_metadata_faults_keep_publication_error_layers(self):
        scenarios = [('ordinary-pre', 0, 'pre', 5, 0), ('immutable-pre', 3, 'pre', 4, 3),
                     ('immutable-sync-pre', 3, 'sync-pre', 11, 4),
                     ('immutable-sync-post', 3, 'sync-post', 11, 4),
                     ('immutable-absent-post', 3, 'absent-post', 4, 4)]
        for label, index, stage, expected, removed in scenarios:
            missing = (index,) if stage == 'absent-post' else ()
            with pair() as roots:
                for root in roots: populate(root, exclude=missing)
                _, discovery = self.run_pair(roots, 'discover-'+label, 0)
            for errno in ('EIO', 'EINTR'):
                injections, selected = {}, {}
                for role, text in zip(('hia', 'original-rust'), discovery):
                    injections[role], selected[role] = self.metadata_fault(text, NAMES[index], stage, errno)
                with self.subTest(stage=label, errno=errno), pair() as roots:
                    for root in roots: populate(root, exclude=missing)
                    snapshot, texts = self.run_pair(roots, label+'-'+errno, expected, injection=injections)
                    self.assertEqual(set(NAMES) & snapshot.keys(), set(NAMES[removed:]))
                    for role, text, root in zip(('hia', 'original-rust'), texts, roots):
                        self.assert_metadata_stage(text, root, selected[role], errno, index)
                    ROWS[-1]['discovered_original_metadata_syscalls'] = selected

    def test_09_constructor_cleanup_keeps_opened_root_after_rename(self):
        moved_snapshots, replacement_snapshots = [], []
        with pair() as roots:
            for role, executable, root in zip(('hia', 'original-rust'), (CONFIG.native, CONFIG.rust), roots):
                populate(root)
                descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                command, path = prefix('constructor-rename-'+role)
                moved = root.with_name(root.name+'-moved')
                replacement = root.with_name(root.name+'-replacement')
                replacement.mkdir(mode=0o700); populate(replacement)
                (replacement / 'journal.hbj').write_bytes(b'unrelated-replacement-journal')
                errors, seen = [], []
                def release_after_actual_fence():
                    try:
                        deadline = time.monotonic() + 5
                        while time.monotonic() < deadline:
                            text = path.read_text(errors='replace') if path.exists() else ''
                            attempts = [line for line in text.splitlines() if line.startswith('flock(') and 'EAGAIN' in line]
                            if attempts:
                                seen.extend(attempts)
                                root.rename(moved); replacement.rename(root)
                                return
                            time.sleep(0.0005)
                        raise TimeoutError('Did not observe an actual constructor writer fence')
                    except BaseException as exc: errors.append(repr(exc))
                    finally:
                        fcntl.flock(descriptor, fcntl.LOCK_UN); os.close(descriptor)
                thread = threading.Thread(target=release_after_actual_fence)
                thread.start()
                try:
                    with FIXTURES.Session(executable, root, role=role, prefix=command) as session:
                        self.assertEqual(session.initial, (0, 0, b'')); self.assertEqual(session.request(4), (0, 0, b''))
                finally: thread.join(timeout=5)
                self.assertFalse(thread.is_alive()); self.assertEqual(errors, []); self.assertTrue(seen)
                moved_snapshots.append(tree_bytes(moved)); replacement_snapshots.append(tree_bytes(root))
                self.assertFalse(set(NAMES) & moved_snapshots[-1].keys())
                self.assertEqual(set(NAMES) & replacement_snapshots[-1].keys(), set(NAMES))
                trace(path, 'actual-concurrent-fenced-root-rename', actual_blocked_flock=seen)
            self.assertEqual(moved_snapshots[0], moved_snapshots[1])
            self.assertEqual(replacement_snapshots[0], replacement_snapshots[1])
            ROWS.append({'method': self._testMethodName, 'label': 'actual-root-rename-before-cleanup',
                         'status': 0, 'full_response_equal': True, 'complete_filesystem_snapshot_equal': True,
                         'moved_root': describe(moved_snapshots[0]), 'replacement_root': describe(replacement_snapshots[0]),
                         'injection': None})


def source_identities(repo):
    paths = {repo / 'Cargo.toml', repo / 'Cargo.lock'}
    paths.update((repo / 'crates').rglob('Cargo.toml')); paths.update((repo / 'crates').rglob('*.rs'))
    return {str(p.relative_to(repo)): {'bytes': p.stat().st_size, 'sha256': sha(p.read_bytes())} for p in sorted(paths)}


def main():
    global CONFIG, FIXTURES
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('native', 'rust', 'rust-identity', 'rustc', 'repository', 'session-fixtures', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--manifest-sha256', default=os.environ.get('HEPTABAO_JOURNAL_MANIFEST_SHA256'))
    parser.add_argument('--strace', type=Path, default=Path('/usr/bin/strace'))
    parser.add_argument('--test', action='append', default=[])
    CONFIG = parser.parse_args()
    for name in ('native','rust','rust_identity','rustc','repository','session_fixtures','output','strace'):
        setattr(CONFIG, name, getattr(CONFIG, name).resolve())
    CONFIG.output.mkdir(mode=0o700); (CONFIG.output/'fixtures').mkdir(mode=0o700)
    spec = importlib.util.spec_from_file_location('journal_constructor_session_helpers', CONFIG.session_fixtures)
    FIXTURES = importlib.util.module_from_spec(spec); spec.loader.exec_module(FIXTURES)
    FIXTURES.CONFIG = SimpleNamespace(native=CONFIG.native, rust=CONFIG.rust, output=CONFIG.output, strace=CONFIG.strace)
    pins = {p: p.read_bytes() for p in (CONFIG.native, CONFIG.rust, CONFIG.rust_identity,
                                      CONFIG.session_fixtures, Path(__file__).resolve())}
    os.environ.update({'HEPTABAO_JOURNAL_RUST_ORACLE': str(CONFIG.rust),
        'HEPTABAO_JOURNAL_RUST_ORACLE_IDENTITY': str(CONFIG.rust_identity),
        'HEPTABAO_JOURNAL_RUSTC': str(CONFIG.rustc),
        'HEPTABAO_JOURNAL_MANIFEST_SHA256': CONFIG.manifest_sha256 or ''})
    sys.path.insert(0, str(CONFIG.repository))
    from hia.tests import test_durable_journal_cli as oracle_admission
    executable, manifest_raw, admitted, verbose = oracle_admission._prepared_oracle()
    assert executable == CONFIG.rust and manifest_raw == pins[CONFIG.rust_identity]
    oracle = admitted['producer']
    original = source_identities(CONFIG.repository)
    assert original == oracle['original_source_identities']
    assert oracle['original_backend_tests_passed'] == 3
    names = CONFIG.test or unittest.defaultTestLoader.getTestCaseNames(ConstructorTests)
    started = time.monotonic()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(ConstructorTests(name) for name in names))
    unchanged = all(p.read_bytes() == raw for p, raw in pins.items()) and source_identities(CONFIG.repository) == original
    _, final_manifest, final_admitted, final_verbose = oracle_admission._prepared_oracle()
    unchanged = unchanged and final_manifest == manifest_raw and final_admitted == admitted and final_verbose == verbose
    report = {'schema': 'heptabao.journal.constructor-real-sessions.v1',
              'status': 'PASS' if result.wasSuccessful() and unchanged else 'FAIL',
              'tests_run': result.testsRun, 'selected_methods': names,
              'failures': [(str(test), detail) for test, detail in result.failures],
              'errors': [(str(test), detail) for test, detail in result.errors],
              'skips': [(str(test), detail) for test, detail in result.skipped],
              'paired_observations': ROWS, 'paired_observation_count': len(ROWS),
              'raw_session_events': FIXTURES.OBSERVATIONS, 'syscall_evidence': TRACES,
              'source_and_executables': {str(p): {'bytes': len(raw), 'sha256': sha(raw)} for p, raw in pins.items()},
              'original_source_count': len(original), 'original_rust_identity': admitted,
              'external_manifest_sha256': CONFIG.manifest_sha256,
              'permanent_consumer_source': identity(Path(oracle_admission.__file__)),
              'actual_rustc_verbose_version': verbose, 'source_and_executables_unchanged': unchanged,
              'elapsed_seconds': time.monotonic()-started, 'runtime_timeout_seconds_per_exchange': 5,
              'runtime_PATH': '', 'python_implements_cleanup': False,
              'syscall_fault_injection_is_not_physical_disk_failure': True,
              'basic_constructor_cleanup_regression_retained': True,
              'scope': 'writer-fenced physical constructor cleanup of 36 reserved leaves, original Rust open as oracle',
              'whole_DurableService_or_generic_FD_owner_replaced': False}
    (CONFIG.output/'verification.json').write_text(json.dumps(report, sort_keys=True, indent=2)+'\n')
    print(json.dumps({key: report[key] for key in ('status','tests_run','paired_observation_count','elapsed_seconds')}), flush=True)
    raise SystemExit(0 if report['status']=='PASS' else 1)


if __name__ == '__main__': main()

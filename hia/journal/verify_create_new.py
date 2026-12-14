"""Original FileBackend::create_new versus HIA in private synthetic trees.

Python prepares fixtures, drives pipes and records complete observations.
Directory creation, cleanup, entry filtering and retries run in the programs.
"""
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
import argparse
import fcntl
import importlib.util
import json
import os
import re
import stat
import time
import unittest
import tempfile

NAMES = ['state.tmp', 'ledger.tmp', 'journal.tmp', 'native-v6-object.tmp'] + [f'native-v6-batch-{i}.tmp' for i in range(32)]
CONFIG = FIXTURES = None
ROWS, TRACES = [], []


def sha(raw): return sha256(raw).hexdigest()


def identity(path):
    path = Path(path); raw = path.read_bytes()
    return {'path': str(path), 'bytes': len(raw), 'sha256': sha(raw)}


def snapshot(base):
    result = {}
    def visit(path):
        info = path.lstat()
        name = os.fsencode(str(path.relative_to(base))).hex()
        item = {'type': stat.S_IFMT(info.st_mode), 'mode': stat.S_IMODE(info.st_mode), 'links': info.st_nlink}
        if stat.S_ISREG(info.st_mode): item['raw'] = path.read_bytes()
        elif stat.S_ISLNK(info.st_mode):
            target = os.fsencode(os.readlink(path))
            item['target_hex'] = target.replace(os.fsencode(str(base)), b'${BASE}').hex()
        result[name] = item
        if stat.S_ISDIR(info.st_mode):
            for child in sorted(path.iterdir(), key=lambda p: os.fsencode(p.name)): visit(child)
    visit(base)
    return result


def describe(tree):
    return {name: {**{k: v for k, v in row.items() if k != 'raw'},
                   **({'bytes': len(row['raw']), 'sha256': sha(row['raw'])} if 'raw' in row else {})}
            for name, row in tree.items()}


@contextmanager
def pair():
    with tempfile.TemporaryDirectory(prefix='create-new-', dir=CONFIG.output / 'fixtures') as name:
        bases = [Path(name) / role for role in ('native', 'rust')]
        for base in bases: base.mkdir(mode=0o700)
        yield bases


def populate(root, kind='regular'):
    for index, name in enumerate(NAMES):
        leaf = root / name
        if kind == 'regular': leaf.write_bytes(b'private-stale\x00\xff' + bytes([index]))
        elif kind == 'symlink': leaf.symlink_to(root.parent / 'anchor')
        elif kind == 'fifo': os.mkfifo(leaf, 0o600)
        elif kind == 'hardlink': os.link(root.parent / 'anchor', leaf)
        else: raise AssertionError(kind)


def prefix(label, injection=None):
    path = CONFIG.output / (label + '.strace')
    if path.exists(): raise FileExistsError(path)
    argv = [str(CONFIG.strace), '-qq', '-yy', '-s', '4096', '-o', str(path), '-e',
            'trace=read,write,close,mkdir,mkdirat,fcntl,open,openat,getdents64,unlinkat,fsync,fstat,newfstatat,statx,flock,nanosleep,clock_nanosleep']
    if injection: argv += ['-e', 'inject=' + injection]
    return argv, path


def lines(text, name): return [row for row in text.splitlines() if row.startswith(name + '(')]


def selected_fault(text, predicate, error):
    rows = text.splitlines(); found = [i for i, row in enumerate(rows) if predicate(row)]
    if len(found) != 1: raise AssertionError(('fault must bind one baseline event', found))
    index = found[0]; syscall = rows[index].split('(', 1)[0]
    ordinal = sum(row.startswith(syscall + '(') for row in rows[:index + 1])
    return f'{syscall}:error={error}:when={ordinal}', {'line': rows[index], 'syscall': syscall, 'ordinal': ordinal}


class CreateNewTests(unittest.TestCase):
    def run_pair(self, bases, roots, label, expected, *, traced=False, injection=None, preexec=None, requests=()):
        answers, trees, texts = [], [], []
        for role, executable, base, root in zip(('hia', 'original-rust'), (CONFIG.native, CONFIG.rust), bases, roots, strict=True):
            selected = injection.get(role) if isinstance(injection, dict) else injection
            command, trace_path = prefix(label + '-' + role, selected) if traced else ([], None)
            responses = []
            with FIXTURES.Session(executable, root, role=role, prefix=command, preexec=preexec, create_new=True) as session:
                self.assertEqual(session.initial, (expected, 0, b'')); responses.append(session.initial)
                if expected == 0:
                    for op, want in requests:
                        value = session.request(op, payload=b'opaque' if op == 1 else b'')
                        self.assertEqual(value, want); responses.append(value)
                    responses.append(session.request(4)); self.assertEqual(responses[-1], (0, 0, b''))
            answers.append(responses); trees.append(snapshot(base))
            if trace_path:
                raw = trace_path.read_bytes(); text = raw.decode(errors='replace'); texts.append(text)
                TRACES.append({**identity(trace_path), 'role': role, 'label': label,
                    'category': 'syscall-injection' if injection else 'actual-syscalls',
                    'injection': selected, 'expected_status': expected})
                if expected in (2, 8):
                    before = text.splitlines()
                    closed = [i for i, row in enumerate(before) if row.startswith('close(') and '<' + str(root) in row]
                    ack = [i for i, row in enumerate(before) if row.startswith('write(1') and 'HJR1' in row]
                    self.assertTrue(closed and ack); self.assertLess(closed[-1], ack[0])
        self.assertEqual(answers[0], answers[1]); self.assertEqual(trees[0], trees[1])
        ROWS.append({'method': self._testMethodName, 'label': label, 'status': expected,
            'full_response_equal': True, 'complete_recursive_filesystem_equal': True,
            'filesystem': describe(trees[0]), 'response_count_per_implementation': len(answers[0]),
            'injection': injection, 'traced': traced})
        return trees[0], texts

    def test_01_empty_existing_and_missing_directories_preserve_mode(self):
        for kind in ('existing', 'one', 'three'):
            with self.subTest(kind=kind), pair() as bases:
                roots = [base / ('a/b/c' if kind == 'three' else 'root') for base in bases]
                if kind == 'existing':
                    for root in roots:
                        root.mkdir(mode=0o701); root.chmod(0o701)
                self.run_pair(bases, roots, 'empty-' + kind, 0, preexec=lambda: os.umask(0o027))
                for base, root in zip(bases, roots, strict=True):
                    self.assertEqual(list(root.iterdir()), [])
                    self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o701 if kind == 'existing' else 0o750)
                    if kind == 'three':
                        self.assertEqual(stat.S_IMODE((base / 'a').stat().st_mode), 0o750)
                        self.assertEqual(stat.S_IMODE((base / 'a/b').stat().st_mode), 0o750)

    def test_02_raw_path_parent_and_creation_side_effects(self):
        for tail, expected in [('a/./b', 0), ('a//b/', 0), ('a/.', 5), ('a/../b', 1), ('a/b/..', 1)]:
            with self.subTest(tail=tail), pair() as bases:
                roots = [str(base) + '/' + tail for base in bases]
                self.run_pair(bases, roots, 'path-' + str(len(ROWS)), expected)
                for base in bases:
                    if tail == 'a/.': self.assertFalse((base / 'a').exists())
                    else: self.assertTrue((base / 'a').is_dir())
                    if tail == 'a/../b': self.assertTrue((base / 'b').is_dir())
                    if tail == 'a/b/..': self.assertTrue((base / 'a/b').is_dir())

    def test_03_invalid_root_types_and_followed_ancestor_creation(self):
        for kind, expected in [('relative', 1), ('regular', 1), ('link-dir', 1), ('dangling', 5), ('ancestor-link', 1), ('ancestor-file', 5)]:
            with self.subTest(kind=kind), pair() as bases:
                roots = []
                for base in bases:
                    root = base / 'root'
                    if kind == 'relative': root = 'relative-not-a-root'
                    elif kind == 'regular': root.write_bytes(b'keep')
                    elif kind == 'link-dir':
                        (base / 'target').mkdir(); root.symlink_to(base / 'target')
                    elif kind == 'dangling': root.symlink_to(base / 'absent')
                    elif kind == 'ancestor-link':
                        (base / 'target').mkdir(); root.symlink_to(base / 'target'); root = str(root) + '/child'
                    elif kind == 'ancestor-file':
                        root.write_bytes(b'keep'); root = str(root) + '/child'
                    roots.append(root)
                self.run_pair(bases, roots, 'invalid-' + kind, expected)
                if kind == 'ancestor-link':
                    for base in bases: self.assertTrue((base / 'target/child').is_dir())

    def test_04_nonempty_names_types_and_bytes_survive_cleanup(self):
        for kind in ('regular', 'directory', 'symlink', 'fifo', 'nonutf8', 'near-reserved'):
            with self.subTest(kind=kind), pair() as bases:
                roots = [base / 'root' for base in bases]
                for root in roots:
                    root.mkdir(); populate(root); leaf = root / 'unrelated'
                    if kind == 'regular': leaf.write_bytes(b'preserve\x00\xff')
                    elif kind == 'directory': leaf.mkdir()
                    elif kind == 'symlink': leaf.symlink_to(root / 'absent')
                    elif kind == 'fifo': os.mkfifo(leaf, 0o600)
                    elif kind == 'nonutf8': (root / os.fsdecode(b'\xff-name')).write_bytes(b'raw-name')
                    else: (root / 'native-v6-batch-32.tmp').write_bytes(b'not-reserved')
                _, texts = self.run_pair(bases, roots, 'nonempty-' + kind, 2, traced=True)
                for text in texts:
                    enum = lines(text, 'getdents64'); self.assertEqual(len(enum), 1)
                    all_rows = text.splitlines(); end = all_rows.index(enum[0])
                    ack = next(i for i, row in enumerate(all_rows) if row.startswith('write(1') and 'HJR1' in row)
                    self.assertFalse(any(re.match(r'(fstat|newfstatat|statx)\(', row) for row in all_rows[end+1:ack]))
                    self.assertEqual(sum(row.startswith('close(') for row in all_rows[end+1:ack]), 2)
                for root in roots:
                    self.assertFalse(set(NAMES) & {p.name for p in root.iterdir()})
                    self.assertEqual(len(list(root.iterdir())), 1)

    def test_05_only_reserved_names_become_empty(self):
        for kind in ('regular', 'symlink', 'fifo', 'hardlink'):
            with self.subTest(kind=kind), pair() as bases:
                roots = [base / 'root' for base in bases]
                for base, root in zip(bases, roots, strict=True):
                    (base / 'anchor').write_bytes(b'never-delete-target'); root.mkdir(); populate(root, kind)
                self.run_pair(bases, roots, 'reserved-' + kind, 0)
                for base, root in zip(bases, roots, strict=True):
                    self.assertEqual(list(root.iterdir()), []); self.assertEqual((base / 'anchor').read_bytes(), b'never-delete-target')
                    self.assertEqual((base / 'anchor').stat().st_nlink, 1)

    def test_06_cleanup_error_precedes_nonempty_and_keeps_prefix(self):
        for index in (0, 3, 35):
            with self.subTest(index=index), pair() as bases:
                roots = [base / 'root' for base in bases]
                for root in roots:
                    root.mkdir(); populate(root); (root / NAMES[index]).unlink(); (root / NAMES[index]).mkdir()
                    (root / 'nonempty').write_bytes(b'keep')
                self.run_pair(bases, roots, 'cleanup-priority-' + str(index), 5 if index < 3 else 11)
                for root in roots: self.assertEqual(set(NAMES) & {p.name for p in root.iterdir()}, set(NAMES[index:]))

    def test_07_success_keeps_fence_until_explicit_close(self):
        for owner, contender in ((CONFIG.native, CONFIG.rust), (CONFIG.rust, CONFIG.native), (CONFIG.native, CONFIG.native)):
            with self.subTest(owner=str(owner), contender=str(contender)), pair() as bases:
                root = bases[0] / 'root'
                with FIXTURES.Session(owner, root, role='create-owner', create_new=True) as first:
                    self.assertEqual(first.initial, (0, 0, b''))
                    with FIXTURES.Session(contender, root, role='create-contender', create_new=True) as second:
                        self.assertEqual(second.initial, (8, 0, b''))
                    self.assertEqual(first.request(4), (0, 0, b''))
                    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                    try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB); fcntl.flock(fd, fcntl.LOCK_UN)
                    finally: os.close(fd)
                with FIXTURES.Session(contender, root, role='create-successor', create_new=True) as after:
                    self.assertEqual(after.initial, (0, 0, b'')); self.assertEqual(after.request(4), (0, 0, b''))
                ROWS.append({'method': self._testMethodName, 'label': 'cross-live-fence',
                    'owner': identity(owner), 'contender': identity(contender), 'observed_statuses': [0, 8, 0],
                    'actual_parent_flock_after_close': True, 'paired_filesystem_claimed': False})

    def test_08_no_implicit_artifact_initialization(self):
        with pair() as bases:
            roots = [base / 'root' for base in bases]
            self.run_pair(bases, roots, 'no-artifacts', 0, requests=[(1, (3, 0, b'')), (2, (3, 0, b'')), (3, (3, 0, b''))])
            for root in roots: self.assertEqual(list(root.iterdir()), [])

    def test_09_actual_mkdir_order_and_enum_after_cleanup(self):
        for populated in (False, True):
            with self.subTest(populated=populated), pair() as bases:
                roots = [base / 'a/b' for base in bases]
                if populated:
                    for root in roots: root.mkdir(parents=True); populate(root)
                _, texts = self.run_pair(bases, roots, 'actual-order-' + str(populated), 0, traced=True)
                for text in texts:
                    mkdir = lines(text, 'mkdir'); self.assertEqual(len(mkdir), 0 if populated else 3)
                    if not populated:
                        self.assertIn('ENOENT', mkdir[0]); self.assertTrue(mkdir[1].endswith('= 0')); self.assertTrue(mkdir[2].endswith('= 0'))
                    unlinks = lines(text, 'unlinkat'); self.assertEqual(len(unlinks), 36)
                    self.assertEqual([re.search(r'"([^"]+)"', row)[1] for row in unlinks], NAMES)
                    self.assertEqual(len(lines(text, 'fsync')), 33 if populated else 0)
                    enum = lines(text, 'getdents64'); self.assertEqual(len(enum), 2)
                    self.assertRegex(enum[0], r', 768\)\s+='); self.assertTrue(enum[-1].endswith('= 0'))
                    all_rows = text.splitlines(); last = all_rows.index(enum[-1]); first = all_rows.index(enum[0])
                    self.assertGreater(first, max(i for i, row in enumerate(all_rows) if row.startswith('unlinkat(')))
                    ack = next(i for i, row in enumerate(all_rows) if row.startswith('write(1') and 'HJR1' in row)
                    self.assertFalse(any(re.match(r'(fstat|newfstatat|statx)\(', row) for row in all_rows[last+1:ack]))
                    self.assertEqual(sum(row.startswith('close(') for row in all_rows[last+1:ack]), 1)

    def test_10_getdents_eintr_eio_enoent_and_scan_close(self):
        for error, expected in [('EINTR', 0), ('EIO', 5), ('ENOENT', 0)]:
            with self.subTest(error=error), pair() as bases:
                roots = [base / 'root' for base in bases]
                for root in roots: root.mkdir()
                _, texts = self.run_pair(bases, roots, 'getdents-' + error, expected, traced=True,
                                         injection=f'getdents64:error={error}:when=1')
                for text in texts:
                    enum = lines(text, 'getdents64'); self.assertEqual(len(enum), 3 if error == 'EINTR' else 1)
                    self.assertIn('(INJECTED)', enum[0]); self.assertIn(error, enum[0])
                    fd = re.match(r'getdents64\((\d+)', enum[0])[1]
                    self.assertTrue(all(row.startswith('getdents64(' + fd + '<') for row in enum))
                    all_rows = text.splitlines(); last = all_rows.index(enum[-1])
                    ack = next(i for i, row in enumerate(all_rows) if row.startswith('write(1') and 'HJR1' in row)
                    closes = [row for row in all_rows[last+1:ack] if row.startswith('close(')]
                    self.assertEqual(len(closes), 2 if error == 'EIO' else 1)
                    self.assertTrue(closes[0].startswith('close(' + fd + '<'))

    def test_11_mkdir_error_does_not_retry_or_remove_prefix(self):
        for ordinal in (1, 3):
            for error in ('EIO', 'EINTR', 'EEXIST'):
                with self.subTest(ordinal=ordinal, error=error), pair() as bases:
                    roots = [base / 'a/b' for base in bases]
                    _, texts = self.run_pair(bases, roots, f'mkdir-{ordinal}-{error}', 5, traced=True,
                                             injection=f'mkdir:error={error}:when={ordinal}')
                    for base in bases:
                        self.assertEqual((base / 'a').exists(), ordinal == 3); self.assertFalse((base / 'a/b').exists())
                    for text in texts:
                        calls = lines(text, 'mkdir'); self.assertEqual(len(calls), ordinal)
                        self.assertIn('(INJECTED)', calls[-1]); self.assertIn(error, calls[-1])
                        self.assertEqual(lines(text, 'getdents64'), [])

    def test_12_enum_flags_and_open_failures_release_only_owned_descriptors(self):
        baselines = []
        with pair() as bases:
            roots = [base / 'root' for base in bases]
            for root in roots: root.mkdir()
            _, texts = self.run_pair(bases, roots, 'enum-fault-baseline', 0, traced=True)
            for root, text in zip(roots, texts, strict=True):
                flags = selected_fault(text, lambda row: row.startswith('fcntl(') and 'F_GETFL' in row and '<' + str(root) + '>' in row, 'EIO')
                scan = selected_fault(text, lambda row: row.startswith('openat(') and '"."' in row and '<' + str(root) + '>' in row, 'EIO')
                baselines.append({'flags': flags, 'scan-open': scan})
        for stage in ('flags', 'scan-open'):
            with self.subTest(stage=stage), pair() as bases:
                roots = [base / 'root' for base in bases]
                for root in roots: root.mkdir(); populate(root)
                # Cleanup adds no fcntl/openat calls, so these exact ordinals remain bound.
                injected = {role: baseline[stage][0] for role, baseline in zip(('hia', 'original-rust'), baselines, strict=True)}
                _, texts = self.run_pair(bases, roots, 'enum-failure-' + stage, 5, traced=True, injection=injected)
                for root, text in zip(roots, texts, strict=True):
                    self.assertEqual(list(root.iterdir()), []); self.assertEqual(lines(text, 'getdents64'), [])
                    self.assertEqual(text.count('(INJECTED)'), 1)
                    self.assertEqual(len(lines(text, 'unlinkat')), 36); self.assertEqual(len(lines(text, 'fsync')), 33)
                    all_rows = text.splitlines(); fault = next(i for i, row in enumerate(all_rows) if '(INJECTED)' in row)
                    ack = next(i for i, row in enumerate(all_rows) if row.startswith('write(1') and 'HJR1' in row)
                    self.assertEqual(sum(row.startswith('close(') for row in all_rows[fault+1:ack]), 1)


def main():
    global CONFIG, FIXTURES
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('native', 'rust', 'output', 'fixtures', 'rust-identity'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--rust-identity-sha256', required=True)
    parser.add_argument('--strace', type=Path, default=Path('/usr/bin/strace'))
    parser.add_argument('--test', action='append', default=[])
    CONFIG = parser.parse_args()
    CONFIG.output = CONFIG.output.resolve(); CONFIG.output.mkdir(mode=0o700, exist_ok=False)
    (CONFIG.output / 'fixtures').mkdir(mode=0o700)
    spec = importlib.util.spec_from_file_location('create_new_bound_session_fixture', CONFIG.fixtures)
    FIXTURES = importlib.util.module_from_spec(spec); spec.loader.exec_module(FIXTURES)
    for key in ('native', 'rust', 'fixtures', 'rust_identity'): setattr(CONFIG, key, getattr(CONFIG, key).resolve())
    rust_identity_raw = CONFIG.rust_identity.read_bytes()
    if sha(rust_identity_raw) != CONFIG.rust_identity_sha256: raise ValueError('Explicit Rust component identity changed')
    rust_identity = json.loads(rust_identity_raw); executable = rust_identity['executable']
    if executable['sha256'] != sha(CONFIG.rust.read_bytes()) or executable['bytes'] != CONFIG.rust.stat().st_size:
        raise ValueError('Rust executable does not match its separate component receipt')
    pins = {str(path): identity(path) for path in (CONFIG.native, CONFIG.rust, CONFIG.fixtures, CONFIG.rust_identity, Path(__file__).resolve())}
    names = CONFIG.test or unittest.defaultTestLoader.getTestCaseNames(CreateNewTests)
    start = time.monotonic(); result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(CreateNewTests(name) for name in names))
    unchanged = all(identity(path) == value for path, value in pins.items())
    report = {'schema': 'heptabao.create-new.real-session-differential.v1',
        'status': 'PASS' if result.wasSuccessful() and unchanged else 'FAIL',
        'tests_run': result.testsRun, 'selected_methods': names,
        'complete_method_matrix': names == unittest.defaultTestLoader.getTestCaseNames(CreateNewTests),
        'failures': [(str(t), text) for t, text in result.failures],
        'errors': [(str(t), text) for t, text in result.errors], 'skips': result.skipped,
        'paired_observations': ROWS, 'paired_observation_count': sum(row.get('full_response_equal') is True for row in ROWS),
        'live_fence_observation_count': sum(row.get('actual_parent_flock_after_close') is True for row in ROWS),
        'syscall_evidence': TRACES, 'raw_session_events': FIXTURES.OBSERVATIONS,
        'source_and_executables': pins, 'source_and_executables_unchanged': unchanged,
        'original_rust_component_identity': rust_identity,
        'elapsed_seconds': time.monotonic() - start, 'runtime_timeout_seconds_per_exchange': FIXTURES.TIMEOUT,
        'runtime_PATH': '', 'python_implements_directory_creation_or_cleanup': False,
        'injected_syscall_failure_is_not_physical_disk_failure': True,
        'fresh_candidate_original_rust_producer_claimed': False,
        'whole_backend_replaced': False, 'production_server_activated': False}
    (CONFIG.output / 'verification.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('status', 'tests_run', 'paired_observation_count', 'live_fence_observation_count', 'elapsed_seconds')}), flush=True)
    raise SystemExit(0 if report['status'] == 'PASS' else 1)


if __name__ == '__main__': main()

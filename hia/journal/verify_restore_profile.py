"""Actual original/native FileBackend restore_profile sessions and descriptor identity."""
from contextlib import ExitStack, contextmanager, nullcontext
from hashlib import sha256
from pathlib import Path
import argparse
import ast
import errno
import fcntl
import importlib.util
import json
import os
import re
import select
import stat
import struct
import subprocess
import sys
import time
import traceback
import unittest

TIMEOUT = 5.0
MAXIMUM = 64 << 20
MALFORMED = 0x80030001
CONFIG = CHECKPOINT = FIXTURES = SUPPORT = None
ROWS, TRACES, SELECTED = [], [], []
PINS, CUSTODY_BEFORE, CUSTODY_PATHS = {}, {}, {}
BINDING = {'source_and_executables_unchanged': None}
SERIAL = 0


def digest(raw):
    return sha256(raw).hexdigest()


def identity(path):
    path = Path(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError('Nonregular input: ' + str(path))
    hasher = sha256()
    size = 0
    with path.open('rb') as stream:
        while block := stream.read(1 << 20):
            hasher.update(block)
            size += len(block)
    after = path.lstat()
    for key in ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns', 'st_mode', 'st_nlink'):
        if getattr(before, key) != getattr(after, key):
            raise ValueError('Input changed while hashing: ' + str(path))
    assert size == after.st_size
    return {'path': str(path), 'bytes': size, 'sha256': hasher.hexdigest(),
            'dev': after.st_dev, 'inode': after.st_ino, 'mtime_ns': after.st_mtime_ns,
            'ctime_ns': after.st_ctime_ns, 'mode': after.st_mode, 'nlink': after.st_nlink}


def pin(path):
    path = Path(path).absolute()
    before = identity(path)
    raw = path.read_bytes()
    if digest(raw) != before['sha256'] or identity(path) != before:
        raise ValueError('Input changed while pinning')
    PINS[path] = raw
    return raw


def check_pins():
    unchanged = all(path.read_bytes() == raw for path, raw in PINS.items())
    BINDING['source_and_executables_unchanged'] = unchanged
    if not unchanged:
        raise RuntimeError('Restore-profile input drift')


def packet(fields=(0, 0, 0), op=8, magic=b'HJQ1'):
    return struct.pack('<4sIQQQ', magic, op, *fields)


def roles():
    return ('original-rust',) if CONFIG.original_only else ('original-rust', 'hia')


def owner_identity(fd):
    value = os.fstat(fd)
    assert stat.S_ISDIR(value.st_mode)
    return {'device': value.st_dev, 'inode': value.st_ino,
            'body_hex': struct.pack('<QQ', value.st_dev, value.st_ino).hex()}


def require_linefeed_identity(bases, bodies):
    """Choose actual directory identities containing 0x0a before opening owners."""
    pool = next(iter(bases.values())).parent / 'identity-candidates'
    pool.mkdir(mode=0o700)
    observations = {}
    try:
        for role, base in bases.items():
            root = base / 'root'
            count = 0
            while True:
                current = root.stat()
                raw = struct.pack('<QQ', current.st_dev, current.st_ino)
                if b'\n' in raw:
                    observations[role] = {'body_hex': raw.hex(), 'candidate_directories_created': count,
                                          'actual_identity_contains_byte_0a': True}
                    break
                assert count < 4096, 'Cannot allocate the required real linefeed identity fixture'
                candidate = pool / (role + '-' + str(count))
                candidate.mkdir(mode=0o700)
                count += 1
                value = candidate.stat()
                if b'\n' not in struct.pack('<QQ', value.st_dev, value.st_ino):
                    continue
                for leaf in CHECKPOINT.LEAVES:
                    (root / leaf).unlink()
                root.rmdir()
                candidate.rename(root)
                CHECKPOINT.write_bodies(root, bodies)
    finally:
        for candidate in pool.iterdir():
            candidate.rmdir()
        pool.rmdir()
    return observations


def fence(fd, held):
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as error:
        if not held or error.errno not in (errno.EACCES, errno.EAGAIN):
            raise
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)
        assert not held, 'Backend writer fence unexpectedly released'


def configure_support(checkpoint, fixtures, initialize):
    global CHECKPOINT, FIXTURES, SUPPORT
    CHECKPOINT, FIXTURES, SUPPORT = checkpoint, fixtures, initialize
    checkpoint.CONFIG = CONFIG
    checkpoint.configure_support(fixtures, initialize)
    for module in (checkpoint, fixtures, initialize):
        if module.TIMEOUT != TIMEOUT or module.MAXIMUM != MAXIMUM:
            raise ValueError('Shared fixed budgets differ')


class Session:
    def __init__(self, executable, root, role, prefix=()):
        self.delegate = CHECKPOINT.Session(executable, root, role, prefix)
        self.proc, self.initial, self.role = self.delegate.proc, self.delegate.initial, role

    def profile(self, expected_owner, status=0, raw=None, truncate=False):
        begin = time.monotonic()
        deadline = begin + TIMEOUT
        raw = packet() if raw is None else raw
        sent = self.delegate.write_parts([raw], deadline)
        if truncate:
            self.proc.stdin.close()
            self.proc.stdin = None
        header = self.delegate.read_exact(16, deadline)
        magic, actual_status, length = struct.unpack('<4sIQ', header)
        assert magic == b'HJR1' and actual_status == status
        assert length == (16 if status == 0 else 0), (self.role, header.hex())
        body = self.delegate.read_exact(length, deadline)
        if status == 0:
            assert expected_owner is not None
            assert body == bytes.fromhex(expected_owner['body_hex'])
            assert struct.unpack('<QQ', body) == (expected_owner['device'], expected_owner['inode'])
        else:
            assert not body
        elapsed = time.monotonic() - begin
        assert elapsed <= TIMEOUT
        value = {'status': actual_status, 'length': length, 'body_hex': body.hex(),
                 'complete_wire_hex': (header + body).hex(), **sent,
                 'exact_reply_matches_this_opened_root': status == 0,
                 'normalized': {'status': actual_status, 'length': length,
                    'profile': 'FileIntent' if status == 0 else None,
                    'identity_matches_opened_owner': status == 0}}
        FIXTURES.OBSERVATIONS.append({'role': self.role, 'operation': 8, **value,
            'whole_exchange_seconds': elapsed, 'single_whole_exchange_deadline_seconds': TIMEOUT})
        return value

    def request(self, *args, **kwargs):
        return self.delegate.request(*args, **kwargs)

    def finish(self, expected=0):
        return self.delegate.finish(expected)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return self.delegate.__exit__(*args)


def trace_prefix(label, role, injections):
    return CHECKPOINT.trace_prefix(label, role, injections)


def collect_trace(label, role, path, injections=(), selected=(), profile_expected=True):
    trace = CHECKPOINT.Trace(path)
    record = trace.keep(label, role, list(injections), list(selected), (), False)
    CHECKPOINT.TRACES.remove(record)
    if profile_expected:
        root_calls = [row for row in trace.window if trace.root_metadata(row)]
        assert len(root_calls) == 1, (role, root_calls)
        forbidden = ('open', 'openat', 'unlinkat', 'renameat', 'renameat2', 'fsync', 'ftruncate', 'flock', 'close')
        assert not any(row[1] in forbidden for row in trace.window), trace.window
        assert not any(row[1] == 'read' and not re.match(r'read\(0(?:<|,)', row[2]) for row in trace.window)
        record.update(exactly_one_held_root_metadata_observation=True,
                      no_artifact_open_read_write_or_publication=True,
                      profile_root_metadata_line=root_calls[0][2])
    for detail in selected:
        if detail.get('stage') == 'profile_reply_write':
            hits = [line for line in path.read_text().splitlines() if '(INJECTED)' in line]
            assert len(hits) == 1 and re.match(r'write\(1(?:<|,)', hits[0])
    TRACES.append(record)
    return trace, record


class RestoreProfileTests(unittest.TestCase):
    def setUp(self):
        SELECTED.append(self._testMethodName)
        self.baselines = {}
        check_pins()

    def tearDown(self):
        check_pins()

    def check_fence(self, row, role, fd, held):
        fence(fd, held)
        row['fence_observations'].append({'role': role, 'held': held})

    def run_case(self, label, *, bodies=None, setup=None, around=None, status=0,
                 injections=None, selection=None, followup=None, retry_success=False,
                 linefeed_identity=False):
        global SERIAL
        SERIAL += 1
        label = f'{SERIAL:04d}-{label}'
        bodies = SUPPORT.SMALL if bodies is None else bodies
        row = {'label': label, 'method': self._testMethodName, 'responses': {},
               'owner_identities': {}, 'normalized_response_equal': False,
               'complete_recursive_filesystem_equal': False, 'fence_observations': [],
               'trace_files': {}, 'partial': True, 'original_only': CONFIG.original_only}
        ROWS.append(row)
        paths, parsed = {}, {}
        try:
            with CHECKPOINT.roots(bodies) as bases, ExitStack() as stack:
                if linefeed_identity:
                    row['actual_linefeed_identity_fixture'] = require_linefeed_identity(bases, bodies)
                owners = {role: base / 'root' for role, base in bases.items()}
                descriptors, sessions = {}, {}
                for role in roles():
                    fd = os.open(owners[role], os.O_RDONLY | os.O_DIRECTORY)
                    stack.callback(os.close, fd)
                    descriptors[role] = fd
                    row['owner_identities'][role] = owner_identity(fd)
                    prefix, paths[role] = trace_prefix(label, role, (injections or {}).get(role, []))
                    executable = CONFIG.rust if role == 'original-rust' else CONFIG.native
                    sessions[role] = stack.enter_context(Session(executable, owners[role], role, prefix))
                    self.assertEqual(sessions[role].initial, (0, 0, b''))
                identities = [(value['device'], value['inode']) for value in row['owner_identities'].values()]
                self.assertEqual(len(set(identities)), len(identities), 'Distinct fixtures aliased one owner')
                if setup:
                    changed = setup(bases, owners, descriptors)
                    if changed is not None:
                        owners = changed
                before = {role: SUPPORT.snapshot(base) for role, base in bases.items()}
                for role, session in sessions.items():
                    with around(role, owners[role]) if around else nullcontext():
                        answer = session.profile(row['owner_identities'][role], status)
                    row['responses'][role] = answer
                    self.assertEqual(owner_identity(descriptors[role]), row['owner_identities'][role])
                    self.check_fence(row, role, descriptors[role], True)
                    if retry_success:
                        answer = session.profile(row['owner_identities'][role])
                        row.setdefault('recovery_responses', {})[role] = answer
                        self.check_fence(row, role, descriptors[role], True)
                normalized = [answer['normalized'] for answer in row['responses'].values()]
                self.assertTrue(all(value == normalized[0] for value in normalized))
                row['normalized_response_equal'] = len(roles()) == 2
                row['complete_raw_response_equal'] = len(roles()) == 2 and len({
                    value['complete_wire_hex'] for value in row['responses'].values()}) == 1
                row['physical_identity_is_checked_per_root_before_normalization'] = True
                after = {role: SUPPORT.snapshot(base) for role, base in bases.items()}
                self.assertEqual(before, after)
                row.update(before=before, after=after, profile_did_not_change_filesystem=True)
                if len(roles()) == 2:
                    tree, count = SUPPORT.compare_trees(bases['original-rust'], bases['hia'])
                    row.update(complete_recursive_filesystem_equal=True, filesystem=tree,
                               directly_compared_filesystem_bytes=count)
                if followup:
                    row['followups'] = followup(sessions, bases, owners, descriptors, row)
                    if len(roles()) == 2:
                        tree, count = SUPPORT.compare_trees(bases['original-rust'], bases['hia'])
                        row.update(final_filesystem=tree, final_directly_compared_filesystem_bytes=count)
                for role, session in sessions.items():
                    self.assertEqual(session.request(4), (0, 0, b''))
                    session.finish()
                    self.check_fence(row, role, descriptors[role], False)
                row['partial'] = False
        except BaseException as error:
            row['exception'] = repr(error)
            raise
        finally:
            pending = sys.exc_info()[0] is not None
            for role, path in paths.items():
                if not path.is_file():
                    continue
                try:
                    parsed[role], record = collect_trace(label, role, path,
                        (injections or {}).get(role, []), (selection or {}).get(role, []))
                    row['trace_files'][role] = record
                except BaseException as error:
                    record = {**identity(path), 'label': label, 'role': role, 'trace_parse_error': repr(error)}
                    TRACES.append(record)
                    row['trace_files'][role] = record
                    if not pending:
                        raise
        return row, parsed

    def baseline(self, label):
        if label not in self.baselines:
            self.baselines[label] = self.run_case(label + '-baseline')[1]
        return self.baselines[label]

    def fault_specs(self, traces, effect, target='root'):
        injections, selected = {}, {}
        for role, trace in traces.items():
            if target == 'root':
                row = next(row for row in trace.window if trace.root_metadata(row))
            elif target == 'reply':
                row = next(row for row in trace.calls if row[0] == trace.end)
            elif target == 'reply_body':
                row = next(row for row in trace.calls if row[0] > trace.end
                           and re.match(r'write\(1(?:<|,)', row[2]))
                assert CHECKPOINT.result_value(row) == 16
            else:
                raise ValueError(target)
            spec, detail = trace.inject_row(row, effect)
            detail.update(stage='profile_verify' if target == 'root' else 'profile_reply_write')
            injections[role], selected[role] = [spec], [detail]
        return injections, selected

    def test_01_exact_file_intent_identity_and_read_only_profile(self):
        for label, bodies in (
            ('small', SUPPORT.SMALL), ('all-empty', SUPPORT.bundle(b'', b'', b'')),
            ('binary', SUPPORT.bundle(b'\0\xff', b'\x80\0', b'HBR1opaque'))):
            with self.subTest(case=label):
                self.run_case(label, bodies=bodies)

    def test_02_profile_does_not_open_or_decode_active_artifacts(self):
        for index in range(3):
            for kind in ('missing', 'directory', 'symlink', 'hardlink', 'fifo', 'oversized'):
                with self.subTest(component=index, kind=kind):
                    def setup(bases, owners, descriptors):
                        for role, root in owners.items():
                            path = root / CHECKPOINT.LEAVES[index]
                            path.unlink()
                            if kind == 'directory':
                                path.mkdir()
                            elif kind in ('symlink', 'hardlink'):
                                outside = bases[role] / 'outside'
                                outside.write_bytes(b'outside-preserved')
                                path.symlink_to(outside) if kind == 'symlink' else os.link(outside, path)
                            elif kind == 'fifo':
                                os.mkfifo(path)
                            elif kind == 'oversized':
                                with path.open('wb') as stream:
                                    stream.truncate(MAXIMUM + 1)
                    self.run_case(f'opaque-{index}-{kind}', setup=setup)

    def test_03_all_artifacts_absent_and_restore_stages_are_opaque(self):
        def setup(bases, owners, descriptors):
            for root in owners.values():
                for name in CHECKPOINT.LEAVES:
                    (root / name).unlink()
                for side in ('old', 'new'):
                    for suffix in ('state.hbs', 'ledger.hbl', 'journal.hbj'):
                        (root / ('restore-' + side + '-' + suffix)).write_bytes(b'opaque-HBR1-stage')
                for name in CHECKPOINT.TEMPS:
                    (root / name).write_bytes(b'stale-created-after-open')
        self.run_case('missing-active-and-opaque-stages', setup=setup)

    def test_04_held_descriptor_survives_root_path_replacement(self):
        def setup(bases, owners, descriptors):
            changed = {}
            for role, root in owners.items():
                original = root.with_name('anchored')
                root.rename(original)
                root.mkdir(mode=0o700)
                (root / 'sentinel').write_bytes(b'unrelated-new-directory')
                self.assertNotEqual(os.stat(root).st_ino, os.fstat(descriptors[role]).st_ino)
                changed[role] = original
            return changed
        self.run_case('root-path-replaced', setup=setup)

    def test_05_zero_link_held_directory_keeps_identity_and_fence(self):
        def setup(bases, owners, descriptors):
            for role, root in owners.items():
                for name in CHECKPOINT.LEAVES:
                    (root / name).unlink()
                root.rmdir()
                self.assertEqual(os.fstat(descriptors[role]).st_nlink, 0)
        self.run_case('held-directory-unlinked', setup=setup)

    def test_06_current_permission_bits_do_not_change_descriptor_identity(self):
        for mode in (0, 0o400, 0o500, 0o1777):
            @contextmanager
            def around(role, root):
                root.chmod(mode)
                try:
                    yield
                finally:
                    root.chmod(0o700)
            with self.subTest(mode=oct(mode)):
                self.run_case('root-mode-' + oct(mode), around=around)

    def test_07_metadata_errors_map_to_io_and_do_not_retry_eintr(self):
        baseline = self.baseline('metadata-faults')
        for error in ('EIO', 'EBADF', 'EINVAL', 'EINTR'):
            injections, selected = self.fault_specs(baseline, 'error=' + error)
            with self.subTest(error=error):
                self.run_case('metadata-' + error, status=5, injections=injections,
                              selection=selected, retry_success=True)

    def test_08_repeated_profile_keeps_exact_identity(self):
        def followup(sessions, bases, owners, descriptors, row):
            values = {}
            for role, session in sessions.items():
                answers = [session.profile(row['owner_identities'][role]) for _ in range(16)]
                self.assertTrue(all(answer['body_hex'] == row['owner_identities'][role]['body_hex'] for answer in answers))
                self.check_fence(row, role, descriptors[role], True)
                values[role] = answers
            return values
        self.run_case('repeated-profile', followup=followup)

    def test_09_profile_load_append_truncate_checkpoint_and_initialize_followups(self):
        def followup(sessions, bases, owners, descriptors, row):
            expected = SUPPORT.SMALL
            replacement = SUPPORT.bundle(b'new-state', b'new-ledger', b'new-journal')
            values = {}
            for role, session in sessions.items():
                answers = [session.delegate.load(expected)]
                self.assertEqual(session.request(1, expected[2].length, payload=b'\0frame'),
                                 (0, expected[2].length + 6, b''))
                self.assertEqual(session.request(2, expected[2].length + 6, expected[2].length),
                                 (0, expected[2].length, b''))
                answers.append(session.delegate.checkpoint(expected, replacement))
                answers.append(session.delegate.load(replacement))
                answers.append(session.delegate.initialize(replacement, 2))
                answers.append(session.profile(row['owner_identities'][role])['normalized'])
                for name, body in zip(CHECKPOINT.LEAVES, replacement):
                    SUPPORT.body_equals(owners[role] / name, body)
                self.check_fence(row, role, descriptors[role], True)
                values[role] = answers
            answers = list(values.values())
            self.assertTrue(all(value == answers[0] for value in answers))
            return values
        self.run_case('profile-public-method-followups', followup=followup)

    def framing_case(self, label, raw, status=MALFORMED, exit_code=64):
        global SERIAL
        SERIAL += 1
        label = f'{SERIAL:04d}-{label}'
        row = {'label': label, 'method': self._testMethodName, 'responses': {},
               'normalized_response_equal': False, 'complete_recursive_filesystem_equal': False,
               'fence_observations': [], 'partial': True, 'trace_files': {},
               'original_only': CONFIG.original_only}
        ROWS.append(row)
        paths = {}
        with CHECKPOINT.roots(SUPPORT.SMALL) as bases, ExitStack() as stack:
            sessions, descriptors = {}, {}
            for role in roles():
                root = bases[role] / 'root'
                fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                stack.callback(os.close, fd)
                descriptors[role] = fd
                prefix, paths[role] = trace_prefix(label, role, [])
                executable = CONFIG.rust if role == 'original-rust' else CONFIG.native
                sessions[role] = stack.enter_context(Session(executable, root, role, prefix))
                self.assertEqual(sessions[role].initial, (0, 0, b''))
                for name in CHECKPOINT.TEMPS:
                    (root / name).write_bytes(b'untouched-after-constructor')
            before = {role: SUPPORT.snapshot(base) for role, base in bases.items()}
            for role, session in sessions.items():
                row['responses'][role] = session.profile(None, status, raw, truncate=True)
                session.finish(exit_code)
                self.check_fence(row, role, descriptors[role], False)
            answers = list(row['responses'].values())
            self.assertTrue(all(value == answers[0] for value in answers))
            self.assertEqual(before, {role: SUPPORT.snapshot(base) for role, base in bases.items()})
            if len(roles()) == 2:
                tree, count = SUPPORT.compare_trees(bases['original-rust'], bases['hia'])
                row.update(normalized_response_equal=True, complete_raw_response_equal=True,
                           complete_recursive_filesystem_equal=True, filesystem=tree,
                           directly_compared_filesystem_bytes=count)
            row.update(partial=False, method_not_called_filesystem_unchanged=True)
        for role, path in paths.items():
            trace, record = collect_trace(label, role, path, profile_expected=False)
            self.assertFalse(any(trace.root_metadata(call) for call in trace.window))
            self.assertFalse(any(call[1] in ('openat', 'unlinkat', 'renameat', 'renameat2', 'fsync')
                                 for call in trace.window))
            row['trace_files'][role] = record

    def test_10_unused_fields_bad_magic_and_next_unknown_opcode_are_malformed(self):
        for index in range(3):
            for value in (1, MAXIMUM + 1, (1 << 64) - 1):
                fields = [0, 0, 0]
                fields[index] = value
                with self.subTest(field=index, value=value):
                    self.framing_case(f'nonzero-{index}-{value}', packet(fields))
        self.framing_case('bad-magic', packet(magic=b'BAD1'))
        self.framing_case('unknown-op11', packet(op=11))

    def test_11_every_truncated_header_length_is_malformed(self):
        for length in range(1, 32):
            with self.subTest(length=length):
                self.framing_case('short-header-' + str(length), packet()[:length])

    def test_12_profile_does_not_consume_the_following_request(self):
        def followup(sessions, bases, owners, descriptors, row):
            result = {}
            for role, session in sessions.items():
                result[role] = session.profile(row['owner_identities'][role])['normalized']
                self.check_fence(row, role, descriptors[role], True)
            self.assertEqual(len({json.dumps(value, sort_keys=True) for value in result.values()}), 1)
            return result
        self.run_case('following-request-stays-framed', followup=followup)

    def test_13_stdout_eintr_retries_the_complete_profile(self):
        baseline = self.baseline('stdout-retry')
        for target in ('reply', 'reply_body'):
            injections, selected = self.fault_specs(baseline, 'error=EINTR', target)
            with self.subTest(target=target):
                self.run_case('stdout-EINTR-' + target, injections=injections, selection=selected)

    def terminal_case(self, label, *, closed_stdout=False, injections=None, selection=None,
                      expected_prefix_bytes=0, linefeed_identity=False):
        global SERIAL
        SERIAL += 1
        label = f'{SERIAL:04d}-{label}'
        row = {'label': label, 'method': self._testMethodName, 'responses': {},
               'normalized_response_equal': False, 'complete_recursive_filesystem_equal': False,
               'fence_observations': [], 'trace_files': {}, 'partial': True,
               'original_only': CONFIG.original_only, 'expected_exit': 74,
               'actual_closed_stdout': closed_stdout, 'owner_identities': {},
               'expected_prefix_bytes': expected_prefix_bytes}
        ROWS.append(row)
        paths = {}
        with CHECKPOINT.roots(SUPPORT.SMALL) as bases, ExitStack() as stack:
            if linefeed_identity:
                row['actual_linefeed_identity_fixture'] = require_linefeed_identity(bases, SUPPORT.SMALL)
            sessions, descriptors = {}, {}
            for role in roles():
                root = bases[role] / 'root'
                fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                stack.callback(os.close, fd)
                descriptors[role] = fd
                row['owner_identities'][role] = owner_identity(fd)
                prefix, paths[role] = trace_prefix(label, role, (injections or {}).get(role, []))
                executable = CONFIG.rust if role == 'original-rust' else CONFIG.native
                sessions[role] = stack.enter_context(Session(executable, root, role, prefix))
                self.assertEqual(sessions[role].initial, (0, 0, b''))
                self.check_fence(row, role, fd, True)
            before = {role: SUPPORT.snapshot(base) for role, base in bases.items()}
            for role, session in sessions.items():
                begin = time.monotonic()
                deadline = begin + TIMEOUT
                if closed_stdout:
                    session.proc.stdout.close()
                    session.proc.stdout = None
                sent = session.delegate.write_parts([packet()], deadline)
                session.proc.stdin.close()
                session.proc.stdin = None
                stdout, stderr = session.proc.communicate(timeout=max(0.001, deadline - time.monotonic()))
                session.delegate.inner.closed = True
                expected_wire = struct.pack('<4sIQ', b'HJR1', 0, 16) + bytes.fromhex(
                    row['owner_identities'][role]['body_hex'])
                answer = {'exit': session.proc.returncode, 'stdout_hex': (stdout or b'').hex(),
                          'stderr_hex': stderr.hex(), 'intended_complete_wire_hex': expected_wire.hex(),
                          'observed_stdout_bytes': len(stdout or b''), **sent}
                row['responses'][role] = answer
                self.assertEqual((session.proc.returncode, stderr), (74, b''))
                if closed_stdout:
                    self.assertIsNone(stdout)
                else:
                    self.assertIn(expected_prefix_bytes, (0, 16))
                    self.assertEqual(stdout, expected_wire[:expected_prefix_bytes])
                answer['observed_bytes_are_exact_prefix_of_this_owner_reply'] = True
                self.assertLessEqual(time.monotonic() - begin, TIMEOUT)
                self.check_fence(row, role, descriptors[role], False)
                FIXTURES.OBSERVATIONS.append({'role': role, 'operation': 'profile-output-failure', **answer})
            self.assertEqual(before, {role: SUPPORT.snapshot(base) for role, base in bases.items()})
            values = list(row['responses'].values())
            self.assertTrue(all((value['exit'], value['stderr_hex']) == (74, '') for value in values))
            self.assertEqual(len({value['stdout_hex'] for value in values}), 1)
            if len(roles()) == 2:
                tree, count = SUPPORT.compare_trees(bases['original-rust'], bases['hia'])
                row.update(normalized_response_equal=True, complete_terminal_outcome_equal=True,
                           complete_recursive_filesystem_equal=True, filesystem=tree,
                           directly_compared_filesystem_bytes=count)
            row['failed_stdout_streams_equal'] = len(roles()) == 2 and len({
                value['stdout_hex'] for value in values}) == 1
            row['terminal_comparison_scope'] = 'exact failed-output prefix, exit code, stderr, released owner and complete filesystem'
            row['complete_terminal_output_prefix_equal'] = len(roles()) == 2
            row.update(partial=False, filesystem_unchanged=True)
        for role, path in paths.items():
            lines = path.read_text().splitlines()
            record = {**identity(path), 'role': role, 'label': label,
                      'injections': (injections or {}).get(role, []),
                      'selected_baseline': (selection or {}).get(role, [])}
            calls = [(index, line.split('(', 1)[0], line) for index, line in enumerate(lines)
                     if re.match(r'\w+\(', line)]
            writes = [call for call in calls if re.match(r'write\(1(?:<|,)', call[2])]
            self.assertGreaterEqual(len(writes), 2)
            handshake, first_attempt = writes[:2]
            self.assertEqual(CHECKPOINT.result_value(handshake), 16)
            locks = [call for call in calls if call[0] < handshake[0] and call[1] == 'flock'
                     and 'LOCK_EX' in call[2] and call[2].endswith('= 0')]
            self.assertEqual(len(locks), 1)
            root_fd = re.match(r'flock\((\d+)<', locks[0][2])[1]
            window = [call for call in calls if handshake[0] < call[0] < first_attempt[0]]
            metadata = [call for call in window if call[1] in ('fstat', 'newfstatat', 'statx')
                        and call[2].startswith(call[1] + '(' + root_fd + '<')
                        and (call[1] == 'fstat' or '""' in call[2])]
            self.assertEqual(len(metadata), 1)
            self.assertFalse(any(call[1] in ('open', 'openat', 'unlinkat', 'renameat', 'renameat2',
                                            'fsync', 'ftruncate', 'flock', 'close') for call in window))
            emitted = bytearray()
            for call in writes[1:]:
                count = CHECKPOINT.result_value(call)
                if count > 0:
                    literal = re.findall(r'"(?:[^"\\]|\\.)*"', call[2])[0]
                    raw = ast.literal_eval('b' + literal)
                    self.assertGreaterEqual(len(raw), count)
                    emitted.extend(raw[:count])
            self.assertEqual(emitted.hex(), row['responses'][role]['stdout_hex'])
            record.update(exactly_one_held_root_metadata_observation=True,
                          no_artifact_open_read_write_or_publication=True,
                          actual_successful_stdout_bytes_after_handshake=emitted.hex(),
                          exact_trace_bytes_match_observed_pipe_bytes=True)
            hits = [line for line in lines if '(INJECTED)' in line]
            self.assertEqual(len(hits), len(record['injections']))
            for spec in record['injections']:
                name, effect, ordinal = spec.split(':')
                calls = [line for line in lines if line.startswith(name + '(')]
                hit = calls[int(ordinal.removeprefix('when=')) - 1]
                self.assertIn('(INJECTED)', hit)
                self.assertRegex(hit, r'^write\(1(?:<|,)')
                if effect.startswith('error='):
                    self.assertIn('= -1 ' + effect.removeprefix('error=') + ' ', hit)
                else:
                    self.assertRegex(hit, r'\)\s+= 0(?:\s|$)')
            if closed_stdout:
                self.assertTrue(any(re.match(r'write\(1(?:<|,)', line) and 'EPIPE' in line for line in lines))
                record['actual_stdout_EPIPE_observed'] = True
            first_error = next(index for index, call in enumerate(writes[1:], 1)
                               if CHECKPOINT.result_value(call) <= 0)
            self.assertEqual(first_error, len(writes) - 1, 'Stdout write retried after terminal failure')
            record['no_stdout_retry_after_terminal_failure_or_at_exit'] = True
            if role == 'hia':
                record['native_mapping_closure'] = CHECKPOINT.native_mapping_closure(path, (), False)
            record['observed_faults'] = hits
            TRACES.append(record)
            row['trace_files'][role] = record

    def test_14_real_stdout_epipe_releases_owner_without_filesystem_changes(self):
        self.terminal_case('real-stdout-EPIPE', closed_stdout=True)

    def test_15_stdout_io_error_and_zero_progress_release_owner(self):
        baseline = self.baseline('stdout-terminal')
        for target in ('reply', 'reply_body'):
            for effect in ('error=EIO', 'retval=0'):
                injections, selected = self.fault_specs(baseline, effect, target)
                with self.subTest(target=target, effect=effect):
                    self.terminal_case('stdout-' + target + '-' + effect, injections=injections,
                        selection=selected, expected_prefix_bytes=16 if target == 'reply_body' else 0)

    def test_16_actual_linefeed_identity_has_exact_unbuffered_terminal_behavior(self):
        _, baseline = self.run_case('linefeed-identity-baseline', linefeed_identity=True)
        for target in ('reply', 'reply_body'):
            for effect in ('error=EINTR', 'error=EIO', 'retval=0'):
                injections, selected = self.fault_specs(baseline, effect, target)
                label = 'linefeed-' + target + '-' + effect
                with self.subTest(target=target, effect=effect):
                    if effect == 'error=EINTR':
                        self.run_case(label, injections=injections, selection=selected, linefeed_identity=True)
                    else:
                        self.terminal_case(label, injections=injections, selection=selected,
                            expected_prefix_bytes=16 if target == 'reply_body' else 0, linefeed_identity=True)
        self.terminal_case('linefeed-real-stdout-EPIPE', closed_stdout=True, linefeed_identity=True)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON key: ' + key)
        result[key] = value
    return result


def source_paths(root):
    paths = {root / 'Cargo.toml', root / 'Cargo.lock'}
    paths.update((root / 'crates').rglob('Cargo.toml'))
    paths.update((root / 'crates').rglob('*.rs'))
    return {str(path.relative_to(root)): path for path in paths}


def admit_inputs(args):
    raw = pin(args.rust_identity)
    assert digest(raw) == args.rust_identity_sha256
    original = json.loads(raw, object_pairs_hook=unique_object)
    assert original['status'] == 'ORIGINAL_RUST_METHODS_COMPILED_AND_REGRESSIONS_PASSED'
    assert original['original_backend_tests_passed'] == 3 and original['original_prefix_exact']
    assert not original['cargo_home']['target_was_reused']
    assert 'FileBackend::restore_profile' in original['methods']
    execution_raw = pin(args.rust_execution)
    assert digest(execution_raw) == args.rust_execution_sha256
    execution = json.loads(execution_raw, object_pairs_hook=unique_object)
    assert execution['status'] == 'PASS' and execution['returncode'] == 0
    assert execution['original_backend_tests_passed'] == 3
    assert execution['CARGO_BUILD_JOBS'] == execution['RUST_TEST_THREADS'] == '1'
    rust = pin(args.rust)
    assert len(rust) == original['executable']['bytes'] and digest(rust) == original['executable']['sha256']
    wire = pin(args.rust_wire)
    assert len(wire) == original['wire_adapter']['bytes'] and digest(wire) == original['wire_adapter']['sha256']
    assert b'backend.restore_profile()' in wire and b'op == 8' in wire
    assert b'std::fs::File::from_raw_fd(1)' in wire and b'io::stdout()' not in wire
    assert b'output.write_all(&header)?;' in wire
    compiler = pin(args.rustc)
    assert digest(compiler) == '3690cc576ede140504698405d5d8fa3826aaadbe71699c6c4ed0a565d6f493e2'
    verbose = subprocess.check_output([str(args.rustc), '-vV'], text=True, timeout=TIMEOUT)
    assert verbose == original['rustc_verbose_version'] and 'release: 1.98.0\n' in verbose
    assert len(original['original_source_identities']) == 1254
    paths = source_paths(args.repository)
    assert set(paths) == set(original['original_source_identities'])
    compiled = Path(original['compiled_source'])
    compiled_paths = source_paths(compiled)
    assert set(compiled_paths) == set(paths)
    bridge = original['appended_test_bridge'].encode()
    for name, path in paths.items():
        expected = original['original_source_identities'][name]
        actual = identity(path)
        assert all(actual[key] == expected[key] for key in ('bytes', 'sha256'))
        built = compiled_paths[name]
        if name == 'crates/heptabao-durable-service/src/backend.rs':
            assert built.read_bytes() == path.read_bytes() + bridge
        else:
            actual_built = identity(built)
            assert all(actual_built[key] == expected[key] for key in ('bytes', 'sha256'))
        CUSTODY_PATHS[str(path)] = path
        CUSTODY_PATHS[str(built)] = built
    for relative, expected in CHECKPOINT.SOURCE_IDENTITIES.items():
        assert digest(pin(args.repository / relative)) == expected
    assert digest(pin(args.repository / 'crates/heptabao-durable-service/src/backend/restore.rs')) == (
        '74c1276b3178143f415d7a6c94e6079c103999f1f8c882c704aad954fb80b29c')
    rlib = Path(original['rlib']['path'])
    for name in ('rlib', 'builder', 'compiled_backend'):
        actual = identity(Path(original[name]['path']))
        assert all(actual[key] == original[name][key] for key in ('bytes', 'sha256'))
    for path in rlib.parent.rglob('*'):
        if path.is_file():
            CUSTODY_PATHS[str(path)] = path
    rust_root = args.rustc.parent.parent
    for path in (rust_root / 'lib/rustlib/x86_64-unknown-linux-gnu/lib').rglob('*'):
        if path.is_file():
            CUSTODY_PATHS[str(path)] = path
    for path in (rust_root / 'lib').glob('librustc_driver-*.so'):
        CUSTODY_PATHS[str(path)] = path
    for path in (args.rustc, Path(original['builder']['path']), args.rust_wire,
                 args.rust_identity, args.rust_execution):
        CUSTODY_PATHS[str(path)] = path
    CUSTODY_BEFORE.update({name: identity(path) for name, path in sorted(CUSTODY_PATHS.items())})
    if not args.original_only:
        native = pin(args.native)
        build_raw = pin(args.native_build)
        assert digest(build_raw) == args.native_build_sha256
        build = json.loads(build_raw, object_pairs_hook=unique_object)
        assert build['status'] == 'NATIVE_JOURNAL_SESSION_BUILT'
        assert digest(native) == build['executable_sha256'] == build['executable']['sha256']
        assert len(native) == build['executable']['bytes']
        BINDING['native_build'] = build
    for path in (Path(__file__).absolute(), args.checkpoint_fixtures, args.fixtures,
                 args.initialize_fixtures, args.strace):
        pin(path)
    BINDING.update(admission_complete=True, fresh_original_reference_identity=original,
                   fresh_original_execution=execution, actual_rustc_verbose_version=verbose,
                   original_source_file_count=1254, compiled_source_file_count=1254,
                   complete_retained_compilation_input_count=len(CUSTODY_BEFORE),
                   original_and_compiled_sources_plus_build_inputs_before=CUSTODY_BEFORE)
    check_pins()


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def main():
    global CONFIG, SERIAL
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('rust', 'rust-identity', 'rust-execution', 'rust-wire', 'rustc', 'repository',
                 'fixtures', 'initialize-fixtures', 'checkpoint-fixtures', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('rust-identity-sha256', 'rust-execution-sha256'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--native', type=Path)
    parser.add_argument('--native-build', type=Path)
    parser.add_argument('--native-build-sha256')
    parser.add_argument('--strace', type=Path, default=Path('/usr/bin/strace'))
    parser.add_argument('--original-only', action='store_true')
    parser.add_argument('--only', action='append', default=[])
    args = parser.parse_args()
    if not args.original_only and not all((args.native, args.native_build, args.native_build_sha256)):
        parser.error('Paired mode requires exact native ELF and build receipt')
    for name, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, name, value.absolute())
    for value in (args.rust_identity_sha256, args.rust_execution_sha256, args.native_build_sha256):
        if value is not None and not re.fullmatch(r'[0-9a-f]{64}', value):
            parser.error('Expected exact lowercase SHA256')
    CONFIG = args
    SERIAL = 0
    args.output.mkdir(mode=0o700)
    (args.output / 'fixtures').mkdir(mode=0o700)
    ROWS.clear(); TRACES.clear(); SELECTED.clear(); PINS.clear()
    CUSTODY_BEFORE.clear(); CUSTODY_PATHS.clear()
    BINDING.clear(); BINDING.update(source_and_executables_unchanged=None, admission_complete=False)
    configure_support(load_module('_profile_checkpoint', args.checkpoint_fixtures),
                      load_module('_profile_shared_session', args.fixtures),
                      load_module('_profile_initialize_support', args.initialize_fixtures))
    FIXTURES.OBSERVATIONS.clear(); FIXTURES.TRACES.clear()
    CHECKPOINT.PIN_BYTES.clear(); CHECKPOINT.TRACES.clear()
    report = {'schema': 'heptabao.journal.restore-profile.actual-sessions.v1', 'status': 'RUNNING',
              'original_only': args.original_only, 'native_executed': not args.original_only,
              'single_whole_exchange_deadline_seconds': TIMEOUT, 'runtime_PATH': '',
              'profile_success_body_bytes': 16, 'profile_success_wire_bytes': 32,
              'actual_identity_bytes_checked_against_each_opened_root': True,
              'raw_physical_identity_not_assumed_equal_across_distinct_roots': True,
              'logical_profile_and_status_normalized_only_after_exact_per_root_assertion': True,
              'python_implements_restore_profile_or_backend_policy': False,
              'whole_restore_protocol_replaced': False, 'whole_backend_replaced': False,
              'production_server_activated': False}
    start = time.monotonic()
    result = None
    failure = None
    try:
        admit_inputs(args)
        available = unittest.defaultTestLoader.getTestCaseNames(RestoreProfileTests)
        selected = args.only or available
        assert len(selected) == len(set(selected)) and set(selected) <= set(available)
        report.update(available_methods=available, requested_methods=selected,
                      complete_method_matrix=selected == available)
        suite = unittest.TestSuite(RestoreProfileTests(name) for name in selected)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        check_pins()
        after = {name: identity(path) for name, path in sorted(CUSTODY_PATHS.items())}
        assert after == CUSTODY_BEFORE, 'Original source or compiler input changed during sessions'
        BINDING['complete_original_source_and_build_input_custody_unchanged'] = True
        BINDING['original_and_compiled_sources_plus_build_inputs_after'] = after
        assert time.monotonic() - start < 180, 'Restore-profile matrix exceeded its module budget'
        successful = result.wasSuccessful() and not result.skipped and all(not row['partial'] for row in ROWS)
        report['status'] = (('ORIGINAL_ONLY_' if args.original_only else '') +
                            ('PASS' if selected == available else 'PARTIAL_PASS')) if successful else 'FAIL'
    except BaseException as error:
        failure = error
        report.update(status='FAIL', error=repr(error), traceback=traceback.format_exc())
    finally:
        try:
            check_pins()
        except BaseException as error:
            report.update(status='FAIL', final_binding_error=repr(error))
            failure = failure or error
        report.update(elapsed_seconds=time.monotonic() - start,
            tests_run=result.testsRun if result else 0,
            errors=[[str(test), detail] for test, detail in result.errors] if result else [],
            failures=[[str(test), detail] for test, detail in result.failures] if result else [],
            skips=[[str(test), detail] for test, detail in result.skipped] if result else [],
            selected_methods=SELECTED, paired_observations=ROWS, syscall_evidence=TRACES,
            raw_session_events=FIXTURES.OBSERVATIONS,
            paired_observation_count=sum(row['normalized_response_equal'] and
                row['complete_recursive_filesystem_equal'] for row in ROWS),
            method_fence_check_count=sum(len(row['fence_observations']) for row in ROWS),
            binding=BINDING,
            pinned_inputs={str(path): {'bytes': len(raw), 'sha256': digest(raw)} for path, raw in PINS.items()})
        with (args.output / 'verification.json').open('x') as stream:
            json.dump(report, stream, sort_keys=True, indent=2)
            stream.write('\n')
        print(json.dumps({name: report[name] for name in ('status', 'tests_run',
            'paired_observation_count', 'method_fence_check_count', 'elapsed_seconds')}), flush=True)
    return int(failure is not None or not report['status'].endswith('PASS'))


if __name__ == '__main__':
    raise SystemExit(main())

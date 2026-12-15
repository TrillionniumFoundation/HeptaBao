"""Real original-Rust/HIA staged replacement and commitment query sessions.

Python creates opaque fixtures and computes independent expected digest bytes.
Only the two executable processes implement backend operations. Every successful
response is compared in full under one unchanged five-second exchange deadline.
"""
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
import argparse
import ast
import errno
import importlib.util
import json
import os
import re
import select
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import unittest

TIMEOUT, CLEANUP_TIMEOUT = 5.0, 3.0
MAXIMUM, CHUNK = 64 << 20, 64 << 10
MALFORMED = 0x80030001
DOMAIN = b'heptabao.durable-service.restore-component.v1'
ACTIVE = ('state.hbs', 'ledger.hbl', 'journal.hbj')
OLD = tuple('restore-old-' + leaf for leaf in ACTIVE)
NEW = tuple('restore-new-' + leaf for leaf in ACTIVE)
STAGED = OLD + NEW
CONFIG = CHECKPOINT = FIXTURES = SUPPORT = PROFILE = None
ROWS, TRACES, SELECTED, CLEANUPS = [], [], [], []
PINS = {}
BINDING = {'source_and_executables_unchanged': None, 'admission_complete': False}
SERIAL = 0


def digest(raw):
    return sha256(raw).hexdigest()


def identity(path):
    return PROFILE.identity(path)


def pin(path):
    path = Path(path).absolute()
    before = identity(path)
    raw = path.read_bytes()
    assert digest(raw) == before['sha256'] and identity(path) == before
    PINS[path] = raw
    return raw


def check_pins():
    unchanged = all(path.read_bytes() == raw for path, raw in PINS.items())
    BINDING['source_and_executables_unchanged'] = unchanged
    if not unchanged:
        raise RuntimeError('Staged-restore fixture or executable drift')
    if PROFILE is not None:
        PROFILE.check_pins()


def roles():
    return ('original-rust',) if CONFIG.original_only else ('original-rust', 'hia')


def packet(op, fields=(0, 0, 0), magic=b'HJQ1'):
    return struct.pack('<4sIQQQ', magic, op, *fields)


def fixtures():
    return tuple(SUPPORT.Body(length, pattern) for length, pattern in (
        (17, b'old-state\0\xff'), (19, b'old-ledger\x80\0'), (23, b'old-journal\xfe\0'),
        (29, b'new-state\0\xfe'), (31, b'new-ledger\x81\0'), (37, b'new-journal\xfd\0')))


def expected_commitments(bodies):
    assert len(bodies) == 6
    result = bytearray()
    for body in bodies:
        h = sha256(struct.pack('<Q', len(DOMAIN)) + DOMAIN + struct.pack('<Q', body.length))
        observed = 0
        for chunk in body.chunks():
            h.update(chunk)
            observed += len(chunk)
        assert observed == body.length
        result.extend(struct.pack('<Q', body.length) + h.digest())
    assert len(result) == 240
    return bytes(result)


def small_expected_wire(op, bodies):
    if op == 9:
        body = struct.pack('<QQQ', *(item.length for item in bodies[3:]))
        body += b''.join(chunk for item in bodies[3:] for chunk in item.chunks())
    else:
        assert op == 10
        body = expected_commitments(bodies)
    return struct.pack('<4sIQ', b'HJR1', 0, len(body)) + body


def write_bodies(root, bodies, leaves=STAGED):
    assert len(bodies) == len(leaves)
    for leaf, body in zip(leaves, bodies):
        with (root / leaf).open('xb') as stream:
            for chunk in body.chunks():
                stream.write(chunk)
        (root / leaf).chmod(0o600)


@contextmanager
def roots(bodies):
    with tempfile.TemporaryDirectory(prefix='staged-', dir=CONFIG.output / 'fixtures') as name:
        bases = {role: Path(name) / ('rust' if role == 'original-rust' else 'native') for role in roles()}
        for base in bases.values():
            base.mkdir(mode=0o700)
            (base / 'root').mkdir(mode=0o700)
            write_bodies(base / 'root', bodies)
            write_bodies(base / 'root', SUPPORT.SMALL, ACTIVE)
        yield bases


class Session:
    """Own one process group so a fixed-deadline failure cannot leave a tracee."""
    def __init__(self, executable, root, role, prefix=()):
        self.role, self.closed = role, False
        self.proc = subprocess.Popen([*prefix, str(executable), str(root)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            bufsize=0, env={'PATH': '', 'LC_ALL': 'C'}, start_new_session=True,
            umask=0o077)
        os.set_blocking(self.proc.stdin.fileno(), False)
        os.set_blocking(self.proc.stdout.fileno(), False)
        try:
            self.initial = self.receive_header(time.monotonic() + TIMEOUT)
            assert self.initial == (0, 0, b''), (role, self.initial)
            FIXTURES.OBSERVATIONS.append({'role': role, 'operation': 'handshake', 'status': 0, 'length': 0})
        except BaseException:
            self.cleanup('failed handshake')
            raise

    def read_exact(self, length, deadline):
        result = bytearray()
        fd = self.proc.stdout.fileno()
        while len(result) < length:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                raise TimeoutError(f'{self.role}: whole-exchange response {len(result)}/{length}')
            part = os.read(fd, min(CHUNK, length - len(result)))
            if not part:
                raise EOFError(f'{self.role}: response {len(result)}/{length}')
            result.extend(part)
        return bytes(result)

    def write_parts(self, parts, deadline):
        sent, h = 0, sha256()
        fd = self.proc.stdin.fileno()
        for part in parts:
            view = memoryview(part)
            while view:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([], [fd], [], left)[1]:
                    raise TimeoutError(self.role + ': whole-exchange request deadline')
                try:
                    count = os.write(fd, view[:CHUNK])
                except BlockingIOError:
                    continue
                assert count > 0
                if getattr(self, 'atomic_frame_bytes', None) is not None:
                    assert count == len(view) == self.atomic_frame_bytes
                h.update(view[:count]); sent += count; view = view[count:]
        return {'request_bytes': sent, 'request_sha256': h.hexdigest()}

    def receive_header(self, deadline):
        raw = self.read_exact(16, deadline)
        magic, status, length = struct.unpack('<4sIQ', raw)
        assert magic == b'HJR1'
        return status, length, b''

    def stage(self, op, bodies, status=0, *, expected_digest_bytes=None, raw=None, truncate=False):
        assert op in (9, 10)
        # Independent SHA work is deliberately outside the measured executable exchange.
        wanted_digest = expected_digest_bytes
        if op == 10 and status == 0 and wanted_digest is None:
            wanted_digest = expected_commitments(bodies)
        start = time.monotonic(); deadline = start + TIMEOUT
        event = {'role': self.role, 'operation': op, 'expected_status': status,
                 'single_whole_exchange_deadline_seconds': TIMEOUT, 'complete': False}
        FIXTURES.OBSERVATIONS.append(event)
        try:
            sent = self.write_parts([packet(op) if raw is None else raw], deadline)
            if truncate:
                self.proc.stdin.close(); self.proc.stdin = None
            header = self.read_exact(16, deadline)
            magic, observed, length = struct.unpack('<4sIQ', header)
            assert magic == b'HJR1' and observed == status, (self.role, header.hex(), status)
            h, compared = sha256(header), 0
            answer = {'status': observed, 'length': length, **sent}
            if status:
                assert length == 0
            elif op == 9:
                lengths = tuple(body.length for body in bodies[3:])
                assert length == 24 + sum(lengths)
                encoded = self.read_exact(24, deadline)
                assert encoded == struct.pack('<QQQ', *lengths)
                h.update(encoded)
                for body in bodies[3:]:
                    for wanted in body.chunks():
                        actual = self.read_exact(len(wanted), deadline)
                        assert actual == wanted, (self.role, 'replacement byte mismatch', compared)
                        h.update(actual); compared += len(actual)
                answer['lengths'] = list(lengths)
            else:
                assert length == 240 and len(wanted_digest) == 240
                actual = self.read_exact(240, deadline)
                assert actual == wanted_digest, (self.role, 'commitment byte mismatch', actual.hex(), wanted_digest.hex())
                h.update(actual); compared = len(actual)
                answer['commitments_hex'] = actual.hex()
                answer['lengths'] = [struct.unpack_from('<Q', actual, offset)[0] for offset in range(0, 240, 40)]
            elapsed = time.monotonic() - start
            assert elapsed <= TIMEOUT
            answer.update(reply_sha256=h.hexdigest(), reply_wire_bytes=16 + length,
                          directly_compared_body_bytes=compared)
            event.update(answer, complete=True, whole_exchange_seconds=elapsed)
            return answer
        except BaseException as error:
            event.update(error=repr(error), whole_exchange_seconds=time.monotonic() - start)
            raise

    def request(self, op, expected=0, target=0, payload=b''):
        start = time.monotonic(); deadline = start + TIMEOUT
        sent = self.write_parts([FIXTURES.packet(op, expected, target, payload)], deadline)
        status, length, _ = self.receive_header(deadline)
        assert 0 <= length <= MAXIMUM
        body = self.read_exact(length, deadline) if op == 3 and status == 0 else b''
        FIXTURES.OBSERVATIONS.append({'role': self.role, 'operation': op, 'status': status,
            'length': length, 'body_sha256': digest(body), **sent,
            'whole_exchange_seconds': time.monotonic() - start,
            'single_whole_exchange_deadline_seconds': TIMEOUT})
        return status, length, body

    def profile(self, owner):
        start = time.monotonic(); deadline = start + TIMEOUT
        self.write_parts([packet(8)], deadline)
        assert self.receive_header(deadline) == (0, 16, b'')
        actual = self.read_exact(16, deadline)
        assert actual == bytes.fromhex(owner['body_hex'])
        FIXTURES.OBSERVATIONS.append({'role': self.role, 'operation': 8,
            'body_hex': actual.hex(), 'own_descriptor_identity_exact': True,
            'whole_exchange_seconds': time.monotonic() - start,
            'single_whole_exchange_deadline_seconds': TIMEOUT})

    def exchange(self, *args, **kwargs):
        return CHECKPOINT.Session.exchange(self, *args, **kwargs)

    def load(self, bodies):
        return CHECKPOINT.Session.load(self, bodies)

    def checkpoint(self, expected, replacement, status=0):
        return CHECKPOINT.Session.checkpoint(self, expected, replacement, status)

    def initialize(self, bodies, status=0):
        return CHECKPOINT.Session.initialize(self, bodies, status)

    def cleanup(self, reason):
        if self.closed:
            return
        start = time.monotonic()
        if self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGKILL)
        if self.proc.stdin is not None:
            self.proc.stdin.close(); self.proc.stdin = None
        stdout, stderr = self.proc.communicate(timeout=CLEANUP_TIMEOUT)
        self.closed = True
        CLEANUPS.append({'role': self.role, 'owned_process_group': self.proc.pid,
            'reason': reason, 'returncode': self.proc.returncode,
            'stdout_tail_sha256': digest(stdout or b''), 'stderr_hex': stderr.hex(),
            'elapsed_seconds': time.monotonic() - start, 'deadline_seconds': CLEANUP_TIMEOUT})

    def finish(self, expected=0):
        if self.closed:
            return
        if self.proc.stdin is not None:
            self.proc.stdin.close(); self.proc.stdin = None
        try:
            stdout, stderr = self.proc.communicate(timeout=CLEANUP_TIMEOUT)
        except BaseException:
            self.cleanup('finish deadline')
            raise
        self.closed = True
        FIXTURES.OBSERVATIONS.append({'role': self.role, 'operation': 'exit',
            'returncode': self.proc.returncode, 'stdout_tail': (stdout or b'').hex(), 'stderr': stderr.hex()})
        assert (self.proc.returncode, stdout, stderr) == (expected, b'', b'')

    def __enter__(self):
        return self

    def __exit__(self, kind, value, trace):
        if not self.closed:
            if kind:
                self.cleanup(repr(value))
            else:
                self.finish()


class Trace:
    def __init__(self, path, op, terminal=False):
        self.path, self.op = Path(path), op
        self.leaves = NEW if op == 9 else STAGED
        if not terminal:
            delegate = CHECKPOINT.LoadTrace(path)
            self.__dict__.update(delegate.__dict__)
        else:
            self.raw = self.path.read_bytes(); self.lines = self.raw.decode().splitlines()
            self.calls = [(i, line.split('(', 1)[0], line) for i, line in enumerate(self.lines)
                          if re.match(r'\w+\(', line)]
            writes = [row for row in self.calls if re.match(r'write\(1(?:<|,)', row[2])]
            assert len(writes) >= 2
            self.begin, self.end = writes[0][0], writes[1][0]
            assert CHECKPOINT.result_value(writes[0]) == 16
            self.window = [row for row in self.calls if self.begin < row[0] < self.end]
            locks = [row for row in self.calls if row[0] < self.begin and row[1] == 'flock'
                     and 'LOCK_EX' in row[2] and row[2].endswith('= 0')]
            assert len(locks) == 1
            match = re.match(r'flock\((\d+)<([^>]+)>', locks[0][2]); assert match
            self.fd, self.root = match[1], match[2]

    def choose(self, predicate):
        return CHECKPOINT.LoadTrace.choose(self, predicate)

    def root_metadata(self, row):
        return CHECKPOINT.LoadTrace.root_metadata(self, row)

    def file_call(self, row, names, index):
        return row[1] in names and '/' + self.leaves[index] + '>' in row[2]

    def opened(self, index):
        return self.choose(lambda row: row[1] == 'openat' and self.leaves[index] in CHECKPOINT.quoted(row[2]))

    def metadata(self, index):
        return [row for row in self.window if self.file_call(row, ('fstat', 'newfstatat', 'statx'), index)]

    def reads(self, index):
        return [row for row in self.window if self.file_call(row, ('read',), index)]

    def closes(self, index):
        return [row for row in self.window if self.file_call(row, ('close',), index)]

    def stage(self, kind, index=0):
        if kind == 'final_verify':
            assert self.op == 10
            lower = self.stage('eof_read', index)[0]
            upper = self.stage('close', index)[0]
            return self.choose(lambda row: lower < row[0] < upper and self.root_metadata(row))
        if kind.startswith('reply_'):
            writes = [row for row in self.calls if row[0] >= self.end and re.match(r'write\(1(?:<|,)', row[2])]
            wanted = {'reply_header': 0, 'reply_table': 16, 'reply_body': 40 if self.op == 9 else 16}[kind]
            position = 0
            for row in writes:
                if position == wanted:
                    return row
                count = CHECKPOINT.result_value(row)
                if count > 0:
                    position += count
            raise AssertionError(('Missing logical stdout boundary', kind, position, wanted))
        return CHECKPOINT.LoadTrace.stage(self, kind, index)

    def inject(self, kind, index, effect):
        row = self.stage(kind, index)
        ordinal = sum(item[1] == row[1] for item in self.calls if item[0] <= row[0])
        return row[1] + ':' + effect + ':when=' + str(ordinal), {
            'stage': kind, 'artifact': index, 'leaf': self.leaves[index], 'effect': effect,
            'syscall': row[1], 'ordinal': ordinal, 'baseline_trace_sha256': digest(self.raw),
            'baseline_line_number': row[0] + 1, 'baseline_line': row[2]}

    def keep(self, label, role, injections, selected, *, complete=True):
        hits = [line for line in self.lines if '(INJECTED)' in line or '(DELAYED)' in line]
        assert len(hits) == len(injections), (label, role, hits, injections)
        for spec, detail in zip(injections, selected):
            name, effect, ordinal = spec.split(':')
            calls = [row for row in self.calls if row[1] == name]
            hit = calls[int(ordinal.removeprefix('when=')) - 1]
            assert '(INJECTED)' in hit[2] or '(DELAYED)' in hit[2]
            if effect.startswith('error='):
                assert '= -1 ' + effect.removeprefix('error=') + ' ' in hit[2]
            elif effect.startswith('retval='):
                assert CHECKPOINT.result_value(hit) == int(effect.removeprefix('retval='))
            if detail['stage'].startswith('reply_'):
                assert re.match(r'write\(1(?:<|,)', hit[2])
            elif detail['stage'] in ('outer_verify', 'pre_open_verify', 'post_open_verify', 'final_verify'):
                assert self.root_metadata(hit)
            elif detail['stage'] == 'open':
                assert detail['leaf'] in CHECKPOINT.quoted(hit[2])
            else:
                assert '/' + detail['leaf'] + '>' in hit[2]
        record = {**identity(self.path), 'label': label, 'role': role, 'operation': self.op,
            'injections': injections, 'selected_baseline': selected, 'observed_faults': hits,
            'read_only_operation_window': True}
        assert not any(row[1] in ('unlinkat', 'renameat', 'renameat2', 'fsync', 'ftruncate') for row in self.window)
        assert not any(row[1] == 'write' and not re.match(r'write\(1(?:<|,)', row[2]) for row in self.window)
        if role == 'hia' and complete:
            record['native_mapping_closure'] = CHECKPOINT.native_mapping_closure(self.path, (), False)
        TRACES.append(record)
        return record


class StagedRestoreTests(unittest.TestCase):
    def setUp(self):
        SELECTED.append(self._testMethodName)
        self.baselines = {}
        check_pins()

    def tearDown(self):
        check_pins()

    def check_fence(self, row, role, fd, held):
        PROFILE.fence(fd, held)
        row['fence_observations'].append({'role': role, 'held': held})

    def run_case(self, label, op, bodies=None, status=0, *, setup=None, injections=None,
                 selection=None, mutator=None, retry=False, followup=None, inspect=None):
        global SERIAL
        SERIAL += 1; label = f'{SERIAL:04d}-{label}'
        bodies = fixtures() if bodies is None else bodies
        wanted_digest = expected_commitments(bodies) if op == 10 and status == 0 else None
        row = {'label': label, 'method': self._testMethodName, 'operation': op, 'responses': {},
               'partial': True, 'original_only': CONFIG.original_only,
               'complete_response_equal': False, 'complete_recursive_filesystem_equal': False,
               'fence_observations': [], 'trace_files': {}, 'owner_identities': {}}
        ROWS.append(row)
        paths, traces = {}, {}
        try:
            with roots(bodies) as bases, ExitStack() as stack:
                owners = {role: base / 'root' for role, base in bases.items()}
                sessions, descriptors = {}, {}
                for role in roles():
                    fd = os.open(owners[role], os.O_RDONLY | os.O_DIRECTORY)
                    stack.callback(os.close, fd); descriptors[role] = fd
                    row['owner_identities'][role] = PROFILE.owner_identity(fd)
                    prefix, paths[role] = CHECKPOINT.trace_prefix(label, role, (injections or {}).get(role, []))
                    executable = CONFIG.rust if role == 'original-rust' else CONFIG.native
                    sessions[role] = stack.enter_context(Session(executable, owners[role], role, prefix))
                if setup:
                    changed = setup(bases, owners, descriptors)
                    if changed is not None:
                        owners = changed
                before = {role: SUPPORT.snapshot(base) for role, base in bases.items()}
                for role, session in sessions.items():
                    mutation, errors = {}, []
                    def worker():
                        try:
                            mutation.update(mutator(role, paths[role], bases[role], owners[role]))
                        except BaseException as error:
                            errors.append(error)
                    thread = threading.Thread(target=worker, daemon=True) if mutator else None
                    if thread:
                        thread.start()
                    try:
                        answer = session.stage(op, bodies, status, expected_digest_bytes=wanted_digest)
                    finally:
                        if thread:
                            thread.join(TIMEOUT)
                            assert not thread.is_alive(), 'Mutation watcher did not finish'
                    if errors:
                        raise errors[0]
                    if mutation:
                        row.setdefault('physical_mutations', {})[role] = mutation
                    row['responses'][role] = answer
                    self.check_fence(row, role, descriptors[role], True)
                    session.profile(row['owner_identities'][role])
                    if retry:
                        row.setdefault('recovery_responses', {})[role] = session.stage(op, bodies,
                            expected_digest_bytes=expected_commitments(bodies) if op == 10 else None)
                        self.check_fence(row, role, descriptors[role], True)
                values = list(row['responses'].values())
                self.assertTrue(all(value == values[0] for value in values))
                row['complete_response_equal'] = len(roles()) == 2
                after = {role: SUPPORT.snapshot(base) for role, base in bases.items()}
                if not mutator:
                    self.assertEqual(before, after)
                if inspect:
                    inspect(bases, owners)
                row.update(before=before, after=after, method_did_not_change_filesystem=not bool(mutator))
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
                    trace = Trace(path, op)
                    traces[role] = trace
                    row['trace_files'][role] = trace.keep(label, role,
                        (injections or {}).get(role, []), (selection or {}).get(role, []), complete=not row['partial'])
                except BaseException as error:
                    record = {**identity(path), 'label': label, 'role': role, 'operation': op,
                              'trace_parse_error': repr(error), 'partial': row['partial']}
                    TRACES.append(record); row['trace_files'][role] = record
                    if not pending:
                        raise
        return row, traces

    def baseline(self, op, label, bodies=None):
        key = op, label
        if key not in self.baselines:
            self.baselines[key] = self.run_case(label + '-baseline', op, bodies)[1]
        return self.baselines[key]

    def specs(self, traces, kind, index, effect):
        injections, selected = {}, {}
        for role, trace in traces.items():
            spec, detail = trace.inject(kind, index, effect)
            injections[role], selected[role] = [spec], [detail]
        return injections, selected

    def fault(self, label, op, traces, kind, index, effect, status, **kwargs):
        injections, selected = self.specs(traces, kind, index, effect)
        return self.run_case(label, op, status=status, injections=injections, selection=selected, **kwargs)

    def test_01_empty_small_binary_and_distinct_stage_order(self):
        for label, bodies in (
            ('empty', tuple(SUPPORT.Body(0, b'\0') for _ in STAGED)),
            ('distinct', fixtures()),
            ('binary', tuple(SUPPORT.Body(1 + index * 83, bytes(range(256))) for index in range(6)))):
            for op in (9, 10):
                with self.subTest(label=label, op=op):
                    self.run_case(label, op, bodies)

    def test_02_sha_padding_and_read_chunk_boundaries(self):
        for length in (1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 65535, 65536, 65537, 131079):
            bodies = tuple(SUPPORT.Body(length + index, bytes((index, 0, 255, 10))) for index in range(6))
            with self.subTest(length=length):
                row, _ = self.run_case('sha-boundary-' + str(length), 10, bodies)
                for answer in row['responses'].values():
                    self.assertEqual(answer['lengths'], [body.length for body in bodies])

    def test_03_three_exact_64mib_replacement_bodies_and_followups(self):
        bodies = fixtures()[:3] + tuple(SUPPORT.Body(MAXIMUM, bytes((index, 0, 255))) for index in range(3))
        def followup(sessions, bases, owners, descriptors, row):
            for role, session in sessions.items():
                self.assertEqual(session.request(1, SUPPORT.SMALL[2].length, payload=b'\0\xff'),
                                 (0, SUPPORT.SMALL[2].length + 2, b''))
                self.assertEqual(session.request(2, SUPPORT.SMALL[2].length + 2, SUPPORT.SMALL[2].length),
                                 (0, SUPPORT.SMALL[2].length, b''))
                session.load(SUPPORT.SMALL)
                self.check_fence(row, role, descriptors[role], True)
            return {'append_then_truncate_then_full_active_load': True}
        self.run_case('three-complete-64mib-replacements', 9, bodies, followup=followup)

    def test_04_six_exact_64mib_commitments_with_unchanged_five_second_gate(self):
        bodies = tuple(SUPPORT.Body(MAXIMUM, bytes((index, 0, 255, 10))) for index in range(6))
        self.run_case('six-complete-64mib-commitments', 10, bodies)

    def test_05_each_missing_stage_and_ordered_primary_error(self):
        for op, leaves in ((9, NEW), (10, STAGED)):
            for index, leaf in enumerate(leaves):
                def setup(bases, owners, descriptors):
                    for root in owners.values():
                        (root / leaf).unlink()
                        for later in leaves[index + 1:]:
                            (root / later).unlink(); (root / later).mkdir(mode=0o700)
                with self.subTest(op=op, leaf=leaf):
                    _, traces = self.run_case('missing-' + leaf, op, status=3, setup=setup)
                    for trace in traces.values():
                        attempted = [row for row in trace.window if row[1] == 'openat']
                        self.assertEqual(len(attempted), index + 1)
                        self.assertIn('ENOENT', attempted[-1][2])

    def test_06_each_unsafe_type_symlink_hardlink_and_fifo(self):
        for op, leaves in ((9, NEW), (10, STAGED)):
            for leaf in leaves:
                for kind in ('directory', 'symlink', 'dangling', 'hardlink', 'fifo'):
                    def setup(bases, owners, descriptors):
                        for role, root in owners.items():
                            target = root / leaf; target.unlink()
                            if kind == 'directory':
                                target.mkdir(mode=0o700)
                            elif kind == 'symlink':
                                target.symlink_to(root / ACTIVE[0])
                            elif kind == 'dangling':
                                target.symlink_to(root / 'absent-target')
                            elif kind == 'hardlink':
                                outside = bases[role] / 'outside'; outside.write_bytes(b'opaque-outside')
                                os.link(outside, target)
                            else:
                                os.mkfifo(target, 0o600)
                    with self.subTest(op=op, leaf=leaf, kind=kind):
                        self.run_case(kind + '-' + leaf, op, status=5, setup=setup)

    def test_07_each_oversized_metadata_and_hardlink_priority(self):
        for op, leaves in ((9, NEW), (10, STAGED)):
            for leaf in leaves:
                for linked in (False, True):
                    def setup(bases, owners, descriptors):
                        for role, root in owners.items():
                            with (root / leaf).open('r+b') as stream:
                                stream.truncate(MAXIMUM + 1)
                            if linked:
                                os.link(root / leaf, bases[role] / 'outside')
                    with self.subTest(op=op, leaf=leaf, linked=linked):
                        self.run_case('oversized-' + leaf + '-' + str(linked), op,
                                      status=5 if linked else 10, setup=setup)

    def test_08_active_files_marker_and_old_stages_are_opaque_to_replacement(self):
        for op in (9, 10):
            def setup(bases, owners, descriptors):
                for root in owners.values():
                    for leaf in ACTIVE:
                        (root / leaf).unlink(); (root / leaf).mkdir(mode=0o700)
                    (root / 'restore.intent').write_bytes(b'\xffnot-an-intent\0')
                    (root / 'restore-marker').symlink_to('missing-marker-target')
                    if op == 9:
                        for leaf in OLD:
                            (root / leaf).unlink(); os.mkfifo(root / leaf, 0o600)
            self.run_case('opaque-active-and-marker-' + str(op), op, setup=setup)

    def test_09_held_root_descriptor_survives_path_replacement(self):
        for op in (9, 10):
            def setup(bases, owners, descriptors):
                changed = {}
                for role, root in owners.items():
                    moved = bases[role] / 'held'; root.rename(moved)
                    root.mkdir(mode=0o700)
                    (root / 'sentinel').write_bytes(b'new pathname is not the held directory')
                    changed[role] = moved
                return changed
            self.run_case('replaced-root-path-' + str(op), op, setup=setup)

    def test_10_unlinked_held_root_keeps_profile_and_writer_fence(self):
        for op in (9, 10):
            def setup(bases, owners, descriptors):
                for role, root in owners.items():
                    for leaf in (*ACTIVE, *STAGED):
                        (root / leaf).unlink()
                    root.rmdir()
                    self.assertEqual(os.fstat(descriptors[role]).st_nlink, 0)
            self.run_case('zero-link-owner-' + str(op), op, status=3, setup=setup)

    def test_11_complete_open_read_verify_and_drop_order(self):
        for op in (9, 10):
            traces = self.baseline(op, 'complete-order-' + str(op))
            for trace in traces.values():
                previous = trace.begin
                for index in range(len(trace.leaves)):
                    outer = trace.stage('outer_verify', index)[0]
                    before = trace.stage('pre_open_verify', index)[0]
                    opened = trace.stage('open', index)
                    guard = trace.stage('guard_metadata', index)[0]
                    after = trace.stage('post_open_verify', index)[0]
                    length = trace.stage('length_metadata', index)[0]
                    read = trace.stage('read', index)[0]
                    eof = trace.stage('eof_read', index)[0]
                    close = trace.stage('close', index)[0]
                    self.assertTrue(previous < outer < before < opened[0] < guard < after < length < read <= eof < close)
                    for flag in ('O_RDONLY', 'O_NOFOLLOW', 'O_CLOEXEC', 'O_NONBLOCK'):
                        self.assertIn(flag, opened[2])
                    if op == 10:
                        final = trace.stage('final_verify', index)[0]
                        self.assertTrue(eof < final < close)
                    else:
                        self.assertFalse(any(trace.root_metadata(row) and eof < row[0] < close for row in trace.window))
                    previous = close
                self.assertFalse(any(trace.root_metadata(row) and row[0] > previous for row in trace.window),
                                 'Staged queries do not call read_bundle trailing verification')

    def test_12_all_open_and_metadata_failures_keep_owner_and_recover(self):
        for op in (9, 10):
            traces = self.baseline(op, 'metadata-' + str(op))
            for index in range(3 if op == 9 else 6):
                for kind in ('outer_verify', 'pre_open_verify', 'open', 'guard_metadata',
                             'post_open_verify', 'length_metadata'):
                    for error in ('EIO', 'EINTR'):
                        with self.subTest(op=op, index=index, kind=kind, error=error):
                            self.fault('metadata-' + kind + '-' + str(index) + '-' + error,
                                       op, traces, kind, index, 'error=' + error, 5, retry=True)

    def test_13_replacement_read_and_eof_eintr_retry_but_eio_is_io(self):
        traces = self.baseline(9, 'replacement-read')
        for index in range(3):
            for kind in ('read', 'eof_read'):
                for error, status in (('EINTR', 0), ('EIO', 5)):
                    with self.subTest(index=index, kind=kind, error=error):
                        self.fault('replacement-' + kind + '-' + str(index) + '-' + error,
                                   9, traces, kind, index, 'error=' + error, status, retry=True)

    def test_14_commitment_read_and_eof_eintr_are_not_retried(self):
        traces = self.baseline(10, 'commitment-read')
        for index in range(6):
            for kind in ('read', 'eof_read'):
                for error in ('EINTR', 'EIO'):
                    with self.subTest(index=index, kind=kind, error=error):
                        _, actual = self.fault('commitment-' + kind + '-' + str(index) + '-' + error,
                            10, traces, kind, index, 'error=' + error, 5, retry=True)
                        for trace in actual.values():
                            reads = trace.reads(index)
                            self.assertIn('(INJECTED)', reads[-1][2])
                            self.assertIn(error, reads[-1][2])

    def test_15_early_eof_is_corrupt_and_has_no_final_verify(self):
        for op in (9, 10):
            traces = self.baseline(op, 'early-eof-' + str(op))
            for index in range(3 if op == 9 else 6):
                with self.subTest(op=op, index=index):
                    _, actual = self.fault('early-eof-' + str(index), op, traces,
                                          'read', index, 'retval=0', 4, retry=True)
                    for trace in actual.values():
                        reads, closes = trace.reads(index), trace.closes(index)
                        self.assertEqual(len(reads), 1)
                        self.assertEqual(CHECKPOINT.result_value(reads[0]), 0)
                        self.assertEqual(len(closes), 1)
                        self.assertFalse(any(trace.root_metadata(row) and reads[0][0] < row[0] < closes[0][0]
                                             for row in trace.window))

    def mutation_after_length(self, op, index, kind, new_length):
        leaf = (NEW if op == 9 else STAGED)[index]
        def mutate(role, path, base, root):
            deadline = time.monotonic() + TIMEOUT
            barrier = None
            while time.monotonic() < deadline:
                text = path.read_text() if path.exists() else ''
                started, found = False, []
                for number, line in enumerate(text.splitlines()):
                    if re.match(r'write\(1(?:<|,)', line) and '"HJR1' in line:
                        started = True; continue
                    if started and re.match(r'(?:fstat|newfstatat|statx)\(', line) and '/' + leaf + '>' in line and re.search(r'\)\s+= 0(?:\s|$)', line):
                        found.append((number + 1, line))
                if len(found) >= 2:
                    barrier = found[1]; break
                time.sleep(0.001)
            if barrier is None:
                raise TimeoutError('Actual captured-length metadata barrier was not observed')
            target = root / leaf; before = target.stat().st_size
            with target.open('r+b') as stream:
                if kind == 'truncate':
                    stream.truncate(new_length)
                else:
                    assert kind == 'grow' and new_length > before
                    stream.seek(0, os.SEEK_END); stream.write(b'\xa7' * (new_length - before)); stream.flush()
            actual = target.stat().st_size
            assert actual == new_length
            return {'kind': kind, 'leaf': leaf, 'length_before': before, 'length_after': actual,
                'barrier_trace_line_number': barrier[0], 'barrier_trace_line': barrier[1],
                'physical_file_mutation': True, 'delay_enter_microseconds': 250000}
        return mutate

    def test_16_actual_growth_and_truncation_after_captured_length(self):
        for op in (9, 10):
            traces = self.baseline(op, 'physical-mutation-' + str(op))
            for index in range(3 if op == 9 else 6):
                for kind in ('truncate', 'grow'):
                    original = fixtures()[index + (3 if op == 9 else 0)].length
                    length = 0 if kind == 'truncate' else original + 5
                    with self.subTest(op=op, index=index, kind=kind):
                        self.fault('actual-' + kind + '-' + str(index), op, traces, 'read', index,
                            'delay_enter=250000us', 4,
                            mutator=self.mutation_after_length(op, index, kind, length))

    def test_17_actual_empty_file_growth_is_corrupt(self):
        bodies = tuple(SUPPORT.Body(0, b'\0') for _ in STAGED)
        for op in (9, 10):
            traces = self.baseline(op, 'empty-mutation-' + str(op), bodies)
            for index in range(3 if op == 9 else 6):
                with self.subTest(op=op, index=index):
                    self.fault('empty-actual-grow-' + str(index), op, traces, 'read', index,
                        'delay_enter=250000us', 4, bodies=bodies,
                        mutator=self.mutation_after_length(op, index, 'grow', 1))

    def test_18_each_commitment_final_root_error_precedes_later_missing_file(self):
        traces = self.baseline(10, 'commitment-final-verify')
        for index in range(6):
            for error in ('EIO', 'EINTR'):
                def setup(bases, owners, descriptors):
                    if index < 5:
                        for root in owners.values():
                            (root / STAGED[index + 1]).unlink()
                with self.subTest(index=index, error=error):
                    _, actual = self.fault('final-verify-' + str(index) + '-' + error,
                        10, traces, 'final_verify', index, 'error=' + error, 5, setup=setup)
                    for trace in actual.values():
                        self.assertEqual(len([row for row in trace.window if row[1] == 'openat']), index + 1)
                        self.assertEqual(len(trace.closes(index)), 1)

    def test_19_file_drop_close_errors_do_not_replace_query_result(self):
        for op in (9, 10):
            traces = self.baseline(op, 'file-drop-' + str(op))
            for index in range(3 if op == 9 else 6):
                for error in ('EIO', 'EINTR'):
                    with self.subTest(op=op, index=index, error=error):
                        self.fault('drop-close-' + str(index) + '-' + error, op, traces,
                                   'close', index, 'error=' + error, 0)

    def test_20_repeated_queries_and_retained_public_method_followups(self):
        bodies = fixtures()
        def followup(sessions, bases, owners, descriptors, row):
            for role, session in sessions.items():
                session.stage(9, bodies); session.stage(10, bodies)
                session.load(SUPPORT.SMALL)
                self.assertEqual(session.request(1, SUPPORT.SMALL[2].length, payload=b'\x00\xff'),
                                 (0, SUPPORT.SMALL[2].length + 2, b''))
                self.assertEqual(session.request(2, SUPPORT.SMALL[2].length + 2, SUPPORT.SMALL[2].length),
                                 (0, SUPPORT.SMALL[2].length, b''))
                session.checkpoint(SUPPORT.SMALL, CHECKPOINT.REPLACEMENT)
                session.load(CHECKPOINT.REPLACEMENT)
                session.initialize(SUPPORT.SMALL, 2)
                session.stage(9, bodies); session.stage(10, bodies)
                session.profile(row['owner_identities'][role])
                for leaf, body in zip(STAGED, bodies):
                    SUPPORT.body_equals(owners[role] / leaf, body)
                self.check_fence(row, role, descriptors[role], True)
            return {'repeated_queries': True, 'active_load_append_truncate_checkpoint_initialize_profile': True,
                    'all_six_staged_artifacts_byte_unchanged': True}
        for op in (9, 10):
            self.run_case('retained-followups-' + str(op), op, bodies, followup=followup)

    def framing_case(self, label, op, raw, *, clean_eof=False):
        global SERIAL
        SERIAL += 1; label = f'{SERIAL:04d}-{label}'
        row = {'label': label, 'method': self._testMethodName, 'operation': op,
               'responses': {}, 'partial': True, 'original_only': CONFIG.original_only,
               'complete_response_equal': False, 'complete_recursive_filesystem_equal': False,
               'fence_observations': [], 'trace_files': {}, 'framing_only': True}
        ROWS.append(row)
        with roots(fixtures()) as bases, ExitStack() as stack:
            before = {role: SUPPORT.snapshot(base) for role, base in bases.items()}
            for role in roles():
                root = bases[role] / 'root'
                fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY); stack.callback(os.close, fd)
                prefix, path = CHECKPOINT.trace_prefix(label, role, [])
                executable = CONFIG.rust if role == 'original-rust' else CONFIG.native
                with Session(executable, root, role, prefix) as session:
                    self.check_fence(row, role, fd, True)
                    if clean_eof:
                        self.assertEqual(raw, b'')
                        session.finish()
                        row['responses'][role] = {'clean_eof': True, 'exit': 0}
                    else:
                        row['responses'][role] = session.stage(op, fixtures(), MALFORMED,
                                                              raw=raw, truncate=True)
                        session.finish(64)
                    self.check_fence(row, role, fd, False)
                lines = path.read_text().splitlines()
                started = False; window = []
                for line in lines:
                    if re.match(r'write\(1(?:<|,)', line) and '"HJR1' in line:
                        if started:
                            break
                        started = True; continue
                    if started:
                        window.append(line)
                self.assertFalse(any(re.match(r'(?:open|openat|fstat|newfstatat|statx|unlinkat|renameat|renameat2|fsync|ftruncate)\(', line)
                                     for line in window))
                record = {**identity(path), 'role': role, 'label': label,
                          'no_backend_method_observations_after_handshake': True}
                if role == 'hia':
                    record['native_mapping_closure'] = CHECKPOINT.native_mapping_closure(path, (), False)
                TRACES.append(record); row['trace_files'][role] = record
            values = list(row['responses'].values())
            self.assertTrue(all(value == values[0] for value in values))
            self.assertEqual(before, {role: SUPPORT.snapshot(base) for role, base in bases.items()})
            if len(roles()) == 2:
                tree, count = SUPPORT.compare_trees(bases['original-rust'], bases['hia'])
                row.update(complete_response_equal=True, complete_recursive_filesystem_equal=True,
                           filesystem=tree, directly_compared_filesystem_bytes=count)
            row.update(partial=False, filesystem_unchanged=True)

    def test_21_unused_fields_bad_magic_and_next_unknown_opcode(self):
        for op in (9, 10):
            for field in range(3):
                for value in (1, MAXIMUM, MAXIMUM + 1, (1 << 64) - 1):
                    fields = [0, 0, 0]; fields[field] = value
                    with self.subTest(op=op, field=field, value=value):
                        self.framing_case('unused-' + str(op) + '-' + str(field) + '-' + str(value),
                                          op, packet(op, fields))
            self.framing_case('bad-magic-' + str(op), op, packet(op, magic=b'BAD!'))
        self.framing_case('unknown-twelve', 9, packet(12))

    def test_22_every_truncated_header_and_clean_eof(self):
        for op in (9, 10):
            for length in range(1, 32):
                with self.subTest(op=op, length=length):
                    self.framing_case('truncated-' + str(op) + '-' + str(length), op, packet(op)[:length])
        self.framing_case('empty-clean-eof', 9, b'', clean_eof=True)

    def test_23_stdout_eintr_retries_at_logical_frame_boundaries(self):
        for op in (9, 10):
            traces = self.baseline(op, 'stdout-eintr-' + str(op))
            kinds = ('reply_header', 'reply_table', 'reply_body') if op == 9 else ('reply_header', 'reply_body')
            for kind in kinds:
                with self.subTest(op=op, kind=kind):
                    self.fault('stdout-eintr-' + kind, op, traces, kind, 0, 'error=EINTR', 0)

    def terminal_case(self, label, op, bodies=None, *, closed_stdout=False, injections=None,
                      selection=None, expected_prefix_bytes=0):
        global SERIAL
        SERIAL += 1; label = f'{SERIAL:04d}-{label}'
        bodies = fixtures() if bodies is None else bodies
        wanted = small_expected_wire(op, bodies)
        assert len(wanted) < CHUNK
        row = {'label': label, 'method': self._testMethodName, 'operation': op,
               'responses': {}, 'partial': True, 'original_only': CONFIG.original_only,
               'complete_response_equal': False, 'complete_recursive_filesystem_equal': False,
               'fence_observations': [], 'trace_files': {}, 'expected_exit': 74,
               'actual_closed_stdout': closed_stdout, 'expected_prefix_bytes': expected_prefix_bytes,
               'intended_complete_wire_hex': wanted.hex()}
        ROWS.append(row)
        paths = {}
        try:
            with roots(bodies) as bases, ExitStack() as stack:
                sessions, descriptors = {}, {}
                for role in roles():
                    root = bases[role] / 'root'
                    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY); stack.callback(os.close, fd)
                    descriptors[role] = fd
                    prefix, paths[role] = CHECKPOINT.trace_prefix(label, role, (injections or {}).get(role, []))
                    executable = CONFIG.rust if role == 'original-rust' else CONFIG.native
                    sessions[role] = stack.enter_context(Session(executable, root, role, prefix))
                    self.check_fence(row, role, fd, True)
                before = {role: SUPPORT.snapshot(base) for role, base in bases.items()}
                for role, session in sessions.items():
                    start = time.monotonic(); deadline = start + TIMEOUT
                    if closed_stdout:
                        session.proc.stdout.close(); session.proc.stdout = None
                    sent = session.write_parts([packet(op)], deadline)
                    session.proc.stdin.close(); session.proc.stdin = None
                    stdout, stderr = session.proc.communicate(timeout=max(0.001, deadline - time.monotonic()))
                    session.closed = True
                    row['responses'][role] = {'exit': session.proc.returncode, 'stdout_hex': (stdout or b'').hex(),
                        'stderr_hex': stderr.hex(), 'observed_stdout_bytes': len(stdout or b''), **sent}
                    self.assertEqual((session.proc.returncode, stderr), (74, b''))
                    if closed_stdout:
                        self.assertIsNone(stdout)
                    else:
                        self.assertIn(expected_prefix_bytes, (0, 16, 40))
                        self.assertEqual(stdout, wanted[:expected_prefix_bytes])
                    self.assertLessEqual(time.monotonic() - start, TIMEOUT)
                    self.check_fence(row, role, descriptors[role], False)
                    FIXTURES.OBSERVATIONS.append({'role': role, 'operation': 'staged-output-failure',
                        'staged_operation': op, **row['responses'][role],
                        'whole_exchange_seconds': time.monotonic() - start,
                        'single_whole_exchange_deadline_seconds': TIMEOUT})
                values = list(row['responses'].values())
                self.assertTrue(all(value == values[0] for value in values))
                self.assertEqual(before, {role: SUPPORT.snapshot(base) for role, base in bases.items()})
                if len(roles()) == 2:
                    tree, count = SUPPORT.compare_trees(bases['original-rust'], bases['hia'])
                    row.update(complete_response_equal=True, complete_recursive_filesystem_equal=True,
                        complete_terminal_output_prefix_equal=True, filesystem=tree,
                        directly_compared_filesystem_bytes=count)
                row.update(partial=False, filesystem_unchanged=True)
        except BaseException as error:
            row['exception'] = repr(error)
            raise
        finally:
            pending = sys.exc_info()[0] is not None
            for role, path in paths.items():
                try:
                    trace = Trace(path, op, terminal=True)
                    record = trace.keep(label, role, (injections or {}).get(role, []),
                        (selection or {}).get(role, []), complete=not row['partial'])
                    writes = [call for call in trace.calls if call[0] > trace.begin
                              and re.match(r'write\(1(?:<|,)', call[2])]
                    errors = [index for index, call in enumerate(writes) if CHECKPOINT.result_value(call) <= 0]
                    self.assertEqual(errors, [len(writes) - 1], 'Write retried after terminal output failure')
                    emitted = bytearray()
                    for call in writes:
                        count = CHECKPOINT.result_value(call)
                        if count > 0:
                            literal = re.findall(r'"(?:[^"\\]|\\.)*"', call[2])[0]
                            value = ast.literal_eval('b' + literal)
                            self.assertGreaterEqual(len(value), count)
                            emitted.extend(value[:count])
                    self.assertEqual(emitted.hex(), row['responses'][role]['stdout_hex'])
                    for index in range(len(trace.leaves)):
                        self.assertEqual(len(trace.closes(index)), 1)
                        self.assertLess(trace.closes(index)[0][0], trace.end)
                    if closed_stdout:
                        self.assertIn('EPIPE', writes[-1][2])
                    record.update(no_stdout_retry_after_terminal_failure_or_at_exit=True,
                        exact_trace_bytes_match_observed_pipe_bytes=True,
                        all_artifact_files_closed_before_first_output_attempt=True,
                        actual_stdout_EPIPE_observed=closed_stdout)
                    row['trace_files'][role] = record
                except BaseException as error:
                    record = {**identity(path), 'label': label, 'role': role,
                              'trace_parse_error': repr(error), 'partial': row['partial']}
                    TRACES.append(record); row['trace_files'][role] = record
                    if not pending:
                        raise

    def test_24_actual_stdout_epipe_releases_owner_after_complete_reads(self):
        for op in (9, 10):
            self.terminal_case('actual-EPIPE-' + str(op), op, closed_stdout=True)

    def test_25_stdout_eio_and_zero_progress_have_strict_output_prefixes(self):
        for op in (9, 10):
            traces = self.baseline(op, 'stdout-terminal-' + str(op))
            kinds = ('reply_header', 'reply_table', 'reply_body') if op == 9 else ('reply_header', 'reply_body')
            for kind in kinds:
                for effect in ('error=EIO', 'retval=0'):
                    injections, selected = self.specs(traces, kind, 0, effect)
                    prefix = {'reply_header': 0, 'reply_table': 16, 'reply_body': 40 if op == 9 else 16}[kind]
                    with self.subTest(op=op, kind=kind, effect=effect):
                        self.terminal_case('terminal-' + kind + '-' + effect, op, injections=injections,
                                           selection=selected, expected_prefix_bytes=prefix)

    def test_26_linefeed_digest_bytes_never_trigger_hidden_exit_flush(self):
        bodies = fixtures()
        for value in range(256):
            candidate = (SUPPORT.Body(17, bytes((value,))), *bodies[1:])
            expected = expected_commitments(candidate)
            if b'\n' in expected[8:40]:
                bodies = candidate; break
        else:
            self.fail('Could not construct an independently hashed digest containing byte 0a')
        _, traces = self.run_case('digest-contains-linefeed', 10, bodies)
        for effect in ('error=EINTR', 'error=EIO', 'retval=0'):
            injections, selected = self.specs(traces, 'reply_body', 0, effect)
            if effect == 'error=EINTR':
                self.run_case('linefeed-digest-EINTR', 10, bodies, injections=injections, selection=selected)
            else:
                self.terminal_case('linefeed-digest-' + effect, 10, bodies,
                    injections=injections, selection=selected, expected_prefix_bytes=16)
        self.terminal_case('linefeed-digest-EPIPE', 10, bodies, closed_stdout=True)


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def configure_support(profile, checkpoint, shared, initialize):
    global PROFILE, CHECKPOINT, FIXTURES, SUPPORT
    PROFILE, CHECKPOINT, FIXTURES, SUPPORT = profile, checkpoint, shared, initialize
    PROFILE.CONFIG = CONFIG
    PROFILE.configure_support(checkpoint, shared, initialize)
    FIXTURES.CONFIG = CONFIG
    for module in (PROFILE, CHECKPOINT, FIXTURES, SUPPORT):
        assert module.TIMEOUT == TIMEOUT and module.MAXIMUM == MAXIMUM


def admit_native(native, native_build, expected_sha):
    raw = pin(native_build)
    assert digest(raw) == expected_sha
    build = json.loads(raw, object_pairs_hook=PROFILE.unique_object)
    assert build['status'] == 'NATIVE_JOURNAL_RESTORE_SESSION_BUILT'
    assert build['schema'] == 'heptabao.hia.journal-restore-session-build.v1'
    executable = pin(native)
    assert digest(executable) == build['executable_sha256'] == build['executable']['sha256']
    assert len(executable) == build['executable']['bytes']
    assert build['original_functions_retained'] == 128
    assert build['original_core_sha256'] == '7995a274aaa75b16ea5e19f0b3f37bc49db4af32165a9a38fe76ae31702c6c4f'
    actual_artifacts = {}
    for relative, expected in build['artifacts'].items():
        name = Path(relative)
        assert len(name.parts) == 1 and name.name == relative
        path = native_build.parent / relative
        observed = identity(path)
        assert all(observed[key] == expected[key] for key in ('bytes', 'sha256'))
        pin(path)
        actual_artifacts[relative] = observed
    BINDING.update(native_build=build, native_build_sha256=expected_sha,
                   all_native_build_artifacts_verified=actual_artifacts)
    return build


def admit_inputs(args):
    reference_args = SimpleNamespace(**{**vars(args), 'original_only': True})
    PROFILE.admit_inputs(reference_args)
    original = PROFILE.BINDING['fresh_original_reference_identity']
    for method in ('FileBackend::staged_restore_replacement', 'FileBackend::staged_restore_commitments'):
        assert method in original['methods']
    wire = pin(args.rust_wire)
    assert b'backend.staged_restore_replacement()' in wire
    assert b'backend.staged_restore_commitments()' in wire
    assert b'op == 9' in wire and b'op == 10' in wire
    for path in (Path(__file__).absolute(), args.profile_fixtures, args.checkpoint_fixtures,
                 args.fixtures, args.initialize_fixtures, args.rust_wire):
        pin(path)
    if not args.original_only:
        admit_native(args.native, args.native_build, args.native_build_sha256)
    BINDING.update(admission_complete=True, original_reference=PROFILE.BINDING,
        original_backend_method_modified=False, original_wire_unbuffered=True,
        runtime_PATH='', independent_expected_digests_are_fixture_only=True)
    check_pins()


def reset():
    global SERIAL
    SERIAL = 0
    ROWS.clear(); TRACES.clear(); SELECTED.clear(); CLEANUPS.clear(); PINS.clear()
    BINDING.clear(); BINDING.update(source_and_executables_unchanged=None, admission_complete=False)
    PROFILE.PINS.clear(); PROFILE.CUSTODY_BEFORE.clear(); PROFILE.CUSTODY_PATHS.clear()
    PROFILE.BINDING.clear(); PROFILE.BINDING.update(source_and_executables_unchanged=None)
    CHECKPOINT.PIN_BYTES.clear(); CHECKPOINT.TRACES.clear()
    FIXTURES.OBSERVATIONS.clear(); FIXTURES.TRACES.clear()


def main():
    global CONFIG
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('rust', 'rust-identity', 'rust-execution', 'rust-wire', 'rustc', 'repository',
                 'fixtures', 'initialize-fixtures', 'checkpoint-fixtures', 'profile-fixtures', 'output'):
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
        parser.error('Paired mode requires exact native executable and build receipt')
    for name, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, name, value.absolute())
    for value in (args.rust_identity_sha256, args.rust_execution_sha256, args.native_build_sha256):
        if value is not None and not re.fullmatch(r'[0-9a-f]{64}', value):
            parser.error('Expected exact lowercase SHA256')
    CONFIG = args
    args.output.mkdir(mode=0o700)
    (args.output / 'fixtures').mkdir(mode=0o700)
    configure_support(load_module('_staged_profile', args.profile_fixtures),
        load_module('_staged_checkpoint', args.checkpoint_fixtures),
        load_module('_staged_shared', args.fixtures),
        load_module('_staged_initialize', args.initialize_fixtures))
    reset()
    report = {'schema': 'heptabao.journal.staged-restore.actual-sessions.v1', 'status': 'RUNNING',
        'original_only': args.original_only, 'native_executed': not args.original_only,
        'wire_operations': [9, 10], 'single_whole_exchange_deadline_seconds': TIMEOUT,
        'cleanup_deadline_seconds': CLEANUP_TIMEOUT, 'runtime_PATH': '', 'per_artifact_limit_bytes': MAXIMUM,
        'complete_maximum_replacement_reply_bytes': 16 + 24 + 3 * MAXIMUM,
        'complete_maximum_commitment_input_bytes': 6 * MAXIMUM,
        'commitment_reply_body_bytes': 240, 'commitment_domain_hex': DOMAIN.hex(),
        'python_implements_backend_policy': False, 'independent_expected_digest_computation': True,
        'whole_restore_protocol_replaced': False, 'whole_backend_replaced': False,
        'production_server_activated': False, 'generic_linear_fd_ownership_claimed': False}
    start = time.monotonic(); result = None; failure = None
    try:
        admit_inputs(args)
        available = unittest.defaultTestLoader.getTestCaseNames(StagedRestoreTests)
        selected = args.only or available
        assert len(selected) == len(set(selected)) and set(selected) <= set(available)
        report.update(available_methods=available, requested_methods=selected, complete_method_matrix=selected == available)
        result = unittest.TextTestRunner(verbosity=2).run(
            unittest.TestSuite(StagedRestoreTests(name) for name in selected))
        check_pins()
        after = {name: identity(path) for name, path in sorted(PROFILE.CUSTODY_PATHS.items())}
        assert after == PROFILE.CUSTODY_BEFORE, 'Original source or compiler input changed during sessions'
        BINDING['complete_original_source_and_build_input_custody_unchanged'] = True
        BINDING['original_and_compiled_sources_plus_build_inputs_after'] = after
        assert time.monotonic() - start < 180, 'Staged matrix exceeded the existing module budget'
        success = result.wasSuccessful() and not result.skipped and all(not row['partial'] for row in ROWS)
        report['status'] = ((('ORIGINAL_ONLY_' if args.original_only else '') +
            ('PASS' if selected == available else 'PARTIAL_PASS')) if success else 'FAIL')
    except BaseException as error:
        failure = error
        report.update(status='FAIL', error=repr(error), traceback=traceback.format_exc())
    finally:
        try:
            check_pins()
        except BaseException as error:
            report.update(status='FAIL', final_binding_error=repr(error)); failure = failure or error
        report.update(elapsed_seconds=time.monotonic() - start,
            tests_run=result.testsRun if result else 0,
            errors=[[str(test), detail] for test, detail in result.errors] if result else [],
            failures=[[str(test), detail] for test, detail in result.failures] if result else [],
            skips=[[str(test), detail] for test, detail in result.skipped] if result else [],
            selected_methods=SELECTED, paired_observations=ROWS, syscall_evidence=TRACES,
            raw_session_events=FIXTURES.OBSERVATIONS, owned_process_cleanup=CLEANUPS,
            paired_observation_count=sum(row['complete_response_equal'] and
                row['complete_recursive_filesystem_equal'] for row in ROWS),
            method_fence_check_count=sum(len(row['fence_observations']) for row in ROWS), binding=BINDING,
            pinned_inputs={str(path): {'bytes': len(raw), 'sha256': digest(raw)} for path, raw in PINS.items()})
        with (args.output / 'verification.json').open('x') as stream:
            json.dump(report, stream, sort_keys=True, indent=2)
        print(json.dumps({key: report[key] for key in ('status', 'tests_run', 'elapsed_seconds', 'paired_observation_count')}, sort_keys=True))
    if failure is not None:
        raise failure
    if not result or not result.wasSuccessful() or result.skipped:
        raise SystemExit(1)


if __name__ == '__main__':
    main()

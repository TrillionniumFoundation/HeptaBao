"""Actual journal sessions and original Rust methods; no Python persistence adapter.

--native is overridable so the same matrix runs the diagnostic .S transport and
the final HIA-generated executable. Python only creates private fixtures,
drives pipes, applies child-only limits, and observes complete bytes.
"""
from pathlib import Path
from hashlib import sha256
from contextlib import contextmanager
import argparse
import fcntl
import json
import os
import random
import re
import resource
import select
import signal
import struct
import subprocess
import tempfile
import threading
import time
import unittest

MAXIMUM, MALFORMED, TIMEOUT = 64 << 20, 0x80030001, 5.0
CONFIG = None
OBSERVATIONS, TRACES = [], []
COMPARISONS = 0


def sha(raw): return sha256(raw).hexdigest()


def identity(path):
    raw = Path(path).read_bytes()
    return {'path': str(path), 'bytes': len(raw), 'sha256': sha(raw)}


def packet(op, expected=0, target=0, payload=b''):
    return struct.pack('<4sIQQQ', b'HJQ1', op, expected, target, len(payload)) + payload


def child_limits(file_bytes=None, address_bytes=None):
    def apply():
        if file_bytes is not None:
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (file_bytes, file_bytes))
        if address_bytes is not None:
            resource.setrlimit(resource.RLIMIT_AS, (address_bytes, address_bytes))
    return apply


class Session:
    def __init__(self, executable, root, *, role, prefix=(), preexec=None, input_fd=None, create_new=False):
        self.root, self.role, self.closed = str(root), role, False
        command = [*prefix, str(executable), self.root] + (['--create-new'] if create_new else [])
        self.proc = subprocess.Popen(command,
            stdin=subprocess.PIPE if input_fd is None else input_fd,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
            env={'PATH': '', 'LC_ALL': 'C'}, preexec_fn=preexec)
        os.set_blocking(self.proc.stdout.fileno(), False)
        if self.proc.stdin is not None: os.set_blocking(self.proc.stdin.fileno(), False)
        try: self.initial = self.receive('handshake')
        except BaseException:
            self.proc.kill(); stdout, stderr = self.proc.communicate(timeout=TIMEOUT)
            self.closed = True
            OBSERVATIONS.append({'role': role, 'operation': 'failed-handshake',
                'returncode': self.proc.returncode, 'stdout_tail': stdout.hex(),
                'stderr': stderr.decode(errors='replace')})
            raise

    def read(self, length):
        result, deadline = bytearray(), time.monotonic() + TIMEOUT
        fd = self.proc.stdout.fileno()
        while len(result) < length:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                raise TimeoutError(f'{self.role}: response {len(result)}/{length}')
            part = os.read(fd, min(length - len(result), 1 << 20))
            if not part: raise EOFError(f'{self.role}: response {len(result)}/{length}')
            result.extend(part)
        return bytes(result)

    def write(self, raw):
        fd, view, deadline = self.proc.stdin.fileno(), memoryview(raw), time.monotonic() + TIMEOUT
        while view:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([], [fd], [], left)[1]:
                raise TimeoutError(self.role + ': request capture deadline')
            count = os.write(fd, view[:65536])
            if count <= 0: raise OSError('zero progress writing fixture pipe')
            view = view[count:]

    def receive(self, operation):
        header = self.read(16)
        magic, status, length = struct.unpack('<4sIQ', header)
        if magic != b'HJR1' or length > MAXIMUM: raise AssertionError(header.hex())
        body = self.read(length) if operation == 3 and status == 0 else b''
        OBSERVATIONS.append({'role': self.role, 'operation': operation, 'status': status,
            'length': length, 'body_bytes': len(body), 'body_sha256': sha(body),
            'reply_sha256': sha(header + body)})
        return status, length, body

    def request(self, op, expected=0, target=0, payload=b''):
        raw = packet(op, expected, target, payload); self.write(raw)
        answer = self.receive(op)
        OBSERVATIONS[-1].update({'request_bytes': len(raw), 'request_sha256': sha(raw),
                               'expected': expected, 'target': target})
        return answer

    def finish(self, expected=0):
        if self.closed: return
        self.closed = True
        if self.proc.stdin is not None:
            self.proc.stdin.close(); self.proc.stdin = None
        try: stdout, stderr = self.proc.communicate(timeout=TIMEOUT)
        except BaseException:
            self.proc.kill(); self.proc.communicate(); raise
        OBSERVATIONS.append({'role': self.role, 'operation': 'exit',
            'returncode': self.proc.returncode, 'stdout_tail': stdout.hex(),
            'stderr': stderr.decode(errors='replace')})
        if self.proc.returncode != expected or stdout or stderr:
            raise AssertionError((self.role, self.proc.returncode, expected, stdout, stderr))

    def __enter__(self): return self

    def __exit__(self, kind, value, traceback):
        if not self.closed:
            if kind:
                self.proc.kill(); self.proc.communicate(timeout=TIMEOUT); self.closed = True
            else: self.finish()


@contextmanager
def roots(initial=b''):
    with tempfile.TemporaryDirectory(prefix='journal-', dir=CONFIG.output / 'fixtures') as directory:
        a, b = Path(directory) / 'native', Path(directory) / 'rust'
        a.mkdir(mode=0o700); b.mkdir(mode=0o700)
        for path in (a, b):
            if initial is not None: (path / 'journal.hbj').write_bytes(initial)
        yield a, b


def trace_prefix(label, injection=None):
    path = CONFIG.output / (label + '.strace')
    if path.exists(): raise FileExistsError(path)
    args = [str(CONFIG.strace), '-qq', '-yy', '-o', str(path), '-e',
            'trace=read,write,close,fsync,ftruncate,fstat,newfstatat,statx,flock,nanosleep,mmap']
    if injection: args += ['-e', 'inject=' + injection]
    return args, path


def keep_trace(path, category, detail):
    TRACES.append({**identity(path), 'category': category, 'detail': detail})
    return path.read_text(errors='replace')


class JournalTests(unittest.TestCase):
    def sessions(self, a, b, **kwargs):
        return (Session(CONFIG.native, a, role='hia', **kwargs),
                Session(CONFIG.rust, b, role='original-rust', **kwargs))

    def compare(self, a, b, op, expected=0, target=0, payload=b''):
        global COMPARISONS
        left, right = a.request(op, expected, target, payload), b.request(op, expected, target, payload)
        self.assertEqual(left, right); COMPARISONS += 1
        pa, pb = Path(a.root) / 'journal.hbj', Path(b.root) / 'journal.hbj'
        if pa.is_file() and pb.is_file(): self.assertEqual(pa.read_bytes(), pb.read_bytes())
        return left

    def test_01_success_duplicate_conflict_binary_truncate_restart(self):
        with roots() as (a, b):
            aa, bb = self.sessions(a, b)
            with aa, bb:
                self.assertEqual(aa.initial, (0, 0, b'')); self.assertEqual(aa.initial, bb.initial)
                self.assertEqual(self.compare(aa, bb, 1), (10, 0, b''))
                value = bytes(range(256)) + b'synthetic-opaque\0\xa5'
                self.assertEqual(self.compare(aa, bb, 1, payload=value), (0, len(value), b''))
                self.assertEqual(self.compare(aa, bb, 1, payload=value), (9, 0, b''))
                self.assertEqual(self.compare(aa, bb, 1, payload=b'different'), (9, 0, b''))
                self.assertEqual(self.compare(aa, bb, 3), (0, len(value), value))
                self.assertEqual(self.compare(aa, bb, 2, len(value), 7), (0, 7, b''))
                self.assertEqual(self.compare(aa, bb, 2, 7, 7), (0, 7, b''))
                self.assertEqual(self.compare(aa, bb, 3), (0, 7, value[:7])); self.compare(aa, bb, 4)
            aa, bb = self.sessions(a, b)
            with aa, bb:
                self.assertEqual(self.compare(aa, bb, 3), (0, 7, value[:7])); self.compare(aa, bb, 4)

    def test_02_seeded_original_method_traces_full_width(self):
        for seed in range(4):
            rng = random.Random(0x4A4F5552 + seed)
            with roots(bytes([seed]) * 9) as (a, b):
                aa, bb = self.sessions(a, b)
                with aa, bb:
                    for _ in range(64):
                        length = (a / 'journal.hbj').stat().st_size
                        op = rng.choice((1, 1, 2, 3))
                        expected = rng.choice((length, length, length + 1, 0, (1 << 64) - 1, 1 << 63, MAXIMUM))
                        target = rng.choice((0, length, length // 2, expected, (1 << 64) - 1)) if op == 2 else 0
                        payload = rng.randbytes(rng.randrange(0, 73)) if op == 1 else b''
                        self.compare(aa, bb, op, 0 if op == 3 else expected, target, payload)
                    self.compare(aa, bb, 4)

    def test_03_descriptor_anchor_survives_root_rename_and_replacement(self):
        values = []
        for executable, role in ((CONFIG.native, 'hia'), (CONFIG.rust, 'original-rust')):
            with roots(b'old') as (a, unused):
                old = a.with_name('anchored')
                with Session(executable, a, role=role) as session:
                    self.assertEqual(session.initial, (0, 0, b''))
                    a.rename(old); a.mkdir(); (a / 'journal.hbj').write_bytes(b'replacement')
                    self.assertEqual(session.request(1, 3, payload=b'\x00suffix'), (0, 10, b''))
                    self.assertEqual((old / 'journal.hbj').read_bytes(), b'old\x00suffix')
                    self.assertEqual((a / 'journal.hbj').read_bytes(), b'replacement')
                    values.append(session.request(3)); session.request(4)
        self.assertEqual(values[0], values[1])

    def test_04_cross_implementation_live_writer_fence_and_close_ack(self):
        for first, second in ((CONFIG.native, CONFIG.rust), (CONFIG.rust, CONFIG.native), (CONFIG.native, CONFIG.native)):
            with roots() as (root, unused):
                with Session(first, root, role='fence-owner') as owner:
                    self.assertEqual(owner.initial, (0, 0, b''))
                    with Session(second, root, role='fence-contender') as contender:
                        self.assertEqual(contender.initial, (8, 0, b''))
                    self.assertEqual(owner.request(4), (0, 0, b''))
                    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        fcntl.flock(descriptor, fcntl.LOCK_UN)
                    finally: os.close(descriptor)
                with Session(second, root, role='fence-after-close') as successor:
                    self.assertEqual(successor.initial, (0, 0, b'')); successor.request(4)

    def test_05_real_lock_retry_after_short_owned_fixture_fence(self):
        for executable in (CONFIG.native, CONFIG.rust):
            with roots() as (root, unused):
                descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                timer = threading.Timer(0.015, lambda: fcntl.flock(descriptor, fcntl.LOCK_UN))
                timer.start()
                try:
                    with Session(executable, root, role='retry-owner') as session:
                        self.assertEqual(session.initial, (0, 0, b'')); session.request(4)
                finally: timer.join(); os.close(descriptor)

    def test_06_root_admission_real_paths_and_metadata_errors(self):
        with roots() as (a, b):
            cases = []
            for root in (a, b):
                (root / 'plain').write_bytes(b'x'); (root / 'child').mkdir()
                (root / 'link').symlink_to(root / 'child', target_is_directory=True)
                (root / 'dangling').symlink_to(root / 'absent')
                cases.append(['relative', str(root / 'absent'), str(root / 'plain'),
                    str(root / 'plain' / 'child'), str(root / 'link'), str(root / 'dangling'),
                    str(root / ('x' * 300)), str(root / 'child') + '/..'])
            for pa, pb in zip(*cases, strict=True):
                with Session(CONFIG.native, pa, role='hia-root') as aa, Session(CONFIG.rust, pb, role='rust-root') as bb:
                    self.assertEqual(aa.initial, bb.initial); self.assertEqual(aa.initial, (1, 0, b''))
            with Session(CONFIG.native, str(a) + '//./', role='hia-normalized') as aa, Session(CONFIG.rust, str(b) + '//./', role='rust-normalized') as bb:
                self.assertEqual(aa.initial, (0, 0, b'')); self.assertEqual(aa.initial, bb.initial)
                aa.request(4); bb.request(4)

    def test_07_unsafe_missing_leaf_types_never_follow_or_block(self):
        for kind in ('missing', 'symlink', 'dangling', 'directory', 'fifo', 'hardlink'):
            with self.subTest(kind=kind), roots(None) as (a, b):
                for root in (a, b):
                    leaf, other = root / 'journal.hbj', root / 'other'; other.write_bytes(b'untouched')
                    if kind == 'symlink': leaf.symlink_to(other)
                    elif kind == 'dangling': leaf.symlink_to(root / 'absent')
                    elif kind == 'directory': leaf.mkdir()
                    elif kind == 'fifo': os.mkfifo(leaf, 0o600)
                    elif kind == 'hardlink': os.link(other, leaf)
                aa, bb = self.sessions(a, b)
                with aa, bb:
                    for op in (1, 2, 3):
                        result = self.compare(aa, bb, op, payload=b'x' if op == 1 else b'')
                        self.assertEqual(result, (3 if kind == 'missing' else 5, 0, b''))
                    self.compare(aa, bb, 4)
                self.assertEqual((a / 'other').read_bytes(), b'untouched')
                self.assertEqual((b / 'other').read_bytes(), b'untouched')

    def test_08_capacity_precedence_sparse_oversize_and_full_u64(self):
        with roots() as (a, b):
            for root in (a, b):
                with (root / 'journal.hbj').open('r+b') as f: f.truncate(MAXIMUM + 1)
            aa, bb = self.sessions(a, b)
            with aa, bb:
                for op, expected, target, payload in ((1, 0, 0, b'x'), (2, 0, 0, b''), (3, 0, 0, b''),
                        (1, (1 << 64) - 1, 0, b'x'), (2, (1 << 64) - 1, 0, b'')):
                    self.assertEqual(self.compare(aa, bb, op, expected, target, payload), (10, 0, b''))
                self.compare(aa, bb, 4)
        with roots(None) as (a, b):
            aa, bb = self.sessions(a, b)
            with aa, bb:
                self.assertEqual(self.compare(aa, bb, 1), (10, 0, b''))
                self.assertEqual(self.compare(aa, bb, 1, (1 << 64) - 1, payload=b'x'), (10, 0, b''))
                self.assertEqual(self.compare(aa, bb, 2, 0, 1), (10, 0, b'')); self.compare(aa, bb, 4)

    def test_09_exact_64_mib_payload_and_bounded_read(self):
        payload = bytes(range(256)) * (MAXIMUM // 256)
        with roots() as (a, b):
            aa, bb = self.sessions(a, b)
            with aa, bb:
                self.assertEqual(self.compare(aa, bb, 1, payload=payload), (0, MAXIMUM, b''))
                self.assertEqual(self.compare(aa, bb, 1, MAXIMUM, payload=b'x'), (10, 0, b''))
                self.assertEqual(self.compare(aa, bb, 3), (0, MAXIMUM, payload))
                self.assertEqual(self.compare(aa, bb, 2, MAXIMUM, 0), (0, 0, b'')); self.compare(aa, bb, 4)

    def test_10_real_kernel_partial_write_retains_unknown_tail(self):
        payload = b'abcdefghijklm'
        with roots(b'seed') as (a, b):
            aa, bb = self.sessions(a, b, preexec=child_limits(file_bytes=9))
            with aa, bb:
                self.assertEqual(self.compare(aa, bb, 1, 4, payload=payload), (11, 0, b''))
                self.assertEqual((a / 'journal.hbj').read_bytes(), b'seedabcde')
                self.assertEqual(self.compare(aa, bb, 1, 4, payload=payload), (9, 0, b''))
                self.assertEqual(self.compare(aa, bb, 3), (0, 9, b'seedabcde'))
                # A separate explicit physical operation, not service authorization.
                self.assertEqual(self.compare(aa, bb, 2, 9, 4), (0, 4, b'')); self.compare(aa, bb, 4)

    def injected_pair(self, label, injection, op, expected, target, payload, answer, final):
        with roots(b'seed') as (a, b):
            for executable, root, role in ((CONFIG.native, a, 'hia'), (CONFIG.rust, b, 'rust')):
                prefix, log = trace_prefix(label + '-' + role, injection)
                with Session(executable, root, role=role + '-injected', prefix=prefix) as session:
                    self.assertEqual(session.initial, (0, 0, b''))
                    self.assertEqual(session.request(op, expected, target, payload), answer)
                    self.assertEqual((root / 'journal.hbj').read_bytes(), final); session.request(4)
                text = keep_trace(log, 'syscall fault injection, not physical disk failure', injection)
                self.assertIn('INJECTED', text)
            self.assertEqual((a / 'journal.hbj').read_bytes(), (b / 'journal.hbj').read_bytes())

    def test_11_injected_fsync_eio_retains_all_written_bytes(self):
        self.injected_pair('fsync-eio', 'fsync:error=EIO:when=1', 1, 4, 0, b'append', (11, 0, b''), b'seedappend')

    def test_12_injected_fsync_eintr_retries(self):
        self.injected_pair('fsync-eintr', 'fsync:error=EINTR:when=1', 1, 4, 0, b'append', (0, 10, b''), b'seedappend')

    def test_13_injected_ftruncate_eintr_retries(self):
        self.injected_pair('truncate-eintr', 'ftruncate:error=EINTR:when=1', 2, 4, 2, b'', (0, 2, b''), b'se')

    def test_14_equal_length_truncate_still_calls_ftruncate_and_fsync(self):
        self.injected_pair('equal-truncate-eio', 'ftruncate:error=EIO:when=1', 2, 4, 4, b'', (11, 0, b''), b'seed')
        self.injected_pair('equal-sync-eio', 'fsync:error=EIO:when=1', 2, 4, 4, b'', (11, 0, b''), b'seed')

    def discover(self, executable, role, label):
        with roots(b'seed') as (root, unused):
            prefix, log = trace_prefix(label + '-' + role + '-discovery')
            with Session(executable, root, role=role + '-discovery', prefix=prefix) as session:
                self.assertEqual(session.request(1, 4, payload=b'diagnostic'), (0, 14, b'')); session.request(4)
            text = keep_trace(log, 'actual syscall discovery', label)
            counts, journal_writes, post_stats = {}, [], []
            for line in text.splitlines():
                match = re.match(r'([a-zA-Z0-9_]+)\(', line)
                if not match: continue
                name = match[1]; counts[name] = counts.get(name, 0) + 1
                if '/journal.hbj>' in line:
                    if name == 'write': journal_writes.append((name, counts[name]))
                    if name in ('fstat', 'statx', 'newfstatat'): post_stats.append((name, counts[name]))
            self.assertEqual(len(journal_writes), 1); self.assertGreaterEqual(len(post_stats), 3)
            return journal_writes[0], post_stats[-1]

    def test_15_injected_write_eintr_zero_and_error_match_original(self):
        for executable, role in ((CONFIG.native, 'hia'), (CONFIG.rust, 'rust')):
            (name, ordinal), _ = self.discover(executable, role, 'write')
            for label, fault, answer, final in (
                    ('eintr', 'error=EINTR', (0, 14, b''), b'seeddiagnostic'),
                    ('zero', 'retval=0', (11, 0, b''), b'seed'),
                    ('eio', 'error=EIO', (11, 0, b''), b'seed')):
                with roots(b'seed') as (root, unused):
                    injection = f'{name}:{fault}:when={ordinal}'
                    prefix, log = trace_prefix('write-' + role + '-' + label, injection)
                    with Session(executable, root, role=role + '-write-fault', prefix=prefix) as session:
                        self.assertEqual(session.request(1, 4, payload=b'diagnostic'), answer)
                        self.assertEqual((root / 'journal.hbj').read_bytes(), final); session.request(4)
                    self.assertIn('INJECTED', keep_trace(log, 'syscall fault injection', injection))

    def test_16_injected_post_write_metadata_error_is_unknown(self):
        for executable, role in ((CONFIG.native, 'hia'), (CONFIG.rust, 'rust')):
            _, (name, ordinal) = self.discover(executable, role, 'post-stat')
            with roots(b'seed') as (root, unused):
                injection = f'{name}:error=EIO:when={ordinal}'
                prefix, log = trace_prefix('post-stat-' + role, injection)
                with Session(executable, root, role=role + '-post-stat', prefix=prefix) as session:
                    self.assertEqual(session.request(1, 4, payload=b'diagnostic'), (11, 0, b''))
                    self.assertEqual((root / 'journal.hbj').read_bytes(), b'seeddiagnostic'); session.request(4)
                self.assertIn('INJECTED', keep_trace(log, 'syscall fault injection', injection))

    def test_17_close_syscall_precedes_success_receipt(self):
        for executable, role in ((CONFIG.native, 'hia'), (CONFIG.rust, 'rust')):
            with roots() as (root, unused):
                prefix, log = trace_prefix('close-ack-' + role)
                with Session(executable, root, role=role + '-close-order', prefix=prefix) as session:
                    self.assertEqual(session.request(4), (0, 0, b''))
                lines = keep_trace(log, 'actual syscall order', 'release root before close ACK').splitlines()
                releases = [i for i, line in enumerate(lines) if line.startswith('close(') and str(root) + '>' in line]
                receipts = [i for i, line in enumerate(lines) if line.startswith('write(1<')]
                self.assertTrue(releases); self.assertGreaterEqual(len(receipts), 2)
                self.assertLess(releases[-1], receipts[-1])

    def test_18_malformed_frames_capture_before_mutation(self):
        bad = [b'\0' * 32, packet(0), packet(11), packet(1, target=1),
               packet(2, payload=b'x'), packet(3, expected=1), packet(4, target=1),
               b'H', packet(1, payload=b'abc')[:-1]]
        for raw in bad:
            results = []
            for executable, role in ((CONFIG.native, 'hia'), (CONFIG.rust, 'rust')):
                with roots(b'unchanged') as (root, unused):
                    with Session(executable, root, role=role + '-malformed') as session:
                        session.write(raw); session.proc.stdin.close(); session.proc.stdin = None
                        results.append(session.receive('invalid')); session.finish(64)
                    self.assertEqual((root / 'journal.hbj').read_bytes(), b'unchanged')
            self.assertEqual(results, [(MALFORMED, 0, b'')] * 2)
        raw = struct.pack('<4sIQQQ', b'HJQ1', 1, 0, 0, MAXIMUM + 1)
        for executable, role in ((CONFIG.native, 'hia'), (CONFIG.rust, 'rust')):
            with roots(b'unchanged') as (root, unused):
                with Session(executable, root, role=role + '-over-bound') as session:
                    session.write(raw); self.assertEqual(session.receive(1), (10, 0, b''))
                self.assertEqual((root / 'journal.hbj').read_bytes(), b'unchanged')

    def test_19_first_header_kernel_read_error_is_transport_exit(self):
        for executable, role in ((CONFIG.native, 'hia'), (CONFIG.rust, 'rust')):
            with roots() as (root, unused):
                descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    with Session(executable, root, role=role + '-stdin-directory', input_fd=descriptor) as session:
                        self.assertEqual(session.initial, (0, 0, b'')); session.finish(74)
                finally: os.close(descriptor)

    def test_20_real_epipe_after_commit_does_not_rollback(self):
        for executable, role in ((CONFIG.native, 'hia'), (CONFIG.rust, 'rust')):
            with roots(b'seed') as (root, unused):
                session = Session(executable, root, role=role + '-epipe')
                try:
                    session.proc.stdout.close(); session.proc.stdout = None
                    session.write(packet(1, 4, payload=b'committed'))
                    session.proc.stdin.close(); session.proc.stdin = None
                    _, stderr = session.proc.communicate(timeout=TIMEOUT); session.closed = True
                    self.assertEqual((session.proc.returncode, stderr), (74, b''))
                    self.assertEqual((root / 'journal.hbj').read_bytes(), b'seedcommitted')
                    OBSERVATIONS.append({'role': role, 'operation': 'receipt-epipe',
                        'returncode': 74, 'retained_bytes': 13, 'automatic_rollback': False})
                finally:
                    if not session.closed: session.proc.kill(); session.proc.communicate(timeout=TIMEOUT)

    def test_21_native_capture_mmap_kernel_enomem_is_transport_only(self):
        with roots() as (root, unused):
            with (root / 'journal.hbj').open('r+b') as handle: handle.truncate(MAXIMUM)
            with Session(CONFIG.native, root, role='hia-address-limit', preexec=child_limits(address_bytes=16 << 20)) as session:
                self.assertEqual(session.initial, (0, 0, b'')); session.write(packet(3)); session.finish(74)
            self.assertEqual((root / 'journal.hbj').stat().st_size, MAXIMUM)
            OBSERVATIONS.append({'role': 'hia', 'operation': 'adapter-resource-refusal',
                'real_kernel_limit': 'private child RLIMIT_AS=16MiB',
                'original_rust_allocation_semantics_equivalence_claimed': False})

    def test_22_physical_read_does_not_claim_authentication(self):
        with roots(b'opaque-sealed-fixture') as (a, b):
            aa, bb = self.sessions(a, b)
            with aa, bb:
                for root in (a, b):
                    with (root / 'journal.hbj').open('r+b') as handle: handle.seek(3); handle.write(b'X')
                changed = b'opaXue-sealed-fixture'
                self.assertEqual(self.compare(aa, bb, 3), (0, len(changed), changed)); self.compare(aa, bb, 4)

    def test_23_constructor_cleanup_matches_original(self):
        with roots() as (a, b):
            for root in (a, b): (root / 'journal.tmp').write_bytes(b'stale-temp')
            aa, bb = self.sessions(a, b)
            with aa, bb:
                self.assertEqual(aa.initial, (0, 0, b'')); self.assertEqual(aa.initial, bb.initial)
                self.assertFalse((a / 'journal.tmp').exists()); self.assertFalse((b / 'journal.tmp').exists())
                self.compare(aa, bb, 4)
            OBSERVATIONS.append({'operation': 'constructor-cleanup-equivalence',
                'native_stale_temp_retained': False, 'original_rust_stale_temp_removed': True,
                'full_FileBackend_open_equivalence_claimed': False})


def main():
    global CONFIG
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native', type=Path, required=True)
    parser.add_argument('--rust', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--strace', type=Path, default=Path('/usr/bin/strace'))
    parser.add_argument('--test', action='append', default=[])
    CONFIG = parser.parse_args()
    CONFIG.native = CONFIG.native.resolve(); CONFIG.rust = CONFIG.rust.resolve()
    CONFIG.output = CONFIG.output.resolve(); CONFIG.output.mkdir(mode=0o700, exist_ok=False)
    (CONFIG.output / 'fixtures').mkdir(mode=0o700)
    pins = {str(p): identity(p) for p in (CONFIG.native, CONFIG.rust, Path(__file__).resolve())}
    names = CONFIG.test or unittest.defaultTestLoader.getTestCaseNames(JournalTests)
    suite = unittest.TestSuite(JournalTests(name) for name in names)
    started = time.monotonic(); result = unittest.TextTestRunner(verbosity=2).run(suite)
    unchanged = all(identity(Path(path)) == value for path, value in pins.items())
    report = {'schema': 'heptabao.journal.real-session-differential.v1',
        'status': 'PASS' if result.wasSuccessful() and unchanged else 'FAIL',
        'selected_methods': names, 'tests_run': result.testsRun,
        'failures': [(str(t), detail) for t, detail in result.failures],
        'errors': [(str(t), detail) for t, detail in result.errors],
        'skips': [(str(t), detail) for t, detail in result.skipped],
        'complete_response_and_file_byte_comparisons': COMPARISONS,
        'source_and_executables': pins, 'inputs_unchanged': unchanged,
        'observations': OBSERVATIONS, 'syscall_evidence': TRACES,
        'elapsed_seconds': time.monotonic() - started,
        'runtime_timeout_seconds_per_exchange': TIMEOUT, 'runtime_PATH': '',
        'python_performs_implementation_persistence': False,
        'real_kernel_faults': ['private child RLIMIT_FSIZE partial write',
            'stdin directory EISDIR', 'closed stdout EPIPE', 'private child RLIMIT_AS ENOMEM'],
        'injected_faults_are_not_physical_disk_failures': True,
        'scope': 'physical journal methods and persistent descriptor session; caller-sealed opaque bytes',
        'excluded': ['authenticated journal decoding', 'barrier sealing', 'ledger/replay',
            'generation or CURRENT publication', 'service authorization for truncate',
            'stale temporary artifact cleanup', 'generic HIA linear FD type',
            'production server integration', 'full durable backend replacement']}
    (CONFIG.output / 'verification.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('status', 'tests_run',
          'complete_response_and_file_byte_comparisons', 'elapsed_seconds')}), flush=True)
    raise SystemExit(0 if report['status'] == 'PASS' else 1)


if __name__ == '__main__': main()

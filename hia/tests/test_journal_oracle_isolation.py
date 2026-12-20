"""Regressions for concurrent admission of the shared original Rust artifact."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier, Event
from unittest.mock import patch
import os
import stat
import unittest

from hia.tests import test_durable_journal_cli as gate


class JournalOracleIsolationTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix='heptabao-oracle-isolation-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / 'shared-oracle'
        self.raw = bytes(range(256)) * 8192
        self.source.write_bytes(self.raw)
        self.source.chmod(0o400)
        self.expected = {'bytes': len(self.raw), 'sha256': sha256(self.raw).hexdigest()}

    def identity(self):
        value = self.source.lstat()
        return tuple(getattr(value, key) for key in
                     ('st_dev', 'st_ino', 'st_nlink', 'st_mode', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))

    def test_two_module_copies_leave_shared_artifact_identity_unchanged(self):
        before = self.identity()
        barrier = Barrier(2)

        def copy(index):
            work = self.root / str(index)
            work.mkdir(mode=0o700)
            barrier.wait(timeout=3)
            return gate._private_oracle(self.source, work / 'oracle', self.expected)

        with ThreadPoolExecutor(max_workers=2) as pool:
            outputs = list(pool.map(copy, (0, 1)))
        self.assertEqual(self.identity(), before)
        self.assertEqual(self.source.read_bytes(), self.raw)
        self.assertEqual(len({path.stat().st_ino for path in [self.source, *outputs]}), 3)
        for path in outputs:
            self.assertEqual(path.read_bytes(), self.raw)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o500)
            self.assertEqual(path.stat().st_nlink, 1)

    def test_same_mode_shared_chmod_is_still_detected(self):
        # Reproduce the exact CI race without changing any file bytes: the old
        # admission path chmod'ed this same shared object in every worker.
        self.source.chmod(0o500)
        before = self.identity()
        read_finished, permission_changed = Event(), Event()
        original_read = Path.read_bytes

        def read_then_wait(path):
            raw = original_read(path)
            if path == self.source:
                read_finished.set()
                if not permission_changed.wait(timeout=3):
                    raise AssertionError('Concurrent mutation control did not finish')
            return raw

        with patch.object(Path, 'read_bytes', read_then_wait):
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(gate._file_identity, self.source, self.expected)
                try:
                    self.assertTrue(read_finished.wait(timeout=3))
                    self.source.chmod(0o500)
                finally:
                    permission_changed.set()
                with self.assertRaisesRegex(RuntimeError, 'changed while being read'):
                    future.result(timeout=3)
        self.assertEqual(stat.S_IMODE(self.source.stat().st_mode), 0o500)
        self.assertEqual(self.source.read_bytes(), self.raw)
        self.assertNotEqual(self.identity()[-1], before[-1])

    def test_digest_mismatch_does_not_create_private_executable(self):
        destination = self.root / 'private'
        expected = {**self.expected, 'sha256': '0' * 64}
        with self.assertRaisesRegex(RuntimeError, 'artifact changed'):
            gate._private_oracle(self.source, destination, expected)
        self.assertFalse(destination.exists())

    def test_symlink_and_hardlink_sources_are_rejected(self):
        alias = self.root / 'alias'
        alias.symlink_to(self.source)
        with self.assertRaisesRegex(RuntimeError, 'regular single-link'):
            gate._private_oracle(alias, self.root / 'private-link', self.expected)
        alias.unlink()
        os.link(self.source, alias)
        with self.assertRaisesRegex(RuntimeError, 'regular single-link'):
            gate._private_oracle(self.source, self.root / 'private-hardlink', self.expected)
        self.assertFalse((self.root / 'private-link').exists())
        self.assertFalse((self.root / 'private-hardlink').exists())

    def test_existing_destination_is_not_truncated(self):
        destination = self.root / 'private'
        destination.write_bytes(b'previous owned output')
        with self.assertRaises(FileExistsError):
            gate._private_oracle(self.source, destination, self.expected)
        self.assertEqual(destination.read_bytes(), b'previous owned output')

    def test_changed_private_copy_is_detected_before_retirement(self):
        destination = gate._private_oracle(self.source, self.root / 'private', self.expected)
        destination.chmod(0o600)
        destination.write_bytes(b'\xff' + self.raw[1:])
        with self.assertRaisesRegex(RuntimeError, 'artifact changed'):
            gate._file_identity(destination, self.expected)
        self.assertEqual(self.source.read_bytes(), self.raw)

"""Reject displaced or altered CI artifacts before executing a journal oracle."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from hia.tests import test_durable_journal_cli as consumer


class JournalOracleBindingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='journal-oracle-binding-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.executable = self.root / 'oracle'
        self.compiler = self.root / 'rustc'
        self.manifest = self.root / 'portable-manifest.json'
        self.executable.write_bytes(b'This fixture must never execute.\n')
        self.compiler.write_bytes(b'This fixture must never execute.\n')
        self.manifest.write_text(json.dumps({
            'schema': 'heptabao.journal.rust-oracle-portable.v1',
            'checkout': {'commit': '0' * 40, 'tree': '0' * 40}}) + '\n')
        self.environment = {
            'HEPTABAO_JOURNAL_RUST_ORACLE': str(self.executable),
            'HEPTABAO_JOURNAL_RUST_ORACLE_IDENTITY': str(self.manifest),
            'HEPTABAO_JOURNAL_RUSTC': str(self.compiler),
            'HEPTABAO_JOURNAL_MANIFEST_SHA256': sha256(self.manifest.read_bytes()).hexdigest()}
        self.before = self.executable.stat().st_mode

    def tearDown(self):
        self.assertEqual(self.executable.stat().st_mode, self.before)
        self.assertEqual(self.executable.read_bytes(), b'This fixture must never execute.\n')

    def test_external_digest_is_required_and_checked_before_any_process(self):
        for value in ('', 'F' * 64, '0' * 64):
            with (
                self.subTest(external_digest=value),
                patch.dict(os.environ, {**self.environment, 'HEPTABAO_JOURNAL_MANIFEST_SHA256': value}),
                patch.object(subprocess, 'check_output', side_effect=AssertionError('premature process')),
                patch.object(Path, 'chmod', side_effect=AssertionError('premature executable mode'))
            ):
                with self.assertRaises(RuntimeError):
                    consumer._prepared_oracle()

    def test_foreign_checkout_is_rejected_before_artifact_execution(self):
        real_check_output = subprocess.check_output
        observed = []

        def git_only(argv, **kwargs):
            self.assertIn(argv, [
                ['git', '-C', str(consumer.ROOT), 'rev-parse', 'HEAD'],
                ['git', '-C', str(consumer.ROOT), 'rev-parse', 'HEAD^{tree}']])
            observed.append(argv[-1])
            return real_check_output(argv, **kwargs)

        with (
            patch.dict(os.environ, self.environment),
            patch.object(subprocess, 'check_output', git_only),
            patch.object(Path, 'chmod', side_effect=AssertionError('premature executable mode'))
        ):
            with self.assertRaisesRegex(RuntimeError, 'another candidate checkout'):
                consumer._prepared_oracle()
        self.assertEqual(observed, ['HEAD', 'HEAD^{tree}'])

    def test_linked_manifest_is_rejected_before_any_process(self):
        symbolic = self.root / 'manifest-symlink'
        symbolic.symlink_to(self.manifest)
        with (
            patch.dict(os.environ, {**self.environment, 'HEPTABAO_JOURNAL_RUST_ORACLE_IDENTITY': str(symbolic)}),
            patch.object(subprocess, 'check_output', side_effect=AssertionError('premature process')),
            patch.object(Path, 'chmod', side_effect=AssertionError('premature executable mode'))
        ):
            with self.assertRaisesRegex(RuntimeError, 'regular files'):
                consumer._prepared_oracle()
        hard = self.root / 'manifest-hardlink'
        os.link(self.manifest, hard)
        with (
            patch.dict(os.environ, self.environment),
            patch.object(subprocess, 'check_output', side_effect=AssertionError('premature process')),
            patch.object(Path, 'chmod', side_effect=AssertionError('premature executable mode'))
        ):
            with self.assertRaisesRegex(RuntimeError, 'single-link'):
                consumer._prepared_oracle()


if __name__ == '__main__':
    unittest.main()

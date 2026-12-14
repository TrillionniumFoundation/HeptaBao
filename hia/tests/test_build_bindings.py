"""Native bundle input-custody controls; fixtures do not claim compilation."""
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest

from hia.tools.build import _check_file_bindings


class NativeBuildBindingTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='heptabao-build-custody-')
        self.addCleanup(self.directory.cleanup)
        self.base = Path(self.directory.name)
        self.root = self.base / 'project'
        (self.root / 'hia/src').mkdir(parents=True)
        self.manifest = b'{"fixture":"manifest custody only"}\n'
        self.manifest_path = self.root / 'hia/project.json'
        self.manifest_path.write_bytes(self.manifest)
        self.source = self.root / 'hia/src/custody.hepta'
        self.raw = b'# Custody fixture; no native compilation is asserted.\n'
        self.source.write_bytes(self.raw)
        self.identity = {'path': str(self.source), 'bytes': len(self.raw),
                         'sha256': sha256(self.raw).hexdigest()}

    def test_unchanged_sources_can_be_shared_by_multiple_modules(self):
        _check_file_bindings(self.root, self.manifest, [self.identity, dict(self.identity)])

    def test_changed_manifest_is_refused_before_receipt_publication(self):
        self.manifest_path.write_bytes(self.manifest + b'\n')
        with self.assertRaisesRegex(ValueError, 'manifest changed'):
            _check_file_bindings(self.root, self.manifest, [self.identity])

    def test_changed_linked_source_is_refused(self):
        self.source.write_bytes(self.raw + b'changed')
        with self.assertRaisesRegex(ValueError, 'source changed'):
            _check_file_bindings(self.root, self.manifest, [self.identity])

    def test_modules_cannot_claim_different_snapshots_of_one_source(self):
        other = {**self.identity, 'sha256': sha256(b'different input').hexdigest()}
        with self.assertRaisesRegex(ValueError, 'different source snapshots'):
            _check_file_bindings(self.root, self.manifest, [self.identity, other])

    def test_nonproject_sources_are_not_admitted_even_when_bytes_match(self):
        outside = self.base / 'outside.hepta'
        outside.write_bytes(self.raw)
        identity = {**self.identity, 'path': str(outside)}
        with self.assertRaisesRegex(ValueError, 'outside the project'):
            _check_file_bindings(self.root, self.manifest, [identity])


if __name__ == '__main__':
    unittest.main()

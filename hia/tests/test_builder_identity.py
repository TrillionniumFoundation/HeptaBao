"""Admission and linked source identities must bind the same ordered bytes."""
from hashlib import sha256
from pathlib import Path
import unittest
from hia.tools.build_cli import _require_source_identity


class BuildSourceIdentityTests(unittest.TestCase):
    def setUp(self):
        self.raw = {Path('/synthetic/command.hepta'): b'command-source\n',
                    Path('/synthetic/domain.hepta'): b'domain-source\n'}
        self.identities = [{'path': str(path), 'sha256': sha256(raw).hexdigest(), 'bytes': len(raw)}
                           for path, raw in self.raw.items()]

    def test_matching_ordered_captured_sources_are_admitted(self):
        _require_source_identity(self.raw, self.identities)

    def test_each_binding_dimension_is_required(self):
        for key, value in [('path', '/synthetic/different.hepta'), ('bytes', 0), ('sha256', '0'*64)]:
            changed = [dict(row) for row in self.identities]
            changed[0][key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                _require_source_identity(self.raw, changed)

    def test_missing_extra_and_reordered_inputs_are_refused(self):
        for changed in (self.identities[:1], self.identities + [self.identities[0]],
                        list(reversed(self.identities))):
            with self.assertRaises(ValueError):
                _require_source_identity(self.raw, changed)

    def test_distinct_captured_contents_require_distinct_bindings(self):
        changed = dict(self.raw)
        changed[next(iter(changed))] += b'\n'
        with self.assertRaises(ValueError):
            _require_source_identity(changed, self.identities)


if __name__ == '__main__':
    unittest.main()

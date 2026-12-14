"""Evidence-copy custody regressions; these fixtures are not compiler passes."""
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest

from hia.tools.bootstrap_cli import _read_nested_evidence


class BootstrapEvidenceCustodyTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="heptabao-evidence-custody-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.original = self.root / "original.json"
        self.raw = b'{"fixture":"evidence bytes only, not a qualification"}\n'
        self.original.write_bytes(self.raw)
        self.copy = self.root / "nested-qualification.json"
        self.report = {"nested_report": str(self.original),
                       "nested_report_sha256": sha256(self.raw).hexdigest()}
        self.cold = self.root / "cold.json"
        self.cold.write_text(json.dumps(self.report))

    def test_exact_copy_survives_original_removal_without_rewriting_report(self):
        before = self.cold.read_bytes()
        self.assertEqual((self.original, self.raw),
                         _read_nested_evidence(self.cold, self.report, reused=True))
        self.copy.write_bytes(self.raw)
        self.original.unlink()
        self.assertEqual((self.copy, self.raw),
                         _read_nested_evidence(self.cold, self.report, reused=True))
        self.assertEqual(before, self.cold.read_bytes())

    def test_changed_copy_is_refused_even_when_the_original_is_available(self):
        self.copy.write_bytes(self.raw + b"changed")
        with self.assertRaisesRegex(ValueError, "hash differs"):
            _read_nested_evidence(self.cold, self.report, reused=True)
        self.assertEqual(self.raw, self.original.read_bytes())

    def test_missing_evidence_cannot_be_reconstructed_from_hashes(self):
        self.original.unlink()
        with self.assertRaises(FileNotFoundError):
            _read_nested_evidence(self.cold, self.report, reused=True)
        self.assertFalse(self.copy.exists())

    def test_fresh_replay_cannot_select_a_reused_copy(self):
        self.copy.write_bytes(self.raw)
        self.original.unlink()
        with self.assertRaises(FileNotFoundError):
            _read_nested_evidence(self.cold, self.report, reused=False)


if __name__ == "__main__":
    unittest.main()

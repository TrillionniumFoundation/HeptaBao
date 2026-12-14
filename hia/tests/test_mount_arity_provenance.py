"""Keep the mount CFG extraction source-bound and within the admitted arity."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
import json
import re
import unittest
from hia.tools.toolchain import REPOSITORY_ROOT

EVIDENCE = REPOSITORY_ROOT / "hia/evidence/mount-arity-refactor"
SPEC = importlib.util.spec_from_file_location(
    "heptabao_mount_arity_provenance", EVIDENCE / "verify_source.py")
PROVENANCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROVENANCE)


class MountArityProvenanceTests(unittest.TestCase):
    def test_complete_original_graph_and_public_calls_survive_extraction(self):
        provenance = json.loads((EVIDENCE / "provenance.json").read_bytes())
        report = PROVENANCE.review(REPOSITORY_ROOT, provenance)
        self.assertTrue(report["original_source_reconstructed_exactly"])
        self.assertTrue(report["all_original_function_signatures_unchanged"])
        self.assertTrue(report["all_original_mount_route_callsites_unchanged"])
        self.assertGreater(report["graphs"]["before"]["maximum"]["block"], 16)
        self.assertLessEqual(max(report["graphs"]["after"]["maximum"].values()), 16)
        self.assertFalse(report["toolchain_or_application_limit_changed"])
        self.assertFalse(report["full_service_selfhost_compilation_claimed"])

    def test_validation_change_cannot_hide_behind_an_updated_candidate_hash(self):
        provenance = json.loads((EVIDENCE / "provenance.json").read_bytes())
        after = (REPOSITORY_ROOT / "hia/src/mount.hepta").read_bytes()
        helper = PROVENANCE.function(after, "mount_route_row_validate")
        opposites = {b"eq": b"ne", b"ne": b"eq", b"lt": b"ge",
                     b"le": b"gt", b"gt": b"le", b"ge": b"lt"}
        changed, count = re.subn(
            rb"compare\.(eq|ne|lt|le|gt|ge)\(",
            lambda match: b"compare." + opposites[match[1]] + b"(",
            helper.group(), count=1)
        self.assertEqual(count, 1)
        altered = after[:helper.start()] + changed + after[helper.end():]
        control = deepcopy(provenance)
        control["after_sha256"] = sha256(altered).hexdigest()
        with self.assertRaisesRegex(ValueError, "Original route cannot be reconstructed"):
            PROVENANCE.reconstruct_before(altered, control)


if __name__ == "__main__":
    unittest.main()

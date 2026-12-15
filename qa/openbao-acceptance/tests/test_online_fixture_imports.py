"""Online-auth entry points load their repository client in a fresh process."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class OnlineFixtureImports(unittest.TestCase):
    def test_direct_online_entry_points_without_pythonpath(self):
        root = Path(__file__).resolve().parents[1]
        environment = dict(os.environ)
        environment.pop("PYTHONPATH", None)
        environment.pop("PYTHONHOME", None)
        with tempfile.TemporaryDirectory(prefix="heptabao-cli-import-") as directory:
            for name in ("kubernetes_online.py", "online_auth_ha.py"):
                with self.subTest(entry_point=name):
                    result = subprocess.run(
                        [sys.executable, "-B", str(root / name), "--help"],
                        cwd=directory, env=environment, capture_output=True,
                        text=True, timeout=5,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("--binary", result.stdout)
                    self.assertIn("--output", result.stdout)


if __name__ == "__main__":
    unittest.main()

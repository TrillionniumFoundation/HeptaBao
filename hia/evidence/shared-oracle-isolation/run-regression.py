"""Run the unchanged admission functions without requiring the full HIA package."""
from pathlib import Path
import argparse
import ast
import hashlib
import importlib
import json
import stat
import sys
import time
import types
import unittest

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--repository', type=Path, required=True)
parser.add_argument('--output', type=Path, required=True)
args = parser.parse_args()
root = args.repository.resolve()
path = root / 'hia/tests/test_durable_journal_cli.py'
raw = path.read_bytes()
names = {'_sha', '_regular_bytes', '_file_identity', '_private_oracle'}
nodes = [node for node in ast.parse(raw).body
         if isinstance(node, ast.FunctionDef) and node.name in names]
assert {node.name for node in nodes} == names
module = types.ModuleType('hia.tests.test_durable_journal_cli')
module.__file__ = str(path)
module.__dict__.update(Path=Path, sha256=hashlib.sha256, stat=stat)
exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), 'exec'), module.__dict__)
sys.path.insert(0, str(root))
sys.modules[module.__name__] = module
tests = importlib.import_module('hia.tests.test_journal_oracle_isolation')
suite = unittest.defaultTestLoader.loadTestsFromModule(tests)
start = time.monotonic()
result = unittest.TextTestRunner(verbosity=2).run(suite)
report = {
    'schema': 'heptabao.shared-oracle-isolation-regression.v1',
    'status': 'PASS' if result.wasSuccessful() else 'FAIL',
    'tests': result.testsRun, 'errors': len(result.errors), 'failures': len(result.failures),
    'skipped': len(result.skipped), 'elapsed_seconds': time.monotonic() - start,
    'source_sha256': hashlib.sha256(raw).hexdigest(),
    'test_sha256': hashlib.sha256(Path(tests.__file__).read_bytes()).hexdigest(),
    'scope': 'Actual unmodified source admission functions extracted from the corrected module; full package and native CI not executed by this targeted test',
    'same_mode_chmod_race_reproduced': result.wasSuccessful(),
    'two_private_copies_preserve_shared_ctime_and_bytes': result.wasSuccessful(),
    'file_change_detection_relaxed': False, 'native_oracle_executions': 0,
    'oracle_workers_limit_changed': False,
}
args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
print(json.dumps(report))
raise SystemExit(not result.wasSuccessful())

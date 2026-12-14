"""Run the unchanged mounted-routing tests and capture ordered observations."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import argparse
import io
import json
import os
import subprocess
import sys
import time
import unittest

sys.dont_write_bytecode = True
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--repository', required=True, type=Path)
parser.add_argument('--output', required=True, type=Path)
args = parser.parse_args()
root = args.repository.resolve()
sys.path.insert(0, str(root))
from hia.tools.native import NativeModule
from hia.tools.toolchain import verify_toolchain

names = [
    'hia.tests.test_mount', 'hia.tests.test_mount_rust_differential',
    'hia.tests.test_mount_store', 'hia.tests.test_mount_store_rust_differential',
    'hia.tests.test_service_core.ServiceCoreNativeTests.test_complete_operations_and_canonical_outputs',
    'hia.tests.test_service_core.ServiceCoreNativeTests.test_core_native_full_state_parity_and_service_owned_erasure',
    'hia.tests.test_service_core.ServiceCoreNativeTests.test_each_component_wire_refusal_rolls_back_all_operational_states',
]
counts = Counter()
digest = sha256()
native_modules = []
core_calls = []
original_call_many = NativeModule.call_many
original_reference = NativeModule.reference
original_init = NativeModule.__init__


def stable(value):
    if isinstance(value, (bytes, bytearray)):
        return {'bytes': len(value), 'sha256': sha256(value).hexdigest()}
    if isinstance(value, (list, tuple)):
        return [stable(item) for item in value]
    if isinstance(value, dict):
        return {key: stable(value[key]) for key in sorted(value)}
    return value


def observed_init(self, *values, **keywords):
    original_init(self, *values, **keywords)
    native_modules.append({'core_sha256': self.program.sha256,
                           'sources': self.sources,
                           'artifact_sha256': self.receipt['artifact_sha256']})


def observed_call_many(self, cases, **keywords):
    observed = original_call_many(self, cases, **keywords)
    for case, result in zip(cases, observed):
        counts[case['function']] += 1
        digest.update(json.dumps(stable([case, result]), sort_keys=True,
                                 separators=(',', ':')).encode() + b'\n')
    return observed


def observed_reference(self, function, arguments, **keywords):
    observed = original_reference(self, function, arguments, **keywords)
    core_calls.append({'function': function, 'result': observed['result'],
                       'resources': observed['observation'].get('resources'),
                       'budget': keywords.get('max_steps', 1000000),
                       'observation_sha256': sha256(json.dumps(stable(observed),
                           sort_keys=True, separators=(',', ':')).encode()).hexdigest()})
    return observed


NativeModule.__init__ = observed_init
NativeModule.call_many = observed_call_many
NativeModule.reference = observed_reference
toolchain = verify_toolchain()
source_paths = [root / 'hia/src' / (name + '.hepta') for name in
    ('domain', 'token', 'token_store', 'identity', 'namespace', 'policy',
     'policy_store', 'mount', 'mount_store', 'kv', 'telemetry', 'operator',
     'service_request_registry', 'service_core')]
source_paths += [root / 'crates/heptabao-mount-router/src/lib.rs',
                 root / 'crates/heptabao-domain/src/lib.rs']
identities = {str(p.relative_to(root)): sha256(p.read_bytes()).hexdigest() for p in source_paths}
log = io.StringIO()
started = time.monotonic()
result = unittest.TextTestRunner(stream=log, verbosity=2).run(
    unittest.defaultTestLoader.loadTestsFromNames(names))
report = {
    'schema': 'heptabao.mount-arity.original-regressions.v1',
    'passed': result.wasSuccessful(), 'tests': result.testsRun,
    'skips': result.skipped, 'errors': result.errors, 'failures': result.failures,
    'elapsed_seconds': time.monotonic() - started, 'toolchain': toolchain,
    'repository_head': subprocess.check_output(['git', 'rev-parse', 'HEAD'],
                                              cwd=root, text=True).strip(),
    'source_sha256': identities, 'native_modules': native_modules,
    'native_calls': dict(counts), 'ordered_input_output_sha256': digest.hexdigest(),
    'core_calls': core_calls,
    'original_test_files_modified': False,
    'source_unchanged_during_validation': all(sha256(p.read_bytes()).hexdigest() ==
        identities[str(p.relative_to(root))] for p in source_paths),
}
args.output.mkdir(parents=True, exist_ok=False)
(args.output / 'tests.log').write_text(log.getvalue())
(args.output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
print(log.getvalue())
print(json.dumps({key: report[key] for key in ('passed', 'tests', 'skips', 'errors',
      'failures', 'elapsed_seconds', 'native_calls', 'ordered_input_output_sha256',
      'source_unchanged_during_validation')}, sort_keys=True))
if not result.wasSuccessful() or result.skipped or not report['source_unchanged_during_validation']:
    raise SystemExit(1)

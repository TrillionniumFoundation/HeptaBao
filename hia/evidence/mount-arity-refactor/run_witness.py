"""Compare the standalone explicit-borrow control with unchanged mount tests.

Every test invocation executes an ELF with an empty PATH. Existing Rust
oracles and Core assertions remain in their original test modules.
"""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import argparse
import io
import json
import struct
import subprocess
import sys
import time
import unittest

parser = argparse.ArgumentParser(description=__doc__)
for name in ('repository', 'witness', 'output'):
    parser.add_argument('--' + name, required=True, type=Path)
args = parser.parse_args()
sys.dont_write_bytecode = True
sys.path.insert(0, str(args.repository.resolve()))
from hia.tools.native import NativeModule
from hia.tools.toolchain import verify_toolchain
from hia.tests import test_mount as fixtures
from hia.tests import test_mount_rust_differential as differential

elf = args.witness / 'explicit-control.elf'
image = elf.read_bytes()
build = json.loads((args.witness / 'build.json').read_bytes())
original_call_many = NativeModule.call_many
original_reference = NativeModule.reference
original_oracle_init = differential.MountRustOracle.__init__
counts = Counter()
digest = sha256()
core_observations = []
rust_identities = []
original_rust_tests = []
max_frame = 0
elapsed_elf_ns = 0


def packet(arguments):
    return struct.pack('<4s4I', b'HMC1', *(len(value) for value in arguments)) + b''.join(arguments)


def run_elf(raw):
    global elapsed_elf_ns
    if len(raw) > 1048576:
        raise AssertionError('A fixture exceeds the declared combined transport domain')
    started = time.monotonic_ns()
    actual = subprocess.run([str(elf)], input=raw, capture_output=True, env={'PATH': ''}, timeout=5)
    elapsed_elf_ns += time.monotonic_ns() - started
    if (actual.returncode, actual.stderr) != (0, b''):
        raise AssertionError(('ELF execution did not return a response', actual.returncode, actual.stderr))
    return actual.stdout


def observed_call_many(self, cases, **keywords):
    global max_frame
    results = original_call_many(self, cases, **keywords)
    for case, observed in zip(cases, results):
        if case['function'] != 'mount_route':
            continue
        raw = packet(case['arguments'])
        expected = struct.pack('<II', observed['result'], len(observed['arguments'][3])) + observed['arguments'][3]
        actual = run_elf(raw)
        if actual != expected:
            raise AssertionError(('Complete ELF status/output differs', sha256(raw).hexdigest(),
                                  sha256(expected).hexdigest(), sha256(actual).hexdigest()))
        max_frame = max(max_frame, len(raw))
        counts[str(observed['result'])] += 1
        digest.update(struct.pack('<II', len(raw), len(actual)) + raw + actual)
    return results


def observed_reference(self, function, arguments, **keywords):
    result = original_reference(self, function, arguments, **keywords)
    core_observations.append({'function': function, 'result': result['result'],
                              'resources': result['observation']['resources'],
                              'max_steps': keywords.get('max_steps', 1000000)})
    return result


def observed_oracle_init(self, *values, **keywords):
    original_oracle_init(self, *values, **keywords)
    rust_identities.append(self.identity)
    work = Path(self._temporary.name)
    target = work / 'original-tests'
    command = [str(self.rustc), '--edition=2024', '--test', '-A', 'dead_code',
               str(work / 'main.rs'), '-o', str(target)]
    compiled = subprocess.run(command, capture_output=True, text=True, timeout=60)
    if compiled.returncode:
        raise AssertionError('Original Rust test compilation failed: ' + compiled.stderr)
    result = subprocess.run([str(target)], capture_output=True, text=True, timeout=5)
    original_rust_tests.append({'returncode': result.returncode, 'stdout': result.stdout,
                               'stderr': result.stderr, 'executable_sha256': sha256(target.read_bytes()).hexdigest()})
    if result.returncode or '3 passed; 0 failed' not in result.stdout:
        raise AssertionError('Original Rust regressions failed')


NativeModule.call_many = observed_call_many
NativeModule.reference = observed_reference
differential.MountRustOracle.__init__ = observed_oracle_init
log = io.StringIO()
started = time.monotonic_ns()
suite = unittest.defaultTestLoader.loadTestsFromNames([
    'hia.tests.test_mount', 'hia.tests.test_mount_rust_differential'])
result = unittest.TextTestRunner(stream=log, verbosity=2).run(suite)

# Execute the complete test framer in independent Core with its existing
# 1,000,000-step budget, including successful owned sorting and failed routes.
framer_observations = []
rows = [('a', 'root', '/', None, True, 1), ('b', 'root', '/secret', 'plug', True, (1 << 64) - 1)]
duplicate = [*rows, ('c', 'root', '/secret', None, False, 2)]
small = [
    [fixtures.mount_table_wire(rows), b'root', b'/secret/item', b'\xa5' * 48],
    [fixtures.mount_table_wire(duplicate), b'root', b'/', b'\xa5' * 48],
    [fixtures.mount_table_wire(rows), b'absent', b'/', b'\xa5' * 48],
    [b'', b'', b'', b''],
    [fixtures.mount_table_wire(rows), b'root', b'/', b''],
]
with NativeModule([args.witness / 'explicit-control.hepta'], exports=('command',)) as native:
    for arguments in small:
        raw = packet(arguments)
        reference = native.reference('command', [raw, bytearray(b'\x5a' * 1024), bytearray()], max_steps=1000000)
        output = reference['arguments'][1][:reference['result']]
        if output != run_elf(raw):
            raise AssertionError('Framed Core and standalone ELF differ')
        resources = reference['observation']['resources']
        if (resources['live_owners'] or resources['live_bytes'] or resources['live_local_loans']
                or resources['allocations'] != resources['frees']
                or resources['owners_created'] != resources['owners_dropped']
                or resources['loans_started'] != resources['loans_ended']):
            raise AssertionError('Framed Core leaked resources')
        framer_observations.append({'frame_sha256': sha256(raw).hexdigest(), 'bytes': len(raw),
                                   'output_sha256': sha256(output).hexdigest(), 'resources': resources})

if elf.read_bytes() != image:
    raise AssertionError('Executable changed during verification')
if sha256((args.repository / 'hia/src/mount.hepta').read_bytes()).hexdigest() != build['candidate_mount_sha256']:
    raise AssertionError('Frozen canonical mount changed during verification')
report = {
    'schema': 'heptabao.mount-arity.standalone-cross-backend.v1',
    'passed': result.wasSuccessful(), 'tests': result.testsRun, 'skips': result.skipped,
    'errors': [{'test': str(test), 'traceback': trace} for test, trace in result.errors],
    'failures': [{'test': str(test), 'traceback': trace} for test, trace in result.failures],
    'canonical_mount_sha256': build['candidate_mount_sha256'],
    'control_core_sha256': build['observations'][-1]['core_sha256'],
    'elf_sha256': sha256(image).hexdigest(), 'elf_bytes': len(image),
    'test_source_sha256': {str(p.relative_to(args.repository)): sha256(p.read_bytes()).hexdigest()
        for p in (args.repository / 'hia/tests/test_mount.py',
                  args.repository / 'hia/tests/test_mount_rust_differential.py')},
    'status_counts': dict(counts), 'independent_elf_fixture_calls': sum(counts.values()),
    'ordered_full_frame_output_sha256': digest.hexdigest(), 'maximum_fixture_frame_bytes': max_frame,
    'core_observations': core_observations, 'framer_core_observations': framer_observations,
    'original_rust_identity': rust_identities, 'original_rust_regressions': original_rust_tests,
    'toolchain': verify_toolchain(), 'execution_timeout_seconds': 5,
    'core_max_steps': 1000000, 'elapsed_ns': time.monotonic_ns() - started,
    'elf_elapsed_ns': elapsed_elf_ns, 'transport_maximum_bytes': 1048576,
    'control_only_explicit_reborrow_calls': len(build['control_only_explicit_reborrows']),
    'canonical_source_changed': False, 'original_fixture_business_assertions_changed': False,
    'production_cli_or_full_service_claimed': False,
}
args.output.mkdir(parents=True, exist_ok=False)
(args.output / 'tests.log').write_text(log.getvalue())
(args.output / 'cross-backend.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
print(log.getvalue())
print(json.dumps({key: report[key] for key in ('passed', 'tests', 'independent_elf_fixture_calls',
      'maximum_fixture_frame_bytes', 'elf_sha256', 'status_counts')}))
if not result.wasSuccessful() or result.skipped:
    raise SystemExit(1)

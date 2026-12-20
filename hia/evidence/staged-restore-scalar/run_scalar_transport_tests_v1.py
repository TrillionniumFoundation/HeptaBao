"""Run the frozen two-image transport tests and preserve their actual outputs."""
from pathlib import Path
from hashlib import sha256
import json
import os
import sys
import time
import unittest
import zipfile

sys.dont_write_bytecode = True
TASK = Path(__file__).resolve().parent
BASE = TASK.parent
OUT = Path('/dev/shm/heptabao-3e83c36015e7-restore-scalar-permanent-v1')
REPO, TEMP = OUT / 'candidate', OUT / 'temporary'
OUT.mkdir(mode=0o700)
TEMP.mkdir(mode=0o700)
sources = {}


def capture(root, names):
    for name in names:
        source = root / name
        raw = source.read_bytes()
        target = REPO / name
        if target.exists() and target.read_bytes() != raw:
            raise ValueError('Conflicting integrated source: ' + name)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        sources[str(source)] = {'destination': name, 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}


capture(TASK / 'candidate', [
    'hia/journal/generate_durable_journal.py', 'hia/journal/durable_journal_policy.hepta',
    'hia/tools/toolchain.py'])
capture(BASE / 'staged_restore_policy_work/generation2', [
    'hia/journal/generate_durable_restore.py', 'hia/journal/generate_durable_journal.py',
    'hia/journal/durable_restore_policy.hepta'])
capture(TASK / 'scalar_generation1', [
    'hia/journal/generate_durable_restore_transport.py',
    'hia/journal/durable_restore_transport_program.py',
    'hia/journal/durable_restore_transport.hepta',
    'hia/journal/durable_restore_transport.authoring.json',
    'hia/tests/restore_transport_review.py', 'hia/tests/restore_transport_native_support.py',
    'hia/tests/test_restore_transport.py', 'hia/tests/restore_sha256_native_support.py',
    'hia/tests/fixtures/restore_transport_oracle.S'])
capture(BASE / 'root_restore_work', ['hia/journal/build_durable_restore_cli.py'])
capture(BASE / 'restore_profile_work/candidate', [
    'hia/tests/journal_transport_review.py', 'hia/tests/journal_transport_observer_child.py'])
(OUT / 'integrated-source-custody.json').write_text(json.dumps(sources, sort_keys=True, indent=2) + '\n')
os.environ.update({
    'HEPTABAO_HIA_TOOLCHAIN': str(BASE / 'load_transport_work/local-toolchain-a4'),
    'HEPTABAO_HIA_COMPILER': str(BASE / 'load_transport_work/native-inputs-v1/B3.image.bin'),
    'HEPTABAO_HIA_COLD_REPORT': str(BASE / 'load_transport_work/native-inputs-v1/cold.json'),
    'TMPDIR': str(TEMP), 'PYTHONDONTWRITEBYTECODE': '1',
})
sys.path.insert(0, str(REPO))
from hia.tests import test_restore_transport as tests


class PreserveResult(unittest.TextTestResult):
    def stopTest(self, test):
        super().stopTest(test)
        work = getattr(test, 'work', None)
        if work is not None and work.exists():
            with zipfile.ZipFile(OUT / 'test-evidence.zip', 'w', compression=zipfile.ZIP_DEFLATED) as archive:
                for path in sorted(work.rglob('*')):
                    if path.is_file():
                        archive.write(path, str(path.relative_to(work)))


started = time.monotonic()
result = unittest.TextTestRunner(verbosity=2, resultclass=PreserveResult).run(
    unittest.defaultTestLoader.loadTestsFromTestCase(tests.RestoreTransportTests))
report = {
    'schema': 'heptabao.restore-scalar-transport-permanent.v1',
    'status': 'PASS' if result.wasSuccessful() else 'FAIL',
    'tests_run': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
    'wall_seconds': time.monotonic() - started,
    'source_custody': sources, 'observation': tests.qualification_observation(),
    'case_limits_and_deadlines_unchanged': True,
    'fresh_cold_qualification_claimed': False,
    'scope': 'Four permanent transport tests:69 actual native packer calls plus52 extracted-kernel calls. Filesystem session qualification remains separate.',
}
archive = OUT / 'test-evidence.zip'
if archive.exists():
    raw = archive.read_bytes()
    report['evidence_archive'] = {'path': str(archive), 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
for source, value in sources.items():
    if sha256(Path(source).read_bytes()).hexdigest() != value['sha256']:
        raise ValueError('Integrated source changed: ' + source)
(OUT / 'result.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
print(json.dumps({k: v for k, v in report.items() if k not in ('source_custody', 'observation')}, sort_keys=True))
raise SystemExit(not result.wasSuccessful())

"""Run the unchanged 180-second permanent module against isolated exact inputs."""
import argparse
import gzip
import hashlib
import importlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path('/dev/shm/heptabao-3e83c36015e7-finish-permanent-candidate-v1')
OUT = ROOT / 'finish_restore_root_work/hia/evidence/finish-restore/permanent-policy-generation2'


def save(name, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
    path = OUT / name
    path.write_bytes(gzip.compress(raw, mtime=0) if name.endswith('.gz') else raw)
    return {'path': str(path), 'bytes': path.stat().st_size,
            'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}


def child():
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(SOURCE))
    module = importlib.import_module('hia.tests.test_journal_finish_restore_policy')
    result = None
    try:
        suite = unittest.defaultTestLoader.loadTestsFromModule(module)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
    finally:
        observation = module.qualification_observation()
        observation['actual_unittest_result'] = None if result is None else {
            'tests_run': result.testsRun, 'successful': result.wasSuccessful(),
            'failures': [{'test': str(test), 'traceback': tb} for test, tb in result.failures],
            'errors': [{'test': str(test), 'traceback': tb} for test, tb in result.errors],
            'skipped': [{'test': str(test), 'reason': reason} for test, reason in result.skipped]}
        print(json.dumps({'observation': save('observation.json.gz', observation)}, sort_keys=True), flush=True)
    return 0 if result is not None and result.wasSuccessful() else 1


def parent():
    OUT.mkdir(parents=True, exist_ok=False)
    env = os.environ.copy()
    env.update(PYTHONDONTWRITEBYTECODE='1', TMPDIR='/dev/shm',
        HEPTABAO_HIA_TOOLCHAIN=str(ROOT / 'load_transport_work/local-toolchain-a4'),
        HEPTABAO_HIA_COMPILER=str(ROOT / 'load_transport_work/native-inputs-v1/B3.image.bin'),
        HEPTABAO_HIA_COLD_REPORT=str(ROOT / 'load_transport_work/native-inputs-v1/cold.json'))
    input_files = {str(path.relative_to(SOURCE)): {'bytes': path.stat().st_size,
        'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
        for path in sorted(SOURCE.rglob('*')) if path.is_file()}
    save('inputs.json', {'source_root': str(SOURCE), 'files': input_files,
        'isolated_source_closure_not_full_candidate_CI': True})
    start = time.monotonic()
    process = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), '--child'],
        cwd=SOURCE, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=180)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(process.pid, signal.SIGTERM)
        try:
            stdout, stderr = process.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            stdout, stderr = process.communicate()
    elapsed = time.monotonic() - start
    (OUT / 'stdout.txt').write_bytes(stdout)
    (OUT / 'stderr.txt').write_bytes(stderr)
    unchanged = all((SOURCE / name).is_file() and
        hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() == record['sha256']
        for name, record in input_files.items())
    report = {'schema': 'heptabao.finish-permanent-policy-module-run.v1',
        'status': 'PASS' if process.returncode == 0 and not timed_out and unchanged else 'FAIL',
        'exit_code': process.returncode, 'timed_out': timed_out, 'elapsed_seconds': elapsed,
        'module_deadline_seconds': 180, 'cleanup_seconds': 3,
        'source_inputs_unchanged': unchanged, 'source_file_count': len(input_files),
        'ordinary_builder_invoked_by_actual_unittest_module': True,
        'fresh_cold_bootstrap_claimed': False, 'full_candidate_ci_claimed': False,
        'whole_product_completion_claimed': False,
        'outputs': {p.name: {'bytes': p.stat().st_size,
            'sha256': hashlib.sha256(p.read_bytes()).hexdigest()}
            for p in sorted(OUT.iterdir()) if p.is_file()}}
    print(json.dumps(report, sort_keys=True), flush=True)
    save('run.json', report)
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--child', action='store_true')
    arguments = parser.parse_args()
    raise SystemExit(child() if arguments.child else parent())

"""Fresh isolated reference compilation; no production source modification."""
from pathlib import Path
import hashlib
import json
import os
import subprocess
import sys
import time

payload = json.load(sys.stdin)
base = Path('/home/qq/heptabao-hia-3e83c36015e7-20261214')
out = base / 'finish-restore-original-v1'
out.mkdir(mode=0o700)
tmp = out / 'tmp'; tmp.mkdir(mode=0o700)
for name, item in payload.items():
    assert name in ('journal_rust_oracle.py', 'durable_journal_rust_oracle.rs')
    raw = item['source'].encode()
    assert len(raw) == item['bytes'] and hashlib.sha256(raw).hexdigest() == item['sha256']
    assert hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == item['git_blob']
    (out / name).write_bytes(raw)
fd = os.open(tmp / 'probe', os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
try:
    os.posix_fallocate(fd, 0, 128 << 20); os.fsync(fd)
    assert os.fstat(fd).st_blocks * 512 >= 128 << 20
finally:
    os.close(fd); (tmp / 'probe').unlink()
compiler = Path('/home/qq/.rustup/toolchains/1.98.0-x86_64-unknown-linux-gnu/bin/rustc')
assert hashlib.sha256(compiler.read_bytes()).hexdigest() == '3690cc576ede140504698405d5d8fa3826aaadbe71699c6c4ed0a565d6f493e2'
argv = ['/usr/bin/python3', str(out / 'journal_rust_oracle.py'), '--repo',
        str(base / 'journal-qualified-e947/HeptaBao'), '--rustc', str(compiler),
        '--registry-cache', str(base / 'durable-journal-vendor-proof-v4/registry-archives'),
        '--label', 'finish-restore-v1']
env = {**os.environ, 'TMPDIR': str(tmp), 'CARGO_BUILD_JOBS': '1',
       'RUST_TEST_THREADS': '1', 'PYTHONDONTWRITEBYTECODE': '1'}
receipt = {'status': 'RUNNING', 'argv': argv, 'TMPDIR': str(tmp),
    'temporary_storage_actual_reservation_bytes': 128 << 20,
    'CARGO_BUILD_JOBS': '1', 'RUST_TEST_THREADS': '1',
    'fresh_original_reference_producer': True, 'candidate_bound_full_CI_producer': False,
    'original_backend_method_bodies_modified': False, 'original_source_tree_modified': False,
    'test_only_private_read_bridge_appended_to_build_clone': True, 'original_wire_unbuffered': True,
    'sources': {name: {key: item[key] for key in ('bytes', 'sha256', 'git_blob')}
                for name, item in payload.items()}}
def save():
    (out / 'execution-receipt.json').write_text(json.dumps(receipt, sort_keys=True, indent=2) + '\n')
save()
print(json.dumps({'stage': 'fresh-original-finish-producer-starting', 'output': str(out)}), flush=True)
start = time.monotonic()
try:
    with (out / 'producer.log').open('xb') as log:
        result = subprocess.run(argv, env=env, cwd=out, stdout=log, stderr=subprocess.STDOUT, timeout=840)
    receipt.update(status='PASS' if result.returncode == 0 else 'FAIL',
                   returncode=result.returncode, elapsed_seconds=time.monotonic() - start)
    if result.returncode == 0:
        data = json.loads((out / 'oracle-identity.json').read_bytes())
        assert data['original_backend_tests_passed'] == 3 and data['original_prefix_exact']
        assert all(name in data['methods'] for name in
            ('FileBackend::finish_restore', 'FileBackend::staged_restore_replacement', 'FileBackend::staged_restore_commitments'))
        receipt.update(executable=data['executable'], original_backend_tests_passed=3,
                       identity_sha256=hashlib.sha256((out / 'oracle-identity.json').read_bytes()).hexdigest())
except BaseException as error:
    receipt.update(status='FAIL', error=repr(error), elapsed_seconds=time.monotonic() - start)
    raise
finally:
    save(); print(json.dumps(receipt, sort_keys=True), flush=True)
if result.returncode:
    print((out / 'producer.log').read_text(errors='replace')[-12000:], flush=True)
raise SystemExit(result.returncode)

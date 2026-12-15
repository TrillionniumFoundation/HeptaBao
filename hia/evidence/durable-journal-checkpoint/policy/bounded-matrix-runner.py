"""Run one unmodified policy fixture under the existing 180s/5s limits."""
from pathlib import Path
import argparse, ctypes, hashlib, json, os, resource, signal, subprocess, sys, time

parser = argparse.ArgumentParser()
parser.add_argument('--receipt', type=Path, required=True)
parser.add_argument('command', nargs=argparse.REMAINDER)
args = parser.parse_args()
if args.command and args.command[0] == '--':
    args.command.pop(0)
assert args.command and not args.receipt.exists()
log = args.receipt.with_suffix('.log')
report = {'schema': 'heptabao.checkpoint-policy-bounded-process.v1',
          'command': args.command, 'cwd': str(Path.cwd()),
          'runtime_limit_seconds': 180, 'worker_reap_seconds': 5,
          'additional_address_space_limit_bytes': 2 * 1024**3,
          'status': 'RUNNING'}
started = time.monotonic()
parent = os.getpid()

def child_limits():
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3, 2 * 1024**3))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), 'Cannot bind child lifetime')
    if os.getppid() != parent:
        os._exit(125)

process = None
try:
    with log.open('xb') as output:
        process = subprocess.Popen(args.command, stdout=output, stderr=subprocess.STDOUT,
            env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'), start_new_session=True,
            preexec_fn=child_limits)
        report['pid'] = process.pid
        deadline = started + 180
        while os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(args.command, 180)
            time.sleep(0.02)
        report['status'] = 'COMPLETED'
except BaseException as error:
    report.update(status='PROCESS_ERROR', error=repr(error))
finally:
    if process is not None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        report['returncode'] = process.wait(timeout=5)
    report['elapsed_seconds'] = time.monotonic() - started
    if log.exists():
        raw = log.read_bytes()
        report['log'] = {'path': str(log.resolve()), 'bytes': len(raw),
                         'sha256': hashlib.sha256(raw).hexdigest()}
        print(raw.decode(errors='replace'), end='')
    args.receipt.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(report), flush=True)
sys.exit(0 if report['status'] == 'COMPLETED' and report.get('returncode') == 0 else 1)

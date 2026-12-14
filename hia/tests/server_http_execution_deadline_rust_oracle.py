"""The original HTTP response-reserve function with real std::time::Instant.

The complete function and its original regression test are extracted verbatim.
The adapter constructs each Instant from one real origin plus a full u64
nanosecond offset. It never substitutes Instant, samples an artificial clock,
reimplements the reserve arithmetic, or narrows an offset to signed/32 bits.
Actual clock acquisition and the production admit loop are outside this pure
function's scalar profile; no sleeping or mutex implementation is supplied.
"""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
ORIGINAL = ROOT / 'crates/heptabao-server/src/http.rs'
FUNCTION_START = b'fn execution_deadline_with_response_reserve(now: Instant, transport_deadline: Instant) -> Instant {'
FUNCTION_END = b'\nfn execute_service_request('
TEST_START = b'    #[test]\n    fn response_reserve_only_shortens_one_existing_absolute_budget() {'
TEST_END = b'    #[test]\n    fn bounded_read_denial_retains_original_transport_for_late_audit_and_tcp()'
U64_MAX = (1 << 64) - 1

MAIN = r'''
#![forbid(unsafe_code)]
use std::io::{self, BufRead, Write};
use std::time::{Duration, Instant};
include!("original_function.rs");
#[cfg(test)]
mod original_tests {
    use super::*;
    include!("original_regression.rs");
}
fn main() -> io::Result<()> {
    let origin = Instant::now();
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line?;
        let mut words = line.split_whitespace();
        let now: u64 = words.next().expect("now").parse().expect("u64 now");
        let deadline: u64 = words.next().expect("deadline").parse().expect("u64 deadline");
        assert!(words.next().is_none(), "exactly two scalar arguments");
        let now = origin.checked_add(Duration::from_nanos(now))
            .expect("platform Instant must represent admitted u64 nanosecond offset");
        let deadline = origin.checked_add(Duration::from_nanos(deadline))
            .expect("platform Instant must represent admitted u64 nanosecond offset");
        let result = execution_deadline_with_response_reserve(now, deadline);
        let offset = result.checked_duration_since(origin)
            .expect("original result must remain at or after shared origin");
        let offset = u64::try_from(offset.as_nanos()).expect("original result must fit u64");
        writeln!(out, "{offset}")?;
    }
    out.flush()
}
'''


def excerpt(source, start, end):
    if source.count(start) != 1 or source.count(end) != 1:
        raise RuntimeError('Original response-reserve source boundary is not unique')
    first, last = source.index(start), source.index(end)
    if last <= first:
        raise RuntimeError('Original response-reserve source boundaries moved')
    return source[first:last]


class ServerHttpExecutionDeadlineRustOracle:
    def __init__(self, rustc=None):
        selected = rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        if not selected:
            raise RuntimeError('Set HEPTABAO_RUSTC for the original HTTP execution deadline')
        self.rustc = Path(selected).resolve()
        self.temporary = tempfile.TemporaryDirectory(prefix='heptabao-execution-deadline-rust-')
        work = Path(self.temporary.name)
        try:
            original = ORIGINAL.read_bytes()
            function = excerpt(original, FUNCTION_START, FUNCTION_END)
            regression = excerpt(original, TEST_START, TEST_END)
            (work / 'original_function.rs').write_bytes(function)
            (work / 'original_regression.rs').write_bytes(regression)
            (work / 'main.rs').write_text(MAIN)
            self.executable, self.regression = work / 'oracle', work / 'original-tests'
            compilation = []
            for destination, options in ((self.executable, []), (self.regression, ['--test'])):
                command = [str(self.rustc), '--edition=2024', '-C', 'opt-level=2',
                           '-C', 'strip=symbols', *options, str(work / 'main.rs'),
                           '-o', str(destination)]
                process = subprocess.run(command, capture_output=True, text=True, timeout=60)
                compilation.append({'returncode': process.returncode, 'stderr': process.stderr})
                if process.returncode:
                    raise RuntimeError('Original response-reserve compilation failed: ' + process.stderr)
            if (ORIGINAL.read_bytes() != original
                    or (work / 'original_function.rs').read_bytes() != function
                    or (work / 'original_regression.rs').read_bytes() != regression):
                raise RuntimeError('Original response-reserve source changed during compilation')
            self.identity = {
                'source': str(ORIGINAL.relative_to(ROOT)),
                'source_sha256': sha256(original).hexdigest(),
                'function_sha256': sha256(function).hexdigest(),
                'regression_sha256': sha256(regression).hexdigest(),
                'complete_original_function_unchanged': True,
                'complete_original_regression_unchanged': True,
                'actual_std_instant_and_duration': True,
                'clock_substitution': False,
                'production_admit_loop_included': False,
                'profile': 'shared real Instant origin plus u64 nanoseconds',
                'rustc': subprocess.check_output([str(self.rustc), '--version'], text=True).strip(),
                'compiler_sha256': sha256(self.rustc.read_bytes()).hexdigest(),
                'adapter_sha256': sha256(MAIN.encode()).hexdigest(),
                'executable_sha256': sha256(self.executable.read_bytes()).hexdigest(),
                'regression_executable_sha256': sha256(self.regression.read_bytes()).hexdigest(),
                'compilation': compilation,
            }
        except BaseException:
            self.close()
            raise

    def batch(self, cases):
        cases = list(cases)
        for case in cases:
            if (type(case) not in (tuple, list) or len(case) != 2
                    or any(type(value) is not int or not 0 <= value <= U64_MAX for value in case)):
                raise ValueError('The scalar profile requires exactly two full u64 offsets')
        if not cases:
            return []
        wire = ''.join(f'{now} {deadline}\n' for now, deadline in cases)
        process = subprocess.run([str(self.executable)], input=wire,
                                 capture_output=True, text=True, timeout=30)
        if process.returncode:
            raise RuntimeError('Original response-reserve execution failed: ' + process.stderr)
        lines = process.stdout.splitlines()
        if len(lines) != len(cases):
            raise RuntimeError('Incomplete original response-reserve observations')
        results = [int(line) for line in lines]
        if any(not 0 <= value <= U64_MAX for value in results):
            raise RuntimeError('Original response-reserve result exceeds the scalar profile')
        return results

    def run_original_regression(self):
        command = [str(self.regression), '--exact',
                   'original_tests::response_reserve_only_shortens_one_existing_absolute_budget',
                   '--nocapture']
        process = subprocess.run(command, capture_output=True, text=True, timeout=30)
        result = {'returncode': process.returncode, 'stdout': process.stdout, 'stderr': process.stderr}
        if process.returncode or '1 passed; 0 failed' not in process.stdout:
            raise RuntimeError('Original response-reserve regression failed: ' + repr(result))
        return result

    def close(self):
        self.temporary.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

"""The unchanged original response-reserve function, actual Rust, native and Core.

The sole export accepts (now:u64, transport_deadline:u64) and returns u64. All
three scalars are nanosecond offsets from the same host-selected monotonic
origin. The profile admits the full u64 offset domain and tests its boundaries;
opaque Instant layouts and larger/signed-duration domains are not asserted.
There is no output record, profile error code, allocation, sleeping, lock,
fabricated clock or publication.

The host must retain the original transport deadline, supply real time samples
at the original call sites, and construct the real execution Instant. The HIA
function cannot grant authority or cancel effects. The production admit loop,
TLS RequestDeadlineScope, try_lock expiry checks, sleep and HTTP writes are
explicitly outside this pure arithmetic closure.
"""
from hashlib import sha256
import random
import time
import unittest

from hia.tools.native import NativeModule
from hia.tests.server_http_execution_deadline_rust_oracle import (
    ROOT, ORIGINAL, MAIN, FUNCTION_START, FUNCTION_END, TEST_START, TEST_END,
    U64_MAX, excerpt, ServerHttpExecutionDeadlineRustOracle,
)

SOURCE = ROOT / 'hia/src/server_http_execution_deadline.hepta'
ORACLE = ROOT / 'hia/tests/server_http_execution_deadline_rust_oracle.py'
TEST_SOURCE = ROOT / 'hia/tests/test_server_http_execution_deadline.py'
ENTRY = 'server_http_execution_deadline_with_response_reserve'
SECOND = 1_000_000_000


class ServerHttpExecutionDeadlineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binding_files = (SOURCE, ORIGINAL, ORACLE, TEST_SOURCE)
        cls.source_before = {str(p.relative_to(ROOT)): sha256(p.read_bytes()).hexdigest()
                             for p in cls.binding_files}
        cls.native = NativeModule(SOURCE, exports=[ENTRY])
        cls.addClassCleanup(cls.native.close)
        cls.rust = ServerHttpExecutionDeadlineRustOracle()
        cls.addClassCleanup(cls.rust.close)
        cls.differential_cases = 0
        cls.core_observations = []
        cls.native_batches = []
        cls.original_regression = None

    @classmethod
    def tearDownClass(cls):
        cls.source_after = {str(p.relative_to(ROOT)): sha256(p.read_bytes()).hexdigest()
                            for p in cls.binding_files}
        if cls.source_after != cls.source_before:
            raise AssertionError('Frozen execution-deadline input changed during verification')

    def compare(self, cases):
        cases = list(cases)
        expected = self.rust.batch(cases)
        results = []
        for start in range(0, len(cases), 512):
            batch = cases[start:start + 512]
            began = time.monotonic_ns()
            actual = self.native.call_many([{'function': ENTRY, 'arguments': list(case)}
                                            for case in batch])
            elapsed = time.monotonic_ns() - began
            self.native_batches.append({'cases': len(batch), 'elapsed_ns': elapsed})
            for offset, ((now, deadline), got) in enumerate(zip(batch, actual)):
                self.assertEqual(got['status'], 'returned')
                self.assertEqual(got['abi_status'], 0)
                self.assertEqual(got['arguments'], [now, deadline])
                result = got['result']
                self.assertEqual(result, expected[start + offset], (now, deadline))
                self.assertLessEqual(result, deadline)
                if deadline < now:
                    self.assertEqual(result, deadline)
                else:
                    self.assertGreaterEqual(result, now)
                    self.assertLessEqual(deadline - result, SECOND)
                results.append(result)
        type(self).differential_cases += len(cases)
        return results

    def test_complete_original_function_and_regression_are_verbatim(self):
        identity = self.rust.identity
        source = ORIGINAL.read_bytes()
        function = excerpt(source, FUNCTION_START, FUNCTION_END)
        regression = excerpt(source, TEST_START, TEST_END)
        self.assertEqual(identity['source_sha256'], sha256(source).hexdigest())
        self.assertEqual(identity['function_sha256'], sha256(function).hexdigest())
        self.assertEqual(identity['regression_sha256'], sha256(regression).hexdigest())
        self.assertEqual((self.rust.executable.parent / 'original_function.rs').read_bytes(), function)
        self.assertEqual((self.rust.executable.parent / 'original_regression.rs').read_bytes(), regression)
        self.assertEqual((self.rust.executable.parent / 'main.rs').read_text(), MAIN)
        self.assertTrue(identity['complete_original_function_unchanged'])
        self.assertTrue(identity['complete_original_regression_unchanged'])
        self.assertTrue(identity['actual_std_instant_and_duration'])
        self.assertFalse(identity['clock_substitution'])
        self.assertFalse(identity['production_admit_loop_included'])
        self.assertEqual(self.native.timeout, 5.0)
        self.assertEqual(self.native.maximum_bytes, 1_048_576)

    def test_original_regression_and_original_directed_values(self):
        type(self).original_regression = self.rust.run_original_regression()
        values = ((0, 0), (4_000_000, 1_000_000), (200_000_000, 50_000_000),
                  (SECOND, 250_000_000), (5 * SECOND, SECOND), (60 * SECOND, SECOND))
        origin = 100 * SECOND
        result = self.compare([(origin, origin + remaining) for remaining, _ in values])
        self.assertEqual(result, [origin + remaining - reserved for remaining, reserved in values])
        self.assertEqual(self.compare([(origin, origin - 1_000_000)]), [origin - 1_000_000])

    def test_expired_equal_and_high_bit_offsets(self):
        points = (0, 1, 3, 4, SECOND, 1 << 32, (1 << 63) - 1,
                  1 << 63, (1 << 63) + 1, U64_MAX - SECOND, U64_MAX - 1, U64_MAX)
        self.compare([(now, deadline) for now in points for deadline in points])

    def test_nanosecond_floor_and_one_second_cap_boundaries(self):
        spans = sorted({*range(34), *(SECOND + n for n in range(-7, 8)),
                        *(4 * SECOND + n for n in range(-9, 10)),
                        (1 << 32) - 1, 1 << 32, (1 << 63) - 1, 1 << 63, U64_MAX})
        cases = []
        for span in spans:
            origins = {0, U64_MAX - span}
            origins.update(n for n in (1, 1 << 32, 1 << 63) if n <= U64_MAX - span)
            cases.extend((now, now + span) for now in sorted(origins))
        values = self.compare(cases)
        for (now, deadline), result in zip(cases, values):
            self.assertEqual(deadline - result, min((deadline - now) // 4, SECOND))

    def test_real_original_deadline_is_retained_when_sampling_late(self):
        # This is intentionally not an idempotent or resettable timeout. Each
        # call reserves a quarter of the budget remaining at its own sample.
        origin = U64_MAX - 100 * SECOND
        deadline = origin + SECOND
        samples = (origin, origin + 960_000_000, deadline - 3, deadline, deadline + 1)
        self.assertEqual(self.compare([(now, deadline) for now in samples]),
                         [origin + 750_000_000, origin + 990_000_000,
                          deadline, deadline, deadline])

    def test_generated_full_u64_pairs_match_real_instant_oracle(self):
        rng = random.Random(0x484942414F444C31)
        self.compare([(rng.getrandbits(64), rng.getrandbits(64)) for _ in range(4096)])

    def test_generated_short_budgets_expiry_and_nanosecond_residues(self):
        rng = random.Random(0x484942414F444C32)
        cases = []
        for index in range(2048):
            span = rng.randrange(8 * SECOND + 1)
            origin = rng.randrange(U64_MAX - span + 1)
            pair = (origin, origin + span)
            cases.append(pair if index % 3 else pair[::-1])
        self.compare(cases)

    def test_translation_invariance_without_narrowing_time_origin(self):
        rng = random.Random(0x484942414F444C33)
        pairs, shifts = [], []
        for _ in range(128):
            now, deadline = rng.getrandbits(63), rng.getrandbits(63)
            shift = rng.randrange(U64_MAX - max(now, deadline) + 1)
            pairs.extend(((now, deadline), (now + shift, deadline + shift)))
            shifts.append(shift)
        values = self.compare(pairs)
        for index, shift in enumerate(shifts):
            self.assertEqual(values[2 * index + 1], values[2 * index] + shift)

    def test_core_shared_and_original_rust_on_every_arithmetic_boundary(self):
        cases = [(0, n) for n in (0, 1, 3, 4, 5, SECOND - 1, SECOND,
                                  4 * SECOND - 1, 4 * SECOND, 4 * SECOND + 1,
                                  1 << 63, U64_MAX)]
        cases += [(U64_MAX, n) for n in (0, 1, 1 << 63, U64_MAX - 1, U64_MAX)]
        cases += [(U64_MAX - n, U64_MAX) for n in (1, 3, 4, 5, SECOND, 4 * SECOND, U64_MAX)]
        values = self.compare(cases)
        for case, expected in zip(cases, values):
            observed = self.native.reference(ENTRY, list(case))
            self.assertEqual(observed['status'], 'returned')
            self.assertEqual(observed['abi_status'], 0)
            self.assertEqual(observed['result'], expected)
            self.assertEqual(observed['arguments'], list(case))
            self.core_observations.append(observed['observation'])

    def test_out_of_domain_values_are_foreign_abi_rejections(self):
        for bad in (-1, U64_MAX + 1, True, False, 0.0, '0', None):
            for case in ([bad, 0], [0, bad]):
                with self.assertRaises(ValueError):
                    self.native.call(ENTRY, case)
                with self.assertRaises(ValueError):
                    self.rust.batch([case])
        self.assertEqual(self.compare([(0, U64_MAX)]), [U64_MAX - SECOND])


if __name__ == '__main__':
    unittest.main()

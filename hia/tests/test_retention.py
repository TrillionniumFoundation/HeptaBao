"""Native retention policy and complete BackupCoordinator value transitions.

The HIA source handles the actual 32-byte digests, receipt construction,
optional values, generation saturation and every begin/seal/verify/fail state
transition. The native test bridge only transports bytes. Tests below also
compare complete results against the unchanged compiled Rust implementation.

Policy wire is four little-endian u64 values (32 bytes): maximum versions,
maximum audit events, backup interval, restore-drill interval. The prune
method intentionally does not call policy.validate(), matching the Rust API.

Backup request is 64 bytes: operation:u8, reserved:7, source_generation:u64,
now:u64, reserved:u64, digest:32. Operations 1/2/3/4 are begin/seal/verify/fail.
Source generation and now are used by begin; digest is used by seal/verify.

Coordinator record is 80 bytes: state:u8, progress_present:u8,
started_present:u8, receipt_present:u8, reserved:4, generation:u64,
progress_generation:u64, started_at:u64, receipt_source_generation:u64,
receipt_started_at:u64, receipt_digest:32. States 0..4 are Idle,
Snapshotting, Sealed, Verified, Failed. Flags are Boolean, reserved bytes are
zero, and an absent option's data is zero. Option presence is deliberately
independent of state so the original missing-option rejection paths remain
observable rather than being hidden behind a stronger wire precondition.

Statuses: 0 OK, 1 InvalidPolicy, 2 InvalidTransition, 3 InvalidDigest,
4 DigestMismatch, 5 InvalidWire. DigestMismatch changes only state to Failed;
all other errors are atomic. Generation increments only on successful seal.
"""
from __future__ import annotations

from hashlib import sha256
from itertools import product
from pathlib import Path
import random
import struct
import unittest

from hia.tests.rust_oracle import ROOT, RustOracle
from hia.tools.native import NativeModule


SOURCE = Path(__file__).resolve().parents[1] / "src" / "retention.hepta"
EXPORTS = ("retention_transition", "retention_policy_validate", "retention_policy_prune",
           "retention_versions_to_prune")
MAX = (1 << 64) - 1
IDLE, SNAPSHOTTING, SEALED, VERIFIED, FAILED = range(5)
BEGIN, SEAL, VERIFY, FAIL = range(1, 5)
OK, INVALID_POLICY, INVALID_TRANSITION, INVALID_DIGEST, DIGEST_MISMATCH, INVALID_WIRE = range(6)
ZERO_DIGEST = bytes(32)
DIGEST = bytes(range(32))
EMPTY = bytes(80)
CORPUS_CASES = {"policy": 1024, "prune": 1024, "transitions": 4096, "trace_steps": 1536}


def policy(versions=3, events=1000, backup=10, drill=100):
    return struct.pack("<QQQQ", versions, events, backup, drill)


def request(op, source_generation=7, now=10, digest=ZERO_DIGEST):
    if len(digest) != 32:
        raise ValueError("A digest is exactly 32 bytes")
    return struct.pack("<B7xQQQ32s", op, source_generation, now, 0, digest)


def record(state=IDLE, generation=0, progress=None, started=None, receipt=None):
    if receipt is not None and len(receipt[2]) != 32:
        raise ValueError("A receipt digest is exactly 32 bytes")
    return struct.pack(
        "<BBBB4xQQQQQ32s", state, int(progress is not None), int(started is not None),
        int(receipt is not None), generation, 0 if progress is None else progress,
        0 if started is None else started, 0 if receipt is None else receipt[0],
        0 if receipt is None else receipt[1], ZERO_DIGEST if receipt is None else receipt[2],
    )


def with_state(before, state):
    return bytes([state]) + before[1:]


class RetentionNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCE, exports=EXPORTS, maximum_bytes=128)
        cls.addClassCleanup(cls.native.close)

    def invoke(self, command, before):
        owned = bytearray(before)
        result = self.native.call("retention_transition", [command, owned])
        self.assertEqual(result["abi_status"], 0)
        self.assertEqual(result["arguments"][0], command)
        self.assertEqual(owned, before)
        self.assertEqual(len(result["arguments"][1]), len(before))
        return result["result"], result["arguments"][1]

    def assert_step(self, command, before, status, after=None):
        actual_status, actual_after = self.invoke(command, before)
        self.assertEqual(actual_status, status)
        self.assertEqual(actual_after, before if after is None else after)
        return actual_after

    def test_original_rust_policy_and_backup_regression(self):
        self.assertEqual(self.native.call("retention_policy_validate", [policy()])["result"], OK)
        self.assertEqual(self.native.call("retention_versions_to_prune", [3, 5])["result"], 2)
        state = self.assert_step(request(BEGIN), EMPTY, OK,
                                 record(SNAPSHOTTING, progress=7, started=10))
        digest = bytes([9]) * 32
        sealed = record(SEALED, 1, 7, 10, (7, 10, digest))
        state = self.assert_step(request(SEAL, digest=digest), state, OK, sealed)
        verified = with_state(sealed, VERIFIED)
        state = self.assert_step(request(VERIFY, digest=digest), state, OK, verified)
        self.assert_step(request(VERIFY, digest=digest), state, INVALID_TRANSITION)

    def test_policy_checks_zero_fields_and_unsigned_interval_order(self):
        edges = (0, 1, (1 << 32) - 1, 1 << 63, MAX)
        for backup, drill in product(edges, edges):
            expected = OK if backup and drill and drill >= backup else INVALID_POLICY
            result = self.native.call("retention_policy_validate", [policy(1, 1, backup, drill)])
            self.assertEqual(result["abi_status"], 0)
            self.assertEqual(result["result"], expected, (backup, drill))
        for values in ((0, 1, 1, 1), (1, 0, 1, 1), (1, 1, 0, 1), (1, 1, 1, 0)):
            self.assertEqual(self.native.call("retention_policy_validate", [policy(*values)])["result"], INVALID_POLICY)
        self.assertEqual(self.native.call("retention_policy_validate", [policy(MAX, MAX, MAX, MAX)])["result"], OK)

    def test_prune_is_saturating_full_width_and_does_not_validate_policy(self):
        edges = (0, 1, 2, (1 << 32) - 1, 1 << 63, MAX - 1, MAX)
        for maximum, current in product(edges, edges):
            expected = max(current - maximum, 0)
            self.assertEqual(self.native.call("retention_versions_to_prune", [maximum, current])["result"], expected)
            invalid_policy = policy(maximum, 0, 0, 0)
            output = bytearray(b"\xa5" * 8)
            result = self.native.call("retention_policy_prune", [invalid_policy, current, output])
            self.assertEqual(result["abi_status"], 0)
            self.assertEqual(result["result"], OK)
            self.assertEqual(result["arguments"][2], struct.pack("<Q", expected))
            self.assertEqual(output, b"\xa5" * 8)

    def test_policy_wire_lengths_fail_without_writes(self):
        for size in (*range(32), 33, 64):
            data = (policy() + bytes(64))[:size]
            self.assertEqual(self.native.call("retention_policy_validate", [data])["result"], INVALID_WIRE)
            output = bytearray(b"\xa5" * 8)
            result = self.native.call("retention_policy_prune", [data, MAX, output])
            self.assertEqual(result["result"], INVALID_WIRE)
            self.assertEqual(result["arguments"][2], bytes(output))
        for size in (*range(8), 9, 16):
            output = bytearray(b"\xa5" * size)
            result = self.native.call("retention_policy_prune", [policy(), MAX, output])
            self.assertEqual(result["result"], INVALID_WIRE)
            self.assertEqual(result["arguments"][2], bytes(output))

    def test_begin_accepts_only_idle_verified_failed_and_clears_the_full_receipt(self):
        for state, generation, source, now in product(range(5), (0, MAX), (0, 19, MAX), (0, MAX)):
            before = record(state, generation, 11, 12, (13, 14, bytes([255]) * 32))
            command = request(BEGIN, source, now, digest=bytes([99]) * 32)
            if state in (IDLE, VERIFIED, FAILED):
                self.assert_step(command, before, OK, record(SNAPSHOTTING, generation, source, now))
            else:
                self.assert_step(command, before, INVALID_TRANSITION)

    def test_seal_copies_every_digest_byte_and_pending_receipt_fields(self):
        before = record(SNAPSHOTTING, 11, 0, MAX)
        digests = [DIGEST, bytes([255]) * 32]
        for position, value in product(range(32), (1, 128, 255)):
            digest = bytearray(32)
            digest[position] = value
            digests.append(bytes(digest))
        for digest in digests:
            expected = record(SEALED, 12, 0, MAX, (0, MAX, digest))
            self.assert_step(request(SEAL, 123, 456, digest), before, OK, expected)

    def test_seal_errors_preserve_state_and_match_original_precedence(self):
        for state, progress, started in product(range(5), (None, 0, 7), (None, 0, 10)):
            before = record(state, 2, progress, started)
            if state != SNAPSHOTTING:
                self.assert_step(request(SEAL), before, INVALID_TRANSITION)
                self.assert_step(request(SEAL, digest=DIGEST), before, INVALID_TRANSITION)
                continue
            self.assert_step(request(SEAL), before, INVALID_DIGEST)
            if progress is None or started is None:
                self.assert_step(request(SEAL, digest=DIGEST), before, INVALID_TRANSITION)
            else:
                self.assert_step(request(SEAL, digest=DIGEST), before, OK,
                                 record(SEALED, 3, progress, started, (progress, started, DIGEST)))

    def test_verify_matches_all_32_bytes_and_only_changes_state(self):
        before = record(SEALED, 91, 7, 10, (7, 10, DIGEST))
        self.assert_step(request(VERIFY, digest=DIGEST), before, OK, with_state(before, VERIFIED))
        for position, bit in product(range(32), range(8)):
            changed = bytearray(DIGEST)
            changed[position] ^= 1 << bit
            after = self.assert_step(request(VERIFY, digest=bytes(changed)), before,
                                     DIGEST_MISMATCH, with_state(before, FAILED))
            self.assert_step(request(VERIFY, digest=DIGEST), after, INVALID_TRANSITION)

    def test_verify_requires_sealed_and_receipt_but_does_not_revalidate_receipt_digest(self):
        for state in range(5):
            missing = record(state, 1, 7, 10)
            self.assert_step(request(VERIFY, digest=DIGEST), missing, INVALID_TRANSITION)
            if state != SEALED:
                before = record(state, 1, 7, 10, (7, 10, DIGEST))
                self.assert_step(request(VERIFY, digest=DIGEST), before, INVALID_TRANSITION)
        # The original method compares a present receipt. It does not reject
        # an all-zero digest again; seal() is responsible for that admission.
        zero_receipt = record(SEALED, 1, 7, 10, (7, 10, ZERO_DIGEST))
        self.assert_step(request(VERIFY), zero_receipt, OK, with_state(zero_receipt, VERIFIED))

    def test_fail_only_changes_snapshotting_state_and_preserves_receipt(self):
        for state in range(5):
            for receipt in (None, (MAX, MAX, DIGEST)):
                before = record(state, MAX, 7, 10, receipt)
                if state == SNAPSHOTTING:
                    self.assert_step(request(FAIL), before, OK, with_state(before, FAILED))
                else:
                    self.assert_step(request(FAIL), before, INVALID_TRANSITION)

    def test_generation_increments_only_on_seal_and_saturates(self):
        for generation in (0, 1, MAX - 1, MAX):
            beginning = record(SNAPSHOTTING, generation, 7, 10)
            sealed = record(SEALED, min(generation + 1, MAX), 7, 10, (7, 10, DIGEST))
            self.assert_step(request(SEAL, digest=DIGEST), beginning, OK, sealed)
            verified = self.assert_step(request(VERIFY, digest=DIGEST), sealed, OK, with_state(sealed, VERIFIED))
            next_begin = record(SNAPSHOTTING, min(generation + 1, MAX), 19, 23)
            self.assert_step(request(BEGIN, 19, 23), verified, OK, next_begin)
            self.assert_step(request(FAIL), next_begin, OK, with_state(next_begin, FAILED))

    def test_mismatch_can_begin_again_without_reusing_receipt_bytes(self):
        beginning = record(SNAPSHOTTING, 4, 7, 10)
        sealed = record(SEALED, 5, 7, 10, (7, 10, DIGEST))
        state = self.assert_step(request(SEAL, digest=DIGEST), beginning, OK, sealed)
        state = self.assert_step(request(VERIFY, digest=bytes([8]) * 32), state,
                                 DIGEST_MISMATCH, with_state(sealed, FAILED))
        state = self.assert_step(request(BEGIN, MAX, 0), state, OK,
                                 record(SNAPSHOTTING, 5, MAX, 0))
        self.assertEqual(state[32:80], bytes(48))
        self.assert_step(request(SEAL, digest=bytes([1]) * 32), state, OK,
                         record(SEALED, 6, MAX, 0, (MAX, 0, bytes([1]) * 32)))

    def test_wire_extents_are_checked_before_any_load(self):
        command = request(BEGIN)
        for size in (*range(64), 65, 80, 128):
            malformed = (command + bytes(128))[:size]
            self.assert_step(malformed, EMPTY, INVALID_WIRE)
        for size in (*range(80), 81, 96, 128):
            self.assert_step(command, bytes(size), INVALID_WIRE)

    def test_wire_flags_reserved_bytes_and_absent_payloads_fail_atomically(self):
        for operation in set(range(256)) - {BEGIN, SEAL, VERIFY, FAIL}:
            self.assert_step(request(operation), EMPTY, INVALID_WIRE)
        for state in range(5, 256):
            self.assert_step(request(BEGIN), record(state), INVALID_WIRE)
        for offset, flag in product((1, 2, 3), range(2, 256)):
            before = bytearray(EMPTY)
            before[offset] = flag
            self.assert_step(request(BEGIN), bytes(before), INVALID_WIRE)
        for offset, value in product((*range(1, 8), *range(24, 32)), (1, 128, 255)):
            command = bytearray(request(BEGIN))
            command[offset] = value
            self.assert_step(bytes(command), EMPTY, INVALID_WIRE)
        for offset, value in product(range(4, 8), (1, 128, 255)):
            before = bytearray(EMPTY)
            before[offset] = value
            self.assert_step(request(BEGIN), bytes(before), INVALID_WIRE)
        for offset in range(16, 80):
            before = bytearray(EMPTY)
            before[offset] = 1
            self.assert_step(request(BEGIN), bytes(before), INVALID_WIRE)

    def test_mutations_and_error_paths_match_the_independent_core_vm(self):
        cases = (
            (request(BEGIN), EMPTY),
            (request(SEAL), record(SNAPSHOTTING)),
            (request(SEAL, digest=DIGEST), record(SNAPSHOTTING)),
            (request(SEAL, digest=DIGEST), record(SNAPSHOTTING, MAX, 7, 10)),
            (request(VERIFY, digest=DIGEST), record(SEALED, 1, 7, 10, (7, 10, DIGEST))),
            (request(VERIFY), record(SEALED, 1, 7, 10, (7, 10, DIGEST))),
            (request(FAIL), record(SNAPSHOTTING, 1, 7, 10)),
            (request(BEGIN), bytes(79)),
        )
        for command, before in cases:
            observed = self.invoke(command, before)
            vm = self.native.reference("retention_transition", [command, bytearray(before)])
            self.assertEqual(vm["status"], "returned")
            self.assertEqual(observed, (vm["result"], vm["arguments"][1]))


class RetentionRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.oracle = RustOracle()
        cls.addClassCleanup(cls.oracle.close)
        cls.native = NativeModule(SOURCE, exports=EXPORTS, maximum_bytes=128)
        cls.addClassCleanup(cls.native.close)

    def compare(self, cases, commands, output_index=None):
        expected = self.oracle.batch(commands)
        self.assertEqual(len(expected), len(cases))
        for start in range(0, len(cases), 256):
            observations = self.native.call_many(cases[start:start + 256])
            for index, (actual, reference) in enumerate(zip(observations, expected[start:start + 256]), start):
                self.assertEqual(actual["abi_status"], 0, index)
                self.assertEqual(actual["result"], int(reference[0]), (index, cases[index]))
                if output_index is not None:
                    self.assertEqual(actual["arguments"][output_index], bytes.fromhex(reference[1]),
                                     (index, cases[index]))

    def test_oracle_binds_unchanged_retention_source(self):
        source = (ROOT / "crates" / "heptabao-retention" / "src" / "lib.rs").read_bytes()
        self.assertEqual(self.oracle.identity["source_sha256"]["retention"], sha256(source).hexdigest())
        self.assertFalse(self.oracle.identity["business_functions_modified"])

    def test_2048_policy_and_prune_observations_match_original_rust(self):
        rng = random.Random(0xBA0E7A11)
        edges = (0, 1, 2, (1 << 32) - 1, 1 << 63, MAX - 1, MAX)
        policies = [policy(*values) for values in product((0, 1, MAX), repeat=4)]
        while len(policies) < CORPUS_CASES["policy"]:
            policies.append(policy(*(rng.choice(edges) if rng.randrange(2) else rng.randrange(MAX + 1)
                                     for _ in range(4))))
        cases = [{"function": "retention_policy_validate", "arguments": [data]} for data in policies]
        self.compare(cases, [("retention_policy", data) for data in policies])
        cases, commands = [], []
        for data in policies[:CORPUS_CASES["prune"]]:
            current = rng.choice(edges) if rng.randrange(2) else rng.randrange(MAX + 1)
            output = bytes([rng.randrange(256)]) * 8
            cases.append({"function": "retention_policy_prune", "arguments": [data, current, bytearray(output)]})
            commands.append(("retention_prune", data, current, output))
        self.compare(cases, commands, output_index=2)

    def test_4096_complete_coordinator_transitions_match_original_rust(self):
        rng = random.Random(0xBA0E7A12)
        pairs = []
        for state, op, progress, started, receipt in product(
            range(5), range(1, 5), (None, 0, MAX), (None, 0, MAX),
            (None, (0, 0, ZERO_DIGEST), (MAX, MAX, DIGEST)),
        ):
            before = record(state, rng.choice((0, 1, MAX - 1, MAX)), progress, started, receipt)
            for digest in (ZERO_DIGEST, DIGEST):
                pairs.append((request(op, rng.randrange(MAX + 1), rng.randrange(MAX + 1), digest), before))
        while len(pairs) < CORPUS_CASES["transitions"]:
            receipt = None if rng.randrange(3) == 0 else (
                rng.randrange(MAX + 1), rng.randrange(MAX + 1), rng.randbytes(32),
            )
            before = record(
                rng.randrange(5), rng.randrange(MAX + 1),
                None if rng.randrange(3) == 0 else rng.randrange(MAX + 1),
                None if rng.randrange(3) == 0 else rng.randrange(MAX + 1), receipt,
            )
            digest = ZERO_DIGEST if rng.randrange(5) == 0 else rng.randbytes(32)
            if receipt is not None and rng.randrange(3) == 0:
                digest = receipt[2]
            pairs.append((request(rng.randrange(1, 5), rng.randrange(MAX + 1), rng.randrange(MAX + 1), digest), before))
        self.assertEqual(len(pairs), CORPUS_CASES["transitions"])
        cases = [{"function": "retention_transition", "arguments": [command, bytearray(before)]}
                 for command, before in pairs]
        self.compare(cases, [("retention", command, before) for command, before in pairs], output_index=1)

    def test_1536_trace_steps_preserve_receipt_cleanup_retry_and_failure(self):
        rng = random.Random(0xBA0E7A13)
        rust_states, native_states = [EMPTY] * 64, [EMPTY] * 64
        count = 0
        for step in range(24):
            cases, commands = [], []
            for index in range(64):
                op = (BEGIN, SEAL, VERIFY, BEGIN, FAIL, BEGIN, SEAL, VERIFY)[step] if step < 8 else rng.randrange(1, 5)
                digest = bytes([index + 1]) * 32
                if op == VERIFY and rng.randrange(3) == 0:
                    digest = ZERO_DIGEST
                command = request(op, rng.choice((0, 1, MAX, rng.randrange(MAX + 1))),
                                  rng.choice((0, MAX, rng.randrange(MAX + 1))), digest)
                commands.append(("retention", command, rust_states[index]))
                cases.append({"function": "retention_transition",
                              "arguments": [command, bytearray(native_states[index])]})
            expected = self.oracle.batch(commands)
            observations = self.native.call_many(cases)
            for index, (actual, reference) in enumerate(zip(observations, expected)):
                self.assertEqual(actual["abi_status"], 0)
                self.assertEqual(actual["result"], int(reference[0]), (step, index))
                rust_states[index] = bytes.fromhex(reference[1])
                native_states[index] = actual["arguments"][1]
                self.assertEqual(native_states[index], rust_states[index], (step, index))
                count += 1
        self.assertEqual(count, CORPUS_CASES["trace_steps"])


if __name__ == "__main__":
    unittest.main()

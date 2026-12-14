"""Token HIA machine code versus the unchanged compiled Rust TokenStore.

The expected status and complete post-call record are produced by real Rust
methods through a packing adapter. This test does not use the Python model
from test_token.py to calculate expected lifecycle behavior.
"""
from __future__ import annotations

from hashlib import sha256
from itertools import product
from pathlib import Path
import random
import unittest

from hia.tests.rust_oracle import ROOT, RustOracle
from hia.tests.test_token import EMPTY, ISSUE, MAX, RENEW, REVOKE, VALIDATE, record, request
from hia.tools.native import NativeModule


SOURCE = Path(__file__).resolve().parents[1] / "src" / "token.hepta"
CORPUS_CASES = {"transitions": 4096, "trace_steps": 2048, "wire_admission": 1024}


class TokenRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.oracle = RustOracle()
        cls.addClassCleanup(cls.oracle.close)
        cls.native = NativeModule(SOURCE, exports=("token_transition",), maximum_bytes=64)
        cls.addClassCleanup(cls.native.close)

    def compare(self, pairs):
        expected = self.oracle.batch([("token", command, before) for command, before in pairs])
        for start in range(0, len(pairs), 256):
            batch = pairs[start:start + 256]
            observations = self.native.call_many([
                {"function": "token_transition", "arguments": [command, bytearray(before)]}
                for command, before in batch
            ])
            for index, ((command, before), actual, reference) in enumerate(
                zip(batch, observations, expected[start:start + 256]), start
            ):
                self.assertEqual(actual["abi_status"], 0, index)
                self.assertEqual(actual["result"], int(reference[0]), (index, command.hex(), before.hex()))
                self.assertEqual(actual["arguments"][1], bytes.fromhex(reference[1]),
                                 (index, command.hex(), before.hex()))
                self.assertEqual(actual["arguments"][0], command, index)
        return expected

    def test_oracle_binds_the_actual_unmodified_token_source(self):
        source = (ROOT / "crates" / "heptabao-token" / "src" / "lib.rs").read_bytes()
        self.assertEqual(self.oracle.identity["source_sha256"]["token"], sha256(source).hexdigest())
        self.assertFalse(self.oracle.identity["business_functions_modified"])

    def test_4096_full_record_transitions_match_compiled_token_store(self):
        rng = random.Random(0xBA0700D1)
        ticks = (0, 1, 9, 10, 19, 20, MAX - 1, MAX)
        states = [EMPTY]
        for renewable, revoked_at, generation in product((False, True), (None, 0, MAX), (1, MAX)):
            states.append(record(renewable=renewable, revoked_at=revoked_at, generation=generation))
        pairs = []
        for operation, before, now, ttl in product(range(1, 5), states, ticks, ticks):
            pairs.append((request(operation, now, ttl, bool(rng.randrange(2))), before))
        while len(pairs) < CORPUS_CASES["transitions"]:
            before = record(
                issued=rng.randrange(MAX + 1), expires=rng.randrange(MAX + 1),
                generation=rng.choice((1, MAX - 1, MAX, rng.randrange(1, MAX))),
                renewable=bool(rng.randrange(2)),
                revoked_at=None if rng.randrange(3) else rng.randrange(MAX + 1),
            )
            command = request(rng.randrange(1, 5), rng.randrange(MAX + 1),
                              rng.choice((0, MAX, rng.randrange(MAX + 1))), bool(rng.randrange(2)))
            pairs.append((command, before))
        self.assertEqual(len(pairs), CORPUS_CASES["transitions"])
        self.compare(pairs)

    def test_2048_trace_steps_preserve_nonsticky_expiry_and_revocation_times(self):
        rng = random.Random(0xBA0700D2)
        rust_states, native_states = [EMPTY] * 64, [EMPTY] * 64
        count = 0
        for step in range(32):
            commands, cases = [], []
            for index in range(64):
                if step == 0:
                    command = request(ISSUE, 10, 10, bool(index % 2))
                elif step == 1:
                    command = request(VALIDATE, MAX)
                elif step == 2:
                    command = request(VALIDATE, 19)
                elif step == 3:
                    command = request(RENEW, 20, 10)
                elif step == 4:
                    command = request(RENEW, 15, 20)
                else:
                    command = request(rng.choice((ISSUE, VALIDATE, RENEW, REVOKE)),
                                      rng.choice((0, 1, 10, 15, 19, 20, 35, MAX - 1, MAX)),
                                      rng.choice((0, 1, 10, 20, MAX)), bool(rng.randrange(2)))
                commands.append(("token", command, rust_states[index]))
                cases.append({"function": "token_transition",
                              "arguments": [command, bytearray(native_states[index])]})
            expected = self.oracle.batch(commands)
            actual = self.native.call_many(cases)
            for index, (observed, reference) in enumerate(zip(actual, expected)):
                self.assertEqual(observed["abi_status"], 0)
                self.assertEqual(observed["result"], int(reference[0]), (step, index))
                rust_states[index] = bytes.fromhex(reference[1])
                native_states[index] = observed["arguments"][1]
                self.assertEqual(native_states[index], rust_states[index], (step, index))
                count += 1
        self.assertEqual(count, CORPUS_CASES["trace_steps"])

    def test_1024_wire_cases_match_rust_adapter_and_preserve_rejected_bytes(self):
        rng = random.Random(0xBA0700D3)
        pairs = []
        for size in range(65):
            good = request(VALIDATE, 15)
            malformed = (good + bytes(64))[:size]
            pairs.append((malformed, record()))
            good_record = record()
            malformed_record = (good_record + bytes(64))[:size]
            pairs.append((good, malformed_record))
        while len(pairs) < CORPUS_CASES["wire_admission"]:
            command, before = bytearray(request(VALIDATE, 15)), bytearray(record())
            target = command if rng.randrange(2) else before
            target[rng.randrange(len(target))] = rng.randrange(256)
            pairs.append((bytes(command), bytes(before)))
        self.assertEqual(len(pairs), CORPUS_CASES["wire_admission"])
        self.compare(pairs)


if __name__ == "__main__":
    unittest.main()

"""Actual original Rust versus HIA machine-code differential qualification.

Expected results come from compiled original Rust methods. Python creates
deterministic input corpora and packs transport bytes; it does not calculate
authorization or lifecycle outcomes. Invalid UTF-8 belongs to separate byte
admission tests because the original domain API accepts Rust String values.
"""
from __future__ import annotations

from itertools import product
from pathlib import Path
import random
import struct
import unittest

from hia.tools.native import NativeModule
from hia.tests.rust_oracle import RustOracle
from hia.tests.test_lease import EMPTY, MAX, record, request

SOURCES = Path(__file__).resolve().parents[1] / "src"
DOMAIN_EXPORTS = ("id_validate", "path_validate", "path_matches_prefix",
                  "path_relative_offset", "path_child")
CORPUS_CASES = {"id_and_path": 8192, "prefix_and_relative": 2048, "child": 1024,
                "lease_transitions": 6144, "lease_trace_steps": 2048, "policy": 2048}


def table(rows):
    return (b"HBP1" + struct.pack("<I", len(rows))
            + b"".join(struct.pack("<BBH", len(identifier), mask, len(prefix)) + identifier + prefix
                       for identifier, mask, prefix in rows))


def assignments(identifiers):
    return b"HBA1" + struct.pack("<I", len(identifiers)) + b"".join(bytes([len(i)]) + i for i in identifiers)


class RustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.oracle = RustOracle()
        cls.addClassCleanup(cls.oracle.close)
        cls.domain = NativeModule(SOURCES / "domain.hepta", exports=DOMAIN_EXPORTS)
        cls.addClassCleanup(cls.domain.close)
        cls.lease = NativeModule(SOURCES / "lease.hepta", exports=("transition",), maximum_bytes=64)
        cls.addClassCleanup(cls.lease.close)
        cls.policy = NativeModule([SOURCES / "domain.hepta", SOURCES / "policy.hepta"],
                                  exports=("policy_authorize",))
        cls.addClassCleanup(cls.policy.close)

    def compare(self, module, cases, commands, output_index=None):
        self.assertEqual(len(cases), len(commands))
        expected = self.oracle.batch(commands)
        for start in range(0, len(cases), 256):
            batch = cases[start:start + 256]
            actual = module.call_many(batch)
            for index, (case, result, reference) in enumerate(zip(batch, actual, expected[start:start + 256]), start):
                self.assertEqual(result["abi_status"], 0, (index, case))
                self.assertEqual(result["result"], int(reference[0]), (index, case))
                if output_index is not None:
                    self.assertEqual(result["arguments"][output_index], bytes.fromhex(reference[1]), (index, case))
        return expected

    def test_domain_ids_and_paths_match_8192_original_rust_calls(self):
        rng = random.Random(0xBA0D01)
        ids = [b"", b"-", b"_", b"a", b"Root", b"a" * 64, b"a" * 65,
               "用户".encode(), "é".encode(), "𝄞".encode()]
        paths = [b"", b"/", b"//", b"/a/", b"/../!", b"/!//", b"/./!", b"/!/.",
                 b"/" + b"a" * 1023, b"/" + b"a" * 1024, "/秘密".encode()]
        for byte in range(128):
            piece = bytes([byte])
            ids.extend((piece, piece + b"a", b"a" + piece, b"a" + piece + b"z"))
            paths.extend((b"/" + piece, b"/a" + piece + b"z", b"/" + piece + b"/a"))
        id_alphabet = b"abcxyz012-_A:. \x00\t\n/!"
        while len(ids) < 4096:
            ids.append(bytes(rng.choice(id_alphabet) for _ in range(rng.randrange(0, 74))))
        segments = (b"a", b"A0", b"a-b_c:d.e", b"", b".", b"..", b"...", b"x y", b"\x00", "é".encode())
        while len(paths) < 4096:
            value = b"/" + b"/".join(rng.choice(segments) for _ in range(rng.randrange(1, 10)))
            if rng.randrange(8) == 0:
                value = value[1:]
            paths.append(value)
        cases = ([{"function": "id_validate", "arguments": [value]} for value in ids]
                 + [{"function": "path_validate", "arguments": [value]} for value in paths])
        commands = [("id", value) for value in ids] + [("path", value) for value in paths]
        self.assertEqual(len(cases), CORPUS_CASES["id_and_path"])
        self.compare(self.domain, cases, commands)

    def test_domain_prefix_relative_and_child_match_3072_original_rust_calls(self):
        rng = random.Random(0xBA0D02)
        pool = [b"/", b"/a", b"/a/b", b"/ab", b"/secret", b"/secret/app", b"/secret/application",
                b"/secret/app/key", b"/Secret/app", b"", b"/bad/..", b"/!", b"relative", b"/a/",
                b"/" + b"a" * 1023, b"/" + b"a" * 1024, "/秘密".encode()]
        pairs = list(product(pool, repeat=2))
        while len(pairs) < 1024:
            segments = [rng.choice((b"a", b"b", b"c", b"app", b"app2", b"x:y.z")) for _ in range(rng.randrange(1, 12))]
            value = b"/" + b"/".join(segments)
            prefix = b"/" + b"/".join(segments[:rng.randrange(0, len(segments)+1)])
            pairs.append((value, prefix if rng.randrange(3) else rng.choice(pool)))
        cases, commands = [], []
        for path, prefix in pairs:
            cases.extend(({"function": "path_matches_prefix", "arguments": [path, prefix]},
                          {"function": "path_relative_offset", "arguments": [path, prefix]}))
            commands.extend((("prefix", path, prefix), ("relative", path, prefix)))
        self.assertEqual(len(cases), CORPUS_CASES["prefix_and_relative"])
        self.compare(self.domain, cases, commands)
        cases, commands = [], []
        children = (b"a", b"abc", b"x_y-z9", b"", b"_x", b"Root", b"a" * 64, b"a" * 65, "é".encode())
        for _ in range(CORPUS_CASES["child"]):
            path, child = rng.choice(pool), rng.choice(children)
            capacity = rng.choice((0, 1, 2, 8, 32, 1024, 1040))
            buffer = bytes([rng.randrange(256)]) * capacity
            cases.append({"function": "path_child", "arguments": [path, child, bytearray(buffer)]})
            commands.append(("child", path, child, buffer))
        self.compare(self.domain, cases, commands, output_index=2)

    def test_lease_6144_boundary_transitions_match_original_store_methods(self):
        rng = random.Random(0xBA01EA5E)
        ticks = (0, 1, 4, 5, 6, 14, 15, 16, MAX - 15, MAX - 1, MAX)
        deltas = (0, 1, 2, 10, 20, MAX - 1, MAX)
        states = [EMPTY]
        for state, renewable, generation in product(range(3), (False, True), (1, 2, MAX - 1, MAX)):
            states.append(record(state=state, renewable=renewable, generation=generation))
        pairs = []
        for operation, before, now in product(range(1, 6), states, ticks):
            pairs.append((request(operation, now, rng.choice(deltas), rng.choice(deltas), bool(rng.randrange(2))), before))
        while len(pairs) < CORPUS_CASES["lease_transitions"]:
            before = (EMPTY if rng.randrange(8) == 0 else
                      record(issued=rng.choice(ticks), expires=rng.choice(ticks),
                             generation=rng.choice((1, 2, MAX - 1, MAX, rng.randrange(1, MAX))),
                             state=rng.randrange(3), renewable=bool(rng.randrange(2))))
            now = rng.choice(ticks) if rng.randrange(2) else rng.randrange(MAX + 1)
            ttl = rng.choice(deltas) if rng.randrange(2) else rng.randrange(MAX + 1)
            pairs.append((request(rng.randrange(1, 6), now, ttl, rng.choice(deltas), bool(rng.randrange(2))), before))
        cases = [{"function": "transition", "arguments": [command, bytearray(before)]} for command, before in pairs]
        commands = [("lease", command, before) for command, before in pairs]
        self.assertEqual(len(cases), CORPUS_CASES["lease_transitions"])
        self.compare(self.lease, cases, commands, output_index=1)

    def test_lease_2048_stateful_trace_steps_preserve_error_mutations(self):
        rng = random.Random(0xBA07ACE)
        rust_states, native_states = [EMPTY] * 128, [EMPTY] * 128
        ticks = (0, 1, 5, 6, 10, 15, 20, 25, MAX - 1, MAX)
        for step in range(16):
            commands, cases = [], []
            for index in range(128):
                op = 1 if step == 0 else rng.randrange(1, 6)
                command = request(op, rng.choice(ticks), rng.choice((0, 1, 10, 20, MAX)),
                                  rng.choice((0, 1, 20, 100, MAX)), bool(rng.randrange(2)))
                commands.append(("lease", command, rust_states[index]))
                cases.append({"function": "transition", "arguments": [command, bytearray(native_states[index])]})
            expected, observed = self.oracle.batch(commands), self.lease.call_many(cases)
            for index, (wanted, actual) in enumerate(zip(expected, observed)):
                self.assertEqual(actual["abi_status"], 0)
                self.assertEqual(actual["result"], int(wanted[0]), (step, index, cases[index]))
                rust_states[index] = bytes.fromhex(wanted[1])
                native_states[index] = actual["arguments"][1]
                self.assertEqual(native_states[index], rust_states[index], (step, index, cases[index]))

    def test_policy_2048_cases_use_actual_original_policy_authorize(self):
        rng = random.Random(0xBA0A11)
        identifiers = (b"reader", b"writer", b"operator", b"team_1", b"team-2")
        paths = (b"/", b"/secret", b"/secret/app", b"/secret/application", b"/secret/app/key",
                 b"/Secret", b"/a", b"/a/b", b"/ab", b"/a.b", b"/a:b")
        cases, commands = [], []
        for index in range(CORPUS_CASES["policy"]):
            rows = [(rng.choice(identifiers), rng.randrange(1, 64), rng.choice(paths))
                    for _ in range(rng.randrange(0, 20))]
            assigned = [rng.choice((*identifiers, b"missing")) for _ in range(rng.randrange(0, 8))]
            packet, selected = table(rows), assignments(assigned)
            path, cap = rng.choice(paths), rng.randrange(6)
            # Separate envelope admissions are part of this adapter, while
            # every well-formed authorization outcome calls original Rust.
            if index % 17 == 0:
                packet += b"trailing"
            elif index % 19 == 0:
                selected += b"trailing"
            elif index % 23 == 0:
                path = b"/invalid/.."
            elif index % 29 == 0:
                cap = 6
            cases.append({"function": "policy_authorize", "arguments": [packet, selected, path, cap]})
            commands.append(("policy", packet, selected, path, cap))
        self.compare(self.policy, cases, commands)


if __name__ == "__main__":
    unittest.main()

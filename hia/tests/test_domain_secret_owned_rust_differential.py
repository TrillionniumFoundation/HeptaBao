"""Actual native owned SecretValue operations against the unchanged full Rust API.

Borrowed probes enter real closed owned scopes. Original Rust decides all
constructor, Clone, Eq, metadata and Debug observations; Python only transports
bytes. Native allocator/loan/early-return observations live in the unit suite.
No external owner-carrying ABI, arbitrary Formatter or automatic HIA RAII is
inferred from these closed-scope differential results.
"""
from __future__ import annotations
from hashlib import sha256
from pathlib import Path
import random
import struct
import unittest

from hia.tests.secret_value_rust_oracle import SecretValueRustOracle
from hia.tools.native import NativeModule

ROOT = Path(__file__).resolve().parents[2]
SOURCES = (ROOT / "hia/src/domain.hepta", ROOT / "hia/src/domain_secret_owned.hepta",
           ROOT / "hia/tests/domain_secret_owned_support.hepta")
EXPORTS = ("owned_scope_probe", "owned_clone_from_probe", "owned_debug_probe",
           "owned_equal_probe", "owned_metadata_probe", "owned_construct_probe",
           "domain_secret_owned_scoped_copy")
MAX_SECRET = 1048576


def payload(length, salt=0):
    pattern = bytes((i + salt) % 256 for i in range(256))
    return (pattern * ((length + 255) // 256))[:length]


def sentinel(length):
    return (bytes(range(0xA0, 0xB0)) * ((length + 15) // 16))[:length]


def new(identifier, value):
    return {"op": "new", "id": identifier, "value_hex": value.hex()}


class DomainSecretOwnedRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.oracle = SecretValueRustOracle()
        cls.addClassCleanup(cls.oracle.close)
        cls.original_test_output = cls.oracle.run_original_tests()
        if "test result: ok. 10 passed;" not in cls.original_test_output:
            raise AssertionError("Complete original domain regression inventory changed or failed")
        cls.native = NativeModule(SOURCES, exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)
        cls.original_observations = {}

    def observe_original(self, value):
        if value not in self.original_observations:
            trace = self.oracle.run([new("secret", value), {"op": "observe", "id": "secret"}])
            self.assertEqual([row["status"] for row in trace["observations"]], [0, 0])
            self.original_observations[value] = trace["observations"][-1]["result"]
        return self.original_observations[value]

    def check(self, function, inputs, wanted=None, *, error=None, capacity=None):
        if capacity is None:
            capacity = min(MAX_SECRET, len(wanted) + 17) if wanted is not None else 31
        before = sentinel(capacity)
        arguments = [*inputs, before]
        actual = self.native.call(function, arguments)
        self.assertEqual((actual["status"], actual["abi_status"]), ("returned", 0), function)
        self.assertEqual(actual["arguments"][:-1], arguments[:-1], function + " changed input")
        if error is not None:
            self.assertEqual(actual["result"], error, function)
            self.assertEqual(actual["arguments"][-1], before, function + " changed error output")
        else:
            self.assertIsNotNone(wanted)
            self.assertLessEqual(len(wanted), capacity)
            expected_code = len(wanted) if function == "owned_debug_probe" else 0
            self.assertEqual(actual["result"], expected_code, function)
            self.assertEqual(actual["arguments"][-1], wanted + before[len(wanted):],
                             function + " changed payload or output tail")
        return actual

    def test_exact_original_sources_real_dependencies_and_declared_observation_scope(self):
        identity = self.oracle.identity
        self.assertFalse(identity["original_business_functions_modified"])
        self.assertTrue(identity["complete_domain_rlib"])
        self.assertTrue(identity["original_secret_value_used"])
        self.assertEqual({row["path"] for row in identity["original_sources"]}, {
            "crates/heptabao-domain/src/lib.rs", "crates/heptabao-domain/src/json.rs",
            "crates/heptabao-domain/src/json_tests.rs",
            "crates/heptabao-domain/src/json_ha_response_tests.rs"})
        for row in identity["original_sources"]:
            raw = (ROOT / row["path"]).read_bytes()
            self.assertEqual((len(raw), sha256(raw).hexdigest()), (row["bytes"], row["sha256"]))
        self.assertIn("serde_derive", identity["full_serde_dependencies"]["crates"])
        self.assertEqual(identity["formatter_profiles"], ["normal Debug", "alternate Debug"])
        self.assertFalse(identity["hia_external_owned_abi_or_automatic_raii_equivalence_claimed"])
        observer = identity["allocator_observer"]
        self.assertFalse(observer["reads_freed_memory"])
        self.assertFalse(observer["reads_spare_capacity"])
        self.assertEqual(set(self.native.signatures), set(EXPORTS))

    def test_scoped_clone_move_and_product_copy_match_binary_original_values(self):
        rng = random.Random(0x53454352)
        values = [b"\x00", b"\xff", b"\x00\xff\x00", b"sensitive-value",
                  bytes(range(256)), bytes(reversed(range(256)))]
        values += [payload(n, n % 251) for n in (1, 2, 7, 31, 32, 63, 64, 255, 256, 257, 1023, 4097)]
        values += [bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 2049))) for _ in range(8)]
        for value in values:
            with self.subTest(length=len(value), prefix=value[:8]):
                trace = self.oracle.run([new("original", value),
                    {"op": "clone", "source": "original", "id": "copy"},
                    {"op": "move", "source": "original", "id": "moved"},
                    {"op": "drop", "id": "moved"}, {"op": "borrow", "id": "copy"}])
                self.assertTrue(all(row["status"] == 0 for row in trace["observations"]))
                last = trace["observations"][-1]["result"]
                wanted = bytes.fromhex(last["value_hex"])
                self.assertEqual(last["borrow_allocation"], last["allocation"])
                self.check("owned_scope_probe", [value], wanted)
                self.check("domain_secret_owned_scoped_copy", [value], wanted)

    def test_scoped_maximum_value_survives_original_owner_drop(self):
        value = payload(MAX_SECRET, 73)
        trace = self.oracle.run([new("original", value),
            {"op": "clone", "source": "original", "id": "copy"},
            {"op": "move", "source": "original", "id": "moved"},
            {"op": "drop", "id": "moved"}, {"op": "borrow", "id": "copy"}])
        result = trace["observations"][-1]["result"]
        self.assertEqual(result["len"], MAX_SECRET)
        wanted = bytes.fromhex(result["value_hex"])
        for function in ("owned_scope_probe", "domain_secret_owned_scoped_copy"):
            self.check(function, [value], wanted, capacity=MAX_SECRET)

    def compare_clone_from(self, source, target):
        trace = self.oracle.run([new("source", source), new("target", target),
            {"op": "clone_from", "source": "source", "target": "target"},
            {"op": "drop", "id": "source"}, {"op": "borrow", "id": "target"}])
        self.assertTrue(all(row["status"] == 0 for row in trace["observations"]))
        replacement = trace["observations"][2]["result"]
        self.assertTrue(replacement["equal"])
        self.assertFalse(replacement["storage_reused"])
        old = trace["observations"][2]["allocations"][replacement["previous_allocation"] - 1]
        self.assertEqual((old["state"], old["release_count"]), ("released", 1))
        self.assertTrue(old["logical_prefix_zero_before_release"])
        wanted = bytes.fromhex(trace["observations"][-1]["result"]["value_hex"])
        return self.check("owned_clone_from_probe", [source, target], wanted)

    def test_clone_from_replacement_matches_original_for_both_lengths_and_binary_values(self):
        cases = [(b"x", b"long old target"), (b"source longer than target", b"x"),
                 (b"abc", b"XYZ"), (b"\x00\xff", b"\xff\x00"),
                 (payload(257, 17), payload(4097, 29)),
                 (payload(65537, 199), b"old-value-with-secret")]
        for source, target in cases:
            with self.subTest(source=len(source), target=len(target)):
                self.compare_clone_from(source, target)

    def test_clone_from_preserves_the_complete_maximum_source(self):
        self.compare_clone_from(payload(MAX_SECRET, 13), payload(257, 241))

    def compare_equal(self, left, right):
        trace = self.oracle.run([new("left", left), new("right", right),
                                {"op": "equal", "left": "left", "right": "right"}])
        self.assertTrue(all(row["status"] == 0 for row in trace["observations"]))
        result = trace["observations"][-1]["result"]
        self.assertEqual((result["eq"], result["ne"]), (result["trait_eq"], result["trait_ne"]))
        return self.check("owned_equal_probe", [left, right],
                          bytes((int(result["eq"]), int(result["ne"]))))

    def test_eq_and_ne_match_original_full_binary_values_and_lengths(self):
        cases = [(b"\x00", b"\x00"), (b"\xff", b"\xff"), (b"\x00", b"\xff"),
                 (b"same", b"same"), (b"prefix", b"prefix\x00"),
                 (b"\x00a\xff", b"\x00b\xff"), (b"\xffsame", b"\x00same"),
                 (b"same\xff", b"same\x00")]
        rng = random.Random(0x45514E45)
        for i in range(24):
            value = bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 2049)))
            changed = bytearray(value)
            changed[rng.randrange(len(changed))] ^= 0x80
            cases.append((value, value if i % 3 == 0 else bytes(changed)))
        for left, right in cases:
            with self.subTest(left=len(left), right=len(right)):
                self.compare_equal(left, right)

    def test_eq_observes_the_final_byte_and_length_at_the_maximum(self):
        value = payload(MAX_SECRET, 233)
        self.compare_equal(value, value)
        self.compare_equal(value, value[:-1] + bytes((value[-1] ^ 1,)))
        self.compare_equal(value, value[:-1])

    def test_len_and_is_empty_match_actual_original_metadata(self):
        for length in (1, 9, 10, 255, 256, 257, 65535, 65536, MAX_SECRET):
            with self.subTest(length=length):
                value = payload(length)
                result = self.observe_original(value)
                wanted = struct.pack("<QB", result["len"], int(result["is_empty"]))
                self.check("owned_metadata_probe", [value], wanted)

    def test_normal_and_alternate_debug_match_rust_formatter_at_digit_boundaries(self):
        for length in (1, 9, 10, 99, 100, 255, 256, 999, 1000, 9999, 10000, MAX_SECRET):
            value = payload(length)
            result = self.observe_original(value)
            for pretty, key in ((False, "debug"), (True, "debug_pretty")):
                with self.subTest(length=length, pretty=pretty):
                    self.check("owned_debug_probe", [value, pretty], result[key].encode())

    def test_empty_construction_errors_preserve_every_probe_input_and_output(self):
        expected = self.oracle.run([new("invalid", b"")])["observations"][0]["status"]
        self.assertEqual(expected, 10)
        calls = [
            ("owned_scope_probe", [b""]),
            ("domain_secret_owned_scoped_copy", [b""]),
            ("owned_metadata_probe", [b""]),
            ("owned_debug_probe", [b"", False]),
            ("owned_debug_probe", [b"", True]),
            ("owned_equal_probe", [b"", b"x"]),
            ("owned_equal_probe", [b"x", b""]),
            ("owned_equal_probe", [b"", b""]),
            ("owned_clone_from_probe", [b"", b"old target"]),
            ("owned_clone_from_probe", [b"source", b""]),
            ("owned_clone_from_probe", [b"", b""]),
        ]
        for function, inputs in calls:
            with self.subTest(function=function, lengths=[len(v) for v in inputs if isinstance(v, bytes)]):
                self.check(function, inputs, error=expected)

    def test_actual_owned_constructor_matches_original_zero_and_maximum_boundaries(self):
        cases = [(0, 0xA5), (1, 0), (1, 255), (MAX_SECRET - 1, 17),
                 (MAX_SECRET, 0xA5), (MAX_SECRET + 1, 0xA5)]
        for length, fill in cases:
            with self.subTest(length=length, fill=fill):
                value = bytes((fill,)) * length
                trace = self.oracle.run([new("constructed", value)])
                status = trace["observations"][0]["status"]
                if status:
                    self.check("owned_construct_probe", [length, fill], error=status)
                else:
                    original = trace["observations"][0]["owners"][0]
                    self.assertEqual(original["len"], length)
                    self.assertEqual(bytes.fromhex(original["value_hex"]), value)
                    self.check("owned_construct_probe", [length, fill], b"\x01")
                if length == MAX_SECRET + 1:
                    self.assertEqual(status, 11)
                    allocation = trace["final_allocations"][0]
                    self.assertEqual(allocation["release_count"], 1)
                    self.assertFalse(allocation["logical_prefix_zero_before_release"])

    def test_added_output_limits_leave_original_inputs_and_entire_output_unchanged(self):
        value = b"sensitive\x00\xffvalue"
        original = self.observe_original(value)
        wanted = bytes.fromhex(original["value_hex"])
        for function in ("owned_scope_probe", "domain_secret_owned_scoped_copy"):
            for capacity in (0, len(wanted) - 1):
                with self.subTest(function=function, capacity=capacity):
                    self.check(function, [value], error=256, capacity=capacity)
            self.check(function, [value], wanted, capacity=len(wanted))
        for capacity in (0, len(wanted) - 1):
            self.check("owned_clone_from_probe", [value, b"old"], error=256, capacity=capacity)
        self.check("owned_clone_from_probe", [value, b"old"], wanted, capacity=len(wanted))
        for capacity in (0, 1):
            self.check("owned_equal_probe", [value, value], error=256, capacity=capacity)
        for capacity in (0, 8):
            self.check("owned_metadata_probe", [value], error=256, capacity=capacity)
        self.check("owned_construct_probe", [len(value), 0x5A], error=256, capacity=0)
        for pretty, key in ((False, "debug"), (True, "debug_pretty")):
            rendered = original[key].encode()
            for capacity in (0, len(rendered) - 1):
                self.check("owned_debug_probe", [value, pretty], error=0x80000100, capacity=capacity)
            self.check("owned_debug_probe", [value, pretty], rendered, capacity=len(rendered))


if __name__ == "__main__":
    unittest.main()

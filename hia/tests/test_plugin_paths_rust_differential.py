"""Independent actual-Rust differential coverage for all SDK path functions."""
from __future__ import annotations

from hashlib import sha256
from itertools import product
import random
import struct
import unittest

from hia.tests.plugin_paths_rust_oracle import ORIGINAL, PluginPathsRustOracle
from hia.tests.test_plugin_paths import ERROR, EXPORTS, SOURCE, packet
from hia.tools.native import NativeModule

CORPUS_CASES = {"single_pattern_pairs": 14450, "ordered_radix": 4096,
                "unicode_admission": 4096, "request_paths": 2048, "wire_admission": 1024}


class PluginPathsRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCE, exports=EXPORTS, timeout=15)
        cls.addClassCleanup(cls.native.close)
        cls.rust = PluginPathsRustOracle()
        cls.addClassCleanup(cls.rust.close)

    def compare(self, cases):
        for start in range(0, len(cases), 256):
            batch = cases[start:start + 256]
            expected = self.rust.batch(batch)
            observed = self.native.call_many([{"function": name, "arguments": args}
                                              for name, args in batch], timeout=15)
            for index, ((name, args), got, want) in enumerate(zip(batch, observed, expected), start):
                context = (index, name, [sha256(bytes(arg)).hexdigest() for arg in args])
                self.assertEqual(("returned", 0), (got["status"], got["abi_status"]), context)
                self.assertEqual(want[0], got["result"], context)
                is_output = name.endswith("request_path")
                for i in range(len(args) - int(is_output)):
                    self.assertEqual(bytes(args[i]), got["arguments"][i], context)
                if is_output:
                    self.assertEqual(want[1], got["arguments"][2], context)
                    if got["result"] & ERROR:
                        self.assertEqual(bytes(args[2]), got["arguments"][2], context)

    def test_unchanged_primary_dependency_source_is_the_oracle(self):
        self.assertEqual(sha256(ORIGINAL.read_bytes()).hexdigest(), self.rust.identity["source_sha256"])
        self.assertFalse(self.rust.identity["original_business_functions_modified"])
        self.assertFalse(self.rust.identity["production_plugin_transport_included"])

    def test_14450_exhaustive_short_pattern_path_pairs_match_original_rust(self):
        values = [b""] + [bytes(chars) for size in range(1, 4) for chars in product(b"a+*/", repeat=size)]
        cases = [("plugin_paths_" + name, [packet([pattern]), path])
                 for name in ("root_matches", "matches") for pattern in values for path in values]
        self.assertEqual(CORPUS_CASES["single_pattern_pairs"], len(cases))
        self.compare(cases)

    def test_4096_ordered_duplicate_shadowing_and_login_sets_match_original_rust(self):
        rng = random.Random(0xBA0D5001)
        patterns = [b"", b"*", b"a", b"a*", b"ab", b"ab*", b"a/", b"a/*", b"a/+", b"+", b"+*",
                    b"+/+", b"+/*", b"a+b", b"a+b*", b"a**", b"a/+/x*", b"a/+b", b"/", b"\x00",
                    "密钥/".encode(), "密钥/*".encode(), "密钥/+".encode(), "é".encode()]
        paths = patterns + [b"abc", b"a/", b"a//x", b"a/b/x/y", b"//", b"a+b/c", b"a\x00",
                            "密钥/资料".encode(), "密钥//资料".encode()]
        cases = []
        for i in range(CORPUS_CASES["ordered_radix"]):
            rules = [rng.choice(patterns) for _ in range(rng.randrange(17))]
            if i % 7 == 0:
                rules += [b"a*", b"ab", b"a*", b"ab"]
            if i % 11 == 0:
                rules.reverse()
            name = ("valid_root", "valid", "root_matches", "matches")[i % 4]
            args = [packet(rules)]
            if name.endswith("matches"):
                args.append(rng.choice(paths))
            cases.append(("plugin_paths_" + name, args))
        self.compare(cases)

    def test_4096_unicode_and_metadata_admission_cases_match_original_rust(self):
        rng = random.Random(0xBA0D5002)
        cases = []
        special = list(range(160)) + [0x7ff, 0x800, 0xd7ff, 0xe000, 0xffff, 0x10000, 0x10ffff,
                                     0x200b, 0x2028, 0x2029, 0xfeff]
        for point in special:
            for name in ("valid_root", "valid"):
                cases.append(("plugin_paths_" + name, [packet([("x/" + chr(point)).encode()])]))
        for values in [[b""] * 128, [b""] * 129, [b""] * 4096,
                       [b"a" * 2048], [b"a" * 2049], [b"a" * 2048] * 16,
                       [b"a" * 2048] * 16 + [b"x"], [b"\xff"], [b"\xed\xa0\x80"]]:
            for name in ("valid_root", "valid"):
                cases.append(("plugin_paths_" + name, [packet(values)]))
        while len(cases) < CORPUS_CASES["unicode_admission"]:
            if rng.randrange(3) == 0:
                value = bytes(rng.randrange(256) for _ in range(rng.randrange(9)))
            else:
                points = []
                for _ in range(rng.randrange(9)):
                    point = rng.randrange(0x110000)
                    if not 0xd800 <= point <= 0xdfff:
                        points.append(chr(point))
                value = "".join(points).encode()
                if rng.randrange(2):
                    value = rng.choice([b"a/", b"+/", b"\x00", b"", b"a*", b"//"]) + value
            name = rng.choice(("valid_root", "valid"))
            cases.append(("plugin_paths_" + name, [packet([value])]))
        self.compare(cases)

    def test_2048_request_path_bytes_and_atomic_output_cases_match_original_rust(self):
        rng = random.Random(0xBA0D5003)
        values = [b"", b"a", b"a/", b"a//", b"/", b"+", b"*", b"\x00", b"\xc2\x85",
                  b"\xff", b"\xc0\x80", b"\xf4\x90\x80\x80", "密钥/资料".encode(), "é".encode()]
        methods = [b"LIST", b"SCAN", b"GET", b"HEAD", b"POST", b"list", b"scan", b"LIST ", b"",
                   b"\xff", b"\x00", "列表".encode()]
        cases = []
        for _ in range(CORPUS_CASES["request_paths"]):
            path = rng.choice(values)
            if rng.randrange(4) == 0:
                path += bytes(rng.choice(b"a/+*") for _ in range(rng.randrange(17)))
            capacity = rng.randrange(len(path) + 10)
            output = bytearray(rng.randrange(256) for _ in range(capacity))
            cases.append(("plugin_paths_request_path", [path, rng.choice(methods), output]))
        self.compare(cases)

    def test_1024_strict_wire_admission_cases_match_original_rust(self):
        rng = random.Random(0xBA0D5004)
        fixtures = [packet([b"*", b"a", b"a/+", "密钥/*"]), packet(),
                    packet([b""] * 129), packet([b"*", b"\xff"])]
        cases = []
        good = fixtures[0]
        for length in range(len(good)):
            cases.append(("plugin_paths_matches", [good[:length], b"a"]))
        for offset in (4, 8, 12, 16):
            for value in (0, 1, 129, 4096, 4097, 0xffffffff):
                changed = bytearray(good)
                struct.pack_into("<I", changed, offset, value)
                cases.append(("plugin_paths_root_matches", [bytes(changed), b"a"]))
        while len(cases) < CORPUS_CASES["wire_admission"]:
            wire = bytearray(rng.choice(fixtures))
            for _ in range(rng.randrange(1, 4)):
                wire[rng.randrange(len(wire))] = rng.randrange(256)
            if rng.randrange(5) == 0:
                wire.extend(b"\x00")
            name = rng.choice(("valid_root", "valid", "root_matches", "matches"))
            args = [bytes(wire)]
            if name.endswith("matches"):
                args.append(rng.choice([b"a", b"a/x", b"", b"\xff"]))
            cases.append(("plugin_paths_" + name, args))
        self.compare(cases)


if __name__ == "__main__":
    unittest.main()

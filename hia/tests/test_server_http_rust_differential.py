"""Exact-source HTTP helper differentials and exhaustive Rust Unicode parity."""
from __future__ import annotations

from hashlib import sha256
import random
import tempfile
from pathlib import Path
import unittest
from unittest import mock

from hia.tests import server_http_rust_oracle as oracle_module
from hia.tests.server_http_rust_oracle import (
    ORIGINAL, ServerHttpRustOracle, constant_declarations, unicode_classifier,
)
from hia.tests.test_server_http import ERROR, EXPORTS, LIMIT, SOURCE
from hia.tools.native import NativeModule

CORPUS_CASES = {"percent_triplets": 49152, "query_sequences": 4096,
                "logical_sequences": 4096, "media_types": 2048,
                "body_budgets": 4096, "utf8_admission": 2048}
UNICODE_CODE_POINTS = 0x110000

UNICODE_CHECK = '''hia-asm.v1 hepta.hia.program.v8 server_http_unicode_test
fn server_http_verify_unicode(bitmap:readbuf) -> (u32) effects(read,trap) entry(entry)
block entry(bitmap:readbuf)
  size:usize = buffer.len(bitmap)
  required:usize = const() {"value":139264}
  valid:bool = compare.eq(size,required)
  zero:u32 = const() {"value":0}
  branch valid scan(bitmap,zero) invalid()
block scan(scan_bitmap:readbuf,scan_point:u32)
  limit:u32 = const() {"value":1114112}
  more:bool = compare.lt(scan_point,limit)
  branch more check(scan_bitmap,scan_point) done()
block check(check_bitmap:readbuf,check_point:u32)
  three:u32 = const() {"value":3}
  index:u32 = int.shr.checked(check_point,three)
  at:usize = int.cast(index) {"mode":"wrap"}
  byte:u8 = buffer.load(check_bitmap,at)
  bits:u32 = int.cast(byte) {"mode":"wrap"}
  seven:u32 = const() {"value":7}
  shift:u32 = bit.and(check_point,seven)
  shifted:u32 = int.shr.checked(bits,shift)
  one:u32 = const() {"value":1}
  bit:u32 = bit.and(shifted,one)
  expected:bool = compare.eq(bit,one)
  observed:bool = call(check_point) {"function":"server_http_unicode_alphanumeric"}
  same:bool = compare.eq(expected,observed)
  next:u32 = int.add.wrap(check_point,one)
  branch same scan(check_bitmap,next) mismatch(next)
block mismatch(mismatch_code:u32)
  ret(mismatch_code)
block done()
  ok:u32 = const() {"value":0}
  ret(ok)
block invalid()
  bad:u32 = const() {"value":4294967295}
  ret(bad)
end
'''


class ServerHttpRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCE, exports=EXPORTS, timeout=20)
        cls.addClassCleanup(cls.native.close)
        cls.rust = ServerHttpRustOracle()
        cls.addClassCleanup(cls.rust.close)

    def compare(self, cases):
        for start in range(0, len(cases), 256):
            batch = cases[start:start + 256]
            expected = self.rust.batch(batch)
            observed = self.native.call_many([{"function": name, "arguments": args}
                                              for name, args in batch], timeout=20)
            for index, ((name, args), got, want) in enumerate(zip(batch, observed, expected), start):
                context = (index, name, [arg if isinstance(arg, int) else
                                        (len(arg), sha256(bytes(arg)).hexdigest()) for arg in args])
                self.assertEqual(("returned", 0), (got["status"], got["abi_status"]), context)
                self.assertEqual(want[0], got["result"], context)
                decoder = "_decode_" in name
                for i in range(len(args) - int(decoder)):
                    self.assertEqual(args[i], got["arguments"][i], context)
                if decoder:
                    self.assertEqual(want[1], got["arguments"][1], context)
                    if got["result"] & ERROR:
                        self.assertEqual(args[1], got["arguments"][1], context)

    def test_original_primary_http_function_bodies_and_unicode_source_identity(self):
        self.assertEqual(sha256(ORIGINAL.read_bytes()).hexdigest(), self.rust.identity["source_sha256"])
        self.assertEqual(5, len(self.rust.identity["function_sha256"]))
        self.assertEqual({name: sha256(value).hexdigest()
                          for name, value in constant_declarations(ORIGINAL.read_bytes()).items()},
                         self.rust.identity["constant_sha256"])
        self.assertFalse(self.rust.identity["original_business_functions_modified"])
        self.assertFalse(self.rust.identity["original_zeroize_drop_verified"])
        self.assertFalse(self.rust.identity["production_http_transport_included"])
        self.assertIn(unicode_classifier(self.rust.unicode_profile()), SOURCE.read_text())

    def test_every_unicode_code_point_matches_selected_actual_rust_std(self):
        bitmap = self.rust.unicode_bitmap()
        self.assertEqual(UNICODE_CODE_POINTS // 8, len(bitmap))
        with tempfile.TemporaryDirectory(prefix="heptabao-http-unicode-check-") as directory:
            wrapper = Path(directory) / "unicode_check.hepta"
            wrapper.write_text(UNICODE_CHECK)
            with NativeModule([SOURCE, wrapper], exports=("server_http_verify_unicode",), timeout=20) as native:
                result = native.call("server_http_verify_unicode", [bitmap], timeout=20)
                self.assertEqual(("returned", 0), (result["status"], result["abi_status"]))
                self.assertEqual(0, result["result"],
                                 "first differing Unicode code point plus one; zero means all match")
                self.assertEqual(bitmap, result["arguments"][0])

    def test_49152_exhaustive_ascii_percent_triplets_match_original_rust(self):
        cases = []
        for high in range(128):
            for low in range(128):
                value = b"%" + bytes([high, low])
                for name in ("uri_escapes", "decode_query", "decode_logical_path"):
                    args = [value] if name == "uri_escapes" else [value, b"\xA5" * 8]
                    cases.append(("server_http_" + name, args))
        self.assertEqual(CORPUS_CASES["percent_triplets"], len(cases))
        self.compare(cases)

    def test_4096_query_sequences_preserve_full_loop_error_priority(self):
        rng = random.Random(0xBA0D6001)
        atoms = [b"", b"a", b"+", b"%", b"%0", b"%20", b"%2B", b"%00", b"%7f",
                 b"%+F", b"%+0", b"%+G", b"%a+", b"%C3%A9", b"%FF", b"%C0%AF",
                 b"%ED%A0%80", b"%F0%9F%99%82", b"%C2%85", b"\x00", b"\x7f",
                 b"?&=#/", "🙂".encode(), "e\u0301".encode(), "\u0085".encode()]
        cases = []
        for _ in range(CORPUS_CASES["query_sequences"]):
            value = b"".join(rng.choice(atoms) for _ in range(rng.randrange(13)))
            size = rng.choice([0, 1, len(value) // 2, len(value), len(value) + 7])
            cases.append(("server_http_decode_query", [value, bytes([rng.randrange(256)]) * size]))
        self.compare(cases)

    def test_4096_logical_sequences_and_unicode_edges_match_original_rust(self):
        rng = random.Random(0xBA0D6002)
        points = [0x80, 0x85, 0xA0, 0xAA, 0x345, 0x301, 0x2167, 0xD7FF, 0xE000,
                  0xFFFF, 0x10000, 0x10FFFF, 0x1FAE9, 0x33479]
        for low, high in self.rust.unicode_profile()["ranges"]:
            points.extend([low - 1, low, high, high + 1])
        points = [cp for cp in points if cp < 0x110000 and not 0xD800 <= cp <= 0xDFFF]
        rng.shuffle(points)
        cases = []
        for point in points[:CORPUS_CASES["logical_sequences"] // 2]:
            value = chr(point).encode()
            encoded = b"".join(("%%%02x" % byte).encode() for byte in value)
            cases.append(("server_http_decode_logical_path", [b"x/" + encoded, b"\x9A" * 32]))
        atoms = [b"", b"a", b"%", b"%2A", b"%2a", b"%2F", b"%25", b"%FF", b"%C3",
                 b"%A9", b"%80", b"%+F", b"%C0%80", b"%ED%A0%80", b"\x00",
                 b"../?+#/", "🙂".encode(), "é".encode(), "中".encode(), "e\u0301".encode()]
        while len(cases) < CORPUS_CASES["logical_sequences"]:
            value = b"".join(rng.choice(atoms) for _ in range(rng.randrange(13)))
            size = rng.choice([0, 1, len(value) // 2, len(value), len(value) + 5])
            cases.append(("server_http_decode_logical_path", [value, bytes([rng.randrange(256)]) * size]))
        self.compare(cases)

    def test_2048_media_types_preserve_options_ascii_case_and_parameters(self):
        rng = random.Random(0xBA0D6003)
        bases = [b"", b"application/json", b"APPLICATION/JSON", b"application/json ",
                 b" application/json", b";", b"a", b"A", "é/A".encode(), "É/a".encode(),
                 b"\x00", b"\xff", b"a\r\nb"]
        tails = [b"", b";charset=utf-8", b";;more", b" ;", b";\xff", b";\x00"]
        cases = []
        for _ in range(CORPUS_CASES["media_types"]):
            media = rng.choice(bases) + rng.choice(tails)
            expected = rng.choice(bases)
            present = rng.choice([0, 1, 1, 1, 2, 0xFFFFFFFF])
            cases.append(("server_http_media_type_is", [media, expected, present]))
        self.compare(cases)

    def test_4096_body_budget_routes_preserve_last_marker_and_exact_boundaries(self):
        rng = random.Random(0xBA0D6004)
        segments = [b"", b"a", b"sys", b"SYS", b"auth", b"identity", b"pki", b"transit",
                    b"cubbyhole", b"database", b"ssh", b".", b"..", b"...", b"a-b_c.0", b"a b",
                    b"data", b"\x00", b"\n", b"%2A", b"?", b"#", b"\\", "é".encode(),
                    "中".encode(), "🙂".encode()]
        methods = [b"POST", b"PUT", b"POST", b"PUT", b"GET", b"post", b"PATCH", b"\xff"]
        media = [b"application/json", b"APPLICATION/JSON; x=1", b"application/json ;x", b"", b"\xff"]
        cases = []
        boundaries = [127, 128, 129, 511, 512, 513, 4095, 4096, 4097]
        for length in boundaries:
            for route in [b"a" * length + b"/data/x", b"a/data/" + b"x" * length,
                          b"a/data/" + b"x" * length + b"/data/y"]:
                cases.append(("server_http_json_body_limit", [b"POST", route, b"application/json", 1]))
        while len(cases) < CORPUS_CASES["body_budgets"]:
            mount = b"/".join(rng.choice(segments) for _ in range(rng.randrange(1, 6)))
            item = b"/".join(rng.choice(segments) for _ in range(rng.randrange(1, 5)))
            route = mount + rng.choice([b"/data/", b"/data/", b"/data/", b"/Data/", b"/"]) + item
            content = rng.choice(media)
            cases.append(("server_http_json_body_limit",
                          [rng.choice(methods), route, content, rng.choice([1, 1, 1, 0, 2])]))
        self.compare(cases)

    def test_2048_full_utf8_and_option_wire_admission_cases_match_rust_adapter(self):
        rng = random.Random(0xBA0D6005)
        cases = []
        invalid = [b"\x80", b"\xc0\x80", b"\xc2", b"\xe0\x80\x80", b"\xed\xa0\x80",
                   b"\xf0\x80\x80\x80", b"\xf4\x90\x80\x80", b"\xf5", b"\xff"]
        for i in range(CORPUS_CASES["utf8_admission"]):
            value = (rng.choice(invalid) if i % 3 == 0 else
                     bytes(rng.randrange(256) for _ in range(rng.randrange(24))))
            name = EXPORTS[i % len(EXPORTS)]
            if name.endswith("uri_escapes"):
                args = [value]
            elif "_decode_" in name:
                args = [value, b"\xC7" * rng.randrange(25)]
            elif name.endswith("media_type_is"):
                args = [value, rng.choice([value, b"a", b"\xff"]), rng.choice([0, 1, 2])]
            else:
                args = [rng.choice([b"POST", b"GET", value]), value,
                        rng.choice([b"", b"application/json", value]), rng.choice([0, 1, 2])]
            cases.append((name, args))
        self.compare(cases)


class ServerHttpConstantBindingTests(unittest.TestCase):
    def test_compiled_oracle_uses_changed_constants_from_source_fixture(self):
        original = ORIGINAL.read_bytes()
        constants = constant_declarations(original)
        replacements = {
            "MAX_BODY": b"pub(crate) const MAX_BODY: usize = 5 * 1024 * 1024;",
            "MAX_KV2_JSON_WRITE_BODY":
                b"pub(crate) const MAX_KV2_JSON_WRITE_BODY: usize = 7 * 1024 * 1024;",
        }
        changed = original
        for name, value in replacements.items():
            changed = changed.replace(constants[name], value, 1)
        functions = []
        for begin, end in oracle_module.EXCERPTS:
            start = original.index(begin)
            functions.append(sha256(original[start:original.index(end, start)]).hexdigest())
        with tempfile.TemporaryDirectory(prefix="heptabao-http-constant-control-", dir="/tmp") as directory:
            fixture = Path(directory) / "http.rs"
            fixture.write_bytes(changed)
            with mock.patch.object(oracle_module, "ORIGINAL", fixture), ServerHttpRustOracle() as rust:
                self.assertEqual(functions, rust.identity["function_sha256"])
                self.assertEqual(sha256(changed).hexdigest(), rust.identity["source_sha256"])
                self.assertEqual({name: sha256(value).hexdigest() for name, value in replacements.items()},
                                 rust.identity["constant_sha256"])
                self.assertEqual([(5 << 20, b""), (7 << 20, b""), (5 << 20, b"")], rust.batch([
                    ("server_http_json_body_limit", [b"GET", b"a/data/x", b"application/json", 1]),
                    ("server_http_json_body_limit", [b"POST", b"a/data/x", b"application/json", 1]),
                    ("server_http_json_body_limit", [b"POST", b"sys/data/x", b"application/json", 1]),
                ]))
        self.assertEqual(original, ORIGINAL.read_bytes())

    def test_missing_ambiguous_or_unsupported_constants_fail_before_compilation(self):
        original = ORIGINAL.read_bytes()
        constants = constant_declarations(original)
        with tempfile.TemporaryDirectory(prefix="heptabao-http-constant-control-", dir="/tmp") as directory:
            fixture = Path(directory) / "http.rs"
            with mock.patch.object(oracle_module, "ORIGINAL", fixture), mock.patch.object(
                    oracle_module.subprocess, "run", side_effect=AssertionError("compiler must not run")) as compiler:
                for name, declaration in constants.items():
                    variants = {
                        "missing": original.replace(declaration, b"", 1),
                        "ambiguous": original + b"\n" + declaration + b"\n",
                        "unsupported": original.replace(declaration, declaration.replace(b" = ", b" =\n"), 1),
                    }
                    for kind, source in variants.items():
                        with self.subTest(name=name, kind=kind):
                            fixture.write_bytes(source)
                            with self.assertRaisesRegex(RuntimeError, "original HTTP constant: " + name):
                                ServerHttpRustOracle()
                compiler.assert_not_called()
        self.assertEqual(original, ORIGINAL.read_bytes())


if __name__ == "__main__":
    unittest.main()

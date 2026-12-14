"""Actual primary-server signed integers and present wrapping-TTL values.

Two exports return u32, accept raw UTF-8 bytes, and write only the first eight
output bytes on success; all remaining output bytes stay unchanged:
  server_scalar_parsing_signed_int(raw:readbuf, base_zero:u8, output:mutbuf)
  server_scalar_parsing_wrap_ttl(raw:readbuf, output:mutbuf)
Success0 writes LE u64: an i64's exact two's-complement bits, or TTL seconds.
Every error preserves the entire output. Original errors are signed syntax1,
signed range2, and wrapping TTL3 (HTTP400 with its exact original message).
New ABI errors: mode256, UTF-8 encoding257, signed profile258 (>65,536 bytes),
and output capacity260 (<8 bytes). There is no dynamic allocation in HIA.

Capacity is checked first. Signed admission then checks mode0/1, the new
65,536-byte profile and UTF-8, before the original left-to-right parser. Wrap
admission checks the original nonempty/64-byte extent before UTF-8 and the
original ASCII grammar. Ill-formed UTF-8 is a new byte-wire error, outside
the original &str domain. For every valid &str, the Rust oracle executes the
actual unchanged parser, including wrapping's original empty/length check.

Signed base_zero supports the original radix prefixes, legacy octal and
underscores; decimal mode accepts none of the extra syntax. Digit syntax is
checked before that digit's overflow, but an earlier overflowing digit wins
over a later invalid suffix. Wrapping preserves arbitrary/repeated h/m/s
segments, checked u64 arithmetic, the 32-day limit and Some(0). It never
represents an absent header. A trailing number is valid only for all-digit
input. Fractions, rounding and full parse_duration are outside this port;
that unchanged module is compiled solely to invoke its actual signed_int.
No HTTP transport, token-field decoding, authorization or integration claim.
"""
from hashlib import sha256
import random
import struct
import unittest

from hia.tests.server_scalar_parsing_rust_oracle import (
    ALIAS, HTTP_ADAPTER, MAIN, ORIGINALS, ROOT, SPANS, ServerScalarParsingRustOracle,
)
from hia.tools.native import NativeModule

SOURCE = ROOT / "hia/src/server_scalar_parsing.hepta"
SOURCES = (ROOT / "hia/src/server_acl.hepta", SOURCE)
PREFIX = "server_scalar_parsing_"
EXPORTS = (PREFIX + "signed_int", PREFIX + "wrap_ttl")
MAX_U64 = (1 << 64) - 1
MAX_I64 = (1 << 63) - 1
MIN_I64 = -(1 << 63)
MAX_TTL = 32 * 24 * 3600
SIGNED_PROFILE = 65536
CORPUS_CASES = {"signed": 4096, "wrap": 2048}


def output(size=8):
    return bytes([0xA5]) * size


def word(value, before):
    return struct.pack("<Q", value & MAX_U64) + before[8:]


class ServerScalarParsingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)
        cls.rust = ServerScalarParsingRustOracle()
        cls.addClassCleanup(cls.rust.close)

    def compare(self, cases):
        observed = []
        for start in range(0, len(cases), 512):
            batch = cases[start:start + 512]
            wanted = self.rust.batch(batch)
            actual = self.native.call_many([
                {"function": PREFIX + name, "arguments": args} for name, args in batch])
            self.assertEqual(len(actual), len(batch))
            self.assertEqual(len(wanted), len(batch))
            for index, ((name, args), expected, result) in enumerate(zip(batch, wanted, actual)):
                with self.subTest(case=start + index, operation=name, raw=args[0][:80]):
                    self.assertEqual((result["status"], result["abi_status"]), ("returned", 0))
                    self.assertEqual((result["result"], result["arguments"][-1]), expected)
                    self.assertEqual(result["arguments"][:-1], args[:-1])
                    if expected[0]:
                        self.assertEqual(result["arguments"][-1], args[-1])
                    else:
                        self.assertEqual(result["arguments"][-1][8:], args[-1][8:])
                    observed.append(expected)
        return observed

    def check(self, name, args, status=0, value=None):
        expected = (status, word(value, args[-1]) if status == 0 else args[-1])
        self.assertEqual(self.compare([(name, args)]), [expected])

    def test_original_full_modules_actual_error_type_and_source_closure(self):
        identity = self.rust.identity
        captured = {name: path.read_bytes() for name, path in ORIGINALS.items()}
        self.assertEqual(identity["source_sha256"],
                         {name: sha256(data).hexdigest() for name, data in captured.items()})
        http = captured["http"]
        excerpts = {name: http[http.index(begin):http.index(end)]
                    for name, (begin, end) in SPANS.items()}
        excerpts["quote_policy_alias"] = next(line for line in captured["policies"].splitlines(keepends=True)
                                               if line.rstrip() == ALIAS)
        self.assertEqual(identity["excerpt_sha256"],
                         {name: sha256(data).hexdigest() for name, data in excerpts.items()})
        expected = {
            "token_duration.rs": captured["duration"], "go_print.rs": captured["go_print"],
            "token_policies.rs": excerpts["quote_policy_alias"],
            "http.rs": b"use std::io;\n" + excerpts["http_error_support"] + b"\n"
                       + excerpts["parse_wrap_ttl"] + HTTP_ADAPTER.encode(),
            "main.rs": MAIN.encode(),
        }
        self.assertEqual(identity["compiled_source_sha256"],
                         {name: sha256(data).hexdigest() for name, data in expected.items()})
        for name, data in expected.items():
            self.assertEqual((self.rust.work / name).read_bytes(), data)
        self.assertTrue(identity["complete_duration_module_unchanged"])
        self.assertTrue(identity["complete_go_print_module_unchanged"])
        self.assertTrue(identity["http_error_type_and_helper_unchanged"])
        self.assertFalse(identity["original_business_functions_modified"])
        self.assertFalse(identity["parse_duration_invoked"])
        self.assertFalse(identity["header_absence_transport_included"])
        self.assertFalse(identity["service_integration_included"])
        self.assertEqual(sha256(self.rust.executable.read_bytes()).hexdigest(), identity["executable_sha256"])
        self.assertEqual(self.native.timeout, 5)

    def test_decimal_full_i64_and_exact_two_complement_output(self):
        for value in (MIN_I64, MIN_I64 + 1, -100, -1, 0, 1, 100, MAX_I64 - 1, MAX_I64):
            for mode in (0, 1):
                self.check("signed_int", [str(value).encode(), mode, output(19)], value=value)
        for raw, value in ((b"+0", 0), (b"-0", 0), (b"+9223372036854775807", MAX_I64),
                           (b"00000009", 9), (b"-00000009", -9), (b"08", 8)):
            self.check("signed_int", [raw, 0, output(11)], value=value)
        for raw in (b"9223372036854775808", b"-9223372036854775809",
                    b"18446744073709551615", b"-18446744073709551615"):
            for mode in (0, 1):
                self.check("signed_int", [raw, mode, output()], 2)

    def test_radix_prefixes_legacy_octal_and_signed_boundaries(self):
        cases = []
        wanted = []
        for base, prefixes, spec in ((2, ("0b", "0B"), "b"), (8, ("0o", "0O", "0"), "o"),
                                     (16, ("0x", "0X"), "x")):
            for magnitude in (0, 1, base - 1, base, MAX_I64, 1 << 63, (1 << 63) + 1):
                for sign in ("", "+", "-"):
                    for prefix in prefixes:
                        raw = (sign + prefix + format(magnitude, spec)).encode()
                        value = -magnitude if sign == "-" else magnitude
                        status = 0 if MIN_I64 <= value <= MAX_I64 else 2
                        cases.append(("signed_int", [raw, 1, output(10)]))
                        wanted.append((status, word(value, output(10)) if status == 0 else output(10)))
        self.assertEqual(self.compare(cases), wanted)
        for raw in (b"0x", b"0X", b"0b", b"0B", b"0o", b"0O", b"08", b"09", b"0b2", b"0o8", b"0xg"):
            self.check("signed_int", [raw, 1, output()], 1)

    def test_underscore_grammar_including_single_prefix_underscore(self):
        for raw, value in ((b"1_000", 1000), (b"0_0", 0), (b"0_7", 7), (b"00_7", 7),
                           (b"0x_Ff", 255), (b"0X_f_F", 255), (b"0b_1_0", 2),
                           (b"0o_7_7", 63), (b"-0x_8000_0000_0000_0000", MIN_I64)):
            self.check("signed_int", [raw, 1, output(17)], value=value)
            self.check("signed_int", [raw, 0, output(17)], 1)
        for raw in (b"_1", b"_", b"1_", b"1__0", b"0_", b"0__0", b"0x_", b"0x__1",
                    b"0b__1", b"0o_8", b"+_1", b"-_1", b"0x1__f", b"0x1_f_"):
            for mode in (0, 1):
                self.check("signed_int", [raw, mode, output(9)], 1)

    def test_signs_empty_whitespace_and_decimal_prefix_rejection(self):
        for raw in (b"", b"+", b"-", b"++1", b"--1", b"+-1", b"-+1", b" 1", b"1 ",
                    b"\t1", b"1\n", b"1.0", b"1e3", b"NaN", b"inf", b"\x001", b"1\x00"):
            for mode in (0, 1):
                self.check("signed_int", [raw, mode, output()], 1)
        for raw in (b"0x1", b"0b1", b"0o1", b"+0Xf", b"-0B1"):
            self.check("signed_int", [raw, 0, output()], 1)

    def test_original_syntax_versus_range_left_to_right_priority(self):
        for raw, mode in ((b"9223372036854775808x", 0), (b"9223372036854775808_", 1),
                          (b"9223372036854775808__", 1), (b"9223372036854775808\xc3\xa9", 0),
                          (b"-9223372036854775809!", 1), (b"0x8000000000000000g", 1),
                          (b"0b" + b"1" * 64 + b"2", 1), (b"9" * 64 + b"\n", 0)):
            self.check("signed_int", [raw, mode, output(37)], 2)
        for raw, mode in ((b"9223372036854775807x", 0), (b"922337203685477580x8", 0),
                          (b"922337203685477580_8", 0), (b"922337203685477580__8", 1),
                          (b"-9223372036854775808_", 1), (b"0x7ffffffffffffffg0", 1),
                          (b"0b" + b"1" * 62 + b"2", 1), (b"_" + b"9" * 64, 1)):
            self.check("signed_int", [raw, mode, output(37)], 1)
        self.check("signed_int", [b"922337203685477580_8", 1, output()], 2)

    def test_utf8_scalars_are_not_ascii_digits_or_units(self):
        cases = []
        for character in ("é", "９", "١", "𝟏", "μ", "µ", "\u200b", "\ufeff", "\U0010ffff"):
            raw = character.encode()
            for mode in (0, 1):
                for value in (raw, b"1" + raw, b"0x" + raw):
                    cases.append(("signed_int", [value, mode, output()]))
            for value in (raw, b"1" + raw, raw + b"s"):
                cases.append(("wrap_ttl", [value, output()]))
        actual = self.compare(cases)
        self.assertEqual([status for status, _ in actual],
                         [1 if name == "signed_int" else 3 for name, _ in cases])

    def test_all_ascii_characters_use_the_original_lexical_class(self):
        cases = []
        for byte in range(128):
            char = bytes([byte])
            for mode in (0, 1):
                for raw in (char, b"0x" + char, b"1" + char + b"1"):
                    cases.append(("signed_int", [raw, mode, output(13)]))
            for raw in (char, b"1" + char, b"1s" + char):
                cases.append(("wrap_ttl", [raw, output(13)]))
        self.compare(cases)

    def test_wrapping_bare_seconds_and_some_zero(self):
        for raw, value in ((b"0", 0), (b"000", 0), (b"1", 1), (b"42", 42),
                           (b"0h", 0), (b"0m", 0), (b"0s", 0), (b"00h00m00s", 0),
                           (b"0010s", 10), (b"0s" * 32, 0), (b"0" * 64, 0),
                           (b"0" * 63 + b"1", 1)):
            self.check("wrap_ttl", [raw, output(23)], value=value)

    def test_wrapping_segments_preserve_arbitrary_order_and_repetition(self):
        for raw, value in ((b"1h2m3s", 3723), (b"1s2m3h", 10921), (b"1m1h", 3660),
                           (b"2h1h", 10800), (b"1s2s3s", 6), (b"1m60s", 120),
                           (b"1h0s1h0m", 7200), (b"01s02m03h", 10921)):
            self.check("wrap_ttl", [raw, output(18)], value=value)

    def test_wrapping_unsupported_formats_and_trailing_digit_rule(self):
        for raw in (b"", b"h", b"m", b"s", b"1ss", b"1sm", b"1s0", b"1m1", b"0s0",
                    b"1h2m3", b"+1", b"-1", b"1H", b"1M", b"1S", b"1d", b"1ms", b"1us",
                    b"1.5s", b".5h", b"1e3", b"1_000", b" 1", b"1 ", b"1\n", b"1\x00s"):
            self.check("wrap_ttl", [raw, output(16)], 3)

    def test_wrapping_original_32_day_boundary_and_ascii_byte_limit(self):
        for raw in (str(MAX_TTL).encode(), b"2764800s", b"46080m", b"768h", b"767h60m", b"768h0s"):
            self.check("wrap_ttl", [raw, output()], value=MAX_TTL)
        for raw in (str(MAX_TTL + 1).encode(), b"2764801s", b"46081m", b"769h", b"768h1s",
                    b"0" * 65, b"0s" * 32 + b"0", b"0" * 65536):
            self.check("wrap_ttl", [raw, output(12)], 3)
        self.check("wrap_ttl", [b"0" * (64 - len(str(MAX_TTL))) + str(MAX_TTL).encode(), output()], value=MAX_TTL)
        self.check("wrap_ttl", [("é" * 32).encode(), output()], 3)

    def test_wrapping_checked_u64_number_unit_product_and_sum(self):
        for raw in (str(MAX_U64).encode(), str(MAX_U64 + 1).encode(),
                    (str(MAX_U64) + "s1s").encode(),
                    (str(MAX_U64 // 60 + 1) + "m").encode(),
                    (str(MAX_U64 // 3600 + 1) + "h").encode(),
                    (str(MAX_U64 // 3600) + "h3600s").encode(),
                    (str(MAX_U64) + "s0s").encode(), b"9" * 64):
            self.check("wrap_ttl", [raw, output(21)], 3)

    def test_full_signed_profile_under_original_five_second_native_limit(self):
        for raw, mode, value in ((b"0" * (SIGNED_PROFILE - 1) + b"7", 0, 7),
                                 (b"0" * (SIGNED_PROFILE - 1) + b"7", 1, 7),
                                 (b"+0x" + b"0" * (SIGNED_PROFILE - 4) + b"f", 1, 15),
                                 (b"-0b" + b"0" * (SIGNED_PROFILE - 4) + b"1", 1, -1)):
            self.assertEqual(len(raw), SIGNED_PROFILE)
            self.check("signed_int", [raw, mode, output(32)], value=value)
        for raw in (b"0" * (SIGNED_PROFILE + 1), b"x" * (SIGNED_PROFILE + 1)):
            self.check("signed_int", [raw, 0, output(32)], 258)

    def test_byte_admission_priority_and_atomic_output(self):
        for size in range(8):
            self.check("signed_int", [b"\xff" * (SIGNED_PROFILE + 1), 255, output(size)], 260)
            self.check("wrap_ttl", [b"\xff" * 65, output(size)], 260)
        cases = [("signed_int", [b"", mode, output(16)]) for mode in range(2, 256)]
        self.assertTrue(all(status == 256 for status, _ in self.compare(cases)))
        self.check("signed_int", [b"\xff" * (SIGNED_PROFILE + 1), 2, output()], 256)
        self.check("signed_int", [b"\xff" * (SIGNED_PROFILE + 1), 1, output()], 258)
        for raw in (b"\xff", b"\xc0\x80", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xe2\x82", b"1\x80"):
            for mode in (0, 1):
                self.check("signed_int", [raw, mode, output(24)], 257)
            self.check("wrap_ttl", [raw, output(24)], 257)
        self.check("signed_int", [b"9223372036854775808\xff", 0, output()], 257)
        self.check("wrap_ttl", [b"\xff" * 65, output()], 3)

    def test_success_and_every_error_preserve_full_output_tail(self):
        before = bytes(range(256)) * 4096
        cases = [("signed_int", [b"-1", 0, before]), ("wrap_ttl", [b"0s", before]),
                 ("signed_int", [b"no", 1, before]),
                 ("signed_int", [b"9223372036854775808", 0, before]),
                 ("wrap_ttl", [b"1s0", before]), ("signed_int", [b"1", 2, before]),
                 ("signed_int", [b"\xff", 0, before]),
                 ("signed_int", [b"0" * (SIGNED_PROFILE + 1), 0, before])]
        # Large caller snapshots are deliberately separate so transport limits
        # do not substitute for the HIA output contract under test.
        for case in cases:
            self.compare([case])
        caller = bytearray(b"\xa5" * 17)
        result = self.native.call(PREFIX + "signed_int", [b"-1", 0, caller])
        self.assertEqual(caller, output(17))
        self.assertEqual(result["arguments"][-1], word(-1, caller))

    def test_seeded_4096_original_signed_integer_cases(self):
        rng = random.Random(0x5349474E4544)
        cases = []
        edges = (0, 1, 7, 8, 15, 16, MAX_I64 - 1, MAX_I64, MAX_I64 + 1, MAX_I64 + 2, MAX_U64)
        for index in range(CORPUS_CASES["signed"]):
            mode = rng.randrange(2)
            base, spec = rng.choice(((2, "b"), (8, "o"), (10, "d"), (16, "x")))
            magnitude = rng.choice(edges) if index % 3 else rng.getrandbits(64)
            digits = format(magnitude, spec)
            if index % 5 == 0:
                digits = "_".join(digits)
            prefix = rng.choice({2: ("0b", "0B", ""), 8: ("0o", "0O", "0", ""),
                                 10: ("", "0", "00"), 16: ("0x", "0X", "")}[base])
            sign = rng.choice(("", "+", "-"))
            raw = (sign + prefix + digits).encode()
            if index % 7 == 0:
                raw += rng.choice((b"_", b"x", b"\n", "é".encode(), b"0"))
            if index % 11 == 0:
                offset = rng.randrange(len(raw) + 1)
                raw = raw[:offset] + rng.choice((b"_", b"+", b"-", b" ", b"g")) + raw[offset:]
            cases.append(("signed_int", [raw, mode, output(rng.randrange(8, 33))]))
        self.compare(cases)

    def test_seeded_2048_original_wrapping_ttl_cases(self):
        rng = random.Random(0x5752415054544C)
        cases = []
        edges = (0, 1, 59, 60, 767, 768, 769, MAX_TTL - 1, MAX_TTL, MAX_TTL + 1,
                 MAX_U64 // 3600, MAX_U64 // 3600 + 1, MAX_U64 - 1, MAX_U64, MAX_U64 + 1)
        for index in range(CORPUS_CASES["wrap"]):
            if index % 4 == 0:
                raw = str(rng.choice(edges)).encode()
            else:
                segments = []
                for _ in range(rng.randrange(1, 6)):
                    value = rng.choice(edges) if index % 3 else rng.randrange(0, 800)
                    segments.append(str(value).encode() + rng.choice((b"h", b"m", b"s")))
                raw = b"".join(segments)
            if index % 5 == 0:
                raw += rng.choice((b"0", b"1", b"s", b".5s", b"_", b" ", b"d"))
            if index % 11 == 0:
                raw = b"0" * rng.randrange(0, 67) + raw
            cases.append(("wrap_ttl", [raw, output(rng.randrange(8, 33))]))
        self.compare(cases)

    def test_core_vm_native_original_result_and_zero_owned_resources(self):
        cases = [("signed_int", [b"-0x_8000_0000_0000_0000", 1, output(16)]),
                 ("signed_int", [b"+0b_1_0_1", 1, output(16)]),
                 ("signed_int", [b"0_7", 1, output(16)]),
                 ("signed_int", [b"9223372036854775808x", 0, output(16)]),
                 ("signed_int", [b"922337203685477580__8", 1, output(16)]),
                 ("signed_int", ["９".encode(), 1, output(16)]),
                 ("signed_int", [b"\xff", 1, output(16)]),
                 ("signed_int", [b"", 2, output(7)]),
                 ("wrap_ttl", [b"1m1h0s", output(16)]),
                 ("wrap_ttl", [b"0s" * 32, output(16)]),
                 ("wrap_ttl", [b"1s0", output(16)]),
                 ("wrap_ttl", [b"18446744073709551615s1s", output(16)]),
                 ("wrap_ttl", [b"5124095576030432h", output(16)]),
                 ("wrap_ttl", [b"768h1s", output(16)])]
        expected = self.compare(cases)
        for (name, args), wanted in zip(cases, expected):
            with self.subTest(function=name, raw=args[0]):
                reference = self.native.reference(PREFIX + name, args, max_steps=100000)
                self.assertEqual((reference["status"], reference["abi_status"]), ("returned", 0))
                self.assertEqual((reference["result"], reference["arguments"][-1]), wanted)
                self.assertEqual(reference["arguments"][:-1], args[:-1])
                resources = reference["observation"]["resources"]
                self.assertEqual((0, 0, 0, 0, 0), tuple(resources[key] for key in
                    ("allocations", "frees", "live_owners", "live_bytes", "live_local_loans")))
                self.assertEqual(resources["loans_started"], resources["loans_ended"])


if __name__ == "__main__":
    unittest.main()

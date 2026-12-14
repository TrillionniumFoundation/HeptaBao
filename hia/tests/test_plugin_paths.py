"""Complete native SDK special-path semantics from a primary server dependency.

Original owner: crates/heptabao-plugin-contracts/src/sdk_paths.rs. The running
server calls valid_root/valid and root_matches/matches in auth_sdk.rs; its
service_sdk_auth.rs calls request_path before classifying SDK Root/Login routes.
Plugin host metadata admission also invokes these validators. This kernel
provides the five complete pure functions, not a Principal or a plugin process.

New ordered packet: HSP1 + LE u32 count + 8 zero reserved bytes, followed by
count repetitions of LE u32 length and exact UTF-8 bytes. Entire packet <=1 MiB,
count<=4096, no trailing bytes. Duplicates and their order are preserved. Full
packet/encoding admission occurs before any business answer, including when an
early prefix matches. InvalidWire=256, InvalidUtf8=257. These are new profile
errors. The original 128 entries, 32768 combined bytes and 2048 bytes per entry
remain valid_root/valid boolean results, not packet admission limits.

Exports plugin_paths_valid_root/valid return 0/1 or the new admission error.
plugin_paths_root_matches/matches accept the same packet plus an arbitrary
UTF-8 path <=1 MiB and return 0/1 or the new error. As in the original methods,
matching does not implicitly apply metadata validators. Root uses literal
radix entries (including literal '+'); equal-length keys take the last row;
longer exact entries can shadow shorter prefixes. Login checks its radix first,
then the independent '+' pattern set. Its '+' matches empty segments too.

plugin_paths_request_path(path,method,output)->u32 returns actual byte length,
copies the original bytes, and appends '/' only for exact LIST/SCAN when needed.
It validates UTF-8, not execution route syntax. Errors are 0x80000000|code,
including 260 OutputTooSmall; output stays unchanged on errors and its unused
tail stays unchanged on success. All native loans are bounded to 1 MiB, so a
1 MiB path that needs a slash returns OutputTooSmall at maximum output capacity.
The Cow borrowed/owned allocation distinction is represented by actual bytes;
Rust formatting, JSON metadata parsing, authentication, process custody,
durability and production entrypoint integration remain separate work.
"""
from __future__ import annotations

from pathlib import Path
import struct
import unittest

from hia.tools.native import NativeModule

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "hia/src/plugin_paths.hepta"
EXPORTS = tuple("plugin_paths_" + name for name in
                ("valid_root", "valid", "root_matches", "matches", "request_path"))
LIMIT = 1 << 20
ERROR = 1 << 31


def packet(patterns=()):
    values = [value.encode() if isinstance(value, str) else bytes(value) for value in patterns]
    return b"HSP1" + struct.pack("<III", len(values), 0, 0) + b"".join(
        struct.pack("<I", len(value)) + value for value in values)


class PluginPathsNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCE, exports=EXPORTS, timeout=15)
        cls.addClassCleanup(cls.native.close)

    def invoke(self, operation, args, expected=None, output=None):
        before = [bytes(arg) for arg in args]
        got = self.native.call("plugin_paths_" + operation, args, timeout=15)
        self.assertEqual(("returned", 0), (got["status"], got["abi_status"]))
        self.assertEqual(before, args, "bridge snapshots must not mutate the caller's buffers")
        if expected is not None:
            self.assertEqual(expected, got["result"], (operation, before[:2]))
        for i in range(len(args) - int(operation == "request_path")):
            self.assertEqual(before[i], got["arguments"][i])
        if operation == "request_path":
            if got["result"] & ERROR:
                self.assertEqual(before[2], got["arguments"][2])
            if output is not None:
                self.assertEqual(output, got["arguments"][2])
        return got

    def matches(self, patterns, path, root, login):
        wire = packet(patterns)
        path = path.encode() if isinstance(path, str) else path
        self.invoke("root_matches", [wire, path], root)
        self.invoke("matches", [wire, path], login)

    def test_original_sdk_regressions(self):
        self.invoke("valid", [packet(["login", "public/+/*", "status*"])], 1)
        for value in ["foo+", "foo/+bar", "foo*bar", "foo/+*", "login\n"]:
            self.invoke("valid", [packet([value])], 0)
        self.invoke("valid_root", [packet(["root/+/config", "foo*bar"])], 1)
        self.matches(["root/+/config"], "root/alice/config", 0, 1)
        self.matches(["root/+/config"], "root/+/config", 1, 1)
        self.matches(["public/+/*"], "public/alice/item", 0, 1)
        self.matches(["public/+/*"], "public//item", 0, 1)
        self.matches(["root*", "root-exact"], "root-other", 1, 1)
        self.matches(["root*", "root-exact"], "root-exact-more", 0, 0)
        self.matches(["login"], "login", 1, 1)
        self.matches(["login"], "login/extra", 0, 0)

    def test_equal_radix_keys_preserve_last_row_and_prefix_shadowing(self):
        for values, result in [(["a*", "a"], 0), (["a", "a*"], 1),
                               (["a", "a*", "a"], 0), (["a*", "a", "a*"], 1)]:
            self.matches(values, "ab", result, result)
            self.matches(values, "a", 1, 1)
        self.matches(["a*", "abc"], "abcd", 0, 0)
        self.matches(["abc", "a*"], "abcd", 0, 0)
        self.matches(["*", ""], "x", 0, 0)
        self.matches(["", "*"], "x", 1, 1)
        self.matches(["", ""], "", 1, 1)
        self.matches([], "", 0, 0)

    def test_login_wildcard_set_is_independent_and_matches_empty_segments(self):
        self.matches(["a*", "ab", "+"], "abc", 0, 1)
        self.matches(["+"], "", 0, 1)
        self.matches(["+/+"], "/", 0, 1)
        self.matches(["a/+/c"], "a//c", 0, 1)
        self.matches(["a/+/c"], "a/b/d/c", 0, 0)
        self.matches(["a/+/c*"], "a//c/d", 0, 1)
        self.matches(["a/+/c*"], "a//b/c", 0, 0)
        self.matches(["a/+*"], "a/", 0, 1)
        self.matches(["a/+*"], "a", 0, 0)

    def test_raw_matchers_do_not_add_metadata_or_execution_path_validation(self):
        for pattern in ["a+b", "a\x00", "./a", "/a", "%2F", "a**", "a//b", "a/+b"]:
            self.matches([pattern], pattern, 1, 1)
        self.matches(["a+b*"], "a+b-more", 1, 1)
        self.matches(["a+b*"], "axb-more", 0, 0)
        self.matches(["a**"], "a*more", 1, 1)
        self.matches(["+*"], "", 0, 1)
        self.invoke("valid_root", [packet(["a\x00"])], 0)
        self.invoke("valid", [packet(["+*"])], 0)

    def test_unicode_control_category_and_utf8_byte_limits(self):
        for value in range(160):
            expected = int(not (value < 32 or 127 <= value <= 159))
            text = ("a" + chr(value)).encode()
            self.invoke("valid_root", [packet([text])], expected)
        for value in ["a\u00a0", "a\u200b", "a\u2028", "a\u2029", "a\ufeff", "a\uffff", "a\U0010ffff"]:
            self.invoke("valid_root", [packet([value])], 1)
        self.invoke("valid_root", [packet(["é" * 1024])], 1)
        self.invoke("valid_root", [packet(["é" * 1025])], 0)
        self.matches(["密钥/*"], "密钥/资料", 1, 1)
        self.matches(["密钥/+"], "密钥/资料", 0, 1)

    def test_complete_login_grammar_and_empty_metadata(self):
        good = ["", "/", "//", "*", "/*", "+", "/+", "+/", "+/+", "+/*", "a/*", "a/+", "foo.bar"]
        bad = ["**", "foo*bar", "*/*", "+*", "/+*", "a+b", "++", "+a", "a/+bar", "a/++", "a*/"]
        for value in good:
            self.invoke("valid", [packet([value])], 1)
        for value in bad:
            self.invoke("valid_root", [packet([value])], 1)
            self.invoke("valid", [packet([value])], 0)
        self.invoke("valid_root", [packet()], 1)
        self.invoke("valid", [packet()], 1)

    def test_original_entry_count_total_and_per_entry_boolean_bounds(self):
        for name in ("valid_root", "valid"):
            for values, expected in [([b""] * 128, 1), ([b""] * 129, 0),
                                     ([b""] * 4096, 0), ([b"a" * 2048], 1),
                                     ([b"a" * 2049], 0), ([b"a" * 2048] * 16, 1),
                                     ([b"a" * 2048] * 16 + [b"a"], 0)]:
                self.invoke(name, [packet(values)], expected)
        self.matches([b""] * 4096, b"", 1, 1)
        self.invoke("valid_root", [packet([b""] * 4097)], 256)

    def test_structural_packet_bounds_reserved_bytes_and_truncation(self):
        good = packet([b"*", "密钥/+", b"a"])
        for length in range(len(good)):
            self.invoke("valid_root", [good[:length]], 256)
        for wire in [b"", good + b"\x00", b"XXXX" + good[4:]]:
            self.invoke("valid", [wire], 256)
        for offset in (8, 9, 10, 11, 12, 13, 14, 15):
            bad = bytearray(good)
            bad[offset] = 1
            self.invoke("matches", [bytes(bad), b"anything"], 256)
        for offset, value in [(4, 0), (4, 4097), (4, 0xffffffff), (16, 0xffffffff)]:
            bad = bytearray(good)
            struct.pack_into("<I", bad, offset, value)
            self.invoke("root_matches", [bytes(bad), b"anything"], 256)

    def test_invalid_suffix_utf8_is_never_skipped_after_an_early_match(self):
        invalid = [b"\x80", b"\xc0\x80", b"\xc1\xbf", b"\xc2", b"\xe0\x9f\xbf",
                   b"\xed\xa0\x80", b"\xf0\x8f\xbf\xbf", b"\xf4\x90\x80\x80",
                   b"\xf5\x80\x80\x80", b"\xff", b"\xe2/\xac"]
        for value in invalid:
            wire = packet([b"*", value])
            for name in ("valid_root", "valid"):
                self.invoke(name, [wire], 257)
            for name in ("root_matches", "matches"):
                self.invoke(name, [wire, b"x"], 257)
                self.invoke(name, [packet([b"*"]), value], 257)
        # The business limits do not allow invalid trailing packet data to hide.
        self.invoke("valid_root", [packet([b""] * 129 + [b"\xff"])], 257)
        self.invoke("root_matches", [b"bad", b"\xff"], 256)

    def test_request_path_exact_methods_actual_bytes_and_tail_preservation(self):
        for path in [b"", b"login", b"login/", b"a//", "密钥".encode(), b"\x00\xc2\x85"]:
            for method in [b"LIST", b"SCAN", b"GET", b"list", b"scan", b"LIST ", b"", "列举".encode()]:
                expected = path + (b"/" if method in (b"LIST", b"SCAN") and not path.endswith(b"/") else b"")
                out = bytearray(b"Q" * (len(expected) + 7))
                self.invoke("request_path", [path, method, out], len(expected), expected + b"Q" * 7)

    def test_request_path_all_errors_are_atomic_and_encoding_precedes_capacity(self):
        for path, method in [(b"a", b"LIST"), (b"", b"SCAN"), (b"plain", b"GET")]:
            wanted = len(path) + int(method in (b"LIST", b"SCAN") and not path.endswith(b"/"))
            for size in range(wanted):
                self.invoke("request_path", [path, method, bytearray(b"Q" * size)], ERROR | 260)
        for path, method in [(b"\xff", b"LIST"), (b"a", b"\xff"), (b"\xff", b"\xff")]:
            self.invoke("request_path", [path, method, bytearray()], ERROR | 257)
        self.invoke("request_path", [b"", b"GET", bytearray()], 0, b"")

    def test_maximum_admitted_packet_and_path_extents(self):
        value = b"a" * (LIMIT - 20)
        wire = packet([value])
        self.assertEqual(LIMIT, len(wire))
        self.invoke("valid_root", [wire], 0)
        self.invoke("root_matches", [wire, value], 1)
        self.invoke("matches", [packet([b"*"]), b"a" * LIMIT], 1)
        self.invoke("request_path", [b"a" * (LIMIT - 1), b"LIST", bytearray(LIMIT)],
                    LIMIT, b"a" * (LIMIT - 1) + b"/")
        self.invoke("request_path", [b"a" * LIMIT, b"LIST", bytearray(LIMIT)], ERROR | 260)
        self.invoke("request_path", [b"a" * LIMIT, b"GET", bytearray(LIMIT)], LIMIT, b"a" * LIMIT)

    def test_core_vm_matches_native_for_shadowing_wildcards_and_byte_output(self):
        cases = [("root_matches", [packet(["a*", "a"]), b"ab"]),
                 ("matches", [packet(["a*", "a", "+"]), b"ab"]),
                 ("matches", [packet(["public/+/*"]), b"public//x"]),
                 ("valid_root", [packet(["a\u0085"])]),
                 ("valid", [packet(["a/+*"])]),
                 ("valid_root", [packet([b"\xf4\x90\x80\x80"])]),
                 ("request_path", ["密钥".encode(), b"SCAN", bytearray(b"Q" * 16)]),
                 ("request_path", [b"x", b"LIST", bytearray(1)])]
        for name, args in cases:
            observed = self.native.call("plugin_paths_" + name, args)
            reference = self.native.reference("plugin_paths_" + name, args, max_steps=1_000_000)
            self.assertEqual(observed["result"], reference["result"])
            self.assertEqual(observed["arguments"], reference["arguments"])


if __name__ == "__main__":
    unittest.main()

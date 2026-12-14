"""Native byte semantics of five complete primary HTTP helper functions.

Original functions: media_type_is, json_ingress_body_limit,
valid_uri_path_escapes, decode_query, and decode_native_logical_path in
crates/heptabao-server/src/http.rs. This is the target/query decoding and
ingress body-budget boundary. It does not implement read_request_with_ui,
request-head/header framing, consistency tokens, JSON, authentication, TLS,
sockets, response writing, or the production server entrypoint. These rules
intentionally differ from standalone heptabao-protocol CanonicalTarget.

Text inputs are actual UTF-8 bytes, bounded to 1 MiB each. Decoders take
(input:readbuf, output:mutbuf), return the exact decoded length, and copy those
bytes to output. A failure returns 0x80000000 | code and preserves all output;
successful unused output tails are preserved too. Original errors: 1 invalid
query escape, 2 invalid query bytes, 3 invalid query text, 4 encoded logical
path exceeds limit, 5 invalid encoded logical path, 6 ambiguous encoded paths,
7 invalid UTF-8 logical path, 8 unsupported encoded logical path character.
New profile errors: 256 invalid bounded wire/Option flag, 257 invalid input
UTF-8 (Rust's &str already guarantees it), 260 output too small. Full input
admission precedes business rules; original business errors precede output
capacity. Private decoder scratch is erased and dropped on normal exits.

uri_escapes(input) returns 0/1 or 256/257. media_type_is(media,expected,present)
uses a u32 Option flag: 0 requires empty media bytes, 1 represents Some(media).
It returns 0/1 or 256/257. json_body_limit(method,route,media,present) returns
the actual byte budget 2097152 or 3145728, or 0x80000000 | profile error.
All input arguments are fully admitted even where the original function would
short-circuit. An absent Option's nonempty payload is a new wire error.

Logical decoding preserves the original no-percent fast path, conditional
12288-byte encoded limit, error priority, and Rust Unicode alphanumeric rules.
Its table is produced by the selected Rust compiler; the differential suite
checks every code point against that compiler. Byte output represents Rust
Cow's value; its allocation identity is not an exported semantic.
"""
from __future__ import annotations

from pathlib import Path
import unittest

from hia.tools.native import NativeModule

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "hia/src/server_http.hepta"
EXPORTS = tuple("server_http_" + name for name in
                ("uri_escapes", "decode_query", "decode_logical_path",
                 "media_type_is", "json_body_limit"))
LIMIT = 1 << 20
ERROR = 1 << 31
ORDINARY = 2 << 20
KV2 = 3 << 20


class ServerHttpNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCE, exports=EXPORTS, timeout=20)
        cls.addClassCleanup(cls.native.close)

    def invoke(self, name, args, expected=None, output=None):
        before = [arg if isinstance(arg, int) else bytes(arg) for arg in args]
        result = self.native.call("server_http_" + name, args, timeout=20)
        self.assertEqual(("returned", 0), (result["status"], result["abi_status"]))
        self.assertEqual(before, args)
        if expected is not None:
            self.assertEqual(expected, result["result"], (name, [len(a) if isinstance(a, bytes) else a for a in before]))
        decoder = name.startswith("decode_")
        for i in range(len(args) - int(decoder)):
            self.assertEqual(before[i], result["arguments"][i])
        if decoder:
            if result["result"] & ERROR:
                self.assertEqual(before[1], result["arguments"][1])
            if output is not None:
                self.assertEqual(output, result["arguments"][1])
        return result

    def decode(self, name, value, wanted=None, error=None, capacity=None):
        value = value.encode() if isinstance(value, str) else value
        wanted = wanted.encode() if isinstance(wanted, str) else wanted
        size = len(value) + 11 if capacity is None else capacity
        before = bytes([0xA5]) * size
        if error is not None:
            return self.invoke("decode_" + name, [value, before], ERROR | error, before)
        return self.invoke("decode_" + name, [value, before], len(wanted),
                           wanted + before[len(wanted):])

    def budget(self, route, want, method=b"POST", media=b"application/json", present=1):
        route = route.encode() if isinstance(route, str) else route
        self.invoke("json_body_limit", [method, route, media, present], want)

    def test_uri_escapes_are_not_canonical_target_or_route_admission(self):
        for value in [b"", b"/a%2fb", b"%00%7f%FF", b"/../x?x=#y", b"\x00\r\n",
                      "路径/🙂/%c3%a9".encode()]:
            self.invoke("uri_escapes", [value], 1)
        for value in [b"%", b"%A", b"%0g", b"%+F", b"%%20", b"%2/", b"%20tail%"]:
            self.invoke("uri_escapes", [value], 0)
        self.invoke("uri_escapes", [b"\xff%"], 257)

    def test_query_decoding_actual_bytes_and_case(self):
        for value, wanted in [(b"", b""), (b"a+b%2Bc", b"a b+c"),
                              (b"%2f%2F%3f%23%25", b"//?#%"),
                              (b"%C3%A9/%e4%b8%ad", "é/中"),
                              ("🙂\u0085", "🙂\u0085"), (b"%C2%80", "\u0080")]:
            self.decode("query", value, wanted)
        self.decode("query", b"", b"", capacity=0)

    def test_query_leading_plus_radix_and_error_priority(self):
        for value in [b"%+0", b"%+9", b"%+A", b"%+f"]:
            self.decode("query", value, error=2)
        for value in [b"%", b"%x", b"%0g", b"%g0", b"%a+", b"%++", b"%+G"]:
            self.decode("query", value, error=1)
        for value in [b"%00%", b"%FF%+F%GG", b"\x00bad%", b"%7f%zz"]:
            self.decode("query", value, error=1)
        for value in [b"%FF%00", b"%FF%7F", b"\x00", b"\t", b"%1f", b"%7f"]:
            self.decode("query", value, error=2)
        for value in [b"%FF", b"%80", b"%C0%80", b"%ED%A0%80", b"%F4%90%80%80"]:
            self.decode("query", value, error=3)

    def test_logical_path_preserves_no_percent_fast_path(self):
        for value in [b"", b"../a//?#\\\x00", "🙂/e\u0301/\u0085", "路径/é"]:
            self.decode("logical_path", value, value)
        value = ("🙂" * 4096).encode()
        self.decode("logical_path", value, value)

    def test_logical_path_decodes_only_star_or_high_bytes(self):
        for value, wanted in [(b"%2A/%2a", b"*/*"), (b"%C3%A9", "é"),
                              (b"%E4%B8%AD", "中"), ("rawé/%2A", "rawé/*"),
                              (b"\x00/%2A", b"\x00/*")]:
            self.decode("logical_path", value, wanted)
        for byte in range(128):
            if byte != 42:
                self.decode("logical_path", ("%%%02X" % byte).encode(), error=6)
        for value in [b"%", b"%A", b"%GG", b"%+F", b"%C3%"]:
            self.decode("logical_path", value, error=5)

    def test_logical_path_utf8_and_non_ascii_character_rules(self):
        for value in [b"%80", b"%C0%AF", b"%ED%A0%80", b"%F4%90%80%80"]:
            self.decode("logical_path", value, error=7)
        for value in [b"%F0%9F%99%82", "🙂/%2A", "e\u0301/%2A", b"%C2%85", b"%C2%A0"]:
            self.decode("logical_path", value, error=8)
        for value in ["é", "中", "Ⅷ", "٣", "\u0345"]:
            self.decode("logical_path", value + "/%2A", value + "/*")

    def test_logical_error_order_matches_original_loop(self):
        self.decode("logical_path", b"%2F%", error=6)
        self.decode("logical_path", b"%%2F", error=5)
        self.decode("logical_path", b"%FF%2F", error=6)
        self.decode("logical_path", "🙂/%FF", error=7)
        self.decode("logical_path", "🙂/%", error=5)
        self.decode("logical_path", b"%" + b"x" * 12288, error=4)
        self.decode("logical_path", b"x" * 12285 + b"%2A", b"x" * 12285 + b"*")
        self.decode("logical_path", b"x" * 12286 + b"%2A", error=4)

    def test_full_input_admission_and_atomic_output_capacity(self):
        for name in ["query", "logical_path"]:
            for value in [b"\xff", b"%\xff", b"\xed\xa0\x80", b"\xf4\x90\x80\x80"]:
                self.decode(name, value, error=257, capacity=0)
            self.decode(name, b"abcd", error=260, capacity=3)
        self.decode("query", b"%FF", error=3, capacity=0)
        self.decode("query", b"%00", error=2, capacity=0)
        self.decode("logical_path", b"%2f", error=6, capacity=0)
        self.decode("query", b"%41%42", b"AB", capacity=2)
        self.decode("logical_path", b"%2a", b"*", capacity=1)

    def test_media_type_options_case_and_exact_whitespace(self):
        for media, expected, present, want in [
            (b"", b"", 0, 0), (b"", b"", 1, 1),
            (b"APPLICATION/JSON; charset=UTF-8", b"application/json", 1, 1),
            (b"application/json ;x", b"application/json", 1, 0),
            (b" application/json", b"application/json", 1, 0),
            (b"application/json;ignored;rest", b"APPLICATION/JSON", 1, 1),
            ("é/JSON;x".encode(), "é/json".encode(), 1, 1),
            ("É/json".encode(), "é/json".encode(), 1, 0),
            (b";x", b"", 1, 1), (b"a", b"a;b", 1, 0),
            (b"unused", b"x", 0, 256), (b"", b"", 2, 256),
            (b"\xff", b"", 0, 256), (b"", b"\xff", 0, 257),
            (b"\xff", b"", 1, 257)]:
            self.invoke("media_type_is", [media, expected, present], want)

    def test_body_budget_methods_media_and_reserved_top_components(self):
        for method in [b"POST", b"PUT"]:
            self.budget(b"secret/data/key", KV2, method)
        for method in [b"post", b"PATCH", b"GET", b"DELETE", b"POST ", b""]:
            self.budget(b"secret/data/key", ORDINARY, method)
        self.budget(b"secret/data/key", KV2, media=b"APPLICATION/JSON; ignored=1")
        self.budget(b"secret/data/key", ORDINARY, media=b"application/json ;x")
        self.budget(b"secret/data/key", ORDINARY, media=b"", present=0)
        for top in [b"sys", b"auth", b"identity", b"cubbyhole", b"pki", b"transit", b"database", b"ssh"]:
            self.budget(top + b"/nested/data/key", ORDINARY)
            self.budget(top.upper() + b"/data/key", KV2)
            self.budget(b"outer/" + top + b"/data/key", KV2)

    def test_body_budget_mount_and_item_grammar_are_distinct(self):
        for route in [b"secret/data/a", b"a/b-c_d.1/data/a/b", b"x/data/a/data/b",
                      b".../data/...", b"a/data/\x00\n", "a/data/🙂 词".encode()]:
            self.budget(route, KV2)
        for route in [b"a", b"/data/key", b"/a/data/key", b"a/data/", b"a/data//b",
                      b"a/./data/b", b"a/../data/b", b"a/data/.", b"a/data/../b",
                      b"a/data/b/", b"a b/data/key", "é/data/key".encode()]:
            self.budget(route, ORDINARY)
        for bad in b"%?#\\":
            self.budget(b"a/data/key" + bytes([bad]), ORDINARY)
        self.budget(b"a/data/x/data/y", KV2)
        self.budget(b"a/data/" + b"x" * 129 + b"/data/y", ORDINARY)

    def test_body_budget_exact_byte_boundaries(self):
        self.budget(b"a" * 128 + b"/data/x", KV2)
        self.budget(b"a" * 129 + b"/data/x", ORDINARY)
        mount = b"/".join([b"a" * 128] * 3 + [b"a" * 125])
        self.assertEqual(512, len(mount))
        self.budget(mount + b"/data/x", KV2)
        self.budget(mount + b"a/data/x", ORDINARY)
        self.budget(b"x/data/" + b"a" * 4096, KV2)
        self.budget(b"x/data/" + b"a" * 4097, ORDINARY)
        self.budget("x/data/" + "中" * 1365 + "a", KV2)
        self.budget("x/data/" + "中" * 1365 + "aa", ORDINARY)

    def test_body_budget_full_admission_precedes_business_short_circuits(self):
        self.budget(b"secret/data/key", ERROR | 256, method=b"GET", media=b"unused", present=0)
        self.budget(b"secret/data/key", ERROR | 256, media=b"", present=2)
        self.budget(b"\xff", ERROR | 257, method=b"GET", media=b"", present=0)
        self.budget(b"secret/data/key", ERROR | 257, method=b"\xff")
        self.budget(b"secret/data/key", ERROR | 257, media=b"\xff")

    def test_maximum_one_mebibyte_inputs_and_output(self):
        value = b"x" * LIMIT
        self.invoke("uri_escapes", [value], 1)
        self.decode("logical_path", value, value, capacity=LIMIT)
        self.decode("query", value, value, capacity=LIMIT)
        self.decode("logical_path", value[:-1] + b"%", error=4, capacity=0)
        self.budget(value, ORDINARY)
        self.invoke("media_type_is", [value, value, 1], 1)

    def test_core_reference_matches_native_and_releases_owned_scratch(self):
        for name, value in [("decode_query", b"abc%2Bdef"), ("decode_query", b"%00"),
                            ("decode_query", b"%GG"), ("decode_logical_path", b"%2A"),
                            ("decode_logical_path", b"%C3%"),
                            ("decode_logical_path", b"%C3%A9")]:
            args = [value, bytes([0xAA]) * 32]
            got = self.native.call("server_http_" + name, args)
            reference = self.native.reference("server_http_" + name, args, max_steps=20000)
            self.assertEqual(got["result"], reference["result"])
            self.assertEqual(got["arguments"], reference["arguments"])


if __name__ == "__main__":
    unittest.main()

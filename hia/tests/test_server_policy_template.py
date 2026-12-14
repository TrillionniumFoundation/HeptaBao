"""Complete original ACL Identity template pure boundary, in native HIA.

Each buffer is bounded to 1 MiB. HTV1 contains magic, LE u32 count <=4096,
eight zero bytes, then LE u32 key/value lengths and actual UTF-8 bytes.
Keys are strictly byte-sorted and unique. This is a canonical request-local
snapshot; authoritative Identity projection and service integration are absent.

parse_selector emits HTS1, owner u8 (entity/alias/group-id/group-name), field
u8 (id/name/metadata/custom-metadata), two zeros, LE u16 subject/key lengths,
LE u32 extent, actual subject/key bytes. selectors emits HTQ1, LE u32 count,
then ordered LE u16 length + selector rows, retaining duplicate selectors.
Render emits actual UTF-8 bytes. Byte-output success returns its exact length;
validation success is zero. 0x40000000 is original None. Errors have bit31:
2 path bound, 3 unbalanced, 4 selector, 5 directives, 6 ACL base path,
7 ACL wildcard, 8 denied, 9 forbidden wildcard, 10 forbidden slash,
256 new wire/flags/buffer bound, 257 new UTF-8 admission, 260 short output.
Output stays unchanged on every None/error; success preserves its unused tail.
Options bits 0/1/2 allow slashes/wildcards/empty-as-missing. Legacy flags=1.
"""
from pathlib import Path
import struct
import unittest

from hia.tools.native import NativeModule

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "hia/src/server_policy_template.hepta"
SOURCES = (ROOT / "hia/src/server_acl.hepta", SOURCE)
EXPORTS = tuple("server_policy_template_" + name for name in (
    "parse_selector", "selectors", "validate_policy_path", "render",
    "render_with_options", "values_validate",
))
ERROR = 0x80000000
NONE = 0x40000000
LIMIT = 1048576
ID = b"identity.entity.id"
TEAM = b"identity.entity.metadata.team"
WHITESPACE = (9, 10, 11, 12, 13, 32, 133, 160, 5760,
              *range(8192, 8203), 8232, 8233, 8239, 8287, 12288)


def as_bytes(value):
    return value.encode("utf-8") if isinstance(value, str) else bytes(value)


def values_wire(rows=(), *, canonical=True):
    """Framing only: real bytes, without Python template business logic."""
    if hasattr(rows, "items"):
        rows = rows.items()
    rows = [(as_bytes(key), as_bytes(value)) for key, value in rows]
    if canonical:
        rows = sorted(dict(rows).items())
    return (b"HTV1" + struct.pack("<III", len(rows), 0, 0)
            + b"".join(struct.pack("<II", len(k), len(v)) + k + v
                       for k, v in rows))


def selector_wire(owner, field, subject=b"", key=b""):
    subject, key = as_bytes(subject), as_bytes(key)
    return (b"HTS1" + struct.pack("<BBHHHI", owner, field, 0, len(subject),
                                  len(key), 16 + len(subject) + len(key))
            + subject + key)


def selectors_wire(selectors):
    selectors = [as_bytes(value) for value in selectors]
    return b"HTQ1" + struct.pack("<I", len(selectors)) + b"".join(
        struct.pack("<H", len(value)) + value for value in selectors)


class ServerPolicyTemplateNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)

    def invoke(self, name, *args):
        call = self.native.call("server_policy_template_" + name, list(args))
        self.assertEqual(call["status"], "returned", call)
        self.assertEqual(call["abi_status"], 0, call)
        for before, after in zip(args, call["arguments"]):
            if isinstance(before, bytes):
                self.assertEqual(after, before)
        return call

    def output(self, name, inputs, expected, capacity=4096):
        initial = bytearray(b"\xa5" * capacity)
        call = self.invoke(name, *inputs, initial)
        self.assertEqual(call["result"], len(expected))
        self.assertEqual(call["arguments"][-1],
                         expected + bytes(initial[len(expected):]))
        self.assertEqual(initial, bytearray(b"\xa5" * capacity))
        return call

    def unchanged(self, name, inputs, status, capacity=4096):
        initial = bytearray(b"\xa5" * capacity)
        call = self.invoke(name, *inputs, initial)
        self.assertEqual(call["result"], status, (name, inputs[:1], call))
        self.assertEqual(call["arguments"][-1], bytes(initial))
        return call

    def test_selector_real_subject_and_key_bytes(self):
        cases = [
            (ID, 0, 0, b"", b""),
            (b"identity.entity.name", 0, 1, b"", b""),
            (TEAM, 0, 2, b"", b"team"),
            ("identity.entity.metadata.团队.name", 0, 2, b"", "团队.name"),
            (b"identity.entity.aliases.auth_userpass_1.id", 1, 0, b"auth_userpass_1", b""),
            (b"identity.entity.aliases.a-b.name", 1, 1, b"a-b", b""),
            (b"identity.entity.aliases.a_b.metadata.team.name", 1, 2, b"a_b", b"team.name"),
            ("identity.entity.aliases.a.custom_metadata.团队", 1, 3, b"a", "团队"),
            (b"identity.groups.ids.group-1.id", 2, 0, b"group-1", b""),
            (b"identity.groups.ids.group-1.metadata.team", 2, 2, b"group-1", b"team"),
            (b"identity.groups.names.ops.name", 3, 1, b"ops", b""),
        ]
        for text, owner, field, subject, key in cases:
            with self.subTest(text=text):
                self.output("parse_selector", [as_bytes(text)],
                            selector_wire(owner, field, subject, key))

    def test_invalid_selectors_and_raw_parse_does_not_trim(self):
        cases = [
            b"", b"identity", b"identity.entity", b" identity.entity.id",
            b"identity.entity.id ", b"identity.entity.custom_metadata.x",
            b"identity.entity.metadata", b"identity.entity.metadata.",
            b"identity.entity.aliases.a", b"identity.entity.aliases..id",
            b"identity.entity.aliases.a.b.id", b"identity.groups.ids..id",
            b"identity.groups.other.g.id", b"identity.groups.names.g.custom_metadata.x",
            b"identity.entity.{id}", b"identity.entity.id}", b"identity.entity.id\x00",
            b"identity.entity.aliases." + b"x" * 129 + b".id",
            b"identity.entity.metadata." + b"x" * 129,
            b"identity.entity.metadata." + b"x" * 512,
            "identity.entity.aliases.组.id".encode(),
        ]
        for text in cases:
            with self.subTest(text=text[:80]):
                self.unchanged("parse_selector", [text], NONE, capacity=0)

    def test_selector_key_byte_bounds_and_unicode_control(self):
        for key in (b"x" * 128, "é" * 64, " ", "a.b", "*+/%", "\u200b",
                    "\ufdd0", "\U0010ffff", "\u2028"):
            self.output("parse_selector", [b"identity.entity.metadata." + as_bytes(key)],
                        selector_wire(0, 2, key=key))
        for key in ("é" * 65, "a\x00", "a\x1f", "a\x7f", "a\x80", "a\x9f"):
            self.unchanged("parse_selector",
                           [b"identity.entity.metadata." + key.encode()], NONE, 0)
        self.output("parse_selector",
                    [b"identity.entity.aliases." + b"a" * 128 + b".id"],
                    selector_wire(1, 0, b"a" * 128))
        for point in range(256):
            key = chr(point)
            path = b"identity.entity.metadata." + key.encode()
            if point < 32 or 127 <= point <= 159 or key in "{}":
                self.unchanged("parse_selector", [path], NONE, 0)
            else:
                self.output("parse_selector", [path], selector_wire(0, 2, key=key), 24)

    def test_selector_and_selector_list_output_capacity(self):
        expected = selector_wire(0, 2, key=b"team")
        self.unchanged("parse_selector", [TEAM], ERROR | 260, len(expected) - 1)
        self.output("parse_selector", [TEAM], expected, len(expected))
        self.unchanged("selectors", [b"plain"], ERROR | 260, 7)
        self.output("selectors", [b"plain"], selectors_wire([]), 8)
        self.unchanged("selectors", [b"{{bad}}"], ERROR | 4, 0)

    def test_selectors_preserve_order_duplicates_and_rust_trim(self):
        path = b"secret/{{ " + ID + b" }}/{{" + TEAM + b"}}/{{" + ID + b"}}"
        self.output("selectors", [path], selectors_wire([ID, TEAM, ID]))
        for point in WHITESPACE:
            ws = chr(point).encode()
            self.output("selectors", [b"{{" + ws + ID + ws + b"}}"], selectors_wire([ID]))
        for point in (0, 0x1c, 0x7f, 0x200b, 0xfeff):
            ws = chr(point).encode()
            self.unchanged("selectors", [b"{{" + ws + ID + ws + b"}}"], ERROR | 4, 0)

    def test_parts_bounds_error_priority_and_directive_limit(self):
        template = b"{{" + ID + b"}}"
        for path in (b"", b"a" * 2049):
            self.unchanged("selectors", [path], ERROR | 2, 0)
            self.assertEqual(self.invoke("validate_policy_path", path)["result"], ERROR | 2)
        self.output("selectors", [b"a" * 2048], selectors_wire([]))
        self.output("selectors", [template * 64], selectors_wire([ID] * 64))
        self.unchanged("selectors", [template * 65], ERROR | 5, 0)
        self.unchanged("selectors", [template * 64 + b"{{bad}}"], ERROR | 4, 0)
        for path in (b"}}{{bad}}", b"{{" + ID, b"literal}}", template + b"}}"):
            self.unchanged("selectors", [path], ERROR | 3, 0)
        self.unchanged("selectors", [b"{{{{" + ID + b"}}"], ERROR | 4, 0)

    def test_validation_skeleton_and_acl_grammar(self):
        cases = [
            (b"secret/{{" + ID + b"}}/*", 0), (b"{{" + ID + b"}}", 0),
            (b"/secret/{{" + ID + b"}}", ERROR | 6),
            (b"secret//{{" + ID + b"}}", ERROR | 6),
            (b"secret/../{{" + ID + b"}}", ERROR | 6),
            (b"secret/%2f/{{" + ID + b"}}", ERROR | 6),
            (b"secret/*/{{" + ID + b"}}", ERROR | 7),
            (b"secret/a+{{" + ID + b"}}", ERROR | 7),
            (b"secret/{{bad}}", ERROR | 4),
            (b"secret/${identity.entity.id}", ERROR | 7),
        ]
        for path, expected in cases:
            with self.subTest(path=path):
                self.assertEqual(self.invoke("validate_policy_path", path)["result"], expected)

    def test_literal_render_fast_path_preserves_original_unvalidated_behavior(self):
        for path in (b"", b"/", b"a//b", b"../x", b"\x00\r\n", b"a" * 2049,
                     b"{single}", "路径/☃".encode()):
            self.output("render", [path, values_wire()], path, len(path) + 7)
            self.output("render_with_options", [path, values_wire(), 0], path, len(path))
        large = b"x" * LIMIT
        self.output("render", [large, values_wire()], large, LIMIT)

    def test_original_default_render_and_missing_empty_semantics(self):
        path = b"secret/prefix-{{ " + ID + b" }}-suffix/*"
        self.output("render", [path, values_wire({ID: b"e-1"})],
                    b"secret/prefix-e-1-suffix/*")
        self.unchanged("render", [path, values_wire()], NONE, 0)
        empty_path = b"secret/a{{" + TEAM + b"}}b"
        values = values_wire({TEAM: b""})
        self.output("render", [empty_path, values], b"secret/ab")
        for flags in range(8):
            if flags & 4:
                self.unchanged("render_with_options", [empty_path, values, flags], NONE, 0)
            else:
                self.output("render_with_options", [empty_path, values, flags], b"secret/ab")
        self.output("render", [empty_path, values_wire({TEAM: b"ops/service"})],
                    b"secret/aops/serviceb")

    def test_all_options_wildcard_slash_priority_and_literal_globs(self):
        path = b"secret/{{" + TEAM + b"}}"
        for flags in range(8):
            for value, expected in ((b"ops", b"secret/ops"), (b"ops/service", b"secret/ops/service"),
                                    (b"+", b"secret/+"), (b"ops/*", b"secret/ops/*")):
                values = values_wire({TEAM: value})
                if (b"*" in value or b"+" in value) and not flags & 2:
                    self.unchanged("render_with_options", [path, values, flags], ERROR | 9, 0)
                elif b"/" in value and not flags & 1:
                    self.unchanged("render_with_options", [path, values, flags], ERROR | 10, 0)
                else:
                    self.output("render_with_options", [path, values, flags], expected)
            self.output("render_with_options",
                        [b"secret/{{" + TEAM + b"}}/*", values_wire({TEAM: b"ops"}), flags],
                        b"secret/ops/*")

    def test_render_error_order_and_single_pass(self):
        missing_then_bad = b"secret/{{" + ID + b"}}/{{bad}}"
        self.unchanged("render", [missing_then_bad, values_wire()], ERROR | 8, 0)
        for value in (b"../escape", b"a//b", b"%2f", b"a\\b", b"a\nb",
                      b"{{identity.entity.id}}", b"x}}"):
            self.unchanged("render",
                           [b"secret/{{" + TEAM + b"}}/item", values_wire({TEAM: value})],
                           ERROR | 8, 0)
        path = b"secret/{{" + TEAM + b"}}/{{" + ID + b"}}"
        self.unchanged("render", [path, values_wire({TEAM: b"../escape"})], NONE, 0)
        self.unchanged("render", [path, values_wire({TEAM: b"*/*"})], ERROR | 9, 0)
        self.unchanged("render", [path, values_wire({TEAM: b"x" * 2048})], ERROR | 8, 0)
        self.unchanged("render", [b"{{" + TEAM + b"}}", values_wire({TEAM: b""})], ERROR | 8, 0)

    def test_render_length_capacity_and_unused_values(self):
        path = b"{{" + TEAM + b"}}"
        self.output("render", [path, values_wire({TEAM: b"a" * 2048})], b"a" * 2048, 2048)
        self.unchanged("render", [path, values_wire({TEAM: b"a" * 2049})], ERROR | 8, 0)
        self.unchanged("render", [path, values_wire({TEAM: b"a"})], ERROR | 260, 0)
        self.unchanged("render", [b"a" * 2049 + path, values_wire()], ERROR | 8, 0)
        values = values_wire({b"not-a-selector": b"*\x00/}}", TEAM: b"ops"})
        self.output("render", [b"secret/{{" + TEAM + b"}}", values], b"secret/ops")

    def test_full_snapshot_admission_with_literal_fast_path(self):
        values = values_wire({b"": b"", b"a": b"x", b"z": b"y"})
        self.assertEqual(self.invoke("values_validate", values)["result"], 0)
        malformed = [
            b"", values + b"x", b"HTV2" + values[4:],
            values[:8] + b"\x01" + values[9:],
            values_wire([(b"z", b"x"), (b"a", b"y")], canonical=False),
            values_wire([(b"a", b"x"), (b"a", b"y")], canonical=False),
            b"HTV1" + struct.pack("<III", 4097, 0, 0),
            b"HTV1" + struct.pack("<III", 1, 0, 0) + struct.pack("<II", 0xffffffff, 0),
        ]
        for bad in malformed:
            with self.subTest(wire=bad[:40]):
                self.assertEqual(self.invoke("values_validate", bad)["result"], ERROR | 256)
                self.unchanged("render", [b"literal", bad], ERROR | 256, 0)
        for length in range(len(values)):
            self.assertNotEqual(self.invoke("values_validate", values[:length])["result"], 0)

    def test_utf8_admission_complete_snapshot_and_precedence(self):
        for value in (b"\xff", b"\xc0\x80", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xe2\x82"):
            self.unchanged("parse_selector", [value], ERROR | 257, 0)
            self.assertEqual(self.invoke("validate_policy_path", value)["result"], ERROR | 257)
            wire = values_wire([(b"unused", value)])
            self.assertEqual(self.invoke("values_validate", wire)["result"], ERROR | 257)
            self.unchanged("render", [b"literal", wire], ERROR | 257, 0)
            self.unchanged("render", [value, b"bad-wire"], ERROR | 257, 0)
        bad_key = values_wire([(b"\xff", b"value")])
        self.assertEqual(self.invoke("values_validate", bad_key)["result"], ERROR | 257)
        self.unchanged("render_with_options", [b"\xff", b"bad-wire", 8], ERROR | 256, 0)

    def test_snapshot_count_and_maximum_byte_extent(self):
        full_count = values_wire((f"key-{i:04d}", str(i)) for i in range(4096))
        self.assertEqual(self.invoke("values_validate", full_count)["result"], 0)
        too_many = values_wire((f"key-{i:04d}", "") for i in range(4097))
        self.assertEqual(self.invoke("values_validate", too_many)["result"], ERROR | 256)
        full_bytes = values_wire({b"x": b"v" * (LIMIT - 25)})
        self.assertEqual(len(full_bytes), LIMIT)
        self.assertEqual(self.invoke("values_validate", full_bytes)["result"], 0)
        self.output("render", [b"literal", full_bytes], b"literal", 7)

    def test_native_reference_agreement_and_private_scratch_release(self):
        cases = [
            ("parse_selector", [TEAM, bytearray(64)]),
            ("selectors", [b"secret/{{ " + ID + b" }}", bytearray(64)]),
            ("selectors", [b"{{bad}}", bytearray(64)]),
            ("validate_policy_path", [b"secret/{{" + ID + b"}}/*"]),
            ("render", [b"secret/{{" + TEAM + b"}}", values_wire({TEAM: b"ops"}), bytearray(64)]),
            ("render", [b"secret/{{" + TEAM + b"}}", values_wire(), bytearray(64)]),
            ("render", [b"secret/{{" + TEAM + b"}}", values_wire({TEAM: b"*"}), bytearray(64)]),
            ("render_with_options", [b"secret/{{" + TEAM + b"}}", values_wire({TEAM: b"a/b"}), 0, bytearray(64)]),
            ("render", [b"secret/{{" + TEAM + b"}}", values_wire({TEAM: b"ops"}), bytearray(0)]),
        ]
        for name, args in cases:
            with self.subTest(name=name, path=args[0]):
                actual = self.invoke(name, *args)
                # reference() rejects leaked owners, chains, loans, consumed
                # external buffers and readbuf mutation before returning.
                reference = self.native.reference("server_policy_template_" + name, args, max_steps=300000)
                self.assertEqual(actual["result"], reference["result"])
                self.assertEqual(actual["arguments"], reference["arguments"])


if __name__ == "__main__":
    unittest.main()

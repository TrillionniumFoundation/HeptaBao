"""Actual unchanged auth_acl_template.rs results compared to native HIA.

Random generation constructs inputs only. There is no Python template parser,
renderer, name validator, ACL validator, Unicode oracle, or Identity lookup.
The Rust adapter documents the extra bounded wire profile separately.
"""
from hashlib import sha256
import random
import struct
import unittest

from hia.tests.server_policy_template_rust_oracle import (
    AUTH_SOURCE, ORIGINAL, ServerPolicyTemplateRustOracle,
)
from hia.tests.test_server_policy_template import (
    ERROR, EXPORTS, ID, LIMIT, NONE, SOURCES, TEAM, WHITESPACE, values_wire,
)
from hia.tools.native import NativeModule

CORPUS_CASES = {"selectors": 4096, "parts": 4096, "render": 8192, "wire": 2048}
VALID_SELECTORS = (
    ID, b"identity.entity.name", TEAM, b"identity.entity.metadata.team.name",
    b"identity.entity.aliases.auth_userpass_1.id",
    b"identity.entity.aliases.auth_userpass_1.name",
    b"identity.entity.aliases.auth_userpass_1.metadata.role",
    b"identity.entity.aliases.auth_userpass_1.custom_metadata.department",
    b"identity.groups.ids.group-1.id", b"identity.groups.ids.group-1.name",
    b"identity.groups.names.ops.metadata.team", b"identity.groups.names.ops.name",
    "identity.entity.metadata.团队".encode(),
)


class ServerPolicyTemplateRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)
        cls.rust = ServerPolicyTemplateRustOracle()
        cls.addClassCleanup(cls.rust.close)

    def differential(self, cases, batch_size=128):
        for start in range(0, len(cases), batch_size):
            batch = cases[start:start + batch_size]
            expected = self.rust.batch(batch)
            actual = self.native.call_many([
                {"function": "server_policy_template_" + name, "arguments": args}
                for name, args in batch
            ])
            self.assertEqual(len(expected), len(batch))
            self.assertEqual(len(actual), len(batch))
            for offset, ((name, args), want, got) in enumerate(zip(batch, expected, actual)):
                with self.subTest(case=start + offset, operation=name, path=args[0][:100]):
                    self.assertEqual((got["status"], got["abi_status"]), ("returned", 0))
                    self.assertEqual(got["result"], want[0])
                    for before, after in zip(args, got["arguments"]):
                        if not isinstance(before, bytearray):
                            self.assertEqual(after, before)
                    if isinstance(args[-1], bytearray):
                        self.assertEqual(got["arguments"][-1], want[1])
                        if want[0] & (ERROR | NONE):
                            self.assertEqual(got["arguments"][-1], args[-1])

    def test_original_source_identity_and_actual_rust_unicode(self):
        identity = self.rust.identity
        self.assertEqual(identity["source_sha256"], sha256(ORIGINAL.read_bytes()).hexdigest())
        auth = AUTH_SOURCE.read_bytes()
        self.assertEqual(identity["auth_source_sha256"], sha256(auth).hexdigest())
        helpers = auth[auth.index(b"fn valid_name("):auth.index(b"\nfn string_field")]
        self.assertEqual(identity["helpers_sha256"], sha256(helpers).hexdigest())
        errors = auth[auth.index(b"#[derive(Clone, Debug)]\npub struct AuthError {"):
                      auth.index(b"\nfn acl_denied()")]
        self.assertEqual(identity["error_helpers_sha256"], sha256(errors).hexdigest())
        self.assertFalse(identity["original_business_functions_modified"])
        self.assertTrue(identity["real_zeroize"])
        self.assertFalse(identity["authoritative_identity_projection_included"])
        self.assertFalse(identity["service_authorization_included"])
        properties = self.rust.properties()
        self.assertEqual(properties["version"], [17, 0, 0])
        self.assertEqual(properties["whitespace"], list(WHITESPACE))
        self.assertEqual(properties["control"], [*range(32), *range(127, 160)])
        cases = []
        for point in properties["whitespace"]:
            space = chr(point).encode()
            cases.append(("selectors", [b"{{" + space + ID + space + b"}}", bytearray(128)]))
        for point in [*properties["control"], 0x200b, 0x2028, 0xFDD0, 0x10FFFF]:
            cases.append(("parse_selector", [b"identity.entity.metadata." + chr(point).encode(), bytearray(128)]))
        self.differential(cases)

    def test_original_module_regressions(self):
        cases = []
        for selector in VALID_SELECTORS:
            path = b"secret/{{ " + selector + b" }}/*"
            cases.extend((("parse_selector", [selector, bytearray(256)]),
                          ("validate_policy_path", [path]),
                          ("selectors", [path, bytearray(256)])))
        bad_paths = (
            b"secret/{{identity.entity.id}", b"secret/identity.entity.id}}",
            b"secret/{{{{identity.entity.id}}", b"secret/{{identity.entity.id}}}}",
            b"secret/{{}}", b"secret/{{time.now}}", b"secret/{{identity.entity.groups.ids}}",
            b"secret/{{identity.entity.metadata}}", b"secret/{{identity.entity.aliases.bad}}",
            b"secret/{{identity.groups.names.ops.custom_metadata.team}}",
            b"secret/${identity.entity.id}", b"secret//{{identity.entity.id}}",
            b"secret/../{{identity.entity.id}}", b"{{identity.entity.id}}" * 65,
            b"a" * 2049,
        )
        for path in bad_paths:
            cases.extend((("validate_policy_path", [path]),
                          ("render", [path, values_wire(), bytearray(0)])))
        for value in (b"*", b"+", b"a*", b"a+b", b"../escape", b"a//b", b"%2f",
                      b"a\\b", b"a\nb", b"{{identity.entity.id}}", b"x}}", b"engineering/team"):
            cases.append(("render", [b"secret/{{" + TEAM + b"}}/item",
                                      values_wire({TEAM: value}), bytearray(256)]))
        for value in (b"", b"ops/service", b"+", b"ops/*", b"private*", b"private+team"):
            for flags in range(8):
                cases.append(("render_with_options", [b"secret/{{" + TEAM + b"}}",
                                values_wire({TEAM: value}), flags, bytearray(256)]))
        self.differential(cases)

    def test_seeded_selector_grammar_and_byte_mutations(self):
        rng = random.Random(0x7E4A01)
        subjects = [b"", b".", b"..", b"ops", b"a_b", b"a-b", b"a.b", b"x" * 128,
                    b"x" * 129, "团队".encode(), b"a/b", b"a\x00"]
        keys = [b"", b"team", b"team.name", b" ", b"x" * 128, b"x" * 129,
                "é".encode() * 64, "é".encode() * 65, "☃".encode(), b"a\x00", b"{a}",
                "\u0085".encode(), "\u200b".encode(), "\U0010ffff".encode()]
        cases = []
        for index in range(CORPUS_CASES["selectors"]):
            subject, key = rng.choice(subjects), rng.choice(keys)
            prefix = rng.choice((b"identity.entity.", b"identity.entity.aliases." + subject + b".",
                                 b"identity.groups.ids." + subject + b".",
                                 b"identity.groups.names." + subject + b".",
                                 b"identity.groups.other." + subject + b"."))
            field = rng.choice((b"id", b"name", b"metadata." + key, b"custom_metadata." + key, b""))
            selector = prefix + field
            if index % 4 == 0:
                selector = rng.choice(VALID_SELECTORS)
            if index % 4 == 1:
                at = rng.randrange(len(selector) + 1)
                selector = selector[:at] + bytes([rng.randrange(256)]) + selector[at + 1:]
            capacity = rng.choice((0, 15, 16, 17, 32, 127, 300))
            cases.append(("parse_selector", [selector, bytearray(b"\xa5" * capacity)]))
        self.differential(cases)

    def test_seeded_parts_whitespace_braces_and_error_priority(self):
        rng = random.Random(0x7E4A02)
        literals = (b"", b"secret/", b"/", b"a//", b"a/../", b"*", b"+", b"a+", b"a%2f",
                    b"a\\b", b"{", b"}", b"}}", "路径/".encode())
        spaces = [chr(point).encode() for point in WHITESPACE] + [b"", b"\x00", "\u200b".encode()]
        cases = []
        for index in range(CORPUS_CASES["parts"]):
            selector = rng.choice((*VALID_SELECTORS, b"unknown", b"", b"{identity.entity.id"))
            path = rng.choice(literals) + b"{{" + rng.choice(spaces) + selector + rng.choice(spaces) + b"}}"
            path += rng.choice((b"", b"/*", b"/item", b"}}", b"{{", b"{{bad}}", b"/{{" + ID + b"}}"))
            if index % 17 == 0:
                path = b"{{" + ID + b"}}"
                path *= rng.choice((0, 1, 63, 64, 65, 66))
                path += rng.choice((b"", b"{{bad}}", b"}}"))
            elif index % 19 == 0:
                path = b"a" * rng.choice((0, 2047, 2048, 2049))
            elif index % 23 == 0:
                path = path[:rng.randrange(len(path) + 1)]
            if index & 1:
                cases.append(("validate_policy_path", [path]))
            else:
                capacity = rng.choice((0, 7, 8, 31, 128, 2048))
                cases.append(("selectors", [path, bytearray(b"\xa5" * capacity)]))
        self.differential(cases)

    def test_seeded_render_flags_values_and_evaluation_order(self):
        rng = random.Random(0x7E4A03)
        values = (b"", b"ops", b"engineering/team", b"+", b"*", b"ops/*", b"a+b",
                  b"../escape", b"a//b", b"%2f", b"a\\b", b"a\nb", b"{{" + ID + b"}}",
                  b"x}}", b"}", b"{", b"\x00", "团队".encode(), "\u0085".encode(),
                  b"a" * 2047, b"a" * 2048, b"a" * 2049)
        literals = (b"", b"secret/", b"/", b"a//", b"a+", b"x*", b"secret/../", b"prefix-", b"}")
        endings = (b"", b"/*", b"/item", b"-suffix", b"}}", b"{{bad}}", b"/{{" + ID + b"}}")
        cases = []
        for index in range(CORPUS_CASES["render"]):
            selector = rng.choice(VALID_SELECTORS)
            path = rng.choice(literals) + b"{{ " + selector + b" }}" + rng.choice(endings)
            if index % 23 == 0:
                path = rng.choice((b"", b"../", b"literal\x00", b"literal/*", b"a" * 2049))
            elif index % 29 == 0:
                path = b"{{" + ID + b"}}" * rng.choice((63, 64, 65))
            rows = [(selector, rng.choice(values))] if rng.randrange(4) else []
            if rng.randrange(2):
                rows.append((ID, rng.choice(values)))
            if rng.randrange(2):
                rows.append((b"unused.arbitrary-key", rng.choice(values)))
            packet = values_wire(rows)
            capacity = rng.choice((0, 1, 7, 64, 128, 2048, 2049))
            output = bytearray(b"\xa5" * capacity)
            if index % 5 == 0:
                cases.append(("render", [path, packet, output]))
            else:
                cases.append(("render_with_options", [path, packet, rng.randrange(8), output]))
        self.differential(cases)

    def test_seeded_full_snapshot_admission_and_wire_mutations(self):
        rng = random.Random(0x7E4A04)
        key_parts = (b"", b"a", b"z", ID, TEAM, b"unused", "团队".encode(), b"\x00", b"\xff")
        value_parts = (b"", b"ops", b"*/*", b"\x00", "☃".encode(), b"\xc0\x80", b"\xed\xa0\x80")
        cases = []
        for index in range(CORPUS_CASES["wire"]):
            rows = [(rng.choice(key_parts), rng.choice(value_parts)) for _ in range(rng.randrange(8))]
            packet = values_wire(rows, canonical=index % 3 != 0)
            mode = index % 9
            if mode == 1:
                packet = packet[:rng.randrange(len(packet) + 1)]
            elif mode == 2:
                at = rng.randrange(len(packet))
                packet = packet[:at] + bytes([rng.randrange(256)]) + packet[at + 1:]
            elif mode == 3:
                packet += bytes([rng.randrange(256)])
            elif mode == 4:
                packet = packet[:4] + struct.pack("<I", rng.choice((0, 1, 4096, 4097, 0xffffffff))) + packet[8:]
            elif mode == 5 and len(packet) >= 24:
                at = rng.choice((16, 20))
                packet = packet[:at] + b"\xff" * 4 + packet[at + 4:]
            if index % 3 == 0:
                cases.append(("values_validate", [packet]))
            else:
                path = rng.choice((b"literal", b"{{" + ID + b"}}", b"{{bad}}", b"\xff"))
                cases.append(("render_with_options", [path, packet,
                              rng.choice((0, 1, 7, 8, 0xffffffff)), bytearray(b"\xa5" * rng.randrange(32))]))
        self.differential(cases)

    def test_maximum_profile_and_business_error_precedence(self):
        cases = []
        full_count = values_wire((f"key-{i:04d}", f"value-{i}") for i in range(4096))
        last_selector = b"identity.entity.metadata.z"
        ordered = [(f"000{i:04d}", "unused") for i in range(4095)] + [(last_selector, b"tail")]
        cases.append(("values_validate", [full_count]))
        cases.append(("render", [b"secret/{{" + last_selector + b"}}", values_wire(ordered), bytearray(32)]))
        cases.append(("render", [b"literal", full_count[:-1], bytearray(32)]))
        huge = values_wire({b"x": b"v" * (LIMIT - 25)})
        self.assertEqual(len(huge), LIMIT)
        cases.extend((("values_validate", [huge]),
                      ("render", [b"literal", huge, bytearray(7)]),
                      ("render", [b"a" * LIMIT, values_wire(), bytearray(b"\xa5" * LIMIT)])))
        for capacity in (0, 1, 15, 16, 127, 2047, 2048):
            for value in (b"a" * 2048, b"a" * 2049, b"*/*", b"", b"a/b"):
                cases.append(("render_with_options", [b"{{" + TEAM + b"}}", values_wire({TEAM: value}),
                              0, bytearray(b"\xa5" * capacity)]))
        self.differential(cases, batch_size=2)


if __name__ == "__main__":
    unittest.main()

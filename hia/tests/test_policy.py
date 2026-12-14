"""Execute default-deny HIA policy decisions over complete validated tables.

The wire helpers only serialize values; they do not authorize or repair data.
Repeated table IDs represent multiple rules of one policy. Repeated assigned
IDs have set semantics. An allowing rule cannot hide a malformed suffix.
"""
from __future__ import annotations

from itertools import product
from pathlib import Path
import random
import struct
import unittest

from hia.tools.native import NativeModule

SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src"
DENY, ALLOW, INVALID_PATH, INVALID_CAPABILITY, INVALID_TABLE, INVALID_ASSIGNMENTS = range(6)


def _bytes(value: str | bytes) -> bytes:
    return value.encode("utf-8") if isinstance(value, str) else bytes(value)


def table_wire(rules) -> bytes:
    """Encode (policy_id, capability_mask, path_prefix) rows as HBP1."""
    rules = list(rules)
    rows = []
    for policy_id, capability_mask, path_prefix in rules:
        policy_id, path_prefix = _bytes(policy_id), _bytes(path_prefix)
        rows.append(struct.pack("<BBH", len(policy_id), capability_mask, len(path_prefix))
                    + policy_id + path_prefix)
    return b"HBP1" + struct.pack("<I", len(rules)) + b"".join(rows)


def assignments_wire(policy_ids) -> bytes:
    """Encode assigned policy IDs as HBA1, retaining duplicates for tests."""
    policy_ids = [_bytes(value) for value in policy_ids]
    return b"HBA1" + struct.pack("<I", len(policy_ids)) + b"".join(
        bytes([len(value)]) + value for value in policy_ids)


def permits(rules, assigned, path: bytes, capability: int) -> int:
    """Independent set/segment specification for valid policy values."""
    assigned = {_bytes(value) for value in assigned}
    return int(any(_bytes(policy_id) in assigned
                   and mask & ((1 << capability) | 32)
                   and (_bytes(prefix) == b"/" or path == _bytes(prefix)
                        or path.startswith(_bytes(prefix) + b"/"))
                   for policy_id, mask, prefix in rules))


class PolicyNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule([SOURCE_ROOT / "domain.hepta", SOURCE_ROOT / "policy.hepta"],
                                  exports=("policy_authorize",))
        cls.addClassCleanup(cls.native.close)

    def invoke(self, table: bytes, ids: bytes, path: bytes = b"/secret/app", capability: int = 1):
        inputs = [table, ids, path, capability]
        result = self.native.call("policy_authorize", inputs)
        self.assertEqual(0, result["abi_status"])
        self.assertEqual(inputs, result["arguments"], "authorization must not mutate input")
        return result["result"]

    def check(self, rules, ids, path=b"/secret/app", capability=1, expected=None):
        path = _bytes(path)
        if expected is None:
            expected = permits(rules, ids, path, capability)
        self.assertEqual(expected, self.invoke(table_wire(rules), assignments_wire(ids), path, capability))

    def test_every_nonempty_capability_mask_and_requested_capability(self):
        for mask, capability in product(range(1, 64), range(6)):
            with self.subTest(mask=mask, capability=capability):
                self.check([(b"reader", mask, b"/secret/app")], [b"reader"], capability=capability,
                           expected=ALLOW if mask & ((1 << capability) | 32) else DENY)

    def test_default_deny_and_segment_boundary_from_rust_regression(self):
        rules = [("reader", 2, "/secret/app")]
        self.check(rules, ["reader"], "/secret/app/config", 1, ALLOW)
        self.check(rules, ["reader"], "/secret/app/config", 2, DENY)
        self.check(rules, ["reader"], "/secret/application", 1, DENY)
        self.check(rules, [], "/secret/app", 1, DENY)
        for path in (b"/secret", b"/secret/ap", b"/secret/appx", b"/else/secret/app"):
            self.check(rules, ["reader"], path, 1, DENY)

    def test_root_sudo_is_scoped_and_not_implicitly_assigned(self):
        for capability in range(6):
            self.check([("root_policy", 32, "/")], ["root_policy"], "/", capability, ALLOW)
            self.check([("root_policy", 32, "/")], ["root_policy"], "/a/b", capability, ALLOW)
            self.check([("root_policy", 32, "/")], [], "/a/b", capability, DENY)
            self.check([("operator", 32, "/secret/app")], ["operator"], "/secret/application",
                       capability, DENY)

    def test_multiple_rules_union_and_assignment_set_semantics(self):
        rules = [("app", 1, "/first"), ("app", 2, "/second"),
                 ("different", 32, "/"), ("app", 4, "/second")]
        for ids in (["app"], ["app", "app"], ["unknown", "app", "unknown"]):
            self.check(rules, ids, "/first", 0, ALLOW)
            self.check(rules, ids, "/second/leaf", 1, ALLOW)
            self.check(rules, ids, "/second/leaf", 2, ALLOW)
            self.check(rules, ids, "/second/leaf", 3, DENY)
            self.check(rules, ids, "/outside", 1, DENY)
        self.check(rules, ["different"], "/outside", 5, ALLOW)
        self.check(rules, ["app2"], "/first", 0, DENY)

    def test_empty_table_and_unknown_assignments_deny(self):
        for ids in ([], ["unknown"], ["unknown", "unknown"]):
            self.check([], ids, expected=DENY)
        self.check([("present", 63, "/")], ["absent"], expected=DENY)

    def test_invalid_requested_paths_and_capabilities(self):
        table, ids = table_wire([("p", 63, "/")]), assignments_wire(["p"])
        for path in (b"", b"relative", b"//", b"/a/", b"/a/..", b"/a b", b"/a\x00b",
                     b"/" + b"a" * 1024, b"/\xff", "/秘密".encode()):
            with self.subTest(path=path):
                self.assertEqual(INVALID_PATH, self.invoke(table, ids, path))
        for capability in range(6, 256):
            with self.subTest(capability=capability):
                self.assertEqual(INVALID_CAPABILITY, self.invoke(table, ids, capability=capability))

    def test_table_header_lengths_truncation_and_trailing_bytes(self):
        table = table_wire([("p", 2, "/secret/app"), ("q", 32, "/")])
        ids = assignments_wire(["p"])
        for cut in range(len(table)):
            with self.subTest(cut=cut):
                self.assertEqual(INVALID_TABLE, self.invoke(table[:cut], ids))
        malformed = [b"hbp1" + table[4:], b"HBP2" + table[4:], table + b"\x00",
                     table + table[8:], b"HBP1" + struct.pack("<I", 0) + table[8:],
                     b"HBP1" + struct.pack("<I", 3) + table[8:],
                     b"HBP1" + struct.pack("<I", 4097),
                     b"HBP1" + struct.pack("<I", (1 << 32) - 1)]
        for value in malformed:
            with self.subTest(malformed=value):
                self.assertEqual(INVALID_TABLE, self.invoke(value, ids))

    def test_every_rule_is_validated_even_after_allow(self):
        permitting = ("reader", 32, "/")
        bad_rows = [(b"", 1, b"/"), (b"a" * 65, 1, b"/"), (b"Upper", 1, b"/"),
                    (b"-id", 1, b"/"), (b"id_", 1, b"/"), (b"i\x00d", 1, b"/"),
                    (b"id", 0, b"/"), (b"id", 64, b"/"), (b"id", 255, b"/"),
                    (b"id", 1, b""), (b"id", 1, b"relative"), (b"id", 1, b"/a/.."),
                    (b"id", 1, b"/a/"), (b"id", 1, b"/\xff"),
                    (b"id", 1, b"/" + b"a" * 1024)]
        ids = assignments_wire(["reader"])
        for invalid in bad_rows:
            for rows in ([permitting, invalid], [invalid, permitting]):
                with self.subTest(rows=rows):
                    self.assertEqual(INVALID_TABLE, self.invoke(table_wire(rows), ids))
        prefix = table_wire([permitting])
        for suffix in (b"\x01", b"\x01\x01\x01", b"\x40\x01\xff\xffx"):
            malformed = prefix[:4] + struct.pack("<I", 2) + prefix[8:] + suffix
            self.assertEqual(INVALID_TABLE, self.invoke(malformed, ids))

    def test_assignment_headers_truncation_trailing_and_invalid_identifiers(self):
        table, valid = table_wire([("p", 32, "/")]), assignments_wire(["p", "second"])
        for cut in range(len(valid)):
            with self.subTest(cut=cut):
                self.assertEqual(INVALID_ASSIGNMENTS, self.invoke(table, valid[:cut]))
        malformed = [b"hba1" + valid[4:], b"HBA2" + valid[4:], valid + b"\x00",
                     b"HBA1" + struct.pack("<I", 0) + valid[8:],
                     b"HBA1" + struct.pack("<I", 3) + valid[8:],
                     b"HBA1" + struct.pack("<I", 257),
                     b"HBA1" + struct.pack("<I", (1 << 32) - 1)]
        malformed.extend(assignments_wire([b"p", value]) for value in
                         (b"", b"a" * 65, b"Upper", b"-id", b"id_", b"i/d", b"i\x00d", b"\xff"))
        for value in malformed:
            with self.subTest(malformed=value):
                self.assertEqual(INVALID_ASSIGNMENTS, self.invoke(table, value))

    def test_full_rule_assignment_identifier_and_path_limits(self):
        rules = [("p", 2, "/other")] * 4095 + [("p", 2, "/secret")]
        self.check(rules, ["p"], "/secret/app", 1, ALLOW)
        self.check(rules, ["p"], "/absent", 1, DENY)
        self.assertEqual(INVALID_TABLE, self.invoke(table_wire(rules + [("p", 2, "/")]),
                                                   assignments_wire(["p"])))
        ids = [f"id{index}" for index in range(256)]
        self.check([("id255", 2, "/")], ids, expected=ALLOW)
        self.assertEqual(INVALID_ASSIGNMENTS, self.invoke(table_wire([("id255", 2, "/")]),
                                                         assignments_wire(ids + ["id256"])))
        identifier, path = b"a" * 64, b"/" + b"z" * 1023
        self.check([(identifier, 63, path)], [identifier], path, 5, ALLOW)
        self.check([(identifier, 63, path)], [identifier], b"/" + b"z" * 1022 + b"y", 5, DENY)
        self.check([(identifier, 63, b"/")], [identifier], path, 5, ALLOW)

    def test_error_precedence_is_explicit(self):
        self.assertEqual(INVALID_PATH, self.invoke(b"", b"", b"", 255))
        self.assertEqual(INVALID_CAPABILITY, self.invoke(b"", b"", b"/", 255))
        self.assertEqual(INVALID_ASSIGNMENTS, self.invoke(b"", b"", b"/", 1))
        self.assertEqual(INVALID_TABLE, self.invoke(b"", assignments_wire([]), b"/", 1))

    def test_seeded_tables_match_set_and_segment_specification(self):
        rng = random.Random(0xBA0C0A11)
        names = [f"policy{index}" for index in range(12)]
        prefixes = [b"/", b"/secret", b"/secret/app", b"/secret/application", b"/other",
                    b"/A_1:2/a.b", b"/x", b"/x/y"]
        paths = prefixes + [b"/secret/app/config", b"/secret/application/leaf", b"/unknown",
                            b"/x/y/z", b"/x/yz", b"/A_1:2/a.b/c"]
        for case in range(300):
            rules = [(rng.choice(names), rng.randrange(1, 64), rng.choice(prefixes))
                     for _ in range(rng.randrange(24))]
            ids = [rng.choice(names + ["absent"]) for _ in range(rng.randrange(15))]
            path, capability = rng.choice(paths), rng.randrange(6)
            with self.subTest(case=case):
                self.check(rules, ids, path, capability)
                if case % 10 == 0:
                    self.check(list(reversed(rules)), list(reversed(ids)), path, capability)


if __name__ == "__main__":
    unittest.main()

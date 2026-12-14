"""Primary-server ACL decision kernels, actual bytes and original Rust.

Owner/call graph: auth.rs policy_route parses sys/policies/acl rules, and
authorize_request_observation calls policy_allows_observed. That routine visits
live policy/rule entries, renders templates, then invokes auth_acl::Decision.
This module implements precisely the subsequent pure path validation/matching,
five-level priority and identical-pattern capability-union/deny decision. Sudo
requires both the requested capability and a second sudo grant. It confers no
principal, namespace, root, wrapping-token or control-group authentication.

The strict new parsed-rule packet is <8sII>: HBACL001, row_count<=4096, zero;
each row is <HHI>: UTF-8 pattern length, capability bits, zero, then exact path
bytes. Bits 0..8 are the production CAPABILITIES order: create, read, update,
delete, list, scan, patch, sudo, deny. Empty capability sets and duplicate
patterns are valid. Patterns must pass the original rendered-path dialect.
The whole packet is <=1 MiB, with exact extent and no trailing bytes.

Exports: validate_path(path, pattern:0|1); raw path_matches(left,right) and
priority(left,right); validate_table(table); evaluate(table,path,capability,
require_sudo:0|1); inspect_rules(table,path,output). Raw matching/priority accept
all UTF-8 strings, including empty and otherwise invalid execution paths.
Priority returns 0 equal, 1 less, 2 greater. Evaluation returns 0 allowed,
3 denied. Codes 1/2 preserve invalid base path/unsupported wildcard ordering;
256 malformed new packet/flag, 257 non-UTF-8 input, 260 small output are new
admission errors. Table and scalar admission precede request-path validation;
request-path validation precedes capability denial, as in the server.

inspect_rules is a pure observation of the selected decision: <IIII> effective
mask, raw union mask, identical selected stanza count, selected pattern length,
then the actual selected pattern bytes. A denied/empty effective mask is 256.
Its query is a nonempty literal UTF-8 string, consistent with capability
inspection's distinction from execution path admission. Output tail is
unchanged, and every error leaves all buffers byte-for-byte unchanged.

Unresolved: JSON/HCL policy parsing, identity rendering, timed-policy selection,
parameter constraints, wrapping, default-policy resolution, namespaces/tokens,
provider/crypto/persistence and service-route integration. These kernels require
already selected live/rendered rules; their result is not full authorization.
The Rust oracle compiles unmodified production function bodies, not a Python
translation or the unrelated standalone policy crate.
"""
from hashlib import sha256
from itertools import permutations
import random
import struct
import unittest

from hia.tests.server_acl_rust_oracle import ROOT, ServerAclRustOracle
from hia.tools.native import NativeModule

SOURCE = ROOT / "hia/src/server_acl.hepta"
EXPORTS = tuple("server_acl_" + name for name in (
    "validate_path", "path_matches", "priority", "validate_table", "evaluate", "inspect_rules"))
CAPABILITIES = (b"create", b"read", b"update", b"delete", b"list", b"scan", b"patch", b"sudo", b"deny")
CORPUS_CASES = {"raw_match": 4096, "priority": 4096, "path_validation": 4096,
                "capability_subsets": 9216, "rule_sets": 4096, "wire_mutations": 1024}
LIMIT = 1 << 20


def table(rows=()):
    rows = list(rows)
    return struct.pack("<8sII", b"HBACL001", len(rows), 0) + b"".join(
        struct.pack("<HHI", len(pattern), mask, 0) + pattern for pattern, mask in rows)


def observation(effective, union=0, count=0, pattern=b"", capacity=128):
    raw = struct.pack("<IIII", effective, union, count, len(pattern)) + pattern
    if len(raw) > capacity:
        raise ValueError("Expected observation exceeds output capacity")
    return raw + bytes([0xA5]) * (capacity-len(raw))


class ServerAclNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCE, exports=EXPORTS, maximum_bytes=LIMIT, timeout=15)
        cls.addClassCleanup(cls.native.close)
        cls.rust = ServerAclRustOracle()
        cls.addClassCleanup(cls.rust.close)

    def invoke(self, short_name, arguments, status=None, expected_output=None):
        name = "server_acl_" + short_name
        before = [bytes(value) if isinstance(value, (bytes, bytearray)) else value for value in arguments]
        got = self.native.call(name, arguments)
        self.assertEqual(("returned", 0), (got["status"], got["abi_status"]))
        self.assertEqual(before, arguments, "the isolated bridge owns its buffer snapshots")
        if status is not None:
            self.assertEqual(status, got["result"], (short_name, before))
        if short_name == "inspect_rules":
            self.assertEqual(before[:2], got["arguments"][:2])
            if got["result"]:
                self.assertEqual(before[-1], got["arguments"][-1], "failed observation must be atomic")
            if expected_output is not None:
                self.assertEqual(expected_output, got["arguments"][-1])
        else:
            self.assertEqual(before, got["arguments"])
        return got

    def differential(self, cases):
        for start in range(0, len(cases), 256):
            batch = cases[start:start+256]
            expected = self.rust.batch(batch)
            actual = self.native.call_many([{"function": name, "arguments": args} for name, args in batch])
            for offset, ((name, args), wanted, got) in enumerate(zip(batch, expected, actual)):
                with self.subTest(case=start+offset, function=name):
                    self.assertEqual(("returned", 0), (got["status"], got["abi_status"]))
                    self.assertEqual(wanted[0], got["result"], (name, args))
                    if name == "server_acl_inspect_rules":
                        self.assertEqual(args[:2], got["arguments"][:2])
                        self.assertEqual(wanted[1], got["arguments"][-1])
                        if wanted[0]:
                            self.assertEqual(args[-1], got["arguments"][-1])
                    else:
                        self.assertEqual(args, got["arguments"])

    def test_oracle_is_bound_to_actual_primary_server_sources(self):
        identity = self.rust.identity
        for name, relative in (("auth_source_sha256", "auth.rs"), ("acl_source_sha256", "auth_acl.rs")):
            self.assertEqual(sha256((ROOT / "crates/heptabao-server/src" / relative).read_bytes()).hexdigest(), identity[name])
        self.assertEqual({"capabilities", "validate_path", "path_matches", "priority", "consider", "allowed"},
                         set(identity["original_excerpts_sha256"]))
        self.assertFalse(identity["original_business_functions_modified"])
        self.assertFalse(identity["server_authentication_included"])
        self.assertFalse(identity["policy_parser_and_parameter_or_wrapping_decisions_included"])

    def test_original_wildcard_segment_and_terminal_prefix_regressions(self):
        cases = [
            (b"secret/+/data/*", b"secret/one/data/a/b", 1),
            (b"secret/+/data/*", b"secret/one/two/data/a", 0),
            (b"secret/+/data/*", b"secret//data/a", 0),
            (b"secret/data/team*", b"secret/data/teams/a", 1),
            (b"secret/+/data", b"secret/a/data/b", 0),
            (b"secret/+/data", b"secret/a/data-other", 0),
            (b"*", b"any/path", 1), (b"*", b"", 1), (b"", b"", 1),
            (b"+", b"", 0), (b"a/+", b"a/b/c", 0), (b"a/+*", b"a/b/c", 1),
            (b"a/+*", b"a//b", 0), (b"a/*", b"a", 0), (b"a/*", b"a/", 1),
            (b"a*", b"a/b", 1), (b"a/", b"a/", 1), (b"/", b"/", 1),
            (b"a//+", b"a//b", 1), (b"a*b", b"a*b", 1), (b"a*b", b"axb", 0),
            (b"auth/sdk/root-exact", b"auth/sdk/root*literal", 0),
            (b"auth/sdk/private", b"auth/sdk/*", 0),
            (b"auth/sdk/root*", b"auth/sdk/root*literal", 1),
            (b"auth/sdk/root/+", "auth/sdk/root/用户".encode(), 1),
        ]
        for pattern, path, expected in cases:
            self.invoke("path_matches", [pattern, path], expected)
        self.differential([("server_acl_path_matches", [pattern, path]) for pattern, path, _ in cases])

    def test_all_five_priority_tie_breaks_use_actual_utf8_bytes(self):
        pairs = [(b"secret/team/*", b"secret/+/item"), (b"secret/+/item", b"secret/+/item*"),
                 (b"secret/*", b"secret/+/+/item/*"), (b"secret/+/item", b"secret/+/x"),
                 (b"secret/+/z", b"secret/+/a"), (b"secret/item", b"secret/*"),
                 ("é/+".encode(), b"z/+"), ("x/用户".encode(), b"x/ab")]
        for higher, lower in pairs:
            self.invoke("priority", [higher, lower], 2)
            self.invoke("priority", [lower, higher], 1)
            self.invoke("priority", [higher, higher], 0)
        self.differential([("server_acl_priority", [a, b]) for pair in pairs for a, b in (pair, pair[::-1])])

    def test_execution_path_and_rendered_pattern_dialect(self):
        valid = [b"a", b"a/", b"secret/+", b"secret/*", b"secret/a*", b"*", b"+",
                 b"..a", b"...", b"a/.b", "a/用户".encode(), "a/é/𐀀".encode(), b"a/}\"?:=[]!"]
        for value in valid:
            self.invoke("validate_path", [value, 0], 0)
            self.invoke("validate_path", [value, 1], 0)
        base_invalid = [b"", b"/", b"/a", b"a//b", b"a//", b".", b"..", b"a/./b", b"a/../b",
                        b"a b", b"a\x00b", b"a\x7fb", b"a\\b", b"a%2fb", b"a"*2049]
        for value in base_invalid:
            for pattern in (0, 1):
                self.invoke("validate_path", [value, pattern], 1)
        wildcard_invalid = [b"a+b", b"a/+*", b"a**", b"a*b", b"{{x}}", b"${x}", b"x/++", b"x/+a"]
        for value in wildcard_invalid:
            self.invoke("validate_path", [value, 0], 0)
            self.invoke("validate_path", [value, 1], 2)
        for value in (b"a+/..", b"{{a}}/.", b"a*b/%", b"+x/\x7f"):
            self.invoke("validate_path", [value, 1], 1)
        self.invoke("validate_path", [b"a"*2048, 1], 0)
        self.invoke("validate_path", [b"a", 2], 256)

    def test_utf8_scalar_boundaries_and_rejected_encodings(self):
        valid = [chr(value).encode() for value in (0, 0x7f, 0x80, 0x7ff, 0x800, 0xd7ff, 0xe000,
            0xffff, 0x10000, 0x3ffff, 0xfffff, 0x100000, 0x10ffff)]
        invalid = [b"\x80", b"\xbf", b"\xc0\x80", b"\xc1\xbf", b"\xc2", b"\xdf", b"\xc2a",
                   b"\xe0\x80\x80", b"\xe0\x9f\xbf", b"\xed\xa0\x80", b"\xed\xbf\xbf",
                   b"\xe1\x80", b"\xe2\x7f\xa0", b"\xef\xbf", b"\xf0\x80\x80\x80",
                   b"\xf0\x8f\xbf\xbf", b"\xf4\x90\x80\x80", b"\xf5\x80\x80\x80",
                   b"\xf8\x80\x80\x80\x80", b"\xfe", b"\xff"]
        cases = []
        for value in valid:
            self.invoke("path_matches", [value, value], 1)
            self.invoke("priority", [value, value], 0)
            cases.extend([("server_acl_validate_path", [b"x/"+value, 0]),
                          ("server_acl_validate_path", [b"x/"+value, 1])])
        for value in invalid:
            self.invoke("path_matches", [b"*", value], 257)
            self.invoke("priority", [value, b"a"], 257)
            self.invoke("validate_path", [b"a/"+value, 0], 257)
            cases.append(("server_acl_validate_table", [table([(b"a/"+value, 2)])]))
        self.differential(cases)

    def test_request_stars_remain_literal_and_never_supply_pattern_authority(self):
        raw = table([(b"auth/sdk/private", 2), (b"auth/sdk/root*", 2)])
        self.invoke("evaluate", [raw, b"auth/sdk/*", b"read", 0], 3)
        self.invoke("evaluate", [raw, b"auth/sdk/root*literal", b"read", 0], 0)
        self.invoke("evaluate", [raw, b"auth/sdk/root+literal", b"read", 0], 0)
        self.invoke("evaluate", [raw, b"auth/sdk/root/", b"read", 0], 0)

    def test_same_pattern_union_and_deny_are_order_independent(self):
        rows = [(b"secret/item", 2), (b"secret/item", 8), (b"secret/*", 256)]
        for ordered in permutations(rows):
            raw = table(ordered)
            self.invoke("evaluate", [raw, b"secret/item", b"delete", 0], 0)
            self.invoke("inspect_rules", [raw, b"secret/item", bytes([0xA5])*128], 0,
                        observation(10, 10, 2, b"secret/item"))
            denied = table([*ordered, (b"secret/item", 256), (b"secret/item", 128|8)])
            self.invoke("evaluate", [denied, b"secret/item", b"delete", 0], 3)
            self.invoke("evaluate", [denied, b"secret/item", b"sudo", 0], 3)
            self.invoke("inspect_rules", [denied, b"secret/item", bytes([0xA5])*128], 0,
                        observation(256, 394, 4, b"secret/item"))

    def test_selected_pattern_never_inherits_broader_grants_or_denials(self):
        for ordered in permutations([(b"secret/*", 2|8|128), (b"secret/item", 2), (b"other", 256)]):
            raw = table(ordered)
            self.invoke("evaluate", [raw, b"secret/item", b"read", 0], 0)
            self.invoke("evaluate", [raw, b"secret/item", b"delete", 0], 3)
            self.invoke("evaluate", [raw, b"secret/item", b"read", 1], 3)
        self.invoke("evaluate", [table([(b"secret/*", 256), (b"secret/item", 2)]), b"secret/item", b"read", 0], 0)
        self.invoke("evaluate", [table([(b"secret/*", 2), (b"secret/item", 0)]), b"secret/item", b"read", 0], 3)

    def test_sudo_is_independent_and_all_server_capabilities_are_exact(self):
        for cap, bit in zip(CAPABILITIES[:8], (1 << i for i in range(8))):
            raw = table([(b"sys/policies/acl/one", bit)])
            self.invoke("evaluate", [raw, b"sys/policies/acl/one", cap, 0], 0)
            self.invoke("evaluate", [raw, b"sys/policies/acl/one", cap, 1], 0 if bit == 128 else 3)
            self.invoke("evaluate", [table([(b"sys/policies/acl/one", bit|128)]), b"sys/policies/acl/one", cap, 1], 0)
        self.invoke("evaluate", [table([(b"*", 128)]), b"a", b"read", 0], 3)
        for cap in (b"", b"Read", b"READ", b"root", b"deny", b"read\x00", b"read/write", b"\xff"):
            self.invoke("evaluate", [table([(b"*", 255)]), b"a", cap, 0], 3)
        self.invoke("evaluate", [table(), b"a", b"read", 0], 3)

    def test_business_error_precedence_after_strict_packet_admission(self):
        valid = table([(b"*", 255)])
        for path in (b"", b"/a", b"a//b", b"a/../b"):
            self.invoke("evaluate", [valid, path, b"unknown", 0], 1)
        self.invoke("evaluate", [valid, b"\xff", b"unknown", 0], 257)
        self.invoke("evaluate", [b"bad", b"/a", b"read", 0], 256)
        self.invoke("evaluate", [valid, b"/a", b"read", 2], 256)
        self.invoke("evaluate", [table([(b"a+", 2)]), b"a", b"read", 0], 256)

    def test_inspection_literals_are_distinct_from_execution_route_admission(self):
        raw = table([(b"*", 2)])
        for path in (b"/", b"a//b", b"a/..", b"a%", b"a b", b"a\x00", b"a"*2049):
            self.invoke("evaluate", [raw, path, b"read", 0], 1)
            self.invoke("inspect_rules", [raw, path, bytes([0xA5])*128], 0, observation(2, 2, 1, b"*"))
        self.invoke("inspect_rules", [raw, b"", bytes([0xA5])*128], 1)
        self.invoke("inspect_rules", [raw, b"\xff", bytes([0xA5])*128], 257)
        self.invoke("inspect_rules", [table(), b"a", bytes([0xA5])*128], 0, observation(256))

    def test_output_atomicity_exact_extent_and_untouched_tail(self):
        raw = table([(b"secret/item", 2|128)])
        for size in (0, 1, 15, 16, 26):
            self.invoke("inspect_rules", [raw, b"secret/item", bytes([0xA5])*size], 260)
        for size in (27, 28, 128):
            self.invoke("inspect_rules", [raw, b"secret/item", bytearray([0xA5])*size], 0,
                        observation(130, 130, 1, b"secret/item", size))
        self.invoke("inspect_rules", [raw, b"missing", bytes([0xA5])*16], 0, observation(256, capacity=16))
        self.invoke("inspect_rules", [raw[:-1], b"secret/item", bytes([0xA5])*128], 256)

    def test_complete_table_admission_and_unknown_fields(self):
        valid = table([(b"a", 2)])
        self.invoke("validate_table", [valid], 0)
        self.invoke("validate_table", [table()], 0)
        invalid = [b"", valid[:15], valid[:-1], valid+b"\x00", valid[:8]+struct.pack("<II", 4097, 0)+valid[16:],
                   valid[:8]+struct.pack("<II", 0, 0)+valid[16:], table([(b"", 2)]), table([(b"a", 512)]),
                   table([(b"a", 65535)]), table([(b"a/*/b", 2)]), table([(b"a/+*", 2)]), table([(b"\xff", 2)])]
        for offset in (0, 7, 12, 15, 20, 23):
            altered = bytearray(valid); altered[offset] ^= 1; invalid.append(bytes(altered))
        for raw in invalid:
            self.invoke("validate_table", [raw], 256)
            self.invoke("evaluate", [raw, b"a", b"read", 0], 256)
        self.differential([("server_acl_validate_table", [raw]) for raw in invalid])

    def test_maximum_path_rule_count_and_exact_one_megabyte_packet(self):
        path = b"a"*2048
        raw = table([(path, 2)])
        self.invoke("evaluate", [raw, path, b"read", 0], 0)
        self.invoke("evaluate", [raw, path+b"a", b"read", 0], 1)
        self.invoke("validate_table", [table([(path+b"a", 2)])], 256)
        raw = table([(b"x"*247+b"*", 2)]*4080 + [(b"x"*246+b"*", 256)]*16)
        self.assertEqual(LIMIT, len(raw))
        self.invoke("validate_table", [raw], 0)
        args = [raw, b"x"*247, bytes([0xA5])*264]
        self.invoke("inspect_rules", args, 0, observation(2, 2, 4080, b"x"*247+b"*", 264))
        self.differential([("server_acl_inspect_rules", args)])
        with self.assertRaises(ValueError):
            self.native.call("server_acl_validate_table", [raw+b"x"])

    def test_original_rust_exhaustive_capability_masks(self):
        cases = [("server_acl_evaluate", [table([(b"a", mask)]), b"a", cap, sudo])
                 for mask in range(512) for cap in CAPABILITIES for sudo in (0, 1)]
        self.assertEqual(CORPUS_CASES["capability_subsets"], len(cases))
        self.differential(cases)

    @staticmethod
    def random_text(rng, pattern=False):
        atoms = ["", "a", "ab", "b", "data", "+", "*", "x*", ".", "..", "é", "用户", "𐀀", "%", "a+b", "${x}", "{{x}}"]
        value = "/".join(rng.choice(atoms) for _ in range(rng.randrange(1, 6)))
        if pattern and rng.randrange(3) == 0:
            value += "*"
        return value.encode()

    def test_original_rust_seeded_raw_matcher(self):
        rng = random.Random(0xAC1101)
        cases = []
        for _ in range(CORPUS_CASES["raw_match"]):
            pattern = self.random_text(rng, True)
            path = pattern if rng.randrange(4) == 0 else self.random_text(rng)
            cases.append(("server_acl_path_matches", [pattern, path]))
        self.differential(cases)

    def test_original_rust_seeded_priority(self):
        rng = random.Random(0xAC1102)
        cases = [("server_acl_priority", [self.random_text(rng, True), self.random_text(rng, True)])
                 for _ in range(CORPUS_CASES["priority"])]
        self.differential(cases)

    def test_original_rust_seeded_path_admission(self):
        rng = random.Random(0xAC1103)
        cases = []
        for i in range(CORPUS_CASES["path_validation"]):
            path = self.random_text(rng, True)
            if i % 3 == 0:
                path += bytes([rng.randrange(256)])
            cases.append(("server_acl_validate_path", [path, rng.randrange(2)]))
        self.differential(cases)

    def test_original_rust_seeded_complete_rule_sets(self):
        rng = random.Random(0xAC1104)
        patterns = [b"*", b"a", b"a/", b"a/*", b"a/+", b"a/+/x", b"a/+/x*", b"a/x/*",
                    b"a/x/+/z", b"a/x/y/*", b"+/x/*", b"a/+/+/z", b"b", b"b*", b"b/*",
                    "用户/+".encode(), "用户/é*".encode()]
        paths = [b"a", b"a/", b"a/x", b"a/x/z", b"a/x/y/z", b"a/x/y/z/more", b"a//z", b"a/../x",
                 b"b", b"bb", b"b/a", b"x/x/a", b"missing", "用户/éabc".encode(), "用户/𐀀".encode()]
        cases = []
        for i in range(CORPUS_CASES["rule_sets"]):
            raw = table([(rng.choice(patterns), rng.randrange(512)) for _ in range(rng.randrange(24))])
            path = rng.choice(paths)
            if i % 2:
                cases.append(("server_acl_inspect_rules", [raw, path, bytes([0xA5])*rng.choice([0, 15, 16, 20, 128])]))
            else:
                cap = rng.choice(CAPABILITIES+(b"unknown",))
                cases.append(("server_acl_evaluate", [raw, path, cap, rng.randrange(2)]))
        self.differential(cases)

    def test_original_rust_seeded_packet_mutations(self):
        rng = random.Random(0xAC1105)
        base = table([(b"*", 2), (b"secret/+", 128), (b"secret/item", 4), (b"secret/item", 2)])
        cases = []
        for i in range(CORPUS_CASES["wire_mutations"]):
            raw = bytearray(base)
            kind = i % 4
            if kind == 0:
                raw[rng.randrange(len(raw))] ^= 1 << rng.randrange(8)
            elif kind == 1:
                del raw[rng.randrange(len(raw)):]
            elif kind == 2:
                raw.extend(bytes([rng.randrange(256)]))
            else:
                raw[rng.randrange(len(raw))] = rng.randrange(256)
            cases.append(("server_acl_inspect_rules", [bytes(raw), b"secret/item", bytes([0xA5])*128]))
        self.differential(cases)

    def test_independent_core_vm_and_native_complete_observations(self):
        raw = table([(b"*", 256), (b"a/+", 2), (b"a/+", 128), (b"a/x", 8)])
        cases = [("server_acl_validate_path", ["a/用户".encode(), 1]),
                 ("server_acl_validate_path", [b"a+/..", 1]),
                 ("server_acl_validate_path", [b"a/\xed\xa0\x80", 0]),
                 ("server_acl_path_matches", [b"a/+/b*", b"a/x/bee/c"]),
                 ("server_acl_path_matches", [b"a/*", b"a"]),
                 ("server_acl_priority", [b"a/+/b", b"a/+/b*"]),
                 ("server_acl_priority", [b"a/+/b", b"a/+/z"]),
                 ("server_acl_validate_table", [raw]),
                 ("server_acl_evaluate", [raw, b"a/y", b"read", 1]),
                 ("server_acl_evaluate", [raw, b"a/x", b"read", 0]),
                 ("server_acl_inspect_rules", [raw, b"a/y", bytes([0xA5])*128]),
                 ("server_acl_inspect_rules", [raw, b"a/x", bytes([0xA5])*16])]
        for name, args in cases:
            native = self.native.call(name, args)
            reference = self.native.reference(name, args, max_steps=1_000_000)
            self.assertEqual((native["status"], native["result"], native["arguments"]),
                             (reference["status"], reference["result"], reference["arguments"]))
        self.differential(cases)


if __name__ == "__main__":
    unittest.main()

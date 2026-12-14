"""Native byte-level domain semantics, independent specifications and boundaries.

The reference functions follow crates/heptabao-domain/src/lib.rs at the migration
baseline. They use Python byte sets and segment splitting rather than the HIA
state machines. No production decision is implemented by these test oracles.

Domain codes follow the Rust enum's declaration order, starting at one:
1 EmptyIdentifier, 2 IdentifierTooLong, 3 InvalidIdentifierCharacter,
4 InvalidIdentifierBoundary, 5 EmptyPath, 6 PathTooLong,
7 PathMustBeAbsolute, 8 InvalidPathSegment, 9 InvalidPathCharacter,
10 EmptySecret, 11 SecretTooLarge, 12 TickOverflow.

Range validation adds 257 (invalid byte range). Prefix and child APIs encode
validation errors as 0x80000000 | code; a child output smaller than the complete
result uses code 256. Relative-offset APIs use 0xffffffff for no match. Every
successful relative offset is relative to the requested path range, not its
containing buffer. No output bytes are modified on a child error.
"""
from __future__ import annotations

import itertools
from pathlib import Path
import random
import unittest

from hia.tools.native import NativeModule


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "hia" / "src" / "domain.hepta"
ERROR = 1 << 31
NO_MATCH = (1 << 32) - 1
MAX_USIZE = (1 << 64) - 1
RANGE_ERROR = 257
OUTPUT_SHORT = 256
ID_ALPHABET = frozenset(b"abcdefghijklmnopqrstuvwxyz0123456789-_")
PATH_ALPHABET = ID_ALPHABET | frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ.:")


def id_status(value: bytes) -> int:
    if not value:
        return 1
    if len(value) > 64:
        return 2
    if value[:1] in (b"-", b"_") or value[-1:] in (b"-", b"_"):
        return 4
    return 0 if set(value) <= ID_ALPHABET else 3


def path_status(value: bytes) -> int:
    if not value:
        return 5
    if len(value) > 1024:
        return 6
    if not value.startswith(b"/"):
        return 7
    if value == b"/":
        return 0
    if value.endswith(b"/"):
        return 8
    for segment in value.split(b"/")[1:]:
        if segment in (b"", b".", b".."):
            return 8
        if not set(segment) <= PATH_ALPHABET:
            return 9
    return 0


def relative_offset(path: bytes, prefix: bytes) -> int:
    for value in (path, prefix):
        status = path_status(value)
        if status:
            return ERROR | status
    if path == prefix:
        return len(path)
    if prefix == b"/":
        return 1
    return len(prefix) + 1 if path.startswith(prefix + b"/") else NO_MATCH


def prefix_result(offset: int) -> int:
    if offset == NO_MATCH:
        return 0
    return offset if offset & ERROR else 1


def range_status(value: bytes, start: int, length: int, specification) -> int:
    if start > len(value) or length > len(value) - start:
        return RANGE_ERROR
    return specification(value[start:start + length])


class DomainNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.context = NativeModule(SOURCE)
        cls.native = cls.context.__enter__()
        cls.addClassCleanup(cls.context.__exit__, None, None, None)

    def invoke(self, name: str, arguments: list):
        result = self.native.call(name, arguments)
        self.assertEqual(result["abi_status"], 0, (name, result))
        return result

    def scalar(self, name: str, arguments: list) -> int:
        return self.invoke(name, arguments)["result"]

    def test_identifier_errors_and_priority_match_the_rust_contract(self):
        cases = {
            b"": 1,
            b"a": 0,
            b"0": 0,
            b"team_alpha": 0,
            b"team-alpha2": 0,
            b"a" * 64: 0,
            b"a" * 65: 2,
            b"Root": 3,
            b"a.b": 3,
            b"a/b": 3,
            b"a\x00b": 3,
            b"-": 4,
            b"_": 4,
            b"_Root": 4,
            b"Root_": 4,
            b"\xff_": 4,
            b"-" + b"\xff" * 64: 2,
            "用户".encode(): 3,
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(self.scalar("id_validate", [value]), expected)

    def test_identifier_checks_every_byte_at_all_boundary_positions(self):
        for byte in range(256):
            piece = bytes([byte])
            for value in (piece, piece + b"a", b"a" + piece, b"a" + piece + b"z"):
                with self.subTest(value=value):
                    self.assertEqual(self.scalar("id_validate", [value]), id_status(value))

    def test_path_validation_exact_limits_segments_and_error_priority(self):
        cases = {
            b"": 5,
            b"/": 0,
            b"/secret/team_alpha": 0,
            b"/A-z_0:1/a.b/...": 0,
            b"/.a/a./..a/a..": 0,
            b"/" + b"a" * 1023: 0,
            b"/" + b"a" * 1024: 6,
            b"x" * 1025: 6,
            b"relative": 7,
            b"a/": 7,
            b"//": 8,
            b"/a/": 8,
            b"/a//b": 8,
            b"/a/./b": 8,
            b"/a/../b": 8,
            b"/../!": 8,
            b"/!/": 8,
            b"/!//a": 9,
            b"/!/.": 9,
            b"/./!": 8,
            b"//x\xff": 8,
            b"/a\x00b": 9,
            b"/a b": 9,
            b"/a\\b": 9,
            b"/%2e%2e": 9,
            "/秘密".encode(): 9,
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(self.scalar("path_validate", [value]), expected)
        for byte in range(256):
            for value in (b"/" + bytes([byte]), b"/aa" + bytes([byte]) + b"zz"):
                with self.subTest(value=value):
                    self.assertEqual(self.scalar("path_validate", [value]), path_status(value))

    def test_seeded_byte_and_segment_corpus_matches_independent_specifications(self):
        random_source = random.Random(0xBA012014)
        id_values = [bytes(random_source.randrange(256) for _ in range(random_source.randrange(72)))
                     for _ in range(150)]
        for _ in range(150):
            alphabet = b"abcxyz012-_A:.\x00\xff"
            id_values.append(bytes(random_source.choice(alphabet)
                                   for _ in range(random_source.randrange(72))))
        for value in id_values:
            self.assertEqual(self.scalar("id_validate", [value]), id_status(value), value)
        segment_values = (b"a", b"A0", b"a-b_c:d.e", b"", b".", b"..", b"...", b"x\xff", b"x y")
        for _ in range(400):
            value = b"/" + b"/".join(random_source.choice(segment_values)
                                       for _ in range(random_source.randrange(1, 9)))
            if random_source.randrange(4) == 0:
                value += bytes([random_source.randrange(256)])
            self.assertEqual(self.scalar("path_validate", [value]), path_status(value), value)

    def test_range_validation_ignores_outside_bytes_and_rejects_overflow(self):
        for name, spec, valid in (
            ("id_range_validate", id_status, b"team_alpha"),
            ("path_range_validate", path_status, b"/secret/app"),
        ):
            wrapped = b"\x00/bad/..:" + valid + b"\xff///"
            start = len(b"\x00/bad/..:")
            self.assertEqual(self.scalar(name, [wrapped, start, len(valid)]), 0)
            starts = (0, start, len(wrapped), len(wrapped) + 1, MAX_USIZE)
            lengths = (0, 1, len(valid), len(wrapped), MAX_USIZE)
            for offset, length in itertools.product(starts, lengths):
                with self.subTest(name=name, start=offset, length=length):
                    self.assertEqual(
                        self.scalar(name, [wrapped, offset, length]),
                        range_status(wrapped, offset, length, spec),
                    )
        self.assertEqual(self.scalar("id_range_validate", [b"x", 1, 0]), 1)
        self.assertEqual(self.scalar("path_range_validate", [b"x", 1, 0]), 5)

    def test_prefix_and_relative_path_are_segment_bounded(self):
        paths = (
            b"/", b"/secret", b"/secret/app", b"/secret/app/config",
            b"/secret/application", b"/secret/ap", b"/Secret/app",
            b"/secret/app.config", b"/secret/app:config", b"/secret/app_1",
            b"/" + b"a" * 1023,
        )
        for path, prefix in itertools.product(paths, paths):
            expected = relative_offset(path, prefix)
            with self.subTest(path=path, prefix=prefix):
                self.assertEqual(self.scalar("path_relative_offset", [path, prefix]), expected)
                self.assertEqual(self.scalar("path_matches_prefix", [path, prefix]), prefix_result(expected))

    def test_invalid_prefix_inputs_never_become_boolean_permission(self):
        for path, prefix in (
            (b"", b""), (b"/good", b""), (b"/good", b"relative"),
            (b"/bad/..", b"/"), (b"/good", b"/bad/"),
            (b"/x\xff", b"/x"), (b"/" + b"x" * 1024, b"/"),
        ):
            expected = relative_offset(path, prefix)
            self.assertTrue(expected & ERROR)
            self.assertNotEqual(expected, NO_MATCH)
            self.assertEqual(self.scalar("path_relative_offset", [path, prefix]), expected)
            self.assertEqual(self.scalar("path_matches_prefix", [path, prefix]), expected)
            self.assertNotEqual(expected, 1)

    def test_range_prefix_offset_is_relative_and_bounds_are_checked_first(self):
        for path, prefix in (
            (b"/", b"/"), (b"/a/b", b"/"), (b"/a", b"/a"),
            (b"/a/b", b"/a"), (b"/ab", b"/a"), (b"/a", b"/a/b"),
        ):
            p = b"\xff!\x00" + path + b"//"
            q = b"bad:" + prefix + b"\x00"
            arguments = [p, 3, len(path), q, 4, len(prefix)]
            expected = relative_offset(path, prefix)
            self.assertEqual(self.scalar("path_range_relative_offset", arguments), expected)
            self.assertEqual(self.scalar("path_range_matches_prefix", arguments), prefix_result(expected))
        cases = (
            [b"/a", 3, 1, b"/", 0, 1],
            [b"/a", MAX_USIZE, 0, b"/", 0, 1],
            [b"/a", 0, MAX_USIZE, b"/", 0, 1],
            [b"/a", 0, 2, b"/", 1, 1],
            [b"/a", 0, 2, b"/", 0, MAX_USIZE],
        )
        for arguments in cases:
            self.assertEqual(self.scalar("path_range_relative_offset", arguments), ERROR | RANGE_ERROR)
            self.assertEqual(self.scalar("path_range_matches_prefix", arguments), ERROR | RANGE_ERROR)

    def test_child_construction_writes_exact_bytes_and_preserves_tail(self):
        for path, child in (
            (b"/", b"a"), (b"/secret", b"team_alpha"),
            (b"/A/child", b"x-y_z9"), (b"/", b"x" * 64),
            (b"/" + b"x" * 1021, b"y"),
        ):
            expected = path.rstrip(b"/") + b"/" + child
            for extra in (0, 9):
                original = bytearray(b"\xa5" * (len(expected) + extra))
                result = self.invoke("path_child", [path, child, original])
                self.assertEqual(result["result"], len(expected))
                self.assertEqual(result["arguments"][2], expected + b"\xa5" * extra)
                self.assertEqual(original, b"\xa5" * len(original), "controller-owned input must stay unchanged")
                self.assertEqual(self.scalar("path_validate", [expected]), 0)

    def test_child_errors_are_atomic_and_preserve_validation_order(self):
        cases = (
            (b"", b"", 100, ERROR | 5),
            (b"/valid", b"", 0, ERROR | 1),
            (b"/valid", b"_X", 100, ERROR | 4),
            (b"/valid", b"x" * 65, 100, ERROR | 2),
            (b"/invalid/..", b"good", 100, ERROR | 8),
            (b"/" + b"x" * 1023, b"good", 0, ERROR | 6),
            (b"/secret", b"app", 10, ERROR | OUTPUT_SHORT),
            (b"/", b"a", 1, ERROR | OUTPUT_SHORT),
        )
        for path, child, capacity, expected in cases:
            original = bytearray(b"\x5a" * capacity)
            result = self.invoke("path_child", [path, child, original])
            self.assertEqual(result["result"], expected)
            self.assertEqual(result["arguments"][2], bytes(original))

    def test_secret_size_contract_has_no_content_inspection(self):
        for length in (0, 1, 32, 1048576, 1048577, MAX_USIZE):
            expected = 10 if length == 0 else 11 if length > 1048576 else 0
            self.assertEqual(self.scalar("secret_length_validate", [length]), expected)
        for value in (b"", b"\x00", bytes(range(256)), b"\xff" * 1048576):
            self.assertEqual(self.scalar("secret_validate", [value]), 10 if not value else 0)


if __name__ == "__main__":
    unittest.main()

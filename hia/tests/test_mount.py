"""Native namespace-scoped longest-prefix routing over a mount snapshot.

HBM1 + count:u32 is followed by at most 512 rows in strict mount-ID byte order.
Each row has a 16-byte header: id_len:u8, namespace_len:u8, backend:u8,
plugin_len:u8, enabled:u8, reserved_zero:u8, path_len:u16, generation:u64.
The header is followed by ID, namespace, path, and plugin ID bytes, in order.
Backend 0 is KV and has no plugin bytes; backend 1 has a valid plugin ID.
Generations are nonzero. IDs and namespace/path pairs are unique, including
disabled rows. The complete table is bounded to 1 MiB and fully validated.
Namespace/path uniqueness uses a private, bounded merge-sorted row-offset
index; the original table order, bytes and route offsets remain unchanged.

mount_route(table, namespace, path, output) returns 0 on success, 1 NoRoute,
2 InvalidNamespace, 3 InvalidPath, 4 InvalidTable, or 5 OutputTooSmall.
Success writes exactly 40 bytes: eight little-endian u32 fields (row index,
mount-ID offset/length, backend tag, plugin offset/length, relative-path
offset/length) followed by the u64 generation. Table offsets address the
original table; relative offsets address the original query path. Every error
preserves the entire output, and success preserves any bytes beyond byte 39.

This kernel migrates route selection and returned metadata. Snapshot mutation
by mount/set_enabled/unmount is outside this route-only implementation.
"""
from __future__ import annotations

from pathlib import Path
import random
import struct
import unittest

from hia.tools.native import NativeModule

SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src"
OK, NO_ROUTE, INVALID_NAMESPACE, INVALID_PATH, INVALID_TABLE, OUTPUT_SHORT = range(6)
MAX = (1 << 64) - 1


def _bytes(value):
    return value.encode("utf-8") if isinstance(value, str) else bytes(value)


def mount_table_wire(rows, *, canonical=True):
    """Serialize (id, namespace, path, plugin_or_None, enabled, generation)."""
    rows = list(rows)
    if canonical:
        rows.sort(key=lambda row: _bytes(row[0]))
    result = bytearray(b"HBM1" + struct.pack("<I", len(rows)))
    for mount_id, namespace, path, plugin, enabled, generation in rows:
        mount_id, namespace, path = map(_bytes, (mount_id, namespace, path))
        backend = int(plugin is not None)
        plugin = b"" if plugin is None else _bytes(plugin)
        result.extend(struct.pack("<BBBBBBHQ", len(mount_id), len(namespace), backend,
                                  len(plugin), int(enabled), 0, len(path), generation))
        result.extend(mount_id + namespace + path + plugin)
    return bytes(result)


def decode_route(table, path, output):
    row, id_start, id_len, backend, plugin_start, plugin_len, relative, relative_len, generation = (
        struct.unpack("<8IQ", output[:40]))
    return {"row": row, "mount_id": table[id_start:id_start + id_len], "backend": backend,
            "plugin_id": table[plugin_start:plugin_start + plugin_len],
            "relative_path": path[relative:relative + relative_len], "generation": generation}


def route_specification(rows, namespace, path):
    """Independent selection for already valid unique mount snapshots."""
    namespace, path = _bytes(namespace), _bytes(path)
    rows = sorted(rows, key=lambda row: _bytes(row[0]))
    candidates = [(index, row) for index, row in enumerate(rows)
                  if row[4] and _bytes(row[1]) == namespace
                  and (_bytes(row[2]) == b"/" or path == _bytes(row[2])
                       or path.startswith(_bytes(row[2]) + b"/"))]
    if not candidates:
        return None
    index, (mount_id, _, prefix, plugin, _, generation) = max(candidates, key=lambda row: len(_bytes(row[1][2])))
    prefix = _bytes(prefix)
    relative = b"" if path == prefix else path[1:] if prefix == b"/" else path[len(prefix) + 1:]
    return {"row": index, "mount_id": _bytes(mount_id), "backend": int(plugin is not None),
            "plugin_id": b"" if plugin is None else _bytes(plugin),
            "relative_path": relative, "generation": generation}


class MountNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule([SOURCE_ROOT / "domain.hepta", SOURCE_ROOT / "mount.hepta"],
                                  exports=("mount_route",))
        cls.addClassCleanup(cls.native.close)

    def invoke(self, table, namespace=b"root", path=b"/secret/item", output=None):
        output = bytes([0xA5]) * 48 if output is None else bytes(output)
        arguments = [bytes(table), _bytes(namespace), _bytes(path), bytearray(output)]
        result = self.native.call("mount_route", arguments)
        self.assertEqual(0, result["abi_status"])
        self.assertEqual(arguments[:3], result["arguments"][:3])
        self.assertEqual(len(output), len(result["arguments"][3]))
        if result["result"] != OK:
            self.assertEqual(output, result["arguments"][3], "failed route must not alter output")
        else:
            self.assertEqual(output[40:], result["arguments"][3][40:])
        return result["result"], result["arguments"][3]

    def check(self, rows, namespace=b"root", path=b"/secret/item"):
        table, path = mount_table_wire(rows), _bytes(path)
        expected = route_specification(rows, namespace, path)
        status, output = self.invoke(table, namespace, path)
        self.assertEqual(NO_ROUTE if expected is None else OK, status)
        if expected is not None:
            self.assertEqual(expected, decode_route(table, path, output))

    def test_root_mount_relative_paths_and_precedence_from_rust_regression(self):
        rows = [("fallback", "root", "/", None, True, 1)]
        self.check(rows)
        self.check(rows, path="/")
        self.check(rows, namespace="other")
        rows.append(("secret", "root", "/secret", "specific", True, 1))
        self.check(rows)
        self.check(rows, path="/secret")
        rows[0] = ("fallback", "root", "/", None, False, 2)
        self.check(rows, path="/other")

    def test_longest_prefix_backend_and_generation_from_rust_regression(self):
        rows = [("secret", "root", "/secret", None, True, 3),
                ("database", "root", "/secret/database", "database_plugin", True, 8)]
        self.check(rows, path="/secret/database/creds/read")
        self.check(rows, path="/secret/database")
        self.check(rows, path="/secret/databases")
        rows[1] = ("database", "root", "/secret/database", "database_plugin", False, 9)
        self.check(rows, path="/secret/database/creds/read")

    def test_namespace_scope_enablement_and_segment_boundaries(self):
        rows = [("a", "root", "/secret/app", None, True, 1),
                ("b", "other", "/secret/app", "plugin_b", True, MAX),
                ("c", "root", "/secret/app/private", None, False, 4)]
        for namespace in ("root", "other", "missing"):
            for path in ("/secret/app", "/secret/app/config", "/secret/application",
                         "/secret/app/private/key", "/secret/ap", "/else"):
                with self.subTest(namespace=namespace, path=path):
                    self.check(rows, namespace, path)
        self.check([], path="/")
        self.check([("disabled", "root", "/", None, False, 2)])

    def test_query_errors_and_output_capacity_are_atomic(self):
        table = mount_table_wire([("m", "root", "/", None, True, 1)])
        for namespace in (b"", b"Upper", b"-id", b"id_", b"a" * 65, b"\xff"):
            self.assertEqual(INVALID_NAMESPACE, self.invoke(table, namespace)[0])
        for path in (b"", b"relative", b"/a/", b"//", b"/../x", b"/x\x00", b"/" + b"x" * 1024):
            self.assertEqual(INVALID_PATH, self.invoke(table, path=path)[0])
        for size in range(40):
            self.assertEqual(OUTPUT_SHORT, self.invoke(table, output=b"x" * size)[0])
        self.assertEqual(OK, self.invoke(table, output=b"x" * 40)[0])

    def test_table_lengths_headers_truncation_and_trailing_bytes(self):
        table = mount_table_wire([("a", "root", "/", None, True, 1),
                                  ("b", "root", "/secret", "plugin", False, 2)])
        for cut in range(len(table)):
            with self.subTest(cut=cut):
                self.assertEqual(INVALID_TABLE, self.invoke(table[:cut])[0])
        bad = [b"hbm1" + table[4:], b"HBM2" + table[4:], table + b"\x00",
               table[:4] + struct.pack("<I", 1) + table[8:],
               table[:4] + struct.pack("<I", 3) + table[8:],
               b"HBM1" + struct.pack("<I", 513), b"HBM1" + struct.pack("<I", (1 << 32) - 1)]
        for value in bad:
            self.assertEqual(INVALID_TABLE, self.invoke(value)[0])

    def test_all_rows_validate_even_after_a_matching_root_mount(self):
        good = ("a", "root", "/", None, True, 1)
        bad_rows = [(b"", "root", "/x", None, True, 1), (b"b" * 65, "root", "/x", None, True, 1),
                    ("Upper", "root", "/x", None, True, 1), ("b", "", "/x", None, True, 1),
                    ("b", "Root", "/x", None, True, 1), ("b", "root", "", None, True, 1),
                    ("b", "root", "/../x", None, True, 1), ("b", "root", "/x", "", True, 1),
                    ("b", "root", "/x", "Upper", True, 1), ("b", "root", "/x", None, True, 0)]
        for row in bad_rows:
            with self.subTest(row=row):
                self.assertEqual(INVALID_TABLE, self.invoke(mount_table_wire([good, row]))[0])
        second = bytearray(mount_table_wire([("b", "root", "/x", None, True, 1)])[8:])
        first = mount_table_wire([good])
        for offset, value in ((2, 2), (4, 2), (5, 1)):
            malformed = bytearray(second)
            malformed[offset] = value
            table = first[:4] + struct.pack("<I", 2) + first[8:] + malformed
            self.assertEqual(INVALID_TABLE, self.invoke(table)[0])

    def test_backend_tag_and_plugin_payload_are_consistent(self):
        plugin = bytearray(mount_table_wire([("m", "root", "/", "plugin", True, 1)]))
        plugin[10] = 0  # KV cannot carry the plugin bytes that follow the path.
        self.assertEqual(INVALID_TABLE, self.invoke(plugin)[0])
        kv = bytearray(mount_table_wire([("m", "root", "/", None, True, 1)]))
        kv[10] = 1  # Plugin backend requires a nonempty valid ID.
        self.assertEqual(INVALID_TABLE, self.invoke(kv)[0])

    def test_canonical_order_and_unique_ids_and_namespace_paths(self):
        a, b = ("a", "root", "/", None, True, 1), ("b", "root", "/secret", None, True, 1)
        self.assertEqual(INVALID_TABLE, self.invoke(mount_table_wire([b, a], canonical=False))[0])
        self.assertEqual(INVALID_TABLE, self.invoke(mount_table_wire([a, ("a", "other", "/x", None, True, 1)]))[0])
        for enabled in (False, True):
            duplicate_path = ("b", "root", "/", None, enabled, 1)
            self.assertEqual(INVALID_TABLE, self.invoke(mount_table_wire([a, duplicate_path]))[0])
        self.check([a, ("b", "other", "/", "plugin", True, 1)])
        self.check([a, b])
        self.check([("aa", "root", "/", None, True, 1), ("a", "root", "/secret", None, True, 1)])

    def test_full_row_identifier_path_plugin_and_generation_limits(self):
        rows = [(f"m{index:03d}", "root", f"/p{index:03d}", None, True, 1) for index in range(512)]
        self.check(rows, path="/p511/item")
        self.check(rows, path="/absent")
        too_many = rows + [("z", "root", "/z", None, True, 1)]
        self.assertEqual(INVALID_TABLE, self.invoke(mount_table_wire(too_many))[0])
        full_id, full_ns, full_path, plugin = b"a" * 64, b"n" * 64, b"/" + b"p" * 1023, b"q" * 64
        self.check([(full_id, full_ns, full_path, plugin, True, MAX)], full_ns, full_path)

    def test_full_count_combined_with_maximal_field_lengths(self):
        # This also executes bounded duplicate-path admission over long common
        # prefixes, rather than testing each capacity limit only in isolation.
        namespace = b"n" * 64
        rows = [((f"m{index:03d}" + "a" * 60).encode(), namespace,
                 b"/" + b"p" * 1019 + f"{index:04d}".encode(), b"q" * 64, True, MAX)
                for index in range(512)]
        self.check(rows, namespace, rows[-1][2])

    def test_namespace_path_order_and_nonpower_of_two_counts(self):
        namespaces = (b'a', b'aa', b'ab', b'z')
        for count in (0, 1, 2, 3, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 255, 256, 257, 511, 512):
            rows = [(f'm{i:03d}', namespaces[(count - 1 - i) % 4],
                     f'/p{(count - 1 - i) // 4:03d}', None if i % 3 else 'plugin',
                     i % 7 != 0 or count == 1, 1 + i % 11) for i in range(count)]
            with self.subTest(count=count):
                self.check(rows, namespace=b'aa', path=b'/absent')
                if rows:
                    selected = rows[-1]
                    self.check(rows, namespace=selected[1], path=selected[2] + '/child')

    def test_nonadjacent_disabled_duplicates_preserve_error_order_and_output(self):
        rows = [(f'm{i}', 'team' if i % 2 else 'team-a', f'/path{i}',
                 None, True, 1) for i in range(7)]
        for enabled in (False, True):
            duplicate = ('z', rows[1][1], rows[1][2], 'plugin', enabled, MAX)
            table = mount_table_wire(rows + [duplicate])
            self.assertEqual(INVALID_TABLE, self.invoke(table, b'absent', b'/')[0])
            self.assertEqual(INVALID_NAMESPACE, self.invoke(table, b'', b'', b'')[0])
            self.assertEqual(INVALID_PATH, self.invoke(table, b'root', b'', b'')[0])
            self.assertEqual(OUTPUT_SHORT, self.invoke(table, b'root', b'/', b'')[0])

    def test_core_vm_closes_sorted_index_resources_on_success_absence_and_duplicate(self):
        rows = [('a', 'team-a', '/z', None, True, 1),
                ('b', 'team', '/', 'plugin', True, 2),
                ('c', 'team-a', '/a', None, False, 3),
                ('d', 'team', '/secret', None, True, 4),
                ('e', 'team', '/secret/app', 'specific', True, 5),
                ('f', 'a', '/secret', None, True, 6),
                ('g', 'aa', '/secret', None, True, 7)]
        duplicate = rows + [('z', 'team', '/', None, False, 8)]
        for entries, namespace, path, status in ((rows, b'team', b'/secret/app/key', OK),
                                                (rows, b'absent', b'/', NO_ROUTE),
                                                (duplicate, b'team', b'/secret', INVALID_TABLE)):
            args = [mount_table_wire(entries), namespace, path, bytearray(b'\xA5' * 48)]
            actual = self.native.call('mount_route', args)
            reference = self.native.reference('mount_route', args, max_steps=1_000_000)
            self.assertEqual(status, actual['result'])
            self.assertEqual(actual['result'], reference['result'])
            self.assertEqual(actual['arguments'], reference['arguments'])
            resources = reference['observation']['resources']
            self.assertGreater(resources['allocations'], 0)
            self.assertEqual(resources['allocations'], resources['frees'])
            self.assertEqual(resources['owners_created'], resources['owners_dropped'])
            self.assertEqual(resources['loans_started'], resources['loans_ended'])
            self.assertEqual(resources['live_owners'], 0)
            self.assertEqual(resources['live_bytes'], 0)
            self.assertEqual(resources['live_local_loans'], 0)
            self.assertLessEqual(resources['peak_bytes'], 8 * len(entries))

    def test_error_precedence(self):
        self.assertEqual(INVALID_NAMESPACE, self.invoke(b"", b"", b"", b"")[0])
        self.assertEqual(INVALID_PATH, self.invoke(b"", b"root", b"", b"")[0])
        self.assertEqual(OUTPUT_SHORT, self.invoke(b"", b"root", b"/", b"")[0])
        self.assertEqual(INVALID_TABLE, self.invoke(b"", b"root", b"/")[0])

    def test_seeded_snapshots_match_longest_prefix_specification(self):
        rng = random.Random(0xBA0A10A7)
        namespaces = ["root", "team", "other"]
        prefixes = ["/", "/secret", "/secret/app", "/secret/application", "/x", "/x/y", "/outside"]
        paths = prefixes + ["/secret/app/key", "/secret/application/key", "/x/y/z", "/xy", "/absent"]
        for case in range(200):
            pairs = [(ns, path) for ns in namespaces for path in prefixes]
            rng.shuffle(pairs)
            rows = [(f"mount{index}", ns, path, None if rng.randrange(2) else f"plugin{index}",
                     bool(rng.randrange(2)), rng.choice((1, 2, 9, MAX)))
                    for index, (ns, path) in enumerate(pairs[:rng.randrange(len(pairs) + 1)])]
            rng.shuffle(rows)
            with self.subTest(case=case):
                self.check(rows, rng.choice(namespaces + ["absent"]), rng.choice(paths))


if __name__ == "__main__":
    unittest.main()

"""Real HIA KvStore, exact state/output bytes, independent original Rust.

State is bounded to 32..1 MiB: <8sQQQ> HBK1+zeroes, max_versions, used, rows;
each sorted row is <HBBIQQQ> path length, flags, zero, value length, version,
tick, zero, then path/value. Flags 0/1/3 mean live/deleted/destroyed. Histories
have increasing nonzero versions and at most max_versions; unused tail is zero.
Request <BB6xQQQ> carries op, optional CAS/read-version flag, argument, now,
reserved zero. Ops 1..7: current/write/read/delete/undelete/destroy/list. Only
write/destroy carry payload; destroy is a little-endian u64 version sequence.
Output <IIQQQ> carries kind, payload length, primary, tick, flags, then data.
Kinds 1..5: current/metadata/read/destroy-count/list. List data is u16 length
plus path for each unique key. Unused output tail remains unchanged.

Wire/path/payload and the 32-byte minimum output are checked before dispatch.
All errors preserve state/output. Extra codes 256..260 mean bad wire, invalid
path, invalid secret, state capacity and output capacity. Typed business errors
retain original KvError+1. Python never implements store transition logic.
No persistence/encryption/concurrency claim; original Rust SecretValue Drop is
excluded from the oracle. HIA erasure is verified directly against actual bytes.
"""
from hashlib import sha256
import random
import struct
import unittest

from hia.tests.kv_rust_oracle import KvRustOracle, ROOT
from hia.tools.native import NativeModule

SOURCES = (ROOT / "hia/src/kv.hepta", ROOT / "hia/src/domain.hepta")
EXPORTS = ("kv_init", "kv_validate", "kv_apply")
MAX, LIMIT = (1 << 64) - 1, 1 << 20
CORPUS_CASES = {"independent": 4096, "stateful_steps": 1024, "wire_mutations": 256}


def request(op, argument=0, now=0, optional=False):
    return struct.pack("<BB6xQQQ", op, int(optional), argument, now, 0)


def row(path=b"/a", version=1, tick=0, flags=0, value=b"value"):
    return struct.pack("<HBBIQQQ", len(path), flags, 0, len(value), version, tick, 0) + path + value


def state(rows=(), maximum=3, capacity=512):
    body = b"".join(rows)
    used = 32 + len(body)
    capacity = used if capacity is None else capacity
    if capacity < used:
        raise ValueError("Test state exceeds chosen capacity")
    return struct.pack("<8sQQQ", b"HBK1"+bytes(4), maximum, used, len(rows)) + body + bytes(capacity-used)


def response(kind, primary=0, tick=0, flags=0, payload=b"", capacity=128):
    raw = struct.pack("<IIQQQ", kind, len(payload), primary, tick, flags) + payload
    if len(raw) > capacity:
        raise ValueError("Expected response exceeds capacity")
    return raw + bytes([0xA5]) * (capacity-len(raw))


def versions(*values):
    return b"".join(struct.pack("<Q", value) for value in values)


def listing(paths):
    return b"".join(struct.pack("<H", len(path)) + path for path in paths)


def decode_state(raw):
    used, count = struct.unpack_from("<QQ", raw, 16)
    rows, offset = [], 32
    while offset < used:
        plen, flags, _, vlen, version, tick, _ = struct.unpack_from("<HBBIQQQ", raw, offset)
        rows.append((raw[offset+32:offset+32+plen], version, tick, flags,
                     raw[offset+32+plen:offset+32+plen+vlen]))
        offset += 32+plen+vlen
    if offset != used or count != len(rows) or any(raw[used:]):
        raise AssertionError("Invalid row count, extent or erased tail")
    return rows


class KvNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=EXPORTS, maximum_bytes=LIMIT, timeout=10)
        cls.addClassCleanup(cls.native.close)

    def invoke(self, before, path, command, payload=b"", output=None):
        output = bytes([0xA5])*128 if output is None else output
        owned_state, owned_output = bytearray(before), bytearray(output)
        got = self.native.call("kv_apply", [owned_state, path, command, payload, owned_output])
        self.assertEqual(0, got["abi_status"])
        self.assertEqual((before, output), (owned_state, owned_output))
        self.assertEqual([path, command, payload], got["arguments"][1:4])
        code, after, result = got["result"], got["arguments"][0], got["arguments"][4]
        self.assertEqual((len(before), len(output)), (len(after), len(result)))
        if code:
            self.assertEqual((before, output), (after, result), "every error must be atomic")
        else:
            self.assertEqual(0, self.native.call("kv_validate", [after])["result"])
            decode_state(after)
        return code, after, result

    def step(self, before, op, *, path=b"/a", argument=0, now=0, optional=False,
             payload=b"", status=0, after=None, result=None, output=None):
        code, actual_state, actual_output = self.invoke(before, path, request(op, argument, now, optional), payload, output)
        self.assertEqual(status, code)
        if after is not None:
            self.assertEqual(after, actual_state)
        if result is not None:
            self.assertEqual(result, actual_output)
        return actual_state

    def test_initialization_and_capacity_admission(self):
        for capacity, maximum in ((32, 1), (33, 2), (512, MAX), (LIMIT, 1)):
            got = self.native.call("kv_init", [bytes([0xA5])*capacity, maximum])
            self.assertEqual((0, 0), (got["result"], got["abi_status"]))
            self.assertEqual(state(maximum=maximum, capacity=capacity), got["arguments"][0])
        for capacity in (0, 1, 31, 32, 128):
            before = bytes([0xA5])*capacity
            got = self.native.call("kv_init", [before, 0])
            self.assertEqual((1, before), (got["result"], got["arguments"][0]))
            if capacity < 32:
                got = self.native.call("kv_init", [before, 1])
                self.assertEqual((256, before), (got["result"], got["arguments"][0]))
        with self.assertRaises(ValueError):
            self.native.call("kv_init", [bytes(LIMIT+1), 1])

    def test_original_compare_and_set_lifecycle(self):
        before = state()
        self.step(before, 1, after=before, result=response(1))
        before = self.step(before, 2, optional=True, payload=b"one", now=1,
                           after=state([row(value=b"one", tick=1)]), result=response(2, 1, 1))
        self.step(before, 2, optional=True, payload=b"must-not-appear", status=4)
        before = self.step(before, 2, optional=True, argument=1, payload=b"two", now=2,
            after=state([row(value=b"one", tick=1), row(version=2, value=b"two", tick=2)]), result=response(2, 2, 2))
        self.step(before, 3, after=before, result=response(3, 2, 2, payload=b"two"))
        self.step(before, 3, optional=True, argument=1, after=before, result=response(3, 1, 1, payload=b"one"))
        before = self.step(before, 4, result=response(2, 2, 2, 1))
        self.step(before, 3, status=6)
        before = self.step(before, 5, argument=2, result=response(2, 2, 2))
        before = self.step(before, 6, payload=versions(1), result=response(4, 1))
        self.step(before, 3, optional=True, argument=1, status=7)
        self.step(before, 3, result=response(3, 2, 2, payload=b"two"))

    def test_failed_first_cas_has_no_ghost_and_missing_error_order(self):
        before = state()
        self.step(before, 2, optional=True, argument=1, payload=b"ghost", status=4)
        self.step(before, 1, after=before, result=response(1))
        self.step(before, 7, path=b"/", after=before, result=response(5))
        for op, flag in ((3, False), (3, True), (4, False), (5, False)):
            self.step(before, op, optional=flag, argument=1, status=2)
        self.step(before, 6, payload=b"", status=3)
        self.step(before, 6, payload=versions(1), status=2)

    def test_cas_precedes_overflow_at_full_width_versions(self):
        for flags in (0, 1, 3):
            before = state([row(version=MAX, tick=MAX, flags=flags, value=b"" if flags == 3 else b"value")])
            self.step(before, 2, optional=True, argument=MAX-1, payload=b"new", status=4)
            self.step(before, 2, optional=True, argument=MAX, payload=b"new", status=5)
            self.step(before, 2, payload=b"new", status=5)
            self.step(before, 1, result=response(1, MAX))

    def test_prune_uses_final_capacity_and_erases_old_value(self):
        secret = b"old-private-value-"*4
        before = state([row(value=secret, tick=1)], maximum=1, capacity=None)
        after = self.step(before, 2, payload=b"new", now=2, result=response(2, 2, 2))
        self.assertEqual(state([row(version=2, tick=2, value=b"new")], maximum=1, capacity=len(before)), after)
        self.assertNotIn(secret, after)
        self.step(after, 2, payload=bytes(len(before)), status=259)
        self.step(after, 3, result=response(3, 2, 2, payload=b"new"))

    def test_sorted_insert_and_middle_group_retention(self):
        before, history = state(maximum=2, capacity=1024), {}
        for path, value in ((b"/m", b"middle1"), (b"/z", b"last"), (b"/a", b"first"),
                            (b"/m", b"middle2"), (b"/m", b"middle3"), (b"/b", b"between")):
            version = history.get(path, 0)+1
            history[path] = version
            before = self.step(before, 2, path=path, payload=value, now=version, result=response(2, version, version))
        self.assertEqual([(b"/a", 1, 1, 0, b"first"), (b"/b", 1, 1, 0, b"between"),
            (b"/m", 2, 2, 0, b"middle2"), (b"/m", 3, 3, 0, b"middle3"), (b"/z", 1, 1, 0, b"last")], decode_state(before))
        self.step(before, 3, path=b"/m", optional=True, argument=1, status=3)
        self.assertNotIn(b"middle1", before)

    def test_destroy_all_versions_preflight_and_duplicate_idempotence(self):
        before = state([row(value=b"private-first"), row(version=2, value=b"private-second")])
        for wanted in ((1, 999), (999, 1), (2, 1, 999), (0,)):
            self.step(before, 6, payload=versions(*wanted), status=3)
        after = self.step(before, 6, payload=versions(1, 1), result=response(4, 1))
        self.assertNotIn(b"private-first", after)
        self.assertIn(b"private-second", after)
        self.step(after, 6, payload=versions(1, 1), after=after, result=response(4))
        self.step(after, 3, optional=True, argument=1, status=7)

    def test_destroy_compaction_and_deleted_error_precedence(self):
        before = state([row(value=b"alpha", tick=MAX), row(version=2, flags=1, value=b"beta"),
                        row(version=3, value=b"gamma"), row(path=b"/z", value=b"unrelated")])
        self.step(before, 5, argument=3, status=8)
        deleted = self.step(before, 4, result=response(2, 3, 0, 1))
        self.step(deleted, 4, status=6)
        self.step(deleted, 3, status=6)
        self.step(deleted, 5, argument=3, after=before, result=response(2, 3))
        after = self.step(before, 6, payload=versions(3, 1, 3, 2), result=response(4, 3))
        self.assertEqual([(b"/a", 1, MAX, 3, b""), (b"/a", 2, 0, 3, b""), (b"/a", 3, 0, 3, b""),
                          (b"/z", 1, 0, 0, b"unrelated")], decode_state(after))
        for secret in (b"alpha", b"beta", b"gamma"):
            self.assertNotIn(secret, after)
        for op in (3, 4, 5):
            self.step(after, op, argument=3, status=7)
        self.step(after, 1, result=response(1, 3))
        self.step(after, 7, path=b"/", result=response(5, 2, payload=listing([b"/a", b"/z"])))

    def test_list_unique_sorted_segment_prefix_and_tombstones(self):
        before = state([row(path=b"/"), row(path=b"/A"), row(path=b"/a"),
            row(path=b"/a", version=2, flags=1), row(path=b"/a/b", flags=3, value=b""),
            row(path=b"/a1"), row(path=b"/ab"), row(path=b"/application")], capacity=1024)
        for prefix, paths in ((b"/", [b"/", b"/A", b"/a", b"/a/b", b"/a1", b"/ab", b"/application"]),
                              (b"/a", [b"/a", b"/a/b"]), (b"/a/b", [b"/a/b"]), (b"/missing", [])):
            self.step(before, 7, path=prefix, after=before, result=response(5, len(paths), payload=listing(paths)))

    def test_output_capacity_and_untouched_tail(self):
        before = state([row(value=b"binary\x00\xff", tick=7)])
        for length in (0, 1, 31, 32, 39):
            self.step(before, 3, status=260, output=bytes([0xA5])*length)
        self.step(before, 3, output=bytes([0xA5])*40,
                  result=response(3, 1, 7, payload=b"binary\x00\xff", capacity=40))
        self.step(before, 3, result=response(3, 1, 7, payload=b"binary\x00\xff"))
        self.step(before, 7, path=b"/", status=260, output=bytes([0xA5])*35)
        self.step(before, 7, path=b"/", output=bytes([0xA5])*36,
                  result=response(5, 1, payload=listing([b"/a"]), capacity=36))
        for op, payload in ((2, b"new"), (4, b""), (5, b""), (6, versions(1))):
            self.step(before, op, payload=payload, argument=1, status=260, output=bytes(31))

    def test_request_path_payload_errors_are_atomic(self):
        before = state([row()])
        commands = [request(3)[:n] for n in range(32)] + [request(3)+b"\x00", request(0), request(8)]
        for offset in (1, 2, 7, 24, 31):
            changed = bytearray(request(3))
            changed[offset] = 2 if offset == 1 else 1
            commands.append(bytes(changed))
        for command in commands:
            self.assertEqual(256, self.invoke(before, b"/a", command)[0])
        for path in (b"", b"a", b"/a/", b"/../a", b"/a//b", b"/a\\b", b"\xff", b"/"+b"a"*1024):
            self.assertEqual(257, self.invoke(before, path, request(3))[0])
        self.step(before, 2, payload=b"", status=258)
        self.step(before, 2, payload=bytes(LIMIT), status=259)
        for op in (1, 3, 4, 5, 7):
            self.step(before, op, payload=b"unexpected", status=256)
        self.step(before, 6, payload=bytes(7), status=256)

    def test_exact_storage_extent_and_maximum_canonical_path(self):
        for path in (b"/", b"/" + b"x"*1023):
            needed = 64 + len(path) + 1
            self.step(state(capacity=needed-1), 2, path=path, payload=b"\x00", status=259)
            after = self.step(state(capacity=needed), 2, path=path, payload=b"\x00",
                after=state([row(path=path, value=b"\x00")], capacity=needed), result=response(2, 1))
            self.step(after, 3, path=path, result=response(3, 1, payload=b"\x00"))
            out_size = 34 + len(path)
            self.step(after, 7, path=b"/", output=bytes([0xA5])*out_size,
                result=response(5, 1, payload=listing([path]), capacity=out_size))

    def test_invalid_state_never_reaches_mutation(self):
        valid = state([row(value=b"data")], capacity=128)
        cases = [valid[:length] for length in (0, 1, 31, 32, 33, 63, 65)]
        for offset, value, width in ((0, 0, 1), (4, 1, 1), (8, 0, 8), (16, 31, 8), (16, 129, 8),
                                     (24, 2, 8), (32, 0, 2), (32, 1025, 2), (34, 2, 1), (34, 4, 1),
                                     (35, 1, 1), (36, 0xFFFFFFFF, 4), (40, 0, 8), (56, 1, 8),
                                     (127, 1, 1), (64, ord('x'), 1)):
            changed = bytearray(valid)
            changed[offset:offset+width] = value.to_bytes(width, "little")
            cases.append(bytes(changed))
        cases += [state([row(flags=3, value=b"still-present")]), state([row(value=b"")]),
            state([row(path=b"/b"), row(path=b"/a")]), state([row(), row()]),
            state([row(version=2), row()]), state([row(), row(version=2)], maximum=1)]
        for bad in cases:
            with self.subTest(length=len(bad), header=bad[:64].hex()):
                self.assertEqual(256, self.native.call("kv_validate", [bad])["result"])
                self.assertEqual(256, self.invoke(bad, b"/a", request(2), b"new")[0])

    def test_large_binary_roundtrip_and_destroy_erasure(self):
        value = bytes(range(256))*256
        before = state(maximum=1, capacity=131072)
        after = self.step(before, 2, payload=value, now=MAX, result=response(2, 1, MAX))
        self.step(after, 3, output=bytes([0xA5])*(len(value)+37),
                  result=response(3, 1, MAX, payload=value, capacity=len(value)+37))
        after = self.step(after, 6, payload=versions(1), result=response(4, 1))
        self.assertEqual(state([row(tick=MAX, flags=3, value=b"")], maximum=1, capacity=len(before)), after)

    def test_core_vm_and_native_full_state_parity(self):
        before = state([row(value=b"one"), row(version=2, flags=1, value=b"two")], maximum=2, capacity=256)
        cases = ((1, False, 0, b""), (2, True, 2, b"three"), (2, True, 1, b"no"),
            (3, False, 0, b""), (3, True, 1, b""), (3, True, 99, b""), (4, False, 0, b""),
            (5, False, 2, b""), (5, False, 1, b""), (6, False, 0, versions(1, 2, 1)),
            (6, False, 0, versions(1, 99)), (7, False, 0, b""))
        for op, flag, argument, payload in cases:
            args = [before, b"/a", request(op, argument, 9, flag), payload, bytes([0xA5])*128]
            native = self.native.call("kv_apply", args)
            reference = self.native.reference("kv_apply", args, max_steps=200000)
            self.assertEqual(native["result"], reference["result"])
            self.assertEqual(native["arguments"], reference["arguments"])
            self.assertEqual(0, reference["observation"]["resources"]["live_local_loans"])


class KvRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=EXPORTS, maximum_bytes=LIMIT, timeout=10)
        cls.addClassCleanup(cls.native.close)
        cls.oracle = KvRustOracle()
        cls.addClassCleanup(cls.oracle.close)

    def compare(self, cases):
        for offset in range(0, len(cases), 128):
            group = cases[offset:offset+128]
            expected = self.oracle.batch(group)
            actual = self.native.call_many([{"function": "kv_apply", "arguments": case} for case in group])
            for index, (case, want, got) in enumerate(zip(group, expected, actual)):
                with self.subTest(case=offset+index, operation=case[2][0]):
                    self.assertEqual(0, got["abi_status"])
                    self.assertEqual(want, (got["result"], got["arguments"][0], got["arguments"][4]))
                    self.assertEqual(case[1:4], got["arguments"][1:4])
                    if want[0]:
                        self.assertEqual((case[0], case[4]), want[1:])
                    else:
                        decode_state(want[1])

    def test_original_sources_and_excluded_drop_scope(self):
        self.assertEqual(sha256((ROOT/"crates/heptabao-kv-engine/src/lib.rs").read_bytes()).hexdigest(),
                         self.oracle.identity["kv_source_sha256"])
        self.assertIs(False, self.oracle.identity["original_kv_business_functions_modified"])
        self.assertIs(False, self.oracle.identity["domain_secret_drop_included"])
        self.assertIs(False, self.oracle.identity["original_zeroize_drop_verified"])

    def test_thousands_of_actual_original_rust_store_observations(self):
        rng = random.Random(0x4B5631)
        paths = [b"/", b"/A", b"/a", b"/a/b", b"/ab", b"/z"]
        cases = []
        for _ in range(CORPUS_CASES["independent"]):
            rows, maximum = [], rng.choice([1, 2, 3, MAX])
            for path in sorted(rng.sample(paths, rng.randrange(5))):
                history = sorted(rng.sample([1, 2, 3, 9, MAX-1, MAX], rng.randint(1, min(maximum, 3))))
                for version in history:
                    flags = rng.choice([0, 1, 3])
                    value = b"" if flags == 3 else rng.randbytes(rng.randrange(1, 25))
                    rows.append(row(path, version, rng.choice([0, 1, MAX]), flags, value))
            used = 32+sum(map(len, rows))
            before = state(rows, maximum, used+rng.choice([0, 1, 16, 128]))
            path, op = rng.choice(paths+[b"/missing"]), rng.randint(1, 7)
            argument = rng.choice([0, 1, 2, 3, 9, MAX-1, MAX])
            command = request(op, argument, rng.choice([0, 1, MAX]), rng.choice([False, True]))
            payload = (rng.randbytes(rng.randrange(40)) if op == 2 else
                       versions(*(rng.choice([0, 1, 2, 3, 9, MAX-1, MAX]) for _ in range(rng.randrange(5))))
                       if op == 6 else b"")
            output = bytes([0xA5])*rng.choice([0, 31, 32, 33, 64, 128, 256])
            cases.append([before, path, command, payload, output])
        self.compare(cases)

    def test_stateful_original_rust_trace_carries_complete_state(self):
        rng = random.Random(0x4B565452)
        before = state(maximum=3, capacity=1536)
        paths = [b"/", b"/a", b"/a/b", b"/m", b"/z", b"/missing"]
        for index in range(CORPUS_CASES["stateful_steps"]):
            op, path = rng.choice([1, 2, 2, 2, 3, 3, 4, 5, 6, 7]), rng.choice(paths)
            records = [entry for entry in decode_state(before) if entry[0] == path]
            current = records[-1][1] if records else 0
            argument = rng.choice([0, current, max(0, current-1), current+1])
            optional = rng.choice([False, True])
            payload = (rng.randbytes(rng.randrange(1, 41)) if op == 2 else
                       versions(*rng.choices([argument, current], k=rng.randrange(5))) if op == 6 else b"")
            case = [before, path, request(op, argument, index, optional), payload, bytes([0xA5])*256]
            expected = self.oracle.batch([case])[0]
            got = self.native.call("kv_apply", case)
            self.assertEqual(0, got["abi_status"])
            self.assertEqual(expected, (got["result"], got["arguments"][0], got["arguments"][4]), index)
            if expected[0]:
                self.assertEqual((before, case[4]), expected[1:])
            before = got["arguments"][0]
            decode_state(before)

    def test_mutated_state_wire_matches_rust_adapter_admission(self):
        rng = random.Random(0x4B56424F)
        original, cases = state([row(value=b"payload")], capacity=128), []
        for _ in range(CORPUS_CASES["wire_mutations"]):
            changed = bytearray(original)
            changed[rng.randrange(len(changed))] ^= rng.randrange(1, 256)
            cases.append([bytes(changed), b"/a", request(3), b"", bytes([0xA5])*128])
        self.compare(cases)


if __name__ == "__main__":
    unittest.main()

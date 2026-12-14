"""Real Core owners and actual shared-native allocator-boundary observations.

The C fixture contains transport and observations only. It reads initialized
logical bytes before free; it does not inspect released memory or spare capacity.
It does not observe syscall-only mmap/munmap or assert generic automatic Drop.
"""
from __future__ import annotations

from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from hia.tools.native import NativeModule

ROOT = Path(__file__).resolve().parents[2]
SOURCES = [ROOT / "hia/src/domain.hepta", ROOT / "hia/src/domain_secret_owned.hepta",
           ROOT / "hia/tests/domain_secret_owned_support.hepta"]
EXPORTS = ["domain_secret_owned_scoped_copy", "owned_scope_probe", "owned_construct_probe",
           "owned_clone_from_probe", "owned_debug_probe", "owned_equal_probe", "owned_metadata_probe"]
MAXIMUM = 1 << 20


class SecretOwnedNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)
        cls.temporary = tempfile.TemporaryDirectory(prefix="heptabao-secret-owned-test-")
        cls.addClassCleanup(cls.temporary.cleanup)
        directory = Path(cls.temporary.name)
        from hepta.hia_program_native import build_program_machine
        object_path = directory / "owned.o"
        cls.object_receipt = build_program_machine(
            cls.native.program, object_path, kind="object",
            foreign_buffer_exports=cls.native.byte_exports)
        cls.observer = directory / "observe"
        compiled = subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                        str(ROOT / "hia/tests/domain_secret_owned_observer.c"), str(object_path),
                        "-Wl,--wrap=calloc,--wrap=free", "-o", str(cls.observer)],
                       capture_output=True, timeout=30,
                       env={**os.environ, "TMPDIR": str(directory)})
        if compiled.returncode:
            raise RuntimeError(compiled.stderr.decode("utf-8", errors="replace"))

    def invoke(self, name, arguments):
        result = self.native.call(name, arguments)
        self.assertEqual(result["abi_status"], 0)
        self.assertEqual(result["status"], "returned")
        for typ, before, after in zip(
                self.native.signatures[name]["params"], arguments, result["arguments"]):
            if typ != "mutbuf":
                self.assertEqual(after, before)
        return result

    def actual_free(self, mode, length, byte=0x53, target_length=7):
        run = subprocess.run([str(self.observer), str(mode), str(length), str(byte), str(target_length)],
                             check=True, capture_output=True, text=True, timeout=10)
        self.assertEqual(run.stderr, "")
        result = json.loads(run.stdout)
        self.assertEqual(result["abi_status"], 0)
        self.assertEqual(result["unknown_frees"], 0)
        self.assertEqual(result["live_bytes"], 0)
        self.assertEqual(result["allocation_count"], result["release_count"])
        self.assertTrue(all(not r["live"] and r["initially_zero"] for r in result["allocations"]))
        self.assertEqual(sorted(r["release_order"] for r in result["allocations"]),
                         list(range(1, result["release_count"] + 1)))
        return result

    def trace(self, name, arguments):
        """Observe real evaluator calls, real owner identities and actual drop."""
        from hepta.hia_program_runtime import _Machine, _Owner, _View
        calls, drops, allocations = [], [], []
        actual_invoke = _Machine.invoke
        actual_drop, actual_allocate = _Machine.drop, _Machine.allocate

        def state(value):
            if isinstance(value, _Owner):
                return {"owner": value.ident, "active": value.active, "length": len(value.data),
                        "sha256": sha256(value.data).hexdigest()}
            if isinstance(value, _View):
                root = value
                while isinstance(root, _View):
                    root = root.parent
                return {"root": root.ident, "active": value.active, "mutable": value.mutable,
                        "sha256": sha256(root.data).hexdigest()}
            return value

        def observe_allocate(machine, size, optional):
            result = actual_allocate(machine, size, optional)
            allocations.append({"owner": result[0].ident, "length": size, "succeeded": result[1]})
            return result

        def observe_drop(machine, owner):
            drops.append({"owner": owner.ident, "length": len(owner.data), "zero": not any(owner.data)})
            return actual_drop(machine, owner)

        def observe_call(machine, fn, values, depth=0):
            before = [state(value) for value in values]
            result = actual_invoke(machine, fn, values, depth)
            if fn["name"].startswith("domain_secret_owned_"):
                calls.append({"function": fn["name"], "before": before,
                              "after": [state(value) for value in values],
                              "result": [state(value) for value in result],
                              "returned_child": bool(fn["name"] == "domain_secret_owned_expose"
                                  and result[0] is not values[0] and result[0].parent is values[0]),
                              "live_owners": sorted(machine.owners)})
            return result

        with ExitStack() as stack:
            stack.enter_context(patch.object(_Machine, "allocate", observe_allocate))
            stack.enter_context(patch.object(_Machine, "drop", observe_drop))
            stack.enter_context(patch.object(_Machine, "invoke", observe_call))
            result = self.native.reference(name, arguments, max_steps=2_000_000)
        resources = result["observation"]["resources"]
        self.assertEqual(resources["allocations"], resources["frees"])
        self.assertEqual(resources["owners_created"], resources["owners_dropped"])
        self.assertEqual(resources["loans_started"], resources["loans_ended"])
        for field in ("live_owners", "live_local_loans", "live_bytes"):
            self.assertEqual(resources[field], 0)
        return result, calls, drops, allocations

    def test_scoped_entry_exact_binary_and_constructor_error(self):
        for value in [b"x", b"\0\xffsecret", bytes(range(256))]:
            result = self.invoke("domain_secret_owned_scoped_copy",
                                 [value, bytearray(b"\xa5" * (len(value) + 3))])
            self.assertEqual(result["result"], 0)
            self.assertEqual(result["arguments"][1], value + b"\xa5" * 3)
        for name in ("domain_secret_owned_scoped_copy", "owned_scope_probe"):
            empty = self.invoke(name, [b"", bytearray(b"\xa5" * 9)])
            self.assertEqual((empty["result"], empty["arguments"][1]), (10, b"\xa5" * 9))

    def test_core_native_complete_results_and_resource_balance(self):
        cases = [
            ("domain_secret_owned_scoped_copy", [b"\0\xffa", bytearray(b"\xa5" * 6)]),
            ("owned_scope_probe", [b"secret", bytearray(b"\xa5" * 8)]),
            ("owned_scope_probe", [b"secret", bytearray(b"\xa5" * 2)]),
            ("owned_scope_probe", [b"", bytearray(2)]),
            ("owned_clone_from_probe", [b"\0\xffa", b"targetlong", bytearray(7)]),
            ("owned_clone_from_probe", [b"a", b"", bytearray(3)]),
            ("owned_equal_probe", [b"\0\xff", b"\0\xff", bytearray(5)]),
            ("owned_equal_probe", [b"a", b"b", bytearray(5)]),
            ("owned_metadata_probe", [bytes(range(128)), bytearray(12)]),
            ("owned_debug_probe", [b"secret", False, bytearray(b"\xa5" * 80)]),
            ("owned_debug_probe", [b"secret", True, bytearray(b"\xa5" * 80)]),
            ("owned_debug_probe", [b"secret", True, bytearray(b"\xa5" * 2)]),
        ]
        for name, arguments in cases:
            with self.subTest(name=name):
                core, _, drops, _ = self.trace(name, arguments)
                native = self.invoke(name, arguments)
                for field in ("status", "result", "arguments", "abi_status"):
                    self.assertEqual(core[field], native[field])
                self.assertTrue(all(row["zero"] for row in drops))

    def test_constructor_and_move_preserve_owner_and_clone_is_independent(self):
        value = b"\x91owned-buffer\0\xff"
        result, calls, drops, allocations = self.trace("owned_scope_probe", [value, bytearray(len(value))])
        self.assertEqual(result["arguments"][1], value)
        self.assertEqual([r["length"] for r in allocations], [len(value), len(value)])
        by_name = {r["function"]: r for r in calls}
        for name in ("domain_secret_owned_new", "domain_secret_owned_move"):
            call = by_name[name]
            self.assertEqual(call["before"][0]["owner"], call["result"][0]["owner"])
            self.assertEqual(call["before"][0]["sha256"], call["result"][0]["sha256"])
        clone = by_name["domain_secret_owned_clone"]
        self.assertNotEqual(clone["before"][0]["root"], clone["result"][0]["owner"])
        self.assertEqual(clone["before"][0]["sha256"], clone["result"][0]["sha256"])
        self.assertEqual([r["owner"] for r in drops], [1, 2])
        self.assertTrue(all(r["zero"] for r in drops))

    def test_expose_returns_real_read_child_tied_to_same_owner(self):
        _, calls, _, _ = self.trace("owned_scope_probe", [b"secret", bytearray(6)])
        exposes = [r for r in calls if r["function"] == "domain_secret_owned_expose"]
        self.assertEqual(len(exposes), 2)
        for call in exposes:
            self.assertTrue(call["returned_child"])
            self.assertFalse(call["result"][0]["mutable"])
            self.assertEqual(call["before"][0]["root"], call["result"][0]["root"])
            self.assertEqual(call["before"][0]["sha256"], call["result"][0]["sha256"])

    def test_clone_from_drops_target_before_return_and_preserves_source(self):
        for source, target in [(b"x", b"longtarget"), (b"longsource", b"x"), (b"abcd", b"wxyz")]:
            result, calls, drops, _ = self.trace(
                "owned_clone_from_probe", [source, target, bytearray(len(source))])
            self.assertEqual(result["arguments"][2], source)
            call = next(r for r in calls if r["function"] == "domain_secret_owned_clone_from")
            self.assertEqual(call["before"][0]["owner"], 2)
            self.assertFalse(call["after"][0]["active"])
            self.assertEqual(call["before"][1], call["after"][1])
            self.assertEqual(call["live_owners"], [1, 3])
            self.assertEqual(call["result"][0]["owner"], 3)
            self.assertEqual([r["owner"] for r in drops], [2, 1, 3])
            self.assertTrue(all(r["zero"] for r in drops))

    def test_short_outputs_unchanged_and_private_owners_dropped(self):
        cases = [("domain_secret_owned_scoped_copy", [b"abcd", bytearray(b"\xa5" * 3)], 256),
                 ("owned_scope_probe", [b"abcd", bytearray(b"\xa5" * 3)], 256),
                 ("owned_clone_from_probe", [b"abcd", b"target", bytearray(b"\xa5" * 3)], 256),
                 ("owned_equal_probe", [b"a", b"a", bytearray(b"\xa5")], 256),
                 ("owned_metadata_probe", [b"a", bytearray(b"\xa5" * 8)], 256),
                 ("owned_debug_probe", [b"a", False, bytearray(b"\xa5" * 45)], 0x80000100)]
        for name, arguments, status in cases:
            with self.subTest(name=name):
                result, _, drops, _ = self.trace(name, arguments)
                self.assertEqual(result["result"], status)
                self.assertEqual(result["arguments"][-1], arguments[-1])
                self.assertTrue(all(r["zero"] for r in drops))
                native = self.invoke(name, arguments)
                self.assertEqual((native["result"], native["arguments"]),
                                 (result["result"], result["arguments"]))

    def test_domain_error_before_output_capacity_and_pair_cleanup(self):
        cases = [("domain_secret_owned_scoped_copy", [b"", bytearray()]),
                 ("owned_scope_probe", [b"", bytearray()]),
                 ("owned_clone_from_probe", [b"a", b"", bytearray()]),
                 ("owned_equal_probe", [b"", b"a", bytearray()]),
                 ("owned_debug_probe", [b"", False, bytearray()]),
                 ("owned_metadata_probe", [b"", bytearray()])]
        for name, arguments in cases:
            result, _, drops, _ = self.trace(name, arguments)
            self.assertEqual(result["result"], 10)
            self.assertTrue(all(r["zero"] for r in drops))
            self.assertEqual(self.invoke(name, arguments)["result"], 10)

    def test_one_mebibyte_expose_clone_metadata(self):
        value = bytes(range(256)) * 4096
        for name in ("domain_secret_owned_scoped_copy", "owned_scope_probe"):
            result = self.invoke(name, [value, bytearray(MAXIMUM)])
            self.assertEqual((result["result"], result["arguments"][1]), (0, value))
        metadata = self.invoke("owned_metadata_probe", [value, bytearray(9)])
        self.assertEqual(metadata["arguments"][1], MAXIMUM.to_bytes(8, "little") + b"\0")

    def test_native_actual_free_scope_and_maximum(self):
        for length in (1, 257, MAXIMUM):
            for mode, count in ((0, 2), (3, 1)):
                with self.subTest(length=length, mode=mode):
                    result = self.actual_free(mode, length)
                    self.assertEqual(result["status"], 0)
                    self.assertTrue(result["copied_input"])
                    self.assertEqual([r["logical_len"] for r in result["allocations"]], [length] * count)
                    self.assertTrue(all(r["zero_before_release"] for r in result["allocations"]))
                    self.assertEqual(result["peak_bytes"], length * count)

    def test_native_actual_clone_from_release_order_no_reuse(self):
        for length, target in ((1, 17), (257, 1), (32, 32), (MAXIMUM, 7)):
            result = self.actual_free(2, length, target_length=target)
            self.assertEqual(result["status"], 0)
            self.assertTrue(result["copied_input"])
            self.assertEqual([r["logical_len"] for r in result["allocations"]], [length, target, length])
            self.assertEqual([r["release_order"] for r in result["allocations"]], [2, 1, 3])
            self.assertTrue(all(r["zero_before_release"] for r in result["allocations"]))
            self.assertEqual(result["peak_bytes"], 2 * length + target)

    def test_native_actual_early_returns_clear_and_release(self):
        for mode, count, code in ((4, 1, 256), (5, 2, 256), (6, 1, 0x80000100), (7, 1, 256)):
            result = self.actual_free(mode, 257)
            self.assertEqual(result["status"], code)
            self.assertTrue(result["output_unchanged"])
            self.assertEqual(result["allocation_count"], count)
            self.assertTrue(all(r["zero_before_release"] for r in result["allocations"]))

    def test_native_constructor_failures_preserve_original_drop_semantics(self):
        for length, code in ((0, 10), (1, 0), (MAXIMUM, 0), (MAXIMUM + 1, 11)):
            result = self.actual_free(1, length)
            self.assertEqual(result["status"], code)
            self.assertEqual(result["allocation_count"], int(length != 0))
            if code:
                self.assertTrue(result["output_unchanged"])
            if length:
                self.assertEqual(result["allocations"][0]["zero_before_release"], code == 0)
        result = self.invoke("owned_construct_probe", [MAXIMUM + 2, 83, bytearray(b"\xa5" * 2)])
        self.assertEqual((result["result"], result["arguments"][-1]), (256, b"\xa5" * 2))

    def test_core_rejected_raw_input_is_consumed_without_secret_destructor(self):
        result, calls, drops, allocations = self.trace(
            "owned_construct_probe", [MAXIMUM + 1, 83, bytearray(b"\xa5" * 2)])
        self.assertEqual((result["result"], result["arguments"][-1]), (11, b"\xa5" * 2))
        self.assertEqual([(r["length"], r["zero"]) for r in drops],
                         [(MAXIMUM + 1, False), (0, True)])
        self.assertEqual([r["length"] for r in allocations], [MAXIMUM + 1, 0])
        self.assertFalse(any(r["function"] == "domain_secret_owned_drop" for r in calls))

    def test_core_rejects_consumed_owner_live_child_and_unreleased_paths(self):
        from hepta.hia_agent_assembly import _parse_assembly_document
        from hepta.hia_program import HIAProgramRejected, verify_program
        original = SOURCES[2].read_text()
        replacements = [
            ('  _ = call(admitted_moved) {"function":"domain_secret_owned_drop"}',
             '  invalid:usize = buffer.len(admitted_value)\n'
             '  _ = call(admitted_moved) {"function":"domain_secret_owned_drop"}'),
            ('  _ = loan.end(admitted_exposed)\n  _ = loan.end(admitted_view)',
             '  _ = loan.end(admitted_view)\n  _ = loan.end(admitted_exposed)'),
            ('  _ = loan.end(admitted_exposed)\n  _ = loan.end(admitted_view)\n'
             '  admitted_moved:buffer = call(admitted_value) {"function":"domain_secret_owned_move"}',
             '  admitted_moved:buffer = call(admitted_value) {"function":"domain_secret_owned_move"}\n'
             '  _ = loan.end(admitted_exposed)\n  _ = loan.end(admitted_view)'),
            ('  _ = call(small_copy) {"function":"domain_secret_owned_drop"}\n', ''),
            ('  admitted_length:usize = call(admitted_exposed) {"function":"domain_secret_owned_len"}',
             '  invalid_byte:u8 = const() {"value":1}\n'
             '  _ = buffer.fill(admitted_exposed,invalid_byte)\n'
             '  admitted_length:usize = call(admitted_exposed) {"function":"domain_secret_owned_len"}'),
        ]
        documents = [_parse_assembly_document(path.read_bytes()) for path in SOURCES[:2]]
        for index, (before, after) in enumerate(replacements):
            with self.subTest(mutation=index):
                self.assertEqual(original.count(before), 1)
                changed = _parse_assembly_document(original.replace(before, after).encode())
                combined = {"schema": "hepta.hia.program.v8", "module": "invalid_owned_lifecycle",
                            "functions": [f for d in documents + [changed] for f in d["functions"]]}
                with self.assertRaises(HIAProgramRejected):
                    verify_program(combined)

    def test_owned_result_cannot_cross_foreign_byte_abi(self):
        from hepta.hia_program_native import build_program_machine
        with self.assertRaises(ValueError) as error:
            build_program_machine(self.native.program, Path(self.temporary.name) / "invalid-owner.so",
                                  foreign_buffer_exports=[("domain_secret_owned_new", MAXIMUM)])
        self.assertRegex(str(error.exception).lower(), r"(u32|buffer|borrow|loan|foreign|abi)")


if __name__ == "__main__":
    unittest.main()

"""Actual admitted-compiler ELF observations for the raw JSON LastWins process.

HEPTABAO_HIA_COMPILER and HEPTABAO_HIA_COLD_REPORT select its build inputs.
HEPTABAO_RUSTC, HEPTABAO_CONSTRAINTS_RUST_DEPS and
HEPTABAO_PLUGIN_MANIFEST_DEPS select the unchanged original Rust oracle.
Application executions use an empty PATH and the existing five-second limit.
The Python observer only reads the decoded arena, never the JSON payload.
"""
from __future__ import annotations

from hashlib import sha256
import json
import os
import random
import re
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from hia.tests.domain_json_lastwins_rust_oracle import DomainJsonLastWinsRustOracle as DomainJsonRustOracle
from hia.tests.domain_json_lastwins_support import SOURCES as SHARED_SOURCES
from hia.tests.test_domain_json_lastwins_rust_differential import versions
from hia.tests.domain_json_support import (
    BUDGET, DUPLICATE, ERRORS, INPUT_LARGE, INVALID,
    ROOT, capacity_for, encode_observation, observe_arena,
)
from hia.tests.test_cli import SECCOMP_EXEC
from hia.tools.build_json_cli import (
    DEPTH_LIMIT, INPUT_LIMIT, NODE_LIMIT, OUTPUT_MINIMUM, PARSER_SOURCE,
    LASTWINS_SOURCES as SOURCES, TRANSPORT_LIMIT, WORKSPACE_MINIMUM, _parser_binding,
    COMPACTION_FUNCTIONS, _lastwins_parser_binding, build_json_cli as _build_json_cli,
)
from hia.tools.native import NativeModule, _load_sources
from hia.tools.toolchain import load_toolchain


def build_json_cli(output, **kwargs):
    return _build_json_cli(output, duplicate_policy="LastWins", **kwargs)


def maximum_replaced_document():
    prefix = b'{"x":"'
    suffix = b'"' + b',"x":0' * (NODE_LIMIT - 2) + b'}'
    return prefix + b"v" * (INPUT_LIMIT - len(prefix) - len(suffix)) + suffix


def maximum_document():
    """Ordinary array using both admitted byte and value-node limits exactly."""
    suffix = b",0" * (NODE_LIMIT - 2) + b"]"
    return b'["' + b"v" * (INPUT_LIMIT - len(suffix) - 3) + b'"' + suffix


class StandaloneJsonLastWinsCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="heptabao-json-lastwins-cli-tests-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.work = Path(cls.temporary.name)
        cls.executable = build_json_cli(cls.work / "base")
        cls.report = json.loads((cls.executable.parent / "build.json").read_text())
        cls.command = NativeModule(SOURCES, exports=("command",))
        cls.addClassCleanup(cls.command.close)
        cls.shared = NativeModule(SHARED_SOURCES, exports=("domain_json_lastwins_decode",))
        cls.addClassCleanup(cls.shared.close)
        cls.oracle = DomainJsonRustOracle()
        cls.addClassCleanup(cls.oracle.close)

    def execute(self, wire, *, executable=None, arguments=()):
        return subprocess.run([str(executable or self.executable), *arguments], input=wire,
                              capture_output=True, env={"PATH": ""}, timeout=5)

    def execute_restricted(self, wire):
        return subprocess.run([sys.executable, "-I", "-S", "-B", "-c", SECCOMP_EXEC,
                               str(self.executable)], input=wire, capture_output=True,
                              env={"PATH": ""}, timeout=5)

    def shared_decode(self, wire):
        result = self.shared.call("domain_json_lastwins_decode", [wire, bytes(capacity_for(wire))])
        self.assertEqual(0, result["abi_status"])
        self.assertNotIn(result["result"], ERRORS)
        self.assertEqual(wire, result["arguments"][0])
        return result["arguments"][1][:result["result"]]

    def assert_success(self, wire, expected):
        completed = self.execute(wire)
        self.assertEqual((0, b""), (completed.returncode, completed.stderr))
        self.assertEqual(self.shared_decode(wire), completed.stdout)
        self.assertEqual(expected, encode_observation(observe_arena(completed.stdout, wire)))
        return completed.stdout

    def assert_failure(self, wire, status):
        completed = self.execute(wire)
        self.assertEqual((status, b"", b""),
                         (completed.returncode, completed.stdout, completed.stderr))

    def test_static_elf_actual_compile_receipt_and_source_custody(self):
        raw = self.executable.read_bytes()
        self.assertEqual(b"\x7fELF\x02\x01\x01" + bytes(9), raw[:16])
        self.assertEqual((2, 62, 1, 0x4000B0, 64, 0, 0, 64, 56, 2, 0, 0, 0),
                         struct.unpack_from("<HHIQQQIHHHHHH", raw, 16))
        self.assertEqual((1, 5, 0, 0x400000, 0x400000, len(raw), len(raw), 4096),
                         struct.unpack_from("<IIQQQQQQ", raw, 64))
        self.assertEqual((0x6474E551, 6, 0, 0, 0, 0, 0, 16),
                         struct.unpack_from("<IIQQQQQQ", raw, 120))
        receipt = self.report["native_compile_receipt"]
        self.assertEqual("returned", receipt["status"])
        self.assertEqual(0, receipt["abi_status"])
        self.assertEqual(len(raw), receipt["core_u32"])
        self.assertEqual([], receipt["forbidden_compiler_modules_loaded"])
        self.assertEqual(self.report["compiler_sha256"], receipt["image_sha256"])
        self.assertEqual(self.report["linked_assembly_sha256"], receipt["source_sha256"])
        self.assertEqual(sha256(raw).hexdigest(), receipt["produced_sha256"])
        self.assertEqual(sha256(raw).hexdigest(), self.report["executable"]["sha256"])
        self.assertEqual(sha256((self.executable.parent / "program.hepta").read_bytes()).hexdigest(),
                         self.report["linked_assembly_sha256"])
        self.assertEqual([{"path": str(path), "bytes": path.stat().st_size,
                           "sha256": sha256(path.read_bytes()).hexdigest()} for path in SOURCES],
                         self.report["application_sources"])
        parser = self.report["parser_binding"]
        root = load_toolchain()
        self.assertEqual(parser, _parser_binding((root / PARSER_SOURCE).read_bytes(), SOURCES[1].read_bytes()))
        self.assertFalse(parser["other_changes"])
        self.assertEqual("heptabao-json-lastwins", self.executable.name)
        self.assertEqual(self.report["lastwins_parser_binding"], _lastwins_parser_binding(
            SOURCES[1].read_bytes(), SOURCES[2].read_bytes()))
        self.assertTrue(self.report["claims"]["last_wins_implemented"])
        profile = self.report["json_profile"]
        self.assertEqual("LastWins", profile["duplicate_key_policy"])
        self.assertEqual((INPUT_LIMIT, NODE_LIMIT, DEPTH_LIMIT, 0, OUTPUT_MINIMUM, WORKSPACE_MINIMUM, 0),
                         tuple(profile[key] for key in ("input_limit", "node_limit", "value_depth_limit",
                               "root_depth", "output_minimum", "workspace_minimum", "dynamic_hia_allocations")))
        self.assertFalse(profile["general_atomic_decoder_api"])
        self.assertEqual(TRANSPORT_LIMIT, self.report["transport"]["input_limit"])
        self.assertFalse(self.report["claims"]["runtime_python_required"])
        self.assertFalse(self.report["claims"]["external_linker_used"])
        self.assertFalse(self.report["claims"]["fallback_used"])

    def test_all_json_kinds_unicode_and_lexemes_match_original_rust_and_shared_hia(self):
        cases = [b"null", b"false", b"true", b"[]", b"{}", b'""', b"-0", b"-0.0", b"-0E+000",
                 b"184467440737095516160001", b"1e99999999999999999999999999999",
                 b"0.12345678901234567890123456789",
                 br'{"z":[null,false,true,-0,1.00E+02,"value"],"array":[],"object":{}}',
                 br'{"\u0061":"\"\\\/\b\f\n\r\t\u0000","\uD83D\uDE00":"\u20ac\uD834\uDD1E"}',
                 '"aé中😀\u2028\u2029"'.encode(),
                 br'[{"x":0},{"\u0078":1},{"x":{"x":2}},{"\u00e9":1,"e\u0301":2}]',
                 br'{"$serde_json::private::Number":"7","nested":{"$serde_json::private::RawValue":"[1]"}}',
                 b" \t\r\n[0, true, {\"\":false}]\t "]
        cases += [br'{"x":1,"\u0078":-0}',
                  br'{"x":{"obsolete-marker":[1,2]},"x":false}',
                  br'{"parent":{"x":1,"x":2},"parent":{"new":3}}',
                  br'{"":0,"\u0000":1,"":2,"\u0000":-0}',
                  br'{"$serde_json::private::Number":"7","$serde_json::private::Number":"9"}',
                  '{"😀":0,"\\ud83d\\ude00":"é中😀"}'.encode()]
        for final in (b"null", b"false", b"true", b"-0", b'"last"', b"[]", b"{}", b'["new"]', b'{"new":1}'):
            cases.append(b'{"x":{"obsolete-marker":["discarded"]},"x":' + final + b'}')
        expected = self.oracle.batch(cases)
        for wire, observation in zip(cases, expected):
            with self.subTest(wire=wire):
                self.assertIsNotNone(observation)
                arena = self.assert_success(wire, observation)
                self.assertNotIn(b"obsolete-marker", arena)

    def test_invalid_syntax_unicode_and_old_or_replacement_values_write_nothing(self):
        cases = [b"", b" ", b"+1", b"01", b"1.", b"1e+", b"NaN", b"null true", b"null\x00",
                 b"\xef\xbb\xbfnull", b"[1,]", b"{x:1}", b'{"x":1,}', b'"open', b'"a\nb"',
                 b'"\xc0\x80"', b'"\xed\xa0\x80"', b'"\xf4\x90\x80\x80"',
                 br'"\uD800"', br'"\uDC00"', br'"\uD800\u0041"',
                 br'{"x":"\uD800","x":2}', br'{"x":1,"x":"\uDC00"}',
                 br'{"x":{"a":01},"x":0}', br'{"x":0,"x":{"a":1,}}']
        self.assertEqual([None] * len(cases), self.oracle.batch(cases))
        for wire in cases:
            with self.subTest(wire=wire):
                self.assert_failure(wire, 2)
                shared = self.shared.call("domain_json_lastwins_decode", [wire, bytes(capacity_for(wire))])
                self.assertIn(shared["result"], {INVALID, DUPLICATE})

    def test_profile_maxima_run_under_original_five_second_deadline(self):
        cases = [b'"' + b"a" * (INPUT_LIMIT - 2) + b'"',
                 b"null" + b" " * (INPUT_LIMIT - 4),
                 b"[" + b",".join([b"null"] * (NODE_LIMIT - 1)) + b"]",
                 b"{" + b",".join(b'"k%d":0' % i for i in range(NODE_LIMIT - 1)) + b"}",
                 b"[" * DEPTH_LIMIT + b"0" + b"]" * DEPTH_LIMIT,
                 b"[" * (DEPTH_LIMIT + 1) + b"]" * (DEPTH_LIMIT + 1),
                 maximum_document(), maximum_replaced_document(),
                 b'{"x":' + b'[' * 31 + b'0' + b']' * 31 + b',"x":1}']
        expected = self.oracle.batch(cases)
        for index, (wire, observation) in enumerate(zip(cases, expected)):
            with self.subTest(case=index, size=len(wire)):
                self.assertIsNotNone(observation)
                arena = self.assert_success(wire, observation)
                self.assertLessEqual(len(arena), OUTPUT_MINIMUM)
                if index in (2, 3, 6):
                    self.assertEqual(NODE_LIMIT, struct.unpack_from("<Q", arena, 8)[0])
                if index in (0, 1, 6):
                    self.assertEqual(INPUT_LIMIT, len(wire))

    def test_new_bounded_profile_refusals_are_not_original_grammar_failures(self):
        cases = [(b"null" + b" " * (INPUT_LIMIT - 3), INPUT_LARGE),
                 (b"[" + b",".join([b"0"] * NODE_LIMIT) + b"]", BUDGET),
                 (b"[" * (DEPTH_LIMIT + 1) + b"0" + b"]" * (DEPTH_LIMIT + 1), BUDGET),
                 (b"[" * (DEPTH_LIMIT + 2) + b"]" * (DEPTH_LIMIT + 2), BUDGET)]
        cases += [(maximum_replaced_document() + b' ', INPUT_LARGE),
                  (b'{' + b','.join([b'"x":0'] * NODE_LIMIT) + b'}', BUDGET),
                  (b'{"x":[' + b','.join([b'0'] * (NODE_LIMIT - 2)) + b'],"x":0}', BUDGET),
                  (b'{"x":' + b'[' * 32 + b'0' + b']' * 32 + b',"x":1}', BUDGET)]
        original = self.oracle.batch([wire for wire, _ in cases])
        self.assertTrue(all(item is not None for item in original))
        for wire, code in cases:
            with self.subTest(size=len(wire), code=code):
                self.assert_failure(wire, 3)
                shared = self.shared.call("domain_json_lastwins_decode", [wire, bytes(capacity_for(wire))])
                self.assertEqual(code, shared["result"])
        self.assert_failure(b"null" + b" " * (TRANSPORT_LIMIT - 3), 3)

    def test_unexpected_arguments_write_nothing(self):
        completed = self.execute(b"null", arguments=("extra",))
        self.assertEqual((64, b"", b""),
                         (completed.returncode, completed.stdout, completed.stderr))

    def test_copied_elf_needs_no_neighbor_files_or_runtime(self):
        isolated = self.work / "isolated"
        isolated.mkdir()
        binary = isolated / "renamed-json-decoder"
        shutil.copyfile(self.executable, binary)
        binary.chmod(0o500)
        wire = br'{"x":[-0,"\u263a"]}'
        completed = subprocess.run([str(binary)], input=wire, capture_output=True, timeout=5,
            cwd=isolated, env={"PATH": "", "PYTHONPATH": "/does-not-exist",
                               "LD_LIBRARY_PATH": "/does-not-exist", "LD_PRELOAD": "/does-not-exist"})
        self.assertEqual((0, b""), (completed.returncode, completed.stderr))
        self.assertEqual(self.shared_decode(wire), completed.stdout)
        self.assertEqual([binary], list(isolated.iterdir()))

    def test_actual_elf_works_under_fixed_syscall_allowlist(self):
        cases = [(br'{"x":[-0,"\u263a"]}', 0), (maximum_document(), 0),
                 (br'{"x":1,"\u0078":2}', 0),
                 (b"[" * (DEPTH_LIMIT + 1) + b"0" + b"]" * (DEPTH_LIMIT + 1), 3)]
        for wire, expected_status in cases:
            with self.subTest(size=len(wire), status=expected_status):
                completed = self.execute_restricted(wire)
                self.assertEqual((expected_status, b""), (completed.returncode, completed.stderr))
                self.assertEqual(self.shared_decode(wire) if expected_status == 0 else b"", completed.stdout)

    def test_core_fixed_buffers_are_cleared_on_every_parsing_return_class(self):
        cases = [(br'{"x":[-0,"\u263a",{}]}', None), (b"null", None),
                 (br'{"x":1,"\u0078":2}', None), (b'"\xed\xa0\x80"', INVALID),
                 (b"[" * 33 + b"0" + b"]" * 33, BUDGET)]
        for wire, failure in cases:
            args = [wire, bytes([0xA5]) * OUTPUT_MINIMUM, bytes([0x5A]) * WORKSPACE_MINIMUM]
            with self.subTest(wire=wire):
                native = self.command.call("command", args)
                reference = self.command.reference("command", args, max_steps=3000000)
                self.assertEqual((native["result"], native["arguments"]),
                                 (reference["result"], reference["arguments"]))
                self.assertEqual(wire, native["arguments"][0])
                self.assertEqual(bytes(WORKSPACE_MINIMUM), native["arguments"][2])
                if failure is None:
                    expected = self.shared_decode(wire)
                    self.assertEqual(len(expected), native["result"])
                    self.assertEqual(expected + bytes(OUTPUT_MINIMUM - len(expected)), native["arguments"][1])
                else:
                    self.assertEqual(failure, native["result"])
                    self.assertEqual(bytes(OUTPUT_MINIMUM), native["arguments"][1])
                resources = reference["observation"]["resources"]
                self.assertEqual((0, 0, 0, 0, 0), tuple(resources[key] for key in
                                 ("allocations", "frees", "live_owners", "live_bytes", "live_local_loans")))

    def test_full_transport_buffer_tails_are_cleared(self):
        output, workspace = bytes([0xA5]) * TRANSPORT_LIMIT, bytes([0x5A]) * TRANSPORT_LIMIT
        for wire in (br'{"first":"value"}', br'{"x":1,"\u0078":2}', b"true"):
            result = self.command.call("command", [wire, output, workspace])
            self.assertEqual(bytes(TRANSPORT_LIMIT), result["arguments"][2])
            if result["result"] == INVALID:
                self.assertEqual(bytes(TRANSPORT_LIMIT), result["arguments"][1])
            else:
                expected = self.shared_decode(wire)
                self.assertEqual(expected + bytes(TRANSPORT_LIMIT - len(expected)), result["arguments"][1])
            output, workspace = result["arguments"][1:]

    def test_entry_profile_checks_precede_parsing_and_leave_both_buffers_untouched(self):
        cases = [(b"", 0, 0), (b"null", OUTPUT_MINIMUM - 1, WORKSPACE_MINIMUM),
                 (b"null", OUTPUT_MINIMUM, WORKSPACE_MINIMUM - 1),
                 (br'{"x":1,"\u0078":2}', OUTPUT_MINIMUM - 1, WORKSPACE_MINIMUM),
                 (b"null" + b" " * (INPUT_LIMIT - 3), OUTPUT_MINIMUM, WORKSPACE_MINIMUM)]
        for wire, out_size, work_size in cases:
            args = [wire, bytes([0xA5]) * out_size, bytes([0x5A]) * work_size]
            with self.subTest(size=len(wire), output=out_size, workspace=work_size):
                native = self.command.call("command", args)
                reference = self.command.reference("command", args)
                self.assertEqual(BUDGET, native["result"])
                self.assertEqual(args, native["arguments"])
                self.assertEqual((BUDGET, args), (reference["result"], reference["arguments"]))

    def test_fixed_program_has_no_dynamic_owner_operations(self):
        functions = self.command.program.as_dict()["functions"]
        self.assertEqual(31, len(functions))
        self.assertEqual(list(COMPACTION_FUNCTIONS), [f["name"] for f in functions[-12:]])
        for function in functions:
            self.assertLessEqual(set(function["effects"]), {"read", "write", "trap"})
            for block in function["blocks"]:
                for operation in block["ops"]:
                    self.assertFalse(operation["op"].startswith(("owner.", "alloc.", "loan.")))

    def test_application_payload_is_never_decoded_by_python(self):
        wire = br'{"x":[-0,"\u263a"]}'
        expected = self.oracle.batch([wire])[0]
        original_loads = json.loads

        def transport_only(data, *args, **kwargs):
            value = original_loads(data, *args, **kwargs)
            if type(value) is not dict or "schema" not in value:
                raise AssertionError("Python decoded an application JSON payload")
            return value

        with patch("json.loads", side_effect=transport_only):
            self.assert_success(wire, expected)

    def test_parser_binding_rejects_static_nonrename_change_before_compilation(self):
        modified = self.work / "modified-parser.hepta"
        raw = SOURCES[1].read_bytes()
        modified.write_bytes(raw.replace(b'"value":8388608', b'"value":8388607', 1))
        self.assertNotEqual(raw, modified.read_bytes())
        target = self.work / "rejected-parser"
        with patch("tools.qualify_hia_selfhost.compile_stage") as compile_stage:
            with self.assertRaisesRegex(ValueError, "differs from its pinned upstream"):
                build_json_cli(target, sources=(SOURCES[0], modified, *SOURCES[2:]))
            compile_stage.assert_not_called()
        self.assertFalse(target.exists())
        base, actual = SOURCES[1].read_bytes(), SOURCES[2].read_bytes()
        for index, changed in enumerate((actual + b"\n",
                actual.replace(b'"value":0', b'"value":1', 1),
                actual.replace(b'  accepted:u64 = const() {"value":0}',
                               b'  accepted:u64 = const() {"value":1}', 1))):
            self.assertNotEqual(actual, changed)
            with self.assertRaisesRegex(ValueError, "differs from its exact frozen"):
                _lastwins_parser_binding(base, changed)
            altered = self.work / ("modified-lastwins-%d.hepta" % index)
            altered.write_bytes(changed)
            destination = self.work / ("rejected-lastwins-%d" % index)
            with patch("tools.qualify_hia_selfhost.compile_stage") as compile_stage:
                with self.assertRaisesRegex(ValueError, "differs from its exact frozen"):
                    build_json_cli(destination, sources=(*SOURCES[:2], altered, SOURCES[3]))
                compile_stage.assert_not_called()
            self.assertFalse(destination.exists())

    def test_linked_source_identity_mismatch_rejects_before_compilation(self):
        program, identities = _load_sources(SOURCES)
        altered = [dict(row) for row in identities]
        altered[0]["sha256"] = "0" * 64
        target = self.work / "rejected-source-identity"
        with patch("hia.tools.build_json_cli._load_sources", return_value=(program, altered)):
            with patch("tools.qualify_hia_selfhost.compile_stage") as compile_stage:
                with self.assertRaisesRegex(ValueError, "differ from the captured"):
                    build_json_cli(target)
                compile_stage.assert_not_called()
        self.assertFalse(target.exists())

    def test_missing_admission_and_existing_destination_do_not_publish(self):
        target = self.work / "missing-admission"
        # Retain the explicitly selected checkout before removing compiler
        # admission. A replay checkout need not have a sibling toolchain.
        toolchain = load_toolchain()
        with patch.dict(os.environ, {}, clear=True), patch(
            "hia.tools.toolchain.DEFAULT_CHECKOUT", self.work / "no-default-toolchain"
        ):
            with patch("tools.qualify_hia_selfhost.compile_stage") as compile_stage:
                with self.assertRaisesRegex(ValueError, "explicit HIA compiler"):
                    build_json_cli(target, toolchain=toolchain)
                compile_stage.assert_not_called()
        self.assertFalse(target.exists())
        before = {path.name: path.read_bytes() for path in self.executable.parent.iterdir()}
        with self.assertRaises(FileExistsError):
            build_json_cli(self.executable.parent)
        self.assertEqual(before, {path.name: path.read_bytes() for path in self.executable.parent.iterdir()})

    def test_128_seeded_actual_processes_and_existing_reject_policy(self):
        rng = random.Random(0xBA0C6101)
        wires = [versions(rng) for _ in range(128)]
        for index, (wire, expected) in enumerate(zip(wires, self.oracle.batch(wires))):
            with self.subTest(case=index, wire=wire[:80]):
                self.assertIsNotNone(expected)
                self.assert_success(wire, expected)
        binary = _build_json_cli(self.work / "reject")
        report = json.loads((binary.parent / "build.json").read_text())
        self.assertEqual("heptabao-json", binary.name)
        self.assertEqual("Reject", report["json_profile"]["duplicate_key_policy"])
        self.assertFalse(report["claims"]["last_wins_implemented"])
        self.assertIsNone(report["lastwins_parser_binding"])
        for wire in (br'{"x":1,"x":2}', br'{"x":0,"\u0078":-0}'):
            completed = self.execute(wire, executable=binary)
            self.assertEqual((2, b"", b""), (completed.returncode, completed.stdout, completed.stderr))
            self.assert_success(wire, self.oracle.batch([wire])[0])
        for wire in (b"null", br'{"a":[true,-0,"\u263a"]}'):
            self.assertEqual(self.execute(wire, executable=binary).stdout, self.execute(wire).stdout)

    def test_compaction_provenance_reverses_only_recorded_parameter_types(self):
        metadata = json.loads((ROOT / "hia/tests/domain_json_lastwins_provenance.json").read_bytes())
        split = metadata["compaction_source_split"]
        self.assertTrue(split["function_bodies_changed"])
        self.assertFalse(split["function_operations_changed"])
        self.assertFalse(split["function_order_changed"])
        compact = (ROOT / split["destination"]).read_text()
        functions = re.findall(r"(?ms)^fn .*?^end\n", compact)
        self.assertEqual(list(COMPACTION_FUNCTIONS), [row["function"] for row in split["functions"]])
        self.assertEqual(12, len(functions))
        changes = 0
        for function, row in zip(functions, split["functions"]):
            self.assertEqual(sha256(function.encode()).hexdigest(), row["sha256"])
            restored = function
            for adaptation in row["parameter_type_adaptations"]:
                self.assertEqual(("readbuf", "mutbuf"), (adaptation["from"], adaptation["to"]))
                pattern = r"\b" + re.escape(adaptation["parameter"]) + r":mutbuf\b"
                restored, count = re.subn(pattern, adaptation["parameter"] + ":readbuf", restored)
                self.assertEqual(adaptation["declarations"], count)
                changes += adaptation["declarations"]
            self.assertEqual(sha256(restored.encode()).hexdigest(), row["original_sha256"])
        self.assertEqual(38, changes)
        for source in metadata["sources"]:
            data = (ROOT / source["path"]).read_bytes()
            self.assertEqual((len(data), sha256(data).hexdigest()), (source["bytes"], source["sha256"]))


if __name__ == "__main__":
    unittest.main()

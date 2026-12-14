"""Product tests for the complete bounded ServiceCore recovery executable.

The product builder executes the explicitly supplied, fully admitted cold HIA
compiler. At runtime each request executes the resulting ELF with an empty
PATH. The independent shared HIA prepares real state and compares complete
responses; the original Rust recovery fixtures are composed explicitly rather
than inherited and accidentally discovered as a second whole-handle suite.

The transport admits one combined 1 MiB packet, not independent 1 MiB inputs.
Core can observe private bytes before owner drop. An ELF process's pre-munmap
erasure is not observable here and is not claimed. This is the complete
resolve_unknown operation, not the full service handle or a network listener.
"""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from hia.tools import build_service_recovery_cli as builder
from hia.tools.native import NativeModule
from hia.tests import service_core_support as support

LIMIT = 1_048_576
RESOLVE = "service_core_resolve_unknown"
RUST_FIXTURES = (
    "test_hooks_exact_bindings_and_all_resolutions",
    "test_recovery_reference_lexical_order_and_retained_resolutions",
    "test_registry_non_eviction_and_engine_rejection_sequence_effects",
    "test_recovery_overflow_precedes_engine_and_releases_pending_key",
    "test_full_64_byte_scoped_ids_and_cross_principal_unknowns",
    "test_seeded_serial_request_traces",
)
STATE_FIXTURES = (
    "test_resolve_publishes_operator_then_registry_error_side_effects",
    "test_resolve_core_parity_cleanup_and_profile_refusal",
)

_resources = None
_elf = None
_image = None
_build = None
_build_bytes = None
_native = None
_oracle = None
_adapter = None
original_rust_test_output = None
resolve_observations = []
core_observations = []
fixture_observations = []


def packet(arguments):
    """Transport only: exact lengths and original scalar/byte snapshots."""
    reference, resolution, *buffers = arguments
    if len(buffers) != 4:
        raise ValueError("A recovery request needs exactly four mutable snapshots")
    blobs = [bytes(reference), *(bytes(value) for value in buffers)]
    data = struct.pack("<4s7I", b"HRQ1", len(blobs[0]), resolution,
                       *(len(value) for value in blobs[1:]), 0) + b"".join(blobs)
    if len(data) > LIMIT:
        raise ValueError("Recovery request exceeds its combined 1 MiB transport domain")
    return data


def response(observation, arguments):
    return (struct.pack("<4s5I", b"HRP1", observation["result"],
                        *(len(value) for value in arguments[2:]))
            + b"".join(observation["arguments"][2:]))


def run(data, extra=()):
    return subprocess.run([str(_elf), *extra], input=data, capture_output=True,
                          env={"PATH": ""}, timeout=5)


class RecoveryAdapter:
    """Forward setup to shared HIA; every resolve returns decoded ELF state."""
    def __init__(self, native):
        self.native = native

    def __getattr__(self, name):
        return getattr(self.native, name)

    def call(self, name, arguments, *args, **kwargs):
        baseline = self.native.call(name, arguments, *args, **kwargs)
        if name != RESOLVE:
            return baseline
        data = packet(arguments)
        started = time.monotonic_ns()
        actual = run(data)
        expected = response(baseline, arguments)
        if (actual.returncode, actual.stderr, actual.stdout) != (0, b"", expected):
            raise AssertionError(
                "Recovery ELF differs from shared HIA: "
                f"exit={actual.returncode}, stderr={actual.stderr!r}, "
                f"actual_bytes={len(actual.stdout)}, expected_bytes={len(expected)}, "
                f"actual_sha256={sha256(actual.stdout).hexdigest()}, "
                f"expected_sha256={sha256(expected).hexdigest()}")
        lengths = struct.unpack_from("<4I", actual.stdout, 8)
        offset, returned = 24, []
        for size in lengths:
            returned.append(actual.stdout[offset:offset + size])
            offset += size
        if offset != len(actual.stdout):
            raise AssertionError("Recovery response has a trailing or missing byte")
        answer = dict(baseline)
        answer["result"] = struct.unpack_from("<I", actual.stdout, 4)[0]
        answer["arguments"] = [bytes(arguments[0]), arguments[1], *returned]
        if answer["arguments"] != baseline["arguments"]:
            raise AssertionError("Decoded ELF snapshots differ from shared HIA")
        resolve_observations.append({
            "status": answer["result"], "input_bytes": len(data),
            "input_sha256": sha256(data).hexdigest(),
            "response_bytes": len(actual.stdout),
            "response_sha256": sha256(actual.stdout).hexdigest(),
            "elf_elapsed_ns": time.monotonic_ns() - started,
            "elf_returned_state_used_for_next_action": True,
        })
        return answer


def setUpModule():
    global _resources, _elf, _image, _build, _build_bytes
    global _native, _oracle, _adapter, original_rust_test_output
    from hia.tests.service_core_rust_oracle import ServiceCoreRustOracle

    _resources = ExitStack()
    unittest.addModuleCleanup(_resources.close)
    temporary = tempfile.TemporaryDirectory(prefix="heptabao-service-recovery-cli-test-")
    _resources.callback(temporary.cleanup)
    # No prebuilt image, fallback compiler or relaxed qualification is selected.
    _elf = builder.build_service_recovery_cli(Path(temporary.name) / "product")
    _image = _elf.read_bytes()
    _build_bytes = (_elf.parent / "build.json").read_bytes()
    _build = json.loads(_build_bytes)
    if (_build["status"] != "NATIVE_SERVICE_RECOVERY_CLI_BUILT"
            or not _build["claims"]["whole_resolve_unknown_closure"]
            or not _build["claims"]["native_hia_compiler_executed"]
            or _build["claims"]["fallback_used"]
            or _build["claims"]["whole_service_handle_implemented"]
            or _build["transport"]["input_limit"] != LIMIT
            or not _build["transformation"]["reversible_to_original_core"]):
        raise AssertionError("The product builder did not qualify the requested operation")
    # One checked full graph supplies the original shared operation and framer.
    _native = NativeModule(builder.SOURCES, exports=(*support.EXPORTS, builder.ENTRY))
    _resources.callback(_native.close)
    _oracle = ServiceCoreRustOracle()
    _resources.callback(_oracle.close)
    original_rust_test_output = _oracle.run_original_tests()
    if "test result: ok. 14 passed;" not in original_rust_test_output:
        raise AssertionError("Complete original ServiceCore regression inventory changed or failed")
    _adapter = RecoveryAdapter(_native)


def tearDownModule():
    try:
        if _elf.read_bytes() != _image:
            raise AssertionError("The qualified recovery ELF changed during its tests")
        if (_elf.parent / "build.json").read_bytes() != _build_bytes:
            raise AssertionError("The recovery build receipt changed during its tests")
        for identity in _build["application_sources"]:
            if sha256(Path(identity["path"]).read_bytes()).hexdigest() != identity["sha256"]:
                raise AssertionError("A frozen recovery source changed during its tests")
    finally:
        _resources.close()


class ServiceRecoveryCliTests(unittest.TestCase):
    def composed_fixture(self, fixture_class, name, *, rust=False):
        # TestCase.run executes this one instance's setup/body/teardown, not
        # setUpClass or any other test method in the original fixture class.
        case = fixture_class(methodName=name)
        case.native = _adapter
        if rust:
            case.oracle = _oracle
        result = unittest.TestResult()
        case.run(result)
        details = "\n".join(detail for _, detail in result.failures + result.errors)
        self.assertEqual(result.testsRun, 1)
        self.assertFalse(result.skipped, result.skipped)
        self.assertTrue(result.wasSuccessful(), details)
        fixture_observations.append({"fixture": name, "original_rust_comparison": rust})

    def unknown_service(self):
        from hia.tests import test_service_core as original
        service = support.NativeService(
            _native, hook=1,
            limits={"registry": 2048, "reconciliation": 4, "control": 4, "output": 512})
        self.assertEqual(service.init_status, 0)
        self.assertEqual(service.fixture_statuses, [0] * 6)
        created = service.step(original.write())
        self.assertEqual(created["status"], 0)
        self.assertEqual(created["output"],
                         {"kind": "unknown", "recovery_reference": "recovery_1"})
        return service

    def check_framer_core(self, arguments, *, expected_empty_owners=None):
        from hepta.hia_program_runtime import _Machine, _underlying
        data = packet(arguments)
        expected = response(_native.call(RESOLVE, arguments), arguments)
        size = 24 + sum(len(value) for value in arguments[2:])
        frame_arguments = [data, bytearray(b"\xcc" * (size + 9)), bytearray()]
        shared = _native.call(builder.ENTRY, frame_arguments)
        created, captured = [], []
        allocate, drop = _Machine.allocate, _Machine.drop

        def observe_allocate(machine, size, optional):
            owner, success = allocate(machine, size, optional)
            created.append({"owner": _underlying(owner).ident,
                            "bytes": size, "success": success})
            return owner, success

        def observe_drop(machine, owner):
            underlying = _underlying(owner)
            contents = bytes(underlying.data)
            captured.append({"owner": underlying.ident,
                             "bytes": len(contents), "zero": not any(contents)})
            return drop(machine, owner)

        # This is the existing complete-framer Core witness budget, unchanged.
        with (patch.object(_Machine, "allocate", observe_allocate),
              patch.object(_Machine, "drop", observe_drop)):
            core = _native.reference(builder.ENTRY, frame_arguments, max_steps=8_000_000)
        self.assertEqual((shared["abi_status"], shared["result"], shared["arguments"]),
                         (core["abi_status"], core["result"], core["arguments"]))
        self.assertEqual(shared["abi_status"], 0)
        self.assertEqual(shared["result"], size)
        self.assertEqual(shared["arguments"][0], data)
        self.assertEqual(shared["arguments"][1][:size], expected)
        self.assertEqual(shared["arguments"][1][size:], b"\xcc" * 9)
        self.assertEqual(shared["arguments"][2], b"")
        actual = run(data)
        self.assertEqual((actual.returncode, actual.stderr, actual.stdout),
                         (0, b"", expected))
        resources = core["observation"]["resources"]
        self.assertTrue(captured)
        self.assertTrue(all(row["zero"] for row in captured))
        self.assertEqual(resources["allocations"], resources["frees"])
        self.assertEqual(tuple(resources[key] for key in
                               ("live_owners", "live_bytes", "live_local_loans")), (0, 0, 0))
        if expected_empty_owners is not None:
            self.assertEqual([row["bytes"] for row in captured], [0] * expected_empty_owners)
            self.assertEqual([row["bytes"] for row in created], [0] * expected_empty_owners)
            self.assertTrue(all(row["success"] for row in created))
            creation_ids = [row["owner"] for row in created]
            drop_ids = [row["owner"] for row in captured]
            self.assertEqual(len(set(creation_ids)), expected_empty_owners)
            self.assertEqual(sorted(drop_ids), sorted(creation_ids))
            # Zero-size owners are real capabilities. Core deliberately calls
            # no allocator for them and counts neither allocation nor free.
            self.assertEqual((resources["allocations"], resources["frees"]), (0, 0))
        core_observations.append({
            "reference_hex": bytes(arguments[0]).hex(),
            "resolution": arguments[1], "output_capacity": len(arguments[-1]),
            "resources": resources, "owner_creation_events": created, "pre_drop": captured,
            "full_framer_shared_core_elf_equal": True,
            "elf_pre_unmap_erasure_observed": False,
        })

    def test_original_rust_recovery_fixtures_use_complete_elf_results(self):
        # Import modules locally; imported TestCase classes must not become
        # globals which unittest would discover as unrelated duplicate suites.
        from hia.tests import test_service_core_rust_differential as original
        start = len(resolve_observations)
        for name in RUST_FIXTURES:
            with self.subTest(fixture=name):
                self.composed_fixture(original.ServiceCoreRustDifferentialTests, name, rust=True)
        self.assertGreater(len(resolve_observations), start)

    def test_original_prefix_effects_and_atomic_profile_refusal(self):
        from hia.tests import test_service_core as original
        start = len(resolve_observations)
        for name in STATE_FIXTURES:
            with self.subTest(fixture=name):
                self.composed_fixture(original.ServiceCoreNativeTests, name)
        self.assertGreater(len(resolve_observations), start)

    def test_real_transport_rejects_malformed_frames_and_over_extent(self):
        samples = [b"", b"HRQ1", b"\0" * 31, b"\0" * 32, b"X" * LIMIT]
        valid = struct.pack("<4s7I", b"HRQ1", 0, 1, 0, 0, 0, 0, 0)
        for offset, value in ((0, 0), (4, 1), (8, 256), (12, 0xffffffff), (28, 1)):
            bad = bytearray(valid)
            struct.pack_into("<I", bad, offset, value)
            samples.append(bytes(bad))
        samples.extend((valid + b"X", valid[:-1]))
        for data in samples:
            with self.subTest(bytes=len(data), digest=sha256(data).hexdigest()):
                actual = run(data)
                self.assertEqual((actual.returncode, actual.stdout, actual.stderr),
                                 (0, b"HRE1" + struct.pack("<I", 0x8002ffff), b""))
        actual = run(b"X" * (LIMIT + 1))
        self.assertEqual((actual.returncode, actual.stdout, actual.stderr), (3, b"", b""))
        actual = run(b"", ("unexpected",))
        self.assertEqual((actual.returncode, actual.stdout, actual.stderr), (64, b"", b""))

    def test_complete_framer_core_parity_and_zero_length_owned_cleanup(self):
        # This is a valid 32-byte frame, not a malformed transport. Empty
        # reference keeps the original id_validate error before later profile
        # checks. All five buffer.new operations still create private empty owners.
        empty = [b"", 1, bytearray(), bytearray(), bytearray(), bytearray()]
        self.assertEqual(len(packet(empty)), 32)
        baseline = _native.call(RESOLVE, empty)
        actual = _adapter.call(RESOLVE, empty)
        self.assertNotEqual(baseline["result"], 0)
        self.assertEqual((actual["result"], actual["arguments"]),
                         (baseline["result"], baseline["arguments"]))
        self.check_framer_core(empty, expected_empty_owners=5)

        service = self.unknown_service()
        base = [bytes(service.states[name]) for name in ("registry", "reconciliation", "control")]
        for reference, resolution, capacity in (
                (b"recovery_1", 1, 16), (b"recovery_1", 2, 17),
                (b"recovery_1", 3, 16), (b"missing", 1, 16),
                (b"recovery_1", 0, 16), (b"recovery_1", 1, 15)):
            with self.subTest(reference=reference, resolution=resolution, capacity=capacity):
                arguments = [reference, resolution, *(bytearray(value) for value in base),
                             bytearray(b"\xa5" * capacity)]
                self.check_framer_core(arguments)

    def test_external_framer_output_under_eight_preserves_every_byte(self):
        for length in range(8):
            with self.subTest(capacity=length):
                arguments = [b"", bytearray(b"\xa5" * length), bytearray()]
                observed = _native.call(builder.ENTRY, arguments)
                self.assertEqual((observed["abi_status"], observed["result"]), (0, 0))
                self.assertEqual(observed["arguments"], arguments)

    def test_exact_one_mib_combined_frame_success_error_and_tail_semantics(self):
        service = self.unknown_service()
        reference = b"recovery_1"
        base = [bytes(service.states[name]) for name in ("registry", "reconciliation", "control")]
        capacity = LIMIT - 32 - len(reference) - sum(map(len, base))
        self.assertGreaterEqual(capacity, 16)
        original_output = b"\xa5" * capacity
        arguments = [reference, 1, *(bytearray(value) for value in base),
                     bytearray(original_output)]
        data = packet(arguments)
        self.assertEqual(len(data), LIMIT)
        success = _adapter.call(RESOLVE, arguments)
        self.assertEqual(success["result"], 0)
        self.assertEqual(success["arguments"][-1][:16], b"HSO1" + b"\x06" + bytes(11))
        # Original resolve_work clears its entire service output on success.
        self.assertEqual(success["arguments"][-1][16:], bytes(capacity - 16))

        # Continue from actual ELF-returned state. The resolved reference has
        # been removed; the original business error preserves all output bytes.
        again = [reference, 1,
                 *(bytearray(value) for value in success["arguments"][2:5]),
                 bytearray(original_output)]
        self.assertEqual(len(packet(again)), LIMIT)
        missing = _adapter.call(RESOLVE, again)
        self.assertEqual(missing["result"], 6)
        self.assertEqual(missing["arguments"][2:5], [bytes(value) for value in again[2:5]])
        self.assertEqual(missing["arguments"][-1], original_output)
        oversized = run(data + b"\0")
        self.assertEqual((oversized.returncode, oversized.stdout, oversized.stderr),
                         (3, b"", b""))


if __name__ == "__main__":
    unittest.main()

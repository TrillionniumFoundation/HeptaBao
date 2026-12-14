"""Native bounded ServiceCore composition, publication and cleanup guarantees.

handle(q, now:u64, configuration, kv, telemetry, registry, reconciliation,
control, out)->u32 uses eight borrowed ranges. Configuration is read-only.
HCF1: header32 = magic, five u32 LE lengths for complete token/identity/
namespace/policy/mount snapshots, eight reserved zero bytes, then snapshots.
Its combined extent is at most 1 MiB, an additional composition limit.

HSQ1: header32 with operation:u8@4 (Read0/Write1/Delete2/List3), option:u8@5,
request/token/namespace lengths:u8@6/7/8, zeros@9..11, path/value lengths:u32
@12/16, zeros@20..23, version-or-CAS:u64@24, then ID/path/value bytes.
None differs from Some(0); only Write has a value, only Read/Write an option.
Complete request <= 1 MiB. HSO1 output: header16, kind:u8@4 (Read1/Written2/
Deleted3/Listed4/Unknown5/Resolved6), payload length:u32@8, other header
bytes zero. Completed payload is complete KV output; Unknown is actual
reference bytes; Resolved has no payload. Output tail is zero.

HSC1: header32 = magic, capacity:u32@4 (0..512), count:u32@8, hook:u8@12
(Noop0/FailOnce1/AlwaysFail2), failed:u8@13, zero14..15, next_sequence:u64
@16, zero24..31. Sorted 272-byte rows: reference_len:u8@0, zero@1, complete
HRK1 key_len:u16@2, zero4..7, reference[64]@8, HRK1 key[200]@72. All tails
zero. resolve_unknown(reference,resolution:u8,registry,reconciliation,
control,out) accepts 1 Committed, 2 NotCommitted, 3 Compensated.

Original ServiceError variants are 1..9. Nested enums use Domain0x1000,
Identity0x2000, Token0x3000, Namespace0x4000, Mount0x5000, KV0x6000,
Telemetry0x7000, Operator0x8000 OR original error index. Domain errors
propagate their tag. Added profile refusals are 0x80000000 | stage<<16 | code;
stage0 outer,2 identity,3 token,4 namespace,5 mount,6 policy,7 KV,
8 telemetry,9 control,10 registry,11 operator.

Five mutable states are staged in HIA. Business errors publish real preceding
mutations, including sequence, KV and reconciliation-before-registry effects.
Additional profile refusals discard all five staged states, including hook and
sequence: an explicit bounded adaptation. Service-owned temporaries are zeroed
before drop. No concurrent callback/intermediate visibility, Rust drop timing,
unbounded store, persistent server or standalone executable is claimed.
"""
from __future__ import annotations
import struct
import unittest
from unittest.mock import patch
from hia.tests.service_core_support import (
    EXPORTS, SOURCES, MAX_U64, MUTABLE_NAMES, NativeModule, NativeService,
    PROFILE, configuration_wire, request_wire, operator, registry, telemetry,
)


def write(identifier="write", value=b"secret", **fields):
    return {"op": "write", "request_id": identifier, "value_hex": value.hex(), **fields}


def read(identifier="read", **fields):
    return {"op": "read", "request_id": identifier, **fields}


def profile(stage, code):
    return PROFILE | stage << 16 | code


def control_wire(rows=(), *, capacity=4, hook=0, failed=0, sequence=0):
    """Serialize literal snapshots, without service decisions or transitions."""
    rows = sorted((ref.encode() if isinstance(ref, str) else ref, registry.key_wire(*key))
                  for ref, key in rows)
    if len(rows) > capacity:
        raise ValueError("Control rows exceed capacity")
    out = bytearray(32 + capacity * 272)
    out[:4] = b"HSC1"
    struct.pack_into("<II", out, 4, capacity, len(rows))
    out[12:14] = bytes((hook, failed))
    struct.pack_into("<Q", out, 16, sequence)
    for index, (reference, key) in enumerate(rows):
        p = 32 + index * 272
        out[p] = len(reference)
        struct.pack_into("<H", out, p + 2, len(key))
        out[p + 8:p + 8 + len(reference)] = reference
        out[p + 72:p + 72 + len(key)] = key
    return bytes(out)


class ServiceCoreNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)

    def service(self, **kwargs):
        service = NativeService(self.native, **kwargs)
        self.assertEqual(service.init_status, 0)
        self.assertEqual(service.fixture_statuses, [0] * 6)
        return service

    def successful(self, service, action, kind):
        observation = service.step(action)
        self.assertEqual(observation["status"], 0, action)
        self.assertEqual(observation["output"]["kind"], kind)
        out = service.last_call["arguments"][-1]
        end = 16 + struct.unpack_from("<I", out, 8)[0]
        self.assertEqual(out[end:], bytes(len(out) - end))
        return observation

    def rejected_profile(self, service, action, expected):
        before = dict(service.states)
        observation = service.step(action)
        self.assertEqual(observation["status"], expected)
        self.assertEqual(observation["output"], None)
        self.assertEqual(service.states, before)
        self.assertEqual(service.last_call["arguments"][-1], b"\xa5" * service.limits["output"])
        return observation

    def test_control_constructor_and_full_wire_admission(self):
        for capacity in (0, 1, 512):
            for hook in range(3):
                before = b"\xa5" * (32 + capacity * 272)
                result = self.native.call("service_core_control_init", [hook, bytearray(before)])
                self.assertEqual((result["abi_status"], result["result"]), (0, 0))
                self.assertEqual(result["arguments"][1], control_wire(capacity=capacity, hook=hook))
                valid = self.native.call("service_core_control_validate", [result["arguments"][1]])
                self.assertEqual((valid["abi_status"], valid["result"]), (0, 0))
        for hook, size in ((3, 32), (255, 304), (0, 0), (0, 31), (0, 33), (0, 139568)):
            before = b"\xa5" * size
            result = self.native.call("service_core_control_init", [hook, bytearray(before)])
            self.assertEqual((result["abi_status"], result["result"]), (0, profile(9, 1)))
            self.assertEqual(result["arguments"][1], before)
        valid = control_wire([("recovery_1", ("alice", "root", "write")),
                              ("recovery_2", ("alice", "root", "other"))])
        variants = [b"", valid[:31], valid[:-1], valid + b"\0"]
        for position, value in ((0, 0), (8, 5), (12, 3), (13, 2), (14, 1),
                                (24, 1), (32, 0), (33, 1), (34, 10), (36, 1),
                                (40, 47), (50, 1), (104, 0), (111, 1),
                                (321, ord("1")), (len(valid) - 1, 1)):
            malformed = bytearray(valid)
            malformed[position] = value
            variants.append(bytes(malformed))
        for malformed in variants:
            result = self.native.call("service_core_control_validate", [malformed])
            self.assertEqual((result["abi_status"], result["result"]), (0, profile(9, 1)), malformed[:48])
            self.assertEqual(result["arguments"], [malformed])

    def test_configuration_bundle_admission_and_joint_maximum(self):
        service = self.service()
        query = request_wire({"op": "list", "request_id": "list", "path": "/secret"})
        configuration = configuration_wire(service.states)
        variants = [b"", configuration[:31], configuration[:-1], configuration + b"\0"]
        for position in (0, 4, 8, 12, 16, 20, 24, 31):
            malformed = bytearray(configuration)
            malformed[position] ^= 0x80
            variants.append(bytes(malformed))
        for malformed in variants:
            arguments = [query, 0, malformed,
                         *(bytearray(service.states[name]) for name in MUTABLE_NAMES), bytearray(b"\xa5" * 256)]
            result = self.native.call("service_core_handle", arguments)
            self.assertEqual((result["abi_status"], result["result"]), (0, profile(0, 3)))
            self.assertEqual(result["arguments"], arguments)
        extra = (1 << 20) - len(configuration)
        large = self.service(limits={"tokens": service.limits["tokens"] + extra})
        before = configuration_wire(large.states)
        self.assertEqual(len(before), 1 << 20)
        self.successful(large, {"op": "list", "request_id": "maximum", "path": "/secret"}, "listed")
        self.assertEqual(configuration_wire(large.states), before)
        # Transport rejects the overlarge loan before HIA invocation.
        arguments = [query, 0, before + b"\0", *(bytearray(large.states[name]) for name in MUTABLE_NAMES), bytearray(256)]
        with self.assertRaises(ValueError):
            self.native.call("service_core_handle", arguments)

    def test_complete_operations_and_canonical_outputs(self):
        service = self.service()
        secret = b"\0\xffprivate\x80\n"
        first = self.successful(service, write(value=secret, now=11), "written")
        self.assertEqual(first["output"]["metadata"],
                         {"version": 1, "created_at": 11, "deleted": False, "destroyed": False})
        current = self.successful(service, read(now=12), "read")
        self.assertEqual(current["output"]["value_hex"], secret.hex())
        self.successful(service, write("second", b"second", cas=1, now=13), "written")
        self.assertEqual(self.successful(service, read("old", version=1), "read")["output"]["value_hex"], secret.hex())
        listed = self.successful(service, {"op": "list", "request_id": "list", "path": "/secret"}, "listed")
        self.assertEqual(listed["output"]["paths"], ["/root/root_secret/app"])
        deleted = self.successful(service, {"op": "delete", "request_id": "delete", "now": 14}, "deleted")
        self.assertTrue(deleted["output"]["metadata"]["deleted"])
        self.assertEqual(deleted["next_sequence"], 3)
        self.assertEqual(deleted["registry"]["resolved"], 3)
        self.assertEqual([event["labels"]["operation"] for event in deleted["telemetry"]],
                         ["kv_write", "kv_read", "kv_write", "kv_read", "kv_list", "kv_delete"])

    def test_policy_denial_and_kv_error_sequence_consumption(self):
        service = self.service()
        before = dict(service.states)
        denied = service.step(write(path="/denied"))
        self.assertEqual((denied["status"], denied["next_sequence"]), (8, 0))
        self.assertEqual(service.states, before)
        bad = service.step(write("cas_mismatch", cas=7))
        self.assertEqual((bad["status"], bad["next_sequence"]), (0x6004, 1))
        self.assertEqual(service.states["kv"], before["kv"])
        self.assertEqual(service.states["registry"], before["registry"])
        self.assertEqual(bad["registry"]["pending"], 0)
        self.assertEqual(bad["telemetry"], [])
        again = service.step(write("cas_mismatch", cas=7))
        self.assertEqual((again["status"], again["next_sequence"]), (0x6004, 2))
        missing = service.step({"op": "delete", "request_id": "missing"})
        self.assertEqual((missing["status"], missing["next_sequence"]), (0x6002, 3))
        self.assertEqual(missing["registry"]["total"], 0)

    def test_unknown_retains_real_kv_binding_recovery_record_and_event(self):
        service = self.service(hook=1)
        secret = b"\xffactually committed\0"
        unknown = self.successful(service, write("first", secret), "unknown")
        self.assertEqual(unknown["output"]["recovery_reference"], "recovery_1")
        self.assertEqual((unknown["registry"]["unresolved"], unknown["registry"]["pending"]), (1, 0))
        self.assertEqual(unknown["operator_records"][0],
                         {"key": "recovery_1", "request_id": "first", "recovery_reference": "recovery_1",
                          "phase": 1, "commit_state": 2, "resolution": None, "action": 2})
        self.assertEqual(unknown["recoveries"], [{"reference": "recovery_1", "principal_id": "alice",
                                                "namespace_id": "root", "request_id": "first"}])
        self.assertEqual(unknown["telemetry"][0]["labels"], {"operation": "kv_write", "outcome": "outcome_unknown"})
        self.assertEqual(self.successful(service, read(), "read")["output"]["value_hex"], secret.hex())
        self.assertEqual(service.step(write("first", secret))["status"], 1)
        self.assertEqual(service.step(write("first", secret + b"x"))["status"], 2)
        self.successful(service, {"op": "resolve", "reference": "recovery_1", "resolution": 3}, "unit")
        after = self.successful(service, write("second", b"next"), "written")
        self.assertEqual(after["next_sequence"], 2)
        self.assertEqual((after["registry"]["unresolved"], after["registry"]["resolved"]), (0, 2))
        self.assertEqual(after["recoveries"], [])
        self.assertEqual(after["operator_records"][0]["resolution"], 3)

    def test_telemetry_profile_failure_rolls_back_hook_and_all_states(self):
        service = self.service(hook=1, limits={"telemetry": 1})
        self.successful(service, {"op": "list", "request_id": "fill", "path": "/secret"}, "listed")
        failed = self.rejected_profile(service, write("retry"), profile(8, 3))
        self.assertEqual((failed["next_sequence"], service.states["control"][13]), (0, 0))
        self.assertEqual(failed["registry"]["total"], 0)
        self.assertEqual(failed["operator_records"], [])
        service.states["telemetry"] = telemetry.state_wire(capacity=1)
        after = self.successful(service, write("retry"), "unknown")
        self.assertEqual(after["output"]["recovery_reference"], "recovery_1")

    def test_added_operator_control_and_registry_capacity_are_atomic(self):
        for limits, expected in (({"kv": 32}, profile(7, 259)),
                                 ({"reconciliation": 0}, profile(11, 5)),
                                 ({"control": 0}, profile(9, 2)),
                                 ({"registry": 0}, profile(10, 257))):
            with self.subTest(limits=limits):
                service = self.service(hook=1, limits=limits)
                after = self.rejected_profile(service, write(), expected)
                self.assertEqual((after["next_sequence"], service.states["control"][13]), (0, 0))
        service = self.service(limits={"control": 0, "reconciliation": 0})
        self.successful(service, write(), "written")
        self.successful(service, read(), "read")
        service = self.service(limits={"registry": 0})
        self.successful(service, {"op": "list", "request_id": "list", "path": "/secret"}, "listed")

    def test_output_capacity_rolls_back_success_and_unknown_staging(self):
        service = self.service(limits={"output": 47})
        self.rejected_profile(service, write(), profile(0, 2))
        service.limits["output"] = 48
        self.successful(service, write(), "written")
        before = dict(service.states)
        self.rejected_profile(service, read(), profile(0, 2))
        self.assertEqual(service.states, before)
        service = self.service(hook=1, sequence=MAX_U64 - 1, limits={"output": 44})
        failed = self.rejected_profile(service, write(), profile(0, 2))
        self.assertEqual((failed["next_sequence"], service.states["control"][13]), (MAX_U64 - 1, 0))
        service.limits["output"] = 45
        unknown = self.successful(service, write(), "unknown")
        self.assertEqual(unknown["output"]["recovery_reference"], "recovery_18446744073709551615")

    def test_business_operator_duplicate_keeps_real_prefix_mutations(self):
        service = self.service(hook=1)
        existing = operator.record("earlier_request", "recovery_1")
        service.states["reconciliation"] = operator.store_wire([existing], capacity=64)
        before = dict(service.states)
        failed = service.step(write("current", b"committed before operator error"))
        self.assertEqual(failed["status"], 0x8001)
        self.assertEqual(failed["next_sequence"], 1)
        self.assertEqual(service.states["control"][13], 1)
        self.assertNotEqual(service.states["kv"], before["kv"])
        self.assertEqual(service.states["reconciliation"], before["reconciliation"])
        self.assertEqual(failed["registry"]["unresolved"], 1)
        self.assertEqual(failed["recoveries"][0]["request_id"], "current")
        self.assertEqual(failed["telemetry"], [])
        actual = self.successful(service, read(), "read")
        self.assertEqual(actual["output"]["value_hex"], b"committed before operator error".hex())

    def test_control_collision_replaces_key_before_original_invariant(self):
        service = self.service(hook=1)
        service.states["control"] = control_wire(
            [("recovery_1", ("other", "root", "earlier"))], capacity=64, hook=1)
        failed = service.step(write("current", b"committed before collision"))
        self.assertEqual(failed["status"], 4)
        self.assertEqual(failed["next_sequence"], 1)
        self.assertEqual(failed["registry"]["unresolved"], 1)
        self.assertEqual(failed["recoveries"], [{"reference": "recovery_1", "principal_id": "alice",
                                                "namespace_id": "root", "request_id": "current"}])
        self.assertEqual(failed["operator_records"], [])
        self.assertEqual(failed["telemetry"], [])
        self.assertEqual(self.successful(service, read(), "read")["output"]["value_hex"],
                         b"committed before collision".hex())

    def test_resolve_publishes_operator_then_registry_error_side_effects(self):
        for include_unresolved in (False, True):
            with self.subTest(include_unresolved=include_unresolved):
                service = self.service(hook=1)
                self.successful(service, write(), "unknown")
                key = ("alice", "root", "write")
                rows = [(2, key, None)]
                if include_unresolved:
                    rows.append((1, key, registry.binding_wire("/secret/app", 1, None, b"secret")))
                service.states["registry"] = registry.store_wire(rows, storage=65536)
                before = dict(service.states)
                failure = service.step({"op": "resolve", "reference": "recovery_1", "resolution": 2})
                self.assertEqual(failure["status"], 4)
                self.assertEqual(failure["operator_records"][0]["resolution"], 2)
                self.assertEqual(failure["operator_records"][0]["action"], 1)
                self.assertEqual((failure["registry"]["unresolved"], failure["registry"]["resolved"]), (0, 1))
                self.assertEqual(service.states["control"], before["control"])
                self.assertEqual(service.states["kv"], before["kv"])
                self.assertEqual(service.states["telemetry"], before["telemetry"])
                once = dict(service.states)
                repeat = service.step({"op": "resolve", "reference": "recovery_1", "resolution": 1})
                self.assertEqual(repeat["status"], 0x8003)
                self.assertEqual(service.states, once)

    def test_256_invalid_request_wires_preserve_every_state_and_output(self):
        service = self.service(hook=1)
        before = dict(service.states)
        valid = request_wire(write("wire", b"x"))
        candidates = [valid[:size] for size in range(len(valid))]
        for position, values in ((0, (0,)), (4, (4, 255)), (5, (2, 255)),
                                 (9, range(1, 33)), (10, range(1, 33)),
                                 (11, range(1, 33)), (20, range(1, 33)),
                                 (21, range(1, 33)), (22, range(1, 33)),
                                 (23, range(1, 33)), (24, (1, 255))):
            for value in values:
                changed = bytearray(valid)
                changed[position] = value
                candidates.append(bytes(changed))
        candidates = list(dict.fromkeys(candidates))[:256]
        self.assertEqual(len(candidates), 256)
        for index, query in enumerate(candidates):
            with self.subTest(case=index):
                status, out = service.invoke_raw(query)
                self.assertEqual(status, profile(0, 1))
                self.assertEqual(service.states, before)
                self.assertEqual(out, b"\xa5" * service.limits["output"])
        for size in (0, 1, 15, 16, 24, 31):
            status, out = service.invoke_raw(valid, output=b"\xa5" * size)
            self.assertTrue(status & PROFILE)
            self.assertEqual(service.states, before)
            self.assertEqual(out, b"\xa5" * size)

    def test_each_component_wire_refusal_rolls_back_all_operational_states(self):
        service = self.service(hook=1)
        valid = dict(service.states)
        for name in valid:
            with self.subTest(component=name):
                service.states = dict(valid)
                corrupted = bytearray(valid[name])
                corrupted[0] ^= 1
                service.states[name] = bytes(corrupted)
                before = dict(service.states)
                status, out = service.invoke_raw(request_wire(write("corruption")))
                self.assertTrue(status & PROFILE)
                self.assertEqual(service.states, before)
                self.assertEqual(out, b"\xa5" * service.limits["output"])

    def check_reference_and_private_cleanup(self, function, arguments):
        from hepta.hia_program_runtime import _Machine, _underlying
        invoke, allocate, drop = _Machine.invoke, _Machine.allocate, _Machine.drop
        stack, origins, captured = [], {}, []

        def trace_invoke(machine, fn, args, depth=0):
            stack.append(fn["name"])
            try:
                return invoke(machine, fn, args, depth)
            finally:
                stack.pop()

        def trace_allocate(machine, size, optional):
            owner, ok = allocate(machine, size, optional)
            origins[owner.ident] = stack[-1]
            return owner, ok

        def trace_drop(machine, owner):
            value = _underlying(owner)
            name = origins.pop(value.ident)
            if name.startswith("service_core_"):
                captured.append((name, bytes(value.data)))
            return drop(machine, owner)

        actual = self.native.call(function, arguments)
        with patch.object(_Machine, "invoke", trace_invoke), \
             patch.object(_Machine, "allocate", trace_allocate), \
             patch.object(_Machine, "drop", trace_drop):
            reference = self.native.reference(function, arguments, max_steps=8000000)
        self.assertEqual(actual["abi_status"], 0)
        self.assertEqual(actual["result"], reference["result"])
        self.assertEqual(actual["arguments"], reference["arguments"])
        self.assertFalse(origins)
        self.assertTrue(captured)
        for name, data in captured:
            self.assertFalse(any(data), "Service-owned allocation was not zero before drop: " + name)
        resources = reference["observation"]["resources"]
        self.assertEqual(resources["allocations"], resources["frees"])
        self.assertEqual((resources["live_owners"], resources["live_bytes"], resources["live_local_loans"]), (0, 0, 0))
        return actual, {name for name, _ in captured}

    def test_core_native_full_state_parity_and_service_owned_erasure(self):
        small = dict(tokens=512, identities=8, namespaces=2, policies=512, mounts=512,
                     kv=1024, telemetry=4, registry=2048, reconciliation=4, control=4, output=1024)
        cases = [(0, {}, write("completed", b"private secret marker"), 0),
                 (1, {}, write("unknown", b"private secret marker"), 0),
                 (0, {}, write("bad_cas", b"private secret marker", cas=9), 0x6004),
                 (1, {"reconciliation": 0}, write("profile", b"private secret marker"), profile(11, 5)),
                 (0, {"sequence": MAX_U64}, write("overflow", b"private secret marker"), 7)]
        for hook, changes, action, expected in cases:
            with self.subTest(action=action["request_id"]):
                changes = dict(changes)
                sequence = changes.pop("sequence", 0)
                service = self.service(hook=hook, sequence=sequence, limits={**small, **changes})
                arguments = [request_wire(action), 0, configuration_wire(service.states),
                             *(bytearray(service.states[name]) for name in MUTABLE_NAMES), bytearray(b"\xa5" * 1024)]
                actual, functions = self.check_reference_and_private_cleanup("service_core_handle", arguments)
                self.assertEqual(actual["result"], expected)
                self.assertTrue({"service_core_handle", "service_core_handle_states", "service_core_mutation"} <= functions)

    def test_resolve_core_parity_cleanup_and_profile_refusal(self):
        service = self.service(hook=1, limits={"registry": 2048, "reconciliation": 4, "control": 4})
        self.successful(service, write(), "unknown")
        for reference, resolution, size, expected in ((b"recovery_1", 1, 16, 0),
                                                       (b"missing", 1, 16, 6),
                                                       (b"recovery_1", 0, 16, profile(0, 1)),
                                                       (b"recovery_1", 1, 15, profile(0, 1))):
            arguments = [reference, resolution, *(bytearray(service.states[name]) for name in
                         ("registry", "reconciliation", "control")), bytearray(b"\xa5" * size)]
            if expected & PROFILE:
                actual = self.native.call("service_core_resolve_unknown", arguments)
                self.assertEqual(actual["arguments"], arguments)
            else:
                actual, _ = self.check_reference_and_private_cleanup("service_core_resolve_unknown", arguments)
            self.assertEqual((actual["abi_status"], actual["result"]), (0, expected))


if __name__ == "__main__":
    unittest.main()



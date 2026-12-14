"""Pure wire transport for the native HIA ServiceCore composition.

All authentication, policy, routing, registry, KV, hook, telemetry and operator
decisions run in HIA. Python only serializes typed test inputs, invokes actual
native exports, retains their returned snapshots and decodes observations.
"""
from __future__ import annotations

from pathlib import Path
import struct

from hia.tools.native import NativeModule
from hia.tests import test_token_store as token
from hia.tests import test_identity as identity
from hia.tests import test_namespace as namespace
from hia.tests import test_policy_store as policy
from hia.tests import test_mount_store as mount
from hia.tests import test_kv as kv
from hia.tests import test_telemetry as telemetry
from hia.tests import test_operator as operator
from hia.tests import test_service_request_registry as registry

ROOT = Path(__file__).resolve().parents[2]
SOURCES = [ROOT / "hia/src" / (name + ".hepta") for name in (
    "domain", "token", "token_store", "identity", "namespace", "policy",
    "policy_store", "mount", "mount_store", "kv", "telemetry", "operator",
    "service_request_registry", "service_core")]
EXPORTS = ("service_core_handle", "service_core_resolve_unknown",
           "service_core_control_init", "service_core_control_validate",
           "token_store_transition", "identity_transition", "namespace_transition",
           "policy_store_insert", "policy_store_remove", "mount_store_transition",
           "kv_init", "service_request_registry_new", "operator_outcome_action")
STATE_NAMES = ("tokens", "identities", "namespaces", "policies", "mounts",
               "kv", "telemetry", "registry", "reconciliation", "control")
MUTABLE_NAMES = ("kv", "telemetry", "registry", "reconciliation", "control")
MAX_U64, PROFILE = (1 << 64) - 1, 1 << 31
OPERATION = {"read": 0, "write": 1, "delete": 2, "list": 3}
FIXTURE = (
    {"op": "namespace.bootstrap_root", "id": "root"},
    {"op": "mount.mount", "id": "root_secret", "namespace_id": "root",
     "path": "/secret", "backend": "kv"},
    {"op": "identity.create_entity", "id": "alice"},
    {"op": "policy.insert", "id": "app_rw",
     "rules": [{"path": "/secret", "capabilities": [1, 2, 3, 4]}]},
    {"op": "identity.attach_policy", "entity": "alice", "policy": "app_rw"},
    {"op": "token.issue", "id": "token_alice", "entity": "alice",
     "policies": [], "issued_at": 0, "ttl": 1000, "renewable": True},
)


def raw(value):
    return value.encode() if isinstance(value, str) else bytes(value)


def request_wire(action):
    operation = OPERATION[action["op"]]
    identifiers = [raw(action["request_id"]), raw(action.get("token_id", "token_alice")),
                   raw(action.get("namespace_id", "root"))]
    path = raw(action.get("path", "/secret/app"))
    value = bytes.fromhex(action["value_hex"]) if operation == 1 else b""
    optional = action.get("version" if operation == 0 else "cas") if operation < 2 else None
    header = bytearray(32)
    header[:4] = b"HSQ1"
    header[4:9] = bytes((operation, int(optional is not None), *(len(v) for v in identifiers)))
    struct.pack_into("<II", header, 12, len(path), len(value))
    struct.pack_into("<Q", header, 24, 0 if optional is None else optional)
    return bytes(header) + b"".join(identifiers) + path + value


def configuration_wire(states):
    """One borrowed configuration packet; the five stores are otherwise unchanged."""
    values = [bytes(states[name]) for name in STATE_NAMES[:5]]
    return (b"HCF1" + struct.pack("<5I", *(len(value) for value in values))
            + bytes(8) + b"".join(values))


def mapped_status(code, stage, maximum, tag):
    """Enum transport only; never selects or repairs an operation."""
    if code == 0 or 4096 <= code < 8192:
        return code
    return (tag | code) if code <= maximum else (PROFILE | stage << 16 | code)


def decode_output(output):
    if output[:4] != b"HSO1" or any(output[5:8] + output[12:16]):
        raise AssertionError("Noncanonical service output header")
    kind, size = output[4], struct.unpack_from("<I", output, 8)[0]
    if 16 + size > len(output):
        raise AssertionError("Service output extent exceeds its buffer")
    payload = output[16:16 + size]
    if kind == 5:
        return {"kind": "unknown", "recovery_reference": payload.decode()}
    if kind == 6:
        if size:
            raise AssertionError("Resolved unit has an unexpected payload")
        return {"kind": "unit"}
    if kind not in (1, 2, 3, 4) or len(payload) < 32:
        raise AssertionError("Unknown service output variant")
    tag, length, primary, tick, flags = struct.unpack_from("<IIQQQ", payload)
    if len(payload) != 32 + length:
        raise AssertionError("KV output payload extent differs")
    metadata = {"version": primary, "created_at": tick,
                "deleted": bool(flags & 1), "destroyed": bool(flags & 2)}
    if kind == 1:
        if tag != 3:
            raise AssertionError("Read output is not a KV read")
        return {"kind": "read", "metadata": metadata, "value_hex": payload[32:].hex()}
    if kind in (2, 3):
        if tag != 2 or length:
            raise AssertionError("Mutation output is not KV metadata")
        return {"kind": "written" if kind == 2 else "deleted", "metadata": metadata}
    if tag != 5:
        raise AssertionError("List output is not a KV path list")
    position, paths = 32, []
    for _ in range(primary):
        size = struct.unpack_from("<H", payload, position)[0]
        position += 2
        paths.append(payload[position:position + size].decode())
        position += size
    if position != len(payload):
        raise AssertionError("List output has trailing or missing bytes")
    return {"kind": "listed", "paths": paths}


class NativeService:
    def __init__(self, native, *, capacity=256, max_versions=4, hook=0,
                 sequence=0, fixture=True, limits=None):
        self.native = native
        bounds = dict(tokens=8192, identities=64, namespaces=8, policies=8192,
                      mounts=8192, kv=32768, telemetry=64, registry=65536,
                      reconciliation=64, control=64, output=16384)
        bounds.update(limits or {})
        self.limits, self.last_call = bounds, None
        self._action_cache = {}
        self.states = {
            "tokens": token.store_wire(capacity=bounds["tokens"]),
            "identities": identity.state_wire(capacity=bounds["identities"]),
            "namespaces": namespace.empty_store(bounds["namespaces"]),
            "policies": policy.store_wire(capacity=bounds["policies"]),
            "mounts": mount.store_wire(capacity=bounds["mounts"]),
            "kv": bytes(bounds["kv"]),
            "telemetry": telemetry.state_wire(capacity=bounds["telemetry"]),
            "registry": bytes(32 + bounds["registry"]),
            "reconciliation": operator.store_wire(capacity=bounds["reconciliation"]),
            "control": bytes(32 + 272 * bounds["control"]),
        }
        self.init_status, self.fixture_statuses, self.initial = 0, [], None
        result = self.native.call("kv_init", [bytearray(self.states["kv"]), max_versions])
        self._abi(result)
        self.states["kv"] = result["arguments"][0]
        self.init_status = mapped_status(result["result"], 7, 8, 0x6000)
        if self.init_status:
            return
        result = self.native.call("service_request_registry_new",
                                  [capacity, bytearray(self.states["registry"])])
        self._abi(result)
        self.states["registry"] = result["arguments"][1]
        self.init_status = mapped_status(result["result"], 10, 5, 0)
        if self.init_status:
            return
        result = self.native.call("service_core_control_init",
                                  [hook, bytearray(self.states["control"])])
        self._abi(result)
        self.states["control"] = result["arguments"][1]
        self.init_status = result["result"]
        if self.init_status:
            return
        control = bytearray(self.states["control"])
        struct.pack_into("<Q", control, 16, sequence)
        self.states["control"] = bytes(control)
        if fixture:
            self.fixture_statuses = [self.setup(item)["status"] for item in FIXTURE]
        self.initial = self.observe(0, {"kind": "unit"})

    @staticmethod
    def _abi(result):
        if result["abi_status"] != 0 or result["status"] != "returned":
            raise AssertionError("Native ServiceCore call did not return through its ABI")

    def observe(self, status, output=None):
        current = self.states["registry"]
        capacity = struct.unpack_from("<Q", current, 8)[0]
        pending, unresolved, resolved = struct.unpack_from("<III", current, 20)
        events = []
        data = self.states["telemetry"]
        for index in range(struct.unpack_from("<H", data, 6)[0]):
            name, pairs = telemetry.unpack_event(data[16 + index * 852:16 + (index + 1) * 852])
            events.append({"name": name.decode(), "labels": {k.decode(): v.decode() for k, v in pairs}})
        records = []
        for record in operator.rows(self.states["reconciliation"]):
            if record not in self._action_cache:
                result = self.native.call("operator_outcome_action", [record])
                self._abi(result)
                self._action_cache[record] = result["result"]
            records.append({
                "key": operator.record_key(record).decode(),
                "request_id": record[8:8 + record[0]].decode(),
                "recovery_reference": record[72:72 + record[1]].decode() if record[1] else None,
                "phase": record[2], "commit_state": record[3],
                "resolution": record[4] or None, "action": self._action_cache[record],
            })
        data, recoveries = self.states["control"], []
        for index in range(struct.unpack_from("<I", data, 8)[0]):
            position = 32 + index * 272
            size = struct.unpack_from("<H", data, position + 2)[0]
            key = registry.unpack_key(data[position + 72:position + 72 + size])
            recoveries.append({
                "reference": data[position + 8:position + 8 + data[position]].decode(),
                "principal_id": key[0].decode(), "namespace_id": key[1].decode(),
                "request_id": key[2].decode(),
            })
        return {
            "status": status, "output": output,
            "next_sequence": struct.unpack_from("<Q", data, 16)[0],
            "registry": {"capacity": capacity, "pending": pending, "unresolved": unresolved,
                         "resolved": resolved, "total": pending + unresolved + resolved},
            "telemetry": events, "operator_records": records, "recoveries": recoveries,
        }

    def invoke_raw(self, query, now=0, output=None, *, configuration=None):
        before = dict(self.states)
        output = bytes([0xA5]) * self.limits["output"] if output is None else bytes(output)
        configuration = configuration_wire(before) if configuration is None else bytes(configuration)
        arguments = [bytes(query), now, configuration,
                     *(bytearray(before[name]) for name in MUTABLE_NAMES), bytearray(output)]
        result = self.native.call("service_core_handle", arguments)
        self._abi(result)
        if result["arguments"][:3] != arguments[:3]:
            raise AssertionError("Service request, clock or complete configuration changed")
        for index, name in enumerate(MUTABLE_NAMES, 3):
            self.states[name] = result["arguments"][index]
        status, after_output = result["result"], result["arguments"][-1]
        if status and after_output != output:
            raise AssertionError("Failed service call changed its output")
        if status & PROFILE and self.states != before:
            raise AssertionError("Service profile rejection did not preserve all state bytes")
        self.last_call = result
        return status, after_output

    def resolve_raw(self, reference, resolution, output=None):
        before = dict(self.states)
        output = bytes([0xA5]) * self.limits["output"] if output is None else bytes(output)
        names = ("registry", "reconciliation", "control")
        arguments = [raw(reference), resolution, *(bytearray(before[name]) for name in names), bytearray(output)]
        result = self.native.call("service_core_resolve_unknown", arguments)
        self._abi(result)
        if result["arguments"][:2] != arguments[:2]:
            raise AssertionError("Resolution input changed")
        for index, name in enumerate(names, 2):
            self.states[name] = result["arguments"][index]
        status, after_output = result["result"], result["arguments"][-1]
        if status and after_output != output:
            raise AssertionError("Failed reconciliation changed its output")
        if status & PROFILE and self.states != before:
            raise AssertionError("Resolution profile rejection did not preserve all state bytes")
        self.last_call = result
        return status, after_output

    def _transition(self, function, query, name, output_size, stage, maximum, tag):
        before, output = self.states[name], bytes([0xA5]) * output_size
        result = self.native.call(function, [query, bytearray(before), bytearray(output)])
        self._abi(result)
        if result["arguments"][0] != query:
            raise AssertionError("Setup request changed")
        self.states[name] = result["arguments"][1]
        if result["result"] and result["arguments"][1:] != [before, output]:
            raise AssertionError("Rejected setup operation changed its buffers")
        self.last_call = result
        return mapped_status(result["result"], stage, maximum, tag)

    def setup(self, item):
        op = item["op"]
        if op.startswith("identity."):
            code = {"identity.create_entity": 1, "identity.create_group": 2,
                    "identity.add_alias": 3, "identity.attach_policy": 4,
                    "identity.add_entity_to_group": 5, "identity.set_disabled": 6}[op]
            a = item["id"] if code in (1, 2) else item["entity"]
            b = item.get({3: "alias", 4: "policy", 5: "group"}.get(code, ""), b"")
            query = identity.request(code, a, b, item.get("policies", ()) if code == 2 else (),
                                     disabled=item.get("disabled", True) if code == 6 else False)
            status = self._transition("identity_transition", query, "identities", 8400, 2, 7, 0x2000)
        elif op.startswith("namespace."):
            code = {"namespace.bootstrap_root": 1, "namespace.create": 2,
                    "namespace.disable": 4, "namespace.seal_subtree": 5}[op]
            query = namespace.request(code, item["id"], item.get("parent", b"") if code == 2 else b"")
            status = self._transition("namespace_transition", query, "namespaces", 4096, 4, 10, 0x4000)
        elif op.startswith("mount."):
            code = {"mount.mount": 1, "mount.set_enabled": 2, "mount.unmount": 3}[op]
            query = mount.request(code, item["id"], item.get("namespace_id", "root") if code == 1 else b"",
                                  item.get("path", b"") if code == 1 else b"",
                                  plugin=item.get("plugin_id") if code == 1 and item.get("backend", "kv") == "plugin" else None,
                                  enabled=item.get("enabled", True) if code == 2 else False)
            status = self._transition("mount_store_transition", query, "mounts", 1280, 5, 5, 0x5000)

        elif op.startswith("token."):
            code = {"token.issue": 1, "token.renew": 3, "token.revoke": 4,
                    "token.revoke_entity": 5}[op]
            query = token.request(
                code, item.get("id", b"") if code != 5 else b"",
                item.get("entity", b"") if code in (1, 5) else b"",
                sorted(set(item.get("policies", ()))) if code == 1 else (),
                now=item.get("issued_at", 0) if code == 1 else item.get("now", 0),
                ttl=item.get("ttl", 1000) if code in (1, 3) else 0,
                renewable=item.get("renewable", True) if code == 1 else False)
            status = self._transition("token_store_transition", query, "tokens", 4352, 3, 6, 0x3000)
        elif op == "policy.insert":
            rules = [(sum(1 << value for value in set(row["capabilities"])), row["path"])
                     for row in item["rules"]]
            packet, before = policy.policy_wire(item["id"], rules), self.states["policies"]
            result = self.native.call("policy_store_insert", [packet, bytearray(before)])
            self._abi(result)
            if result["arguments"][0] != packet:
                raise AssertionError("Policy setup request changed")
            self.states["policies"] = result["arguments"][1]
            if result["result"] and self.states["policies"] != before:
                raise AssertionError("Rejected policy setup changed state")
            status = mapped_status(result["result"], 6, 4, 0x9000)
            self.last_call = result
        elif op == "policy.remove":
            status = self._transition("policy_store_remove", raw(item["id"]), "policies",
                                      self.limits["policies"] + 16, 6, 4, 0x9000)
        else:
            raise ValueError("Unknown original public setup operation: " + op)
        return self.observe(status, None if status else {"kind": "unit"})

    def step(self, action):
        op = action["op"]
        if op == "snapshot":
            return self.observe(0, {"kind": "unit"})
        if op == "resolve":
            status, output = self.resolve_raw(action["reference"], action.get("resolution", 1))
        elif op in OPERATION:
            status, output = self.invoke_raw(request_wire(action), action.get("now", 0))
        else:
            return self.setup(action)
        return self.observe(status, None if status else decode_output(output))

    def run(self, actions, setup=()):
        if self.init_status:
            return {"init_status": self.init_status, "fixture_statuses": [],
                    "initial": None, "setup": [], "observations": []}
        configured = [self.setup(item) for item in setup]
        observations = [self.step(action) for action in actions]
        return {"init_status": 0, "fixture_statuses": self.fixture_statuses,
                "initial": self.initial, "setup": configured, "observations": observations}

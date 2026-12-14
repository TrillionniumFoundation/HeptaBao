"""Serial native HIA ServiceCore against unchanged full original Rust.

No Python model decides authorization, routing, admission, commit outcome or
retry behavior. Both implementations receive identical typed setup/actions;
every result compares complete actual payload bytes and observed state.
"""
from __future__ import annotations

from pathlib import Path
import random
import unittest

from hia.tests.service_core_rust_oracle import ServiceCoreRustOracle
from hia.tests.service_core_support import (
    NativeService, SOURCES, EXPORTS, MAX_U64)
from hia.tools.native import NativeModule

ROOT = Path(__file__).resolve().parents[2]
CORPUS_CASES = {
    "random_traces": 64, "random_trace_steps": 1024,
    "configuration_traces": 32, "configuration_steps": 256,
}


def write(identifier, value=b"value", *, path="/secret/app", cas=0, now=1, **extra):
    return dict(op="write", request_id=identifier, path=path,
                value_hex=value.hex(), cas=cas, now=now, **extra)


def read(identifier="read", *, path="/secret/app", version=None, now=2, **extra):
    return dict(op="read", request_id=identifier, path=path, version=version, now=now, **extra)


def delete(identifier, *, path="/secret/app", now=3, **extra):
    return dict(op="delete", request_id=identifier, path=path, now=now, **extra)


def listing(identifier="list", *, path="/secret", now=4, **extra):
    return dict(op="list", request_id=identifier, path=path, now=now, **extra)


def resolve(reference, resolution=1):
    return dict(op="resolve", reference=reference, resolution=resolution)


class ServiceCoreRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.oracle = ServiceCoreRustOracle()
        cls.addClassCleanup(cls.oracle.close)
        cls.original_test_output = cls.oracle.run_original_tests()
        if "test result: ok. 14 passed;" not in cls.original_test_output:
            raise AssertionError("Complete original ServiceCore regression inventory changed or failed")
        cls.native = NativeModule(SOURCES, exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)

    def compare(self, actions, *, setup=(), limits=None, **options):
        expected = self.oracle.run(actions, setup, **options)
        service = NativeService(self.native, limits=limits, **options)
        actual = service.run(actions, setup)
        self.assertEqual(actual, expected)
        return service, actual

    def test_original_full_sources_and_constructors(self):
        self.assertEqual(len(self.oracle.identity["complete_original_dependency_crates"]), 9)
        self.assertEqual(len(self.oracle.identity["original_sources"]), 11)
        self.assertTrue(all(row["copied_in_full"] for row in self.oracle.identity["original_sources"]))
        self.assertTrue(self.oracle.identity["original_secret_value_used"])
        for maximum, capacity in ((0, 0), (0, 1), (1, 0), (4, 256), (1, MAX_U64)):
            with self.subTest(maximum=maximum, capacity=capacity):
                self.compare([], max_versions=maximum, capacity=capacity)

    def test_all_operations_versions_tombstones_and_binary_values(self):
        self.compare([
            read("missing"), listing(), write("w1", b"\x00\xffone", now=10),
            read("w1"), read(version=0), write("bad_cas", b"bad", cas=0),
            write("w2", b"two\x00", cas=1, now=5), read(version=1),
            write("w3", b"three", cas=2), read(version=1), read(version=2),
            delete("d1"), read(), read(version=2), listing(),
            delete("d2"), write("w4", b"\x80\x00\xff", cas=3), read(),
        ], max_versions=2)
        value = bytes(range(256)) * 256
        self.compare([write("large", value), read(), delete("large_delete"), read()],
                     limits={"kv": 131072, "registry": 131072, "output": 131072})

    def test_hooks_exact_bindings_and_all_resolutions(self):
        for hook in (0, 1, 2):
            for resolution in (1, 2, 3):
                with self.subTest(hook=hook, resolution=resolution):
                    self.compare([
                        write("w", b"same", cas=0),
                        write("w", b"same", cas=0, now=99),
                        write("w", b"different", cas=0),
                        write("w", b"same", cas=None),
                        write("w", b"same", path="/secret/another"),
                        delete("w"), read("w"),
                        resolve("w", resolution), resolve("recovery_1", resolution),
                        resolve("recovery_1", resolution), write("w", b"different"),
                        write("later", b"next", cas=1), read(),
                    ], hook=hook)

    def test_recovery_reference_lexical_order_and_retained_resolutions(self):
        actions = [write(f"r{i}", bytes((i,)), path=f"/secret/k{i}") for i in range(12)]
        actions += [resolve("recovery_10", 2), resolve("recovery_2", 3),
                    resolve("recovery_12", 1), resolve("recovery_10", 1), listing()]
        self.compare(actions, hook=2, capacity=32)

    def test_registry_non_eviction_and_engine_rejection_sequence_effects(self):
        for capacity in (1, 2, 4):
            for hook in (0, 2):
                with self.subTest(capacity=capacity, hook=hook):
                    self.compare([
                        write("first"), write("bad", b"x", cas=0),
                        write("bad", b"x", cas=1), write("third", b"y", cas=2),
                        write("first", b"changed"), read("first"),
                        resolve("recovery_1"), write("after", b"z", cas=3), read(),
                    ], capacity=capacity, hook=hook)
        self.compare([
            write("cas_failure", b"x", cas=5), write("cas_failure", b"x", cas=0),
            resolve("recovery_2"), read(),
        ], hook=1)

    def test_recovery_overflow_precedes_engine_and_releases_pending_key(self):
        self.compare([write("x"), write("x", b"new"), read(), listing()],
                     sequence=MAX_U64, hook=1)
        self.compare([write("x"), write("x"), read(), write("new", b"x", cas=1),
                      resolve("recovery_18446744073709551615"), read()],
                     sequence=MAX_U64 - 1, hook=2)

    def test_authentication_and_dispatch_error_ordering(self):
        setup = [
            {"op": "identity.create_entity", "id": "bob"},
            {"op": "token.issue", "id": "bob_token", "entity": "bob"},
            {"op": "token.issue", "id": "orphan", "entity": "absent"},
            {"op": "token.issue", "id": "future", "entity": "alice",
             "issued_at": 100, "ttl": 20},
        ]
        self.compare([
            write("shared", token_id="missing", namespace_id="missing"),
            write("shared", token_id="orphan", namespace_id="missing"),
            write("shared", token_id="bob_token", namespace_id="missing"),
            write("shared", token_id="bob_token"),
            write("shared", path="/outside"),
            write("shared", token_id="future", now=0),
            write("shared", token_id="missing"),
            {"op": "identity.set_disabled", "entity": "alice", "disabled": True},
            write("shared"), read(token_id="missing"),
            {"op": "identity.set_disabled", "entity": "alice", "disabled": False},
            read(), {"op": "token.revoke", "id": "token_alice", "now": 0},
            read(), read(token_id="future", now=120),
        ], setup=setup)

    def test_policy_before_route_and_route_before_registry(self):
        self.compare([
            write("first"),
            {"op": "mount.unmount", "id": "root_secret"},
            write("first", path="/outside"), write("first"),
            {"op": "mount.mount", "id": "plugin_mount", "path": "/secret",
             "backend": "plugin", "plugin_id": "plugin"},
            write("first"), {"op": "policy.remove", "id": "app_rw"}, write("first"),
        ])

    def test_group_token_policy_union_missing_ids_and_sudo(self):
        setup = [
            {"op": "identity.create_entity", "id": "bob"},
            {"op": "identity.create_group", "id": "readers", "policies": ["reader", "ghost"]},
            {"op": "identity.add_entity_to_group", "entity": "bob", "group": "readers"},
            {"op": "policy.insert", "id": "reader",
             "rules": [{"path": "/secret", "capabilities": [1]}]},
            {"op": "policy.insert", "id": "writer",
             "rules": [{"path": "/secret", "capabilities": [2]}]},
            {"op": "token.issue", "id": "bob_token", "entity": "bob",
             "policies": ["writer", "writer", "absent"]},
        ]
        self.compare([
            write("bob_write", token_id="bob_token"), read(token_id="bob_token"),
            delete("bob_delete", token_id="bob_token"), listing(token_id="bob_token"),
            {"op": "policy.insert", "id": "sudo",
             "rules": [{"path": "/", "capabilities": [5]}]},
            {"op": "identity.attach_policy", "entity": "bob", "policy": "sudo"},
            delete("bob_delete", token_id="bob_token"), listing(token_id="bob_token"),
            {"op": "identity.set_disabled", "entity": "bob", "disabled": True},
            read(token_id="bob_token"),
        ], setup=setup)

    def test_namespace_storage_isolation_and_target_only_qualification(self):
        setup = [
            {"op": "namespace.create", "id": "team", "parent": "root"},
            {"op": "namespace.create", "id": "leaf", "parent": "team"},
            {"op": "mount.mount", "id": "leaf_mount", "namespace_id": "leaf", "path": "/secret"},
            {"op": "policy.insert", "id": "leaf_policy",
             "rules": [{"path": "/team/leaf/secret", "capabilities": [1, 2, 3, 4]}]},
            {"op": "identity.attach_policy", "entity": "alice", "policy": "leaf_policy"},
        ]
        self.compare([
            write("same", b"root"), write("same", b"leaf", namespace_id="leaf"),
            read(namespace_id="root"), read(namespace_id="leaf"),
            {"op": "namespace.disable", "id": "team"},
            read(namespace_id="leaf"), write("leaf2", b"leaf2", cas=1, namespace_id="leaf"),
            {"op": "namespace.seal_subtree", "id": "leaf"}, read(namespace_id="leaf"),
            read(namespace_id="root"),
        ], setup=setup, hook=2)

    def test_mount_longest_prefix_root_boundary_and_plugin_rejection(self):
        setup = [
            {"op": "policy.insert", "id": "sudo", "rules": [{"path": "/", "capabilities": [5]}]},
            {"op": "identity.attach_policy", "entity": "alice", "policy": "sudo"},
            {"op": "mount.mount", "id": "root_mount", "path": "/"},
            {"op": "mount.mount", "id": "deep", "path": "/secret/deep"},
        ]
        self.compare([
            write("root", b"root", path="/"), write("secret", b"secret", path="/secret"),
            write("deep", b"deep", path="/secret/deep/item"),
            write("boundary", b"boundary", path="/secrets/item"),
            read(path="/"), read(path="/secret"), read(path="/secret/deep/item"),
            read(path="/secrets/item"), {"op": "mount.set_enabled", "id": "deep", "enabled": False},
            read(path="/secret/deep/item"),
            {"op": "mount.mount", "id": "external", "path": "/external",
             "backend": "plugin", "plugin_id": "engine"},
            write("external", path="/external/item"),
        ], setup=setup)

    def test_full_64_byte_scoped_ids_and_cross_principal_unknowns(self):
        entity1, entity2 = "e" * 63 + "1", "e" * 63 + "2"
        token1, token2 = "t" * 63 + "1", "t" * 63 + "2"
        namespace_id, mount_id, request_id = "n" * 64, "m" * 64, "r" * 64
        setup = [
            {"op": "policy.insert", "id": "all", "rules": [{"path": "/", "capabilities": [5]}]},
            {"op": "namespace.create", "id": namespace_id, "parent": "root"},
            {"op": "mount.mount", "id": mount_id, "namespace_id": namespace_id, "path": "/secret"},
            {"op": "identity.create_entity", "id": entity1},
            {"op": "identity.create_entity", "id": entity2},
            {"op": "token.issue", "id": token1, "entity": entity1, "policies": ["all"]},
            {"op": "token.issue", "id": token2, "entity": entity2, "policies": ["all"]},
        ]
        self.compare([
            write(request_id, b"first", token_id=token1, namespace_id=namespace_id),
            write(request_id, b"second", cas=1, token_id=token2, namespace_id=namespace_id),
            read(token_id=token1, namespace_id=namespace_id),
            resolve("recovery_1", 2), resolve("recovery_2", 3),
            write(request_id, b"changed", token_id=token1, namespace_id=namespace_id),
            write(request_id, b"root", token_id=token1), read(token_id=token2),
        ], setup=setup, hook=2)

    def test_domain_boundaries_and_engine_path_expansion(self):
        for change in ({"request_id": ""}, {"request_id": "r" * 65},
                       {"token_id": ""}, {"token_id": "t" * 65},
                       {"namespace_id": ""}, {"namespace_id": "n" * 65},
                       {"path": ""}, {"path": "/secret/../x"},
                       {"path": "/secret/" + "x" * 1017}, {"value_hex": ""}):
            action = write("domain")
            action.update(change)
            with self.subTest(change=change):
                self.compare([action])
        long_path = "/secret/" + "x" * 1016
        setup = [
            {"op": "namespace.create", "id": "team", "parent": "root"},
            {"op": "policy.insert", "id": "all", "rules": [{"path": "/", "capabilities": [5]}]},
            {"op": "identity.attach_policy", "entity": "alice", "policy": "all"},
            {"op": "mount.mount", "id": "team_mount", "namespace_id": "team", "path": "/secret"},
        ]
        self.compare([write("root_long", path=long_path),
                      write("team_long", path=long_path, namespace_id="team"),
                      write("within", path="/secret/" + "x" * 990),
                      read(path="/secret/" + "x" * 990)], setup=setup)

    def test_seeded_serial_request_traces(self):
        rng = random.Random(0xBA05E2C0)
        cases = []
        for index in range(CORPUS_CASES["random_traces"]):
            actions = []
            for step in range(16):
                op = rng.choice(("read", "write", "delete", "list", "resolve"))
                if op == "resolve":
                    actions.append(resolve(f"recovery_{rng.randrange(1, 25)}", rng.randrange(1, 4)))
                    continue
                identifier = rng.choice([f"r{rng.randrange(6)}", "r" * 63 + str(rng.randrange(6))])
                action = dict(op=op, request_id=identifier,
                              path=rng.choice(("/secret/a", "/secret/b", "/secret/c", "/outside")),
                              now=rng.choice((0, 1, 2, 999, 1000, MAX_U64)))
                if rng.randrange(10) == 0:
                    action["token_id"] = "missing"
                if rng.randrange(20) == 0:
                    action["namespace_id"] = "missing"
                if op == "write":
                    action.update(value_hex=rng.randbytes(rng.randrange(1, 33)).hex(),
                                  cas=rng.choice((None, 0, 1, 2, MAX_U64)))
                if op == "read":
                    action["version"] = rng.choice((None, 0, 1, 2, MAX_U64))
                actions.append(action)
            cases.append(dict(actions=actions, capacity=rng.randrange(1, 9),
                              max_versions=rng.randrange(1, 5), hook=rng.randrange(3)))
        self.assertEqual(sum(len(case["actions"]) for case in cases),
                         CORPUS_CASES["random_trace_steps"])
        expected = self.oracle.batch(cases)
        for index, (case, want) in enumerate(zip(cases, expected)):
            with self.subTest(trace=index):
                options = {key: value for key, value in case.items() if key != "actions"}
                actual = NativeService(self.native, **options).run(case["actions"])
                self.assertEqual(actual, want)

    def test_seeded_configuration_and_request_composition(self):
        rng = random.Random(0xBA05E2C1)
        cases = []
        for index in range(CORPUS_CASES["configuration_traces"]):
            setup = [
                {"op": "identity.create_entity", "id": "bob"},
                {"op": "identity.create_group", "id": "group", "policies": ["extra", "missing"]},
                {"op": "identity.add_entity_to_group", "entity": "bob", "group": "group"},
                {"op": "policy.insert", "id": "extra", "rules": [
                    {"path": rng.choice(("/secret", "/secret/a", "/tenant/secret")),
                     "capabilities": sorted(set(rng.randrange(6) for _ in range(3)))}]},
                {"op": "token.issue", "id": "bob_token", "entity": "bob",
                 "policies": [rng.choice(("app_rw", "extra", "missing")) for _ in range(3)]},
                {"op": "namespace.create", "id": "tenant", "parent": "root"},
                {"op": "mount.mount", "id": "tenant_mount", "namespace_id": "tenant", "path": "/secret"},
                {"op": "identity.set_disabled", "entity": "bob", "disabled": rng.randrange(4) == 0},
                {"op": "mount.set_enabled", "id": "root_secret", "enabled": rng.randrange(4) != 0},
                {"op": "token.issue", "id": "bob_token", "entity": "bob",
                 "ttl": rng.choice((0, 10))},
            ]

            actions = []
            for step in range(8):
                op = rng.choice(("read", "write", "delete", "list"))
                action = dict(op=op, request_id=f"r{step % 5}",
                              token_id=rng.choice(("token_alice", "bob_token", "missing")),
                              namespace_id=rng.choice(("root", "tenant", "missing")),
                              path=rng.choice(("/secret/a", "/secret/b", "/outside")),
                              now=rng.randrange(6))
                if op == "write":
                    action.update(value_hex=rng.randbytes(rng.randrange(1, 17)).hex(),
                                  cas=rng.choice((None, 0, 1)))
                if op == "read":
                    action["version"] = rng.choice((None, 1, 2))
                actions.append(action)
            cases.append(dict(actions=actions, setup=setup, capacity=4,
                              max_versions=2, hook=rng.randrange(3)))
        self.assertEqual(sum(len(case["actions"]) for case in cases),
                         CORPUS_CASES["configuration_steps"])
        expected = self.oracle.batch(cases)
        for index, (case, want) in enumerate(zip(cases, expected)):
            with self.subTest(configuration=index):
                options = {key: value for key, value in case.items() if key not in ("actions", "setup")}
                actual = NativeService(self.native, **options).run(case["actions"], case["setup"])
                self.assertEqual(actual, want)

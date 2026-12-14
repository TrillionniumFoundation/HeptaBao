"""Actual original Rust SecretValue API and live pre-deallocation observations.

The complete unchanged domain crate (including JSON) is linked to the real pinned
zeroize dependency. Python only transports traces; constructors, Clone/clone_from,
Eq/PartialEq, immutable expose, moves, Debug and Drop execute in original Rust.
"""
from __future__ import annotations
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile

from hia.tests.secret_value_oracle_adapter import ADAPTER
from hia.tests.server_consistency_headers_dependencies import verified_dependencies as verify_serde_dependencies
from hia.tests.server_policy_constraints_oracle import verified_dependencies as verify_json_dependencies
from hia.tests.plugin_manifest_rust_oracle import verified_dependencies as verify_zeroize_dependencies

ROOT = Path(__file__).resolve().parents[2]
ORIGINALS = ("crates/heptabao-domain/src/lib.rs", "crates/heptabao-domain/src/json.rs",
             "crates/heptabao-domain/src/json_tests.rs",
             "crates/heptabao-domain/src/json_ha_response_tests.rs")
MANIFESTS = ("Cargo.lock", "Cargo.toml", "crates/heptabao-domain/Cargo.toml")


class SecretValueRustOracle:
    def __init__(self, *, rustc=None, dependencies=None, zeroize_dependencies=None,
                 serde_dependencies=None, root=None):
        selected = rustc or os.environ.get("HEPTABAO_RUSTC")
        deps = dependencies or os.environ.get("HEPTABAO_CONSTRAINTS_RUST_DEPS")
        zeroize = zeroize_dependencies or os.environ.get("HEPTABAO_PLUGIN_MANIFEST_DEPS")
        serde = serde_dependencies or os.environ.get("HEPTABAO_CONSISTENCY_HEADERS_DEPS")
        if not selected or not deps or not zeroize or not serde:
            raise RuntimeError("SecretValue oracle requires HEPTABAO_RUSTC, "
                               "HEPTABAO_CONSTRAINTS_RUST_DEPS, HEPTABAO_PLUGIN_MANIFEST_DEPS "
                               "and HEPTABAO_CONSISTENCY_HEADERS_DEPS")
        self.root = Path(root).resolve() if root is not None else ROOT
        self.rustc = Path(selected).resolve()
        self.rust_version = self._run([self.rustc, "--version"]).strip()
        if not self.rust_version.startswith("rustc 1.95.0 "):
            raise RuntimeError("Original SecretValue oracle requires Rust 1.95.0")
        deps, json_identity = verify_json_dependencies(deps, self.rustc)
        serde, serde_identity = verify_serde_dependencies(serde, self.rustc, deps)
        zeroize, zeroize_identity = verify_zeroize_dependencies(zeroize, self.rustc)
        self.temporary = tempfile.TemporaryDirectory(prefix="heptabao-secret-value-rust-")
        self.work = Path(self.temporary.name)
        try:
            self.source_snapshots = {name: (self.root / name).read_bytes() for name in ORIGINALS}
            self.manifest_snapshots = {name: (self.root / name).read_bytes() for name in MANIFESTS}
            self.adapter_source = Path(__file__).with_name("secret_value_oracle_adapter.py")
            self.adapter_bytes = self.adapter_source.read_bytes()
            self.wrapper_bytes = Path(__file__).read_bytes()
            self.written_sources = {}
            self._build(serde, zeroize, deps)
            self._verify_sources()
            self.identity = self._identity(json_identity, serde_identity, zeroize_identity)
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _run(command, *, timeout=60):
        result = subprocess.run([str(value) for value in command], capture_output=True,
                                text=True, timeout=timeout)
        if result.returncode:
            raise RuntimeError("Original SecretValue Rust command failed: " + repr(command)
                               + "\n" + result.stderr)
        return result.stdout

    def _write_source(self, path, raw):
        path.write_bytes(raw)
        self.written_sources[path] = raw

    def close(self):
        self.temporary.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *error):
        self.close()

    def _build(self, deps, zeroize, common):
        domain = self.work / "domain"
        domain.mkdir()
        for name, raw in self.source_snapshots.items():
            self._write_source(domain / Path(name).name, raw)
        self.common_flags = ["--edition=2024", "-C", "opt-level=2", "-A", "dead_code"]
        self.dependency_flags = [
            "--extern", "zeroize=" + str(zeroize / "libzeroize.rlib"),
            "--extern", "serde=" + str(deps / "libserde.rlib"),
            "--extern", "serde_json=" + str(deps / "libserde_json.rlib"),
            "-L", "dependency=" + str(deps), "-L", "dependency=" + str(zeroize),
            "-L", "dependency=" + str(common),
            "-L", "dependency=" + str(self.work)]
        self.library = self.work / "libheptabao_domain.rlib"
        self._run([self.rustc, *self.common_flags, "--crate-name", "heptabao_domain",
                   "--crate-type=rlib", domain / "lib.rs", *self.dependency_flags,
                   "-o", self.library])
        self._write_source(self.work / "main.rs", ADAPTER.encode())
        self.executable = self.work / "oracle"
        self._run([self.rustc, *self.common_flags, self.work / "main.rs",
                   *self.dependency_flags, "--extern", "heptabao_domain=" + str(self.library),
                   "-o", self.executable])

    def _verify_sources(self):
        if (any((self.root / name).read_bytes() != raw for name, raw in self.source_snapshots.items())
                or any((self.root / name).read_bytes() != raw for name, raw in self.manifest_snapshots.items())
                or any(path.read_bytes() != raw for path, raw in self.written_sources.items())
                or self.adapter_source.read_bytes() != self.adapter_bytes
                or Path(__file__).read_bytes() != self.wrapper_bytes):
            raise RuntimeError("Original SecretValue oracle sources changed during work")

    def _identity(self, json_identity, serde_identity, zeroize_identity):
        return {
            "schema": "heptabao.secret-value-original-rust-oracle.v1",
            "test_only": True,
            "rustc": self.rust_version,
            "rustc_sha256": sha256(self.rustc.read_bytes()).hexdigest(),
            "original_sources": [{"path": name, "bytes": len(raw), "sha256": sha256(raw).hexdigest()}
                                 for name, raw in self.source_snapshots.items()],
            "original_manifests": [{"path": name, "sha256": sha256(raw).hexdigest()}
                                   for name, raw in self.manifest_snapshots.items()],
            "original_business_functions_modified": False,
            "complete_domain_rlib": True,
            "original_secret_value_used": True,
            "json_dependencies": json_identity,
            "full_serde_dependencies": serde_identity,
            "zeroize_dependencies": zeroize_identity,
            "serde_extern": "actual locked serde with derive and its matching serde_core/serde_json",
            "adapter_sha256": sha256(ADAPTER.encode()).hexdigest(),
            "adapter_module_sha256": sha256(self.adapter_bytes).hexdigest(),
            "wrapper_module_sha256": sha256(self.wrapper_bytes).hexdigest(),
            "domain_rlib_sha256": sha256(self.library.read_bytes()).hexdigest(),
            "executable_sha256": sha256(self.executable.read_bytes()).hexdigest(),
            "compile_flags": self.common_flags,
            "observed_original_methods": ["new", "Clone::clone", "Clone::clone_from",
                                          "move by value", "expose", "len", "is_empty",
                                          "PartialEq::eq", "PartialEq::ne", "Debug::fmt", "Drop::drop"],
            "formatter_profiles": ["normal Debug", "alternate Debug"],
            "allocator_observer": {
                "external_to_unchanged_domain_crate": True,
                "uses_actual_System_allocator": True,
                "observes_initialized_logical_prefix_before_deallocation": True,
                "reads_freed_memory": False,
                "reads_spare_capacity": False,
                "allocates_inside_allocator_callbacks": False,
                "records_real_reallocation_if_any": True,
                "capacity_and_address_equivalence_claimed": False,
            },
            "constructor_failure_drop_is_observed_separately": True,
            "original_scope_exit_drop_observed": True,
            "hia_external_owned_abi_or_automatic_raii_equivalence_claimed": False,
            "transport_limits": {"actions_per_trace": 128, "watched_allocations": 512,
                                 "input_capacity": 4 * 1024 * 1024},
        }

    def batch(self, traces, *, timeout=30):
        """Run independent serial traces; every owner decision is actual Rust."""
        traces = list(traces)
        if not traces:
            return []
        self._verify_sources()
        wire = "".join(json.dumps(trace, separators=(",", ":")) + "\n" for trace in traces)
        result = subprocess.run([str(self.executable)], input=wire, capture_output=True,
                                text=True, timeout=timeout)
        self._verify_sources()
        if result.returncode:
            raise RuntimeError("Original SecretValue oracle failed:\n" + result.stderr)
        lines = result.stdout.splitlines()
        if len(lines) != len(traces):
            raise RuntimeError("Original SecretValue oracle returned an incomplete trace batch")
        values = [json.loads(line) for line in lines]
        for value in values:
            if "transport_error" in value:
                raise RuntimeError("SecretValue test transport: " + value["transport_error"])
        return values

    def run(self, actions, *, timeout=30):
        return self.batch([{"actions": list(actions)}], timeout=timeout)[0]

    def run_original_tests(self):
        """Execute all unmodified tests in the complete original domain crate."""
        self._verify_sources()
        executable = self.work / "original-domain-tests"
        self._run([self.rustc, *self.common_flags, "--test", self.work / "domain/lib.rs",
                   *self.dependency_flags, "-o", executable])
        output = self._run([executable])
        self._verify_sources()
        self.identity["original_test_binary_sha256"] = sha256(executable.read_bytes()).hexdigest()
        self.identity["original_test_output_sha256"] = sha256(output.encode()).hexdigest()
        return output

"""Test-only full original Rust ServiceCore and all nine dependency crates.

Complete domain/SecretValue, zeroize, identity, KV, mount, namespace, operator,
policy, telemetry and token implementations remain real. Adapters only provide
typed inputs, call public setup methods and observe serial traces. Every service
decision executes the unchanged original method. Initial recovery sequence is
an explicit test boundary injection, not a public product operation.
"""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile

from hia.tests.service_core_oracle_adapter import ADAPTER, OPERATOR_OBSERVER
from hia.tests.server_policy_constraints_oracle import verified_dependencies as verify_json_dependencies
from hia.tests.plugin_manifest_rust_oracle import verified_dependencies as verify_zeroize_dependencies

ROOT = Path(__file__).resolve().parents[2]
DEPENDENCIES = ("identity", "kv-engine", "mount-router", "namespace", "operator-api",
                "policy", "telemetry", "token")
ORIGINALS = ("crates/heptabao-service-core/src/lib.rs", "crates/heptabao-domain/src/lib.rs",
             "crates/heptabao-domain/src/json.rs",
             *(f"crates/heptabao-{name}/src/lib.rs" for name in DEPENDENCIES))
MANIFESTS = ("Cargo.lock", "Cargo.toml", "crates/heptabao-service-core/Cargo.toml",
             "crates/heptabao-domain/Cargo.toml",
             *(f"crates/heptabao-{name}/Cargo.toml" for name in DEPENDENCIES))
MAIN = '#[path = "service_with_adapter.rs"]\nmod original;\nfn main() { original::oracle_main(); }\n'


class ServiceCoreRustOracle:
    def __init__(self, *, rustc=None, dependencies=None, zeroize_dependencies=None):
        selected = rustc or os.environ.get("HEPTABAO_RUSTC")
        deps = dependencies or os.environ.get("HEPTABAO_CONSTRAINTS_RUST_DEPS")
        zeroize = zeroize_dependencies or os.environ.get("HEPTABAO_PLUGIN_MANIFEST_DEPS")
        if not selected or not deps or not zeroize:
            raise RuntimeError("ServiceCore oracle requires HEPTABAO_RUSTC, "
                               "HEPTABAO_CONSTRAINTS_RUST_DEPS and HEPTABAO_PLUGIN_MANIFEST_DEPS")
        self.rustc = Path(selected).resolve()
        self.rust_version = self._run([self.rustc, "--version"]).strip()
        if not self.rust_version.startswith("rustc 1.95.0 "):
            raise RuntimeError("Original ServiceCore oracle requires Rust 1.95.0")
        deps, json_identity = verify_json_dependencies(deps, self.rustc)
        zeroize, zeroize_identity = verify_zeroize_dependencies(zeroize, self.rustc)
        self.temporary = tempfile.TemporaryDirectory(prefix="heptabao-service-core-rust-")
        self.work = Path(self.temporary.name)
        try:
            self.source_snapshots = {name: (ROOT / name).read_bytes() for name in ORIGINALS}
            self.manifest_snapshots = {name: (ROOT / name).read_bytes() for name in MANIFESTS}
            self.adapter_source = ROOT / "hia/tests/service_core_oracle_adapter.py"
            self.adapter_source_bytes = self.adapter_source.read_bytes()
            self.written_sources = {}
            self._build(deps, zeroize)
            self._verify_sources()
            self.identity = self._identity(deps, json_identity, zeroize_identity)
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _run(command, *, timeout=90):
        result = subprocess.run([str(value) for value in command], capture_output=True,
                                text=True, timeout=timeout)
        if result.returncode:
            raise RuntimeError("Original ServiceCore Rust command failed: " + repr(command)
                               + "\n" + result.stderr)
        return result.stdout

    def _write_source(self, path, raw):
        path.write_bytes(raw)
        self.written_sources[path] = raw

    def close(self):
        self.temporary.cleanup()

    def _build(self, deps, zeroize):
        domain = self.work / "domain"
        domain.mkdir()
        self._write_source(domain / "lib.rs", self.source_snapshots[ORIGINALS[1]])
        self._write_source(domain / "json.rs", self.source_snapshots[ORIGINALS[2]])
        self.common_flags = ["--edition=2024", "-C", "opt-level=2", "-A", "dead_code"]
        self.library_flags = [
            "--extern", "zeroize=" + str(zeroize / "libzeroize.rlib"),
            "--extern", "serde=" + str(deps / "libserde_core.rlib"),
            "--extern", "serde_json=" + str(deps / "libserde_json.rlib"),
            "-L", "dependency=" + str(deps), "-L", "dependency=" + str(zeroize),
            "-L", "dependency=" + str(self.work)]
        self.libraries = {}
        library = self.work / "libheptabao_domain.rlib"
        self._run([self.rustc, *self.common_flags, "--crate-name", "heptabao_domain",
                   "--crate-type=rlib", domain / "lib.rs", *self.library_flags, "-o", library])
        self.libraries["heptabao_domain"] = library
        self.library_flags += ["--extern", "heptabao_domain=" + str(library)]
        for name in DEPENDENCIES:
            crate = "heptabao_" + name.replace("-", "_")
            source = self.source_snapshots[f"crates/heptabao-{name}/src/lib.rs"]
            if name == "operator-api":
                source += OPERATOR_OBSERVER.encode()
            path = self.work / (crate + ".rs")
            self._write_source(path, source)
            library = self.work / ("lib" + crate + ".rlib")
            self._run([self.rustc, *self.common_flags, "--crate-name", crate,
                       "--crate-type=rlib", path, *self.library_flags, "-o", library])
            self.libraries[crate] = library
            self.library_flags += ["--extern", crate + "=" + str(library)]
        self.service_original = self.work / "service_original.rs"
        self._write_source(self.service_original, self.source_snapshots[ORIGINALS[0]])
        self._write_source(self.work / "service_with_adapter.rs",
                           self.source_snapshots[ORIGINALS[0]] + ADAPTER.encode())
        self._write_source(self.work / "main.rs", MAIN.encode())
        self.executable = self.work / "oracle"
        self._run([self.rustc, *self.common_flags, self.work / "main.rs",
                   *self.library_flags, "-o", self.executable])

    def _verify_sources(self):
        if (any((ROOT / name).read_bytes() != raw for name, raw in self.source_snapshots.items())
                or any((ROOT / name).read_bytes() != raw for name, raw in self.manifest_snapshots.items())
                or any(path.read_bytes() != raw for path, raw in self.written_sources.items())
                or self.adapter_source.read_bytes() != self.adapter_source_bytes):
            raise RuntimeError("Original ServiceCore source changed during oracle work")

    def _identity(self, deps, json_identity, zeroize_identity):
        return {
            "schema": "heptabao.service-core-original-rust-oracle.v1", "test_only": True,
            "rustc": self.rust_version,
            "rustc_sha256": sha256(self.rustc.read_bytes()).hexdigest(),
            "original_sources": [{"path": name, "bytes": len(raw),
                                  "sha256": sha256(raw).hexdigest(), "copied_in_full": True}
                                 for name, raw in self.source_snapshots.items()],
            "original_manifests": [{"path": name, "sha256": sha256(raw).hexdigest()}
                                   for name, raw in self.manifest_snapshots.items()],
            "original_business_functions_modified": False,
            "complete_original_dependency_crates": list(self.libraries),
            "original_secret_value_used": True, "complete_domain_rlib": True,
            "dependency_rlibs": {name: sha256(path.read_bytes()).hexdigest()
                                 for name, path in self.libraries.items()},
            "json_dependencies": json_identity, "zeroize_dependencies": zeroize_identity,
            "serde_extern_alias": {"name": "serde", "real_crate": "serde_core",
                                   "artifact_sha256": sha256((deps / "libserde_core.rlib").read_bytes()).hexdigest()},
            "adapter_sha256": sha256(ADAPTER.encode()).hexdigest(),
            "operator_readonly_observer_sha256": sha256(OPERATOR_OBSERVER.encode()).hexdigest(),
            "adapter_file_sha256": sha256(self.adapter_source_bytes).hexdigest(),
            "main_sha256": sha256(MAIN.encode()).hexdigest(),
            "executable_sha256": sha256(self.executable.read_bytes()).hexdigest(),
            "transport": "serial JSON traces; bytes encoded as hexadecimal",
            "original_unbounded_stores_retained": True,
            "original_noop_and_failonce_hooks_used": True,
            "always_fail_hook_is_explicit_external_fault_input": True,
            "initial_recovery_sequence_is_test_boundary_injection": True,
            "setup_return_values_compared": False, "python_business_decisions": False,
            "original_secret_lifecycle_equivalence_claimed": False,
        }

    def run(self, actions, setup=(), *, capacity=256, max_versions=4, hook=0,
            sequence=0, fixture=True):
        """Run one original-state trace; no Python business decisions.

        Actions use op read/write/delete/list/resolve, request_id, token_id,
        namespace_id, path, now and operation-specific version/cas/value_hex.
        resolve uses reference and resolution 1..3. Defaults token_alice/root,
        path /secret/app and now=0 are transport conveniences.
        The result has init_status, fixture_statuses, initial, setup and
        observations. Each setup/observation includes complete observed state.
        """
        return self.batch([{"actions": list(actions), "setup": list(setup),
                            "capacity": capacity, "max_versions": max_versions,
                            "hook": hook, "sequence": sequence, "fixture": fixture}])[0]

    def batch(self, cases):
        if type(cases) not in (list, tuple) or not 1 <= len(cases) <= 4096:
            raise ValueError("ServiceCore oracle batch requires 1..4096 trace objects")
        wire = "\n".join(json.dumps(case, ensure_ascii=True, separators=(",", ":"))
                         for case in cases) + "\n"
        result = subprocess.run([str(self.executable)], input=wire, capture_output=True,
                                text=True, timeout=30)
        if result.returncode:
            raise RuntimeError("Original ServiceCore oracle failed: " + result.stderr)
        rows = result.stdout.splitlines()
        if len(rows) != len(cases):
            raise RuntimeError("Original ServiceCore oracle returned incomplete traces")
        return [json.loads(row) for row in rows]

    def run_original_tests(self):
        executable = self.work / "original-service-core-tests"
        self._run([self.rustc, *self.common_flags, "--test", self.service_original,
                   *self.library_flags, "-o", executable])
        result = self._run([executable, "--test-threads=1"], timeout=15)
        self._verify_sources()
        self.identity["original_test_binary_sha256"] = sha256(executable.read_bytes()).hexdigest()
        self.identity["original_test_output_sha256"] = sha256(result.encode()).hexdigest()
        return result

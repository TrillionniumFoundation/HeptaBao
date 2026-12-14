"""Prepare a portable, source-bound original Rust journal oracle.

This is a build/test dependency. It does not replace a production implementation.
The producer identity stays byte-for-byte unchanged when its products are copied.
The separate CI job exports the finished manifest digest for its consumer.
"""
from pathlib import Path
from hashlib import sha256
import argparse
import json
import os
import re
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "heptabao.journal.rust-oracle-portable.v1"


def digest(raw):
    return sha256(raw).hexdigest()


def regular_bytes(path, *, allow_build_hardlinks=False):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or (info.st_nlink != 1 and not allow_build_hardlinks):
        raise ValueError("Oracle artifact must be a regular, unlinked file: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns
    ):
        raise ValueError("Oracle artifact changed while being read: " + str(path))
    return raw


def identity(path):
    raw = regular_bytes(path)
    return {"bytes": len(raw), "sha256": digest(raw)}


def checkout_identity(repo):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(repo), *args], text=True, timeout=15).strip()
    if git("status", "--porcelain", "--untracked-files=all"):
        raise ValueError("Prepare the original oracle from a clean, frozen candidate checkout")
    commit, tree = git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")
    if not all(re.fullmatch(r"[0-9a-f]{40}", value) for value in (commit, tree)):
        raise ValueError("Expected complete Git commit and tree identities")
    return {"commit": commit, "tree": tree}


def write_new(path, raw):
    with path.open("xb") as output:
        output.write(raw)


def prepare(repo, rustc, work, output, registry_cache=None):
    repo, rustc = repo.resolve(), rustc.resolve()
    work, output = work.absolute(), output.absolute()
    for target in (work, output):
        if target == repo or repo in target.parents:
            raise ValueError("Oracle work and artifacts must stay outside the source checkout")
        if target.exists() or target.is_symlink():
            raise FileExistsError(target)
    if work == output or work in output.parents or output in work.parents:
        raise ValueError("Oracle work and artifact directories must be separate")
    before = checkout_identity(repo)
    compiler = identity(rustc)
    version = subprocess.check_output([str(rustc), "--version"], text=True, timeout=5).strip()
    verbose = subprocess.check_output([str(rustc), "-vV"], text=True, timeout=5)
    if not version.startswith("rustc 1.98.0 "):
        raise ValueError("The full original journal crate requires pinned Rust 1.98.0")
    work.mkdir(mode=0o700, parents=True)
    output.mkdir(mode=0o700, parents=True)
    started = time.monotonic()
    receipt = {"schema": "heptabao.journal.oracle-preparation.v1", "checkout": before,
               "status": "RUNNING", "rustc": compiler, "rustc_version": version,
               "rustc_verbose_version": verbose}
    try:
        helper = repo / "hia/tests/journal_rust_oracle.py"
        wire = repo / "hia/tests/fixtures/journal_wire_oracle.rs"
        helper_raw, wire_raw = regular_bytes(helper), regular_bytes(wire)
        copied_helper = work / "journal_rust_oracle.py"
        write_new(copied_helper, helper_raw)
        write_new(work / "durable_journal_rust_oracle.rs", wire_raw)
        cache = registry_cache.resolve() if registry_cache else work / "registry-archives"
        command = [sys.executable, "-B", str(copied_helper), "--repo", str(repo),
                   "--rustc", str(rustc), "--registry-cache", str(cache), "--label", "portable"]
        receipt["command"] = command
        with (output / "preparation-build.log").open("xb") as log:
            completed = subprocess.run(command, cwd=work,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                stdout=log, stderr=subprocess.STDOUT, check=False)
        receipt["returncode"] = completed.returncode
        if completed.returncode:
            raise RuntimeError("Original Rust oracle preparation failed; inspect preparation-build.log")
        producer_raw = regular_bytes(work / "oracle-identity.json")
        producer = json.loads(producer_raw)
        if producer.get("status") != "ORIGINAL_RUST_METHODS_COMPILED_AND_REGRESSIONS_PASSED":
            raise ValueError("The original backend preparation did not finish")
        if producer.get("original_backend_tests_passed") != 3:
            raise ValueError("All three original backend regressions must pass")
        if producer["rustc"]["sha256"] != compiler["sha256"] or producer["rustc"]["bytes"] != compiler["bytes"]:
            raise ValueError("The original Rust compiler changed")
        if producer["rustc_version"] != version or producer["rustc_verbose_version"] != verbose:
            raise ValueError("The original Rust compiler version changed")
        if identity(rustc) != compiler or checkout_identity(repo) != before:
            raise ValueError("The compiler or candidate checkout changed during preparation")
        if regular_bytes(helper) != helper_raw or regular_bytes(wire) != wire_raw:
            raise ValueError("The oracle builder or wire adapter changed during preparation")
        write_new(output / "producer-identity.json", producer_raw)
        products = {"executable": "durable-journal-rust-oracle", "rlib": "original-durable-service.rlib",
                    "compiled_backend": "original-backend-with-observation-bridge.rs",
                    "wire_adapter": "durable_journal_rust_oracle.rs", "builder": "journal_rust_oracle.py"}
        artifacts = {}
        for name, filename in products.items():
            expected = producer[name]
            source = Path(expected["path"]).resolve()
            if work not in source.parents:
                raise ValueError("A build product escaped its owned work directory: " + name)
            # Cargo can hardlink its own deps and top-level rlib. The copied
            # portable product is a new, single-link file in either case.
            raw = regular_bytes(source, allow_build_hardlinks=True)
            if len(raw) != expected["bytes"] or digest(raw) != expected["sha256"]:
                raise ValueError("Build product differs from the unchanged producer receipt: " + name)
            write_new(output / filename, raw)
            artifacts[name] = {"path": filename, "bytes": len(raw), "sha256": digest(raw)}
        # Copy diagnostic logs with explicit identities; they are not executable inputs.
        logs = []
        for index, command_record in enumerate(producer["commands"]):
            source = Path(command_record["log"]["path"]).resolve()
            if work not in source.parents:
                raise ValueError("A producer log escaped its owned work directory")
            raw = regular_bytes(source)
            if len(raw) != command_record["log"]["bytes"] or digest(raw) != command_record["log"]["sha256"]:
                raise ValueError("A producer command log changed")
            filename = f"original-command-{index}.log"
            write_new(output / filename, raw)
            logs.append({"path": filename, "bytes": len(raw), "sha256": digest(raw)})
        manifest = {"schema": SCHEMA, "checkout": before,
            "producer_identity": {"path": "producer-identity.json", "bytes": len(producer_raw),
                                  "sha256": digest(producer_raw)},
            "artifacts": artifacts, "command_logs": logs,
            "preparer": {"path": "hia/tools/prepare_journal_oracle.py", **identity(Path(__file__))},
            "paths_relocated": True, "producer_identity_rewritten": False}
        manifest_raw = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
        write_new(output / "portable-manifest.json", manifest_raw)
        receipt.update({"status": "PASS", "manifest_sha256": digest(manifest_raw),
                        "original_source_file_count": len(producer["original_source_identities"]),
                        "original_backend_tests_passed": producer["original_backend_tests_passed"]})
        github_output = os.environ.get("GITHUB_OUTPUT")
        if github_output:
            with open(github_output, "a", encoding="utf-8") as stream:
                stream.write("manifest_sha256=" + digest(manifest_raw) + "\n")
        print(json.dumps(receipt, sort_keys=True), flush=True)
        return manifest
    except BaseException as exc:
        receipt.update({"status": "FAIL", "error_type": type(exc).__name__, "error": str(exc)})
        raise
    finally:
        receipt["elapsed_seconds"] = time.monotonic() - started
        write_new(output / "preparation.json", (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--rustc", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--registry-cache", type=Path)
    args = parser.parse_args()
    prepare(args.repo, args.rustc, args.work, args.output, args.registry_cache)


if __name__ == "__main__":
    main()

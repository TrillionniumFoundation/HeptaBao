"""Build test-only, Cargo.lock-matched Rust SHA/HMAC crates from release bytes.

Fetching is explicit. Each crates.io release archive must match Cargo.lock's
SHA-256 before extraction; every extracted file is checked against that archive
before and after compilation. The build uses the original library sources and
generic-array build script, with the normal selected features for Linux x86_64.
No replacement digest, MAC, or value implementation is supplied.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import subprocess
import tarfile
import tomllib
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "heptabao.integrity-oracle-dependencies.v1"
# In dependency order: name, version, feature union, normal dependencies,
# build dependencies. Optional OID, assembly and foreign crypto are not enabled.
PINS = (
    ("version_check", "0.9.5", (), (), ()),
    ("typenum", "1.20.1", (), (), ()),
    ("generic-array", "0.14.7", ("more_lengths",), ("typenum",), ("version_check",)),
    ("cfg-if", "1.0.4", (), (), ()),
    ("cpufeatures", "0.2.17", (), (), ()),
    ("subtle", "2.6.1", (), (), ()),
    ("block-buffer", "0.10.4", (), ("generic-array",), ()),
    ("crypto-common", "0.1.7", ("std",), ("generic-array", "typenum"), ()),
    ("digest", "0.10.7", ("default", "core-api", "block-buffer", "mac", "subtle", "std", "alloc"),
     ("block-buffer", "crypto-common", "subtle"), ()),
    ("sha2", "0.10.9", ("default", "std"), ("cfg-if", "cpufeatures", "digest"), ()),
    ("hmac", "0.12.1", (), ("digest",), ()),
    ("keccak", "0.1.6", (), (), ()),
    ("sha3", "0.10.9", ("default", "std"), ("digest", "keccak"), ()),
)


def run(command, *, cwd=None, env=None, timeout=180):
    result = subprocess.run([str(v) for v in command], cwd=cwd, env=env,
                            capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError("Integrity dependency command failed: " + repr(command) + "\n" + result.stderr)
    return result.stdout


def compiler_identity(rustc):
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise RuntimeError("Integrity oracle dependency recipe requires Linux x86_64")
    identity = run([rustc, "--version"]).strip()
    if not identity.startswith("rustc 1.95.0 "):
        raise RuntimeError("Integrity oracle requires Rust 1.95.0")
    return identity


def artifact_name(name):
    return "lib" + name.replace("-", "_") + ".rlib"


def locked_packages():
    packages = {(v["name"], v["version"]): v for v in tomllib.loads((ROOT/"Cargo.lock").read_text())["package"]}
    selected = {}
    for name, version, *_ in PINS:
        package = packages.get((name, version))
        if package is None or package.get("source") != "registry+https://github.com/rust-lang/crates.io-index":
            raise RuntimeError("Integrity dependency disagrees with Cargo.lock: " + name)
        selected[name] = package
    return selected


def source_files(archive, name, version, checksum):
    raw = archive.read_bytes()
    if sha256(raw).hexdigest() != checksum:
        raise RuntimeError("Release archive checksum mismatch: " + name)
    prefix = name + "-" + version
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        for item in tar.getmembers():
            path = PurePosixPath(item.name)
            if path.is_absolute() or ".." in path.parts or not path.parts or path.parts[0] != prefix:
                raise RuntimeError("Unexpected release archive member: " + item.name)
            if item.isdir():
                continue
            if not item.isfile() or len(path.parts) < 2:
                raise RuntimeError("Nonregular release archive member: " + item.name)
            relative = str(PurePosixPath(*path.parts[1:]))
            if relative in files:
                raise RuntimeError("Duplicate release archive file: " + relative)
            stream = tar.extractfile(item)
            if stream is None:
                raise RuntimeError("Unreadable release archive file: " + relative)
            files[relative] = stream.read()
    manifest = tomllib.loads(files["Cargo.toml"].decode())
    if (manifest["package"]["name"], manifest["package"]["version"]) != (name, version):
        raise RuntimeError("Release archive manifest identity mismatch: " + name)
    return files, manifest


def verify_source(directory, files):
    actual = set()
    for path in directory.rglob("*"):
        if path.is_symlink():
            raise RuntimeError("Symlink in integrity dependency source")
        if path.is_file():
            relative = path.relative_to(directory).as_posix()
            actual.add(relative)
            if relative not in files or path.read_bytes() != files[relative]:
                raise RuntimeError("Integrity dependency source bytes changed: " + relative)
    if actual != set(files):
        raise RuntimeError("Integrity dependency source file coverage mismatch")


def build_dependencies(output, rustc, sources, *, fetch=False):
    rustc = Path(rustc).resolve()
    identity = compiler_identity(rustc)
    output, sources = Path(output).resolve(), Path(sources).resolve()
    if output == sources or output in sources.parents or sources in output.parents:
        raise ValueError("Dependency artifacts and source archives require separate directories")
    if output.exists() and any(output.iterdir()):
        raise ValueError("Dependency artifact output must be new or empty")
    output.mkdir(parents=True, exist_ok=True)
    sources.mkdir(parents=True, exist_ok=True)
    packages = locked_packages()
    receipts = {}
    for name, version, features, dependencies, build_dependencies_ in PINS:
        checksum = packages[name]["checksum"]
        url = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
        archive = sources/(name + "-" + version + ".crate")
        if not archive.exists():
            if not fetch:
                raise RuntimeError("Missing pinned archive; use --fetch explicitly: " + str(archive))
            with urllib.request.urlopen(url, timeout=60) as response:
                raw = response.read()
            if sha256(raw).hexdigest() != checksum:
                raise RuntimeError("Fetched archive checksum mismatch: " + name)
            archive.write_bytes(raw)
        files, manifest = source_files(archive, name, version, checksum)
        source = sources/(name + "-" + version)
        if not source.exists():
            source.mkdir()
            for relative, raw in files.items():
                destination = source/relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(raw)
        verify_source(source, files)
        generated = output/(name + "-build")
        generated.mkdir()
        edition = manifest["package"].get("edition", "2015")
        env = dict(os.environ, RUSTC=str(rustc), OUT_DIR=str(generated),
                   CARGO_MANIFEST_DIR=str(source), TARGET="x86_64-unknown-linux-gnu",
                   HOST="x86_64-unknown-linux-gnu", OPT_LEVEL="2", PROFILE="release",
                   CARGO_PKG_NAME=name, CARGO_PKG_VERSION=version,
                   CARGO_PKG_VERSION_MAJOR=version.split(".")[0],
                   CARGO_PKG_VERSION_MINOR=version.split(".")[1],
                   CARGO_PKG_VERSION_PATCH=version.split(".")[2],
                   CARGO_CFG_TARGET_ARCH="x86_64", CARGO_CFG_TARGET_OS="linux",
                   CARGO_CFG_TARGET_ENV="gnu", CARGO_CFG_TARGET_POINTER_WIDTH="64")
        for feature in features:
            env["CARGO_FEATURE_" + feature.upper().replace("-", "_")] = "1"
        flags = []
        build = manifest["package"].get("build", "build.rs" if "build.rs" in files else False)
        if build:
            command = [rustc, "--edition=" + edition, source/build,
                       "-L", "dependency=" + str(output), "-o", generated/"build-script"]
            for dependency in build_dependencies_:
                command += ["--extern", dependency.replace("-", "_") + "=" + str(output/artifact_name(dependency))]
            run(command, env=env, cwd=source)
            directives = run([generated/"build-script"], env=env, cwd=source)
            (generated/"build-output.txt").write_text(directives)
            for line in directives.splitlines():
                if line.startswith("cargo:rustc-cfg="):
                    flags += ["--cfg", line.partition("=")[2]]
                elif line.startswith("cargo:rustc-check-cfg="):
                    flags += ["--check-cfg", line.partition("=")[2]]
        artifact = output/artifact_name(name)
        command = [rustc, "--crate-name", name.replace("-", "_"), "--crate-type=rlib",
                   "--edition=" + edition, "-C", "opt-level=2", source/manifest.get("lib", {}).get("path", "src/lib.rs"),
                   "-L", "dependency=" + str(output), "-o", artifact]
        for feature in features:
            command += ["--cfg", 'feature="' + feature + '"']
        for dependency in dependencies:
            command += ["--extern", dependency.replace("-", "_") + "=" + str(output/artifact_name(dependency))]
        run(command + flags, env=env, cwd=source)
        verify_source(source, files)
        receipts[name] = {"version": version, "archive_url": url, "cargo_lock_checksum": checksum,
                          "archive_sha256": sha256(archive.read_bytes()).hexdigest(),
                          "features": list(features), "dependencies": list(dependencies),
                          "build_dependencies": list(build_dependencies_), "edition": edition,
                          "source_files": {key: sha256(raw).hexdigest() for key, raw in sorted(files.items())},
                          "artifact_sha256": sha256(artifact.read_bytes()).hexdigest()}
        print("Built", name, version, flush=True)
    receipt = {"schema": SCHEMA, "test_only": True, "rustc": identity,
               "target": "x86_64-unknown-linux-gnu", "crates": receipts}
    (output/"dependencies.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    return receipt


def verified_dependencies(path, rustc):
    path = Path(path).resolve()
    identity = compiler_identity(rustc)
    receipt = json.loads((path/"dependencies.json").read_text())
    if (receipt.get("schema"), receipt.get("test_only"), receipt.get("rustc"), receipt.get("target")) != (
            SCHEMA, True, identity, "x86_64-unknown-linux-gnu"):
        raise RuntimeError("Integrity dependency receipt/compiler mismatch")
    packages = locked_packages()
    if set(receipt["crates"]) != {row[0] for row in PINS}:
        raise RuntimeError("Integrity dependency receipt crate coverage mismatch")
    for name, version, features, dependencies, build_dependencies_ in PINS:
        item = receipt["crates"][name]
        if (item["version"], item["features"], item["dependencies"], item["build_dependencies"],
            item["archive_sha256"], item["cargo_lock_checksum"]) != (
                version, list(features), list(dependencies), list(build_dependencies_),
                packages[name]["checksum"], packages[name]["checksum"]):
            raise RuntimeError("Integrity dependency identity mismatch: " + name)
        if sha256((path/artifact_name(name)).read_bytes()).hexdigest() != item["artifact_sha256"]:
            raise RuntimeError("Integrity dependency artifact changed: " + name)
    return path, receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    parser.add_argument("--sources", required=True)
    parser.add_argument("--rustc", required=True)
    parser.add_argument("--fetch", action="store_true")
    args = parser.parse_args()
    build_dependencies(args.output, args.rustc, args.sources, fetch=args.fetch)


if __name__ == "__main__":
    main()

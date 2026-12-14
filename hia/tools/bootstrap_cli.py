"""Rebuild and qualify the pinned native HIA compiler for standalone CLI builds.

Linux x86-64 CI bootstrap, from a newly fetched or existing clean pinned source:

    python -B -m hia.tools.toolchain fetch --path ../toolchain/Hepta
    python -B -m hia.tools.bootstrap_cli --output ../cli-bootstrap

After success, use ../cli-bootstrap/compiler.bin as HEPTABAO_HIA_COMPILER and
../cli-bootstrap/cold.json as HEPTABAO_HIA_COLD_REPORT. The default output also
retains the complete cold source export, nested qualification and receipts.

This deliberately runs upstream replay_hia_selfhost_cold.cold_replay, including
the real hosted seed bootstrap, all qualification families, B1/B2/B3 identity
and changed-source generations. It consumes no preexisting seed or successor.
Only a completed matching full cold qualification can publish compiler.bin.
CPython, GNU ld, libc, Linux and hardware remain declared bootstrap inputs.
No subset report, prebuilt-image download or unqualified-seed fallback exists.
The upstream 180-second qualification and 3-second cleanup limits are retained.
Explicit --reuse-compiler and --reuse-cold-report instead admit an existing
complete qualification, including its actual retained nested report. This mode
is recorded as reuse, never as a fresh rebuild. CI needs neither reuse option.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import platform

from hia.tools.toolchain import HEPTA_COMMIT, load_toolchain, verify_toolchain


def _read_nested_evidence(source_cold, result, *, reused):
    """Use a byte-bound retained copy; never rewrite the original cold report."""
    declared = Path(result["nested_report"]).resolve()
    retained = source_cold.parent / "nested-qualification.json"
    selected = retained if reused and retained.exists() else declared
    raw = selected.read_bytes()
    if sha256(raw).hexdigest() != result["nested_report_sha256"]:
        raise ValueError("Retained nested qualification hash differs from the cold report")
    return selected, raw


def _publish_completed(output, toolchain, *, reuse_compiler=None, reuse_cold_report=None):
    """Admit the actual cold evidence before exposing a compiler selection."""
    from tools.build_hia_json_preflight import admit_cold_build, current_sources

    reused = reuse_compiler is not None or reuse_cold_report is not None
    if reused and (reuse_compiler is None or reuse_cold_report is None):
        raise ValueError("Compiler and complete cold report must both be supplied for reuse")
    cold = output / "cold.json"
    source_cold = Path(reuse_cold_report).resolve() if reused else cold
    generated = (Path(reuse_compiler).resolve() if reused else
                 output / "cold.cold" / "qualification.evidence" / "B3.image.bin")
    cold_bytes, compiler_bytes = source_cold.read_bytes(), generated.read_bytes()
    sources = admit_cold_build(compiler_bytes, cold_bytes)
    result = json.loads(cold_bytes)
    declared_nested = Path(result["nested_report"]).resolve()
    if not reused and declared_nested != (output / "cold.cold" / "qualification.json").resolve():
        raise ValueError("Cold replay nested report is not the retained bootstrap evidence")
    nested, nested_bytes = _read_nested_evidence(source_cold, result, reused=reused)
    nested_result = json.loads(nested_bytes)
    if (sha256(nested_bytes).hexdigest() != result["nested_report_sha256"]
            or nested_result.get("status") != "SELF_HOSTED_FIXED_CORE_PASS"
            or nested_result.get("source_manifest") != sources
            or not nested_result.get("checks")
            or any(value is not True for value in nested_result["checks"].values())
            or [row["produced_sha256"] for row in nested_result["generations"]] != result["generation_sha256"]):
        raise ValueError("Retained nested qualification does not match the complete cold report")
    verify_toolchain(toolchain)
    if current_sources() != sources:
        raise ValueError("Pinned compiler source changed before compiler publication")
    compiler = output / "compiler.bin"
    receipt_path = output / "bootstrap.json"
    retained_nested = output / "nested-qualification.json"
    if compiler.exists() or receipt_path.exists() or retained_nested.exists():
        raise FileExistsError("A bootstrap compiler or receipt already exists")
    receipt = {
        "schema": "heptabao.hia.cli-bootstrap.v1",
        "status": "PINNED_COLD_COMPILER_QUALIFIED",
        "toolchain_commit": HEPTA_COMMIT,
        "toolchain": str(toolchain),
        "qualification_mode": "reused-complete-cold" if reused else "fresh-source-cold",
        "compiler": str(compiler),
        "compiler_origin": str(generated),
        "compiler_sha256": sha256(compiler_bytes).hexdigest(),
        "cold_report": str(cold),
        "cold_report_origin": str(source_cold),
        "cold_report_sha256": sha256(cold_bytes).hexdigest(),
        "nested_report_sha256": result["nested_report_sha256"],
        "nested_report": str(retained_nested),
        "nested_report_origin": str(nested),
        "nested_report_declared_origin": str(declared_nested),
        "nested_checks_passed": len(nested_result["checks"]),
        "nested_checks_total": len(nested_result["checks"]),
        "profile": result["profile"],
        "source_files": len(sources),
        "cold_checks": result["checks"],
        "generation_sha256": result["generation_sha256"],
        "modified_generation_sha256": result["modified_generation_sha256"],
        "bootstrap_inputs": result["isolation"]["shared_host_dependencies"],
        "qualified_image_is_hosted_seed": False,
        "preexisting_image_used": reused,
        "fallback_used": False,
        "environment": {"HEPTABAO_HIA_COMPILER": str(compiler),
                        "HEPTABAO_HIA_COLD_REPORT": str(cold)},
    }
    created = []
    try:
        files = [(compiler, compiler_bytes), (retained_nested, nested_bytes)]
        if reused:
            files.append((cold, cold_bytes))
        files.append((receipt_path, (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode()))
        for path, data in files:
            with path.open("xb") as stream:
                created.append(path)
                stream.write(data)
            path.chmod(0o400)
            if path.read_bytes() != data:
                raise ValueError("Bootstrap publication readback differs")
        if (cold.read_bytes() != cold_bytes or source_cold.read_bytes() != cold_bytes
                or generated.read_bytes() != compiler_bytes or nested.read_bytes() != nested_bytes
                or current_sources() != sources):
            raise ValueError("Cold compiler inputs changed before publication completed")
        verify_toolchain(toolchain)
    except BaseException:
        for path in reversed(created):
            path.unlink()
        raise
    return receipt


def bootstrap_cli(output, *, toolchain=None, reuse_compiler=None, reuse_cold_report=None):
    """Run source-only cold replay, or explicitly admit a prior complete run."""
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        raise ValueError("HIA CLI bootstrap requires Linux x86-64")
    root = load_toolchain(toolchain)
    requested = Path(output).expanduser().absolute()
    if any(path.is_symlink() for path in (requested, *requested.parents)):
        raise ValueError("Bootstrap output cannot use symbolic links")
    destination = requested.resolve()
    if destination.exists():
        raise FileExistsError("Bootstrap requires a new output directory")
    reused = reuse_compiler is not None or reuse_cold_report is not None
    if reused and (reuse_compiler is None or reuse_cold_report is None):
        raise ValueError("Compiler and complete cold report must both be supplied for reuse")
    destination.mkdir(parents=True, mode=0o700)
    if reused:
        return _publish_completed(destination, root, reuse_compiler=reuse_compiler,
                                  reuse_cold_report=reuse_cold_report)
    from tools.replay_hia_selfhost_cold import cold_replay
    result = cold_replay(destination / "cold.json")
    if result.get("status") != "COLD_SELFHOST_REPLAY_PASS":
        raise RuntimeError("Complete pinned cold replay failed; no compiler was published. "
                           f"Retained evidence: {destination / 'cold.json'}")
    return _publish_completed(destination, root)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--toolchain", type=Path)
    parser.add_argument("--reuse-compiler", type=Path)
    parser.add_argument("--reuse-cold-report", type=Path)
    args = parser.parse_args(argv)
    try:
        receipt = bootstrap_cli(args.output, toolchain=args.toolchain, reuse_compiler=args.reuse_compiler,
                                reuse_cold_report=args.reuse_cold_report)
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps({"status": receipt["status"], "qualification_mode": receipt["qualification_mode"],
                      "environment": receipt["environment"],
                      "compiler_sha256": receipt["compiler_sha256"],
                      "cold_report_sha256": receipt["cold_report_sha256"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

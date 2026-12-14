"""Build the source-bound standalone Linux x86-64 HeptaBao kernel filter.

An admitted, source-matched HIA compiler emits the complete ELF using its
existing selfhost_exec transport. Python verifies inputs and owns build files;
the delivered binary needs no Python, Rust, libc, linker, or dynamic loader.
It is a bounded domain/lifecycle command filter, not the HeptaBao network server.

The process accepts no arguments. One stdin request is HBAOCMD1 followed by
little-endian u32 operation, A length, B length, reserved zero, then A and B.
Operations 1/2 validate an identifier/path in A (B must be empty); operations
3/4 compute path-prefix matching/relative offset using A and B. Operation 5
accepts the lease module's exact 32-byte request and 32-byte lifecycle record.
Operation 6 accepts the token module's 32-byte request and 40-byte record;
operation 7 accepts the retention coordinator's 64-byte request and 80-byte record.
Operation 8 accepts the exact 80-byte HBPTM001 policy-time request in A and
requires empty B. Its payload is the complete 32-byte time result. The command
initializes that result to zero, so any core wire or business error returns
the original core status and 32 zero bytes. No clock is sampled by this filter.
The response is HBAORES1 followed by little-endian u32 core status and payload
length, then the payload (empty for domain, complete records/results otherwise).
Core errors have successful transport exit zero.
Invalid envelopes, oversized input and I/O errors exit 2/3/4 respectively;
unexpected arguments exit 64. Invalid envelopes produce no response. The
existing upstream transport owns stdin/stdout syscalls and a 1 MiB input cap.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import tempfile

from hia.tools.native import _load_sources
from hia.tools.toolchain import HEPTA_COMMIT, REPOSITORY_ROOT, load_toolchain, verify_toolchain

SOURCES = tuple(REPOSITORY_ROOT / "hia" / "src" / name
                for name in ("command.hepta", "domain.hepta", "lease.hepta",
                             "token.hepta", "retention.hepta", "server_policy_time.hepta"))
REQUEST_MAGIC = b"HBAOCMD1"
RESPONSE_MAGIC = b"HBAORES1"
INPUT_LIMIT = 1 << 20


def _function(source, name):
    start = source.index(f"fn {name}(")
    end = source.index("\nend\n", start) + len("\nend\n")
    return source[start:end]


def _check_lease_admission(command_source, lease_source):
    """Keep the embedded borrowed-region admission byte-bound to its owner.

    The outer command proves both payloads are exactly 32 bytes, then copies
    them into the syscall transport's larger buffers. Only the two descriptor
    length checks become >=32. All field checks and business calls stay exact.
    The source files are never modified by this build-time consistency check.
    """
    expected = _function(lease_source, "transition")
    expected = expected.replace("fn transition(", "fn command_lease_transition(", 1)
    for name in ("request_len_1", "record_len_2"):
        before = f"compare.eq({name},record_size_3)"
        if expected.count(before) != 1:
            raise ValueError("Lease admission source changed; review the command adapter")
        expected = expected.replace(before, f"compare.ge({name},record_size_3)", 1)
    actual = _function(command_source, "command_lease_transition")
    if actual != expected:
        raise ValueError("Command lease admission no longer matches the original HIA transition")


def _check_record_admission(command_source, module_source, name):
    expected = _function(module_source, f"{name}_transition")
    expected = expected.replace(f"fn {name}_transition(", f"fn command_{name}_transition(", 1)
    for length, size in (("request_length", "request_size"), ("record_length", "record_size")):
        before = f"compare.eq({length},{size})"
        if expected.count(before) != 1:
            raise ValueError(f"{name} admission source changed; review the command adapter")
        expected = expected.replace(before, f"compare.ge({length},{size})", 1)
    if _function(command_source, f"command_{name}_transition") != expected:
        raise ValueError(f"Command {name} admission no longer matches the original HIA transition")


def _check_policy_time_admission(command_source, time_source):
    """Bind the complete time wire and apply functions to their shared owner.

    The command envelope admits exactly 80 request bytes before copying them
    into a larger transport buffer. Only wire's descriptor check becomes
    >=80; apply only redirects that admission call. All original field checks,
    error ordering and business operations remain byte-for-byte identical.
    """
    wire = _function(time_source, "server_policy_time_wire")
    length_check = "compare.eq(v0,v1)"
    request_size = '  v1:usize = const() {"value":80}\n'
    if wire.count(length_check) != 1 or wire.count(request_size) != 1:
        raise ValueError("Policy time wire source changed; review the command adapter")
    wire = wire.replace("fn server_policy_time_wire(", "fn command_server_policy_time_wire(", 1)
    wire = wire.replace(length_check, "compare.ge(v0,v1)", 1)
    apply = _function(time_source, "server_policy_time_apply")
    admission_call = '{"function":"server_policy_time_wire"}'
    result_size = '  v2:usize = const() {"value":32}\n'
    if (apply.count(admission_call) != 1 or apply.count(result_size) != 1
            or apply.count("compare.ge(v1,v2)") != 1):
        raise ValueError("Policy time apply source changed; review the command adapter")
    apply = apply.replace("fn server_policy_time_apply(", "fn command_server_policy_time_apply(", 1)
    apply = apply.replace(admission_call, '{"function":"command_server_policy_time_wire"}', 1)
    for name, expected in (("wire", wire), ("apply", apply)):
        if _function(command_source, "command_server_policy_time_" + name) != expected:
            raise ValueError(f"Command policy time {name} admission no longer matches the original HIA function")


def _require_source_identity(raw_sources, identities):
    expected = [{"path": str(path), "sha256": sha256(raw).hexdigest(), "bytes": len(raw)}
                for path, raw in raw_sources.items()]
    if identities != expected:
        raise ValueError("Linked CLI sources differ from the captured admission inputs")


def build_cli(output, *, compiler=None, cold_report=None, toolchain=None, sources=None):
    """Produce one new output directory after complete native compilation."""
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        raise ValueError("The standalone kernel filter requires Linux x86-64")
    root = load_toolchain(toolchain)
    compiler = compiler or os.environ.get("HEPTABAO_HIA_COMPILER")
    cold_report = cold_report or os.environ.get("HEPTABAO_HIA_COLD_REPORT")
    if compiler is None or cold_report is None:
        raise ValueError("An explicit HIA compiler and matching complete cold report are required; "
                         "set HEPTABAO_HIA_COMPILER and HEPTABAO_HIA_COLD_REPORT or pass both paths")
    compiler, cold_report = Path(compiler).resolve(), Path(cold_report).resolve()
    destination = Path(output).resolve()
    if destination.exists():
        raise FileExistsError("CLI output directory already exists; no files were replaced")
    selected = tuple(Path(source).resolve() for source in (SOURCES if sources is None else sources))
    if len(selected) != 6:
        raise ValueError("CLI build requires command, domain, lease, token, retention and policy time sources in that order")
    raw_sources = {path: path.read_bytes() for path in selected}
    _check_lease_admission(raw_sources[selected[0]].decode(), raw_sources[selected[2]].decode())
    for index, name in ((3, "token"), (4, "retention")):
        _check_record_admission(raw_sources[selected[0]].decode(), raw_sources[selected[index]].decode(), name)
    _check_policy_time_admission(raw_sources[selected[0]].decode(), raw_sources[selected[5]].decode())
    compiler_bytes, cold_bytes = compiler.read_bytes(), cold_report.read_bytes()
    from hepta.hia_agent_assembly import render_assembly
    from hepta.hia_program import verify_program
    from tools.build_hia_json_preflight import admit_cold_build, current_sources
    from tools.qualify_hia_selfhost import compile_stage
    from tools.qualify_hia_selfhost_cli import inspect_executable
    admitted = admit_cold_build(compiler_bytes, cold_bytes)
    checked, identities = _load_sources(selected)
    _require_source_identity(raw_sources, identities)
    document = checked.as_dict()
    first = document["functions"][0]
    if (first["name"] != "command" or [p["type"] for p in first["params"]] != ["readbuf", "mutbuf", "mutbuf"]
            or first["returns"] != ["u32"] or "exports" in document):
        raise ValueError("CLI source does not provide the fixed three-buffer command entry")
    document["module"] = "selfhost_exec"
    linked = verify_program(document)
    assembly = render_assembly(linked).encode()
    with tempfile.TemporaryDirectory(prefix="heptabao-hia-cli-build-") as temporary:
        work = Path(temporary)
        captured_compiler = work / "compiler.image.bin"
        captured_compiler.write_bytes(compiler_bytes)
        image, receipt = compile_stage(work, "heptabao-command", captured_compiler, assembly,
                                       output_extension=".elf")
        executable_bytes = image.read_bytes()
        inspection = inspect_executable(executable_bytes)
        # Compilation runs the captured HIA compiler, never a seed fallback.
        if (compiler.read_bytes() != compiler_bytes or cold_report.read_bytes() != cold_bytes
                or any(path.read_bytes() != before for path, before in raw_sources.items())
                or current_sources() != admitted):
            raise ValueError("Native CLI build inputs changed before publication")
        verify_toolchain(root)
        report = {
            "schema": "heptabao.hia.kernel-cli-build.v1",
            "status": "NATIVE_KERNEL_CLI_BUILT",
            "toolchain_commit": HEPTA_COMMIT,
            "compiler_sha256": sha256(compiler_bytes).hexdigest(),
            "cold_report_sha256": sha256(cold_bytes).hexdigest(),
            "cold_source_manifest_sha256": sha256(json.dumps(admitted, sort_keys=True,
                                                              separators=(",", ":")).encode()).hexdigest(),
            "application_sources": identities,
            "linked_core_sha256": linked.sha256,
            "linked_assembly_sha256": sha256(assembly).hexdigest(),
            "executable": inspection,
            "native_compile_receipt": receipt,
            "transport": {"owner": "Hepta selfhost_exec",
                          "source": "tools/hia_selfhost_cli.py",
                          "source_sha256": admitted["tools/hia_selfhost_cli.py"],
                          "input_limit": INPUT_LIMIT, "output_limit": INPUT_LIMIT,
                          "workspace_bytes": INPUT_LIMIT,
                          "exit_codes": {"success": 0, "invalid_envelope": 2, "capacity": 3,
                                         "io_or_mmap_failure": 4, "unexpected_argument": 64},
                          "sigpipe": "inherited; a closed output pipe may terminate with SIGPIPE"},
            "commands": {"1": "id_validate", "2": "path_validate", "3": "path_matches_prefix",
                         "4": "path_relative_offset", "5": "single_record_lease_transition",
                         "6": "single_record_token_transition", "7": "backup_coordinator_transition",
                         "8": "server_policy_time_apply"},
            "policy_time_command": {"operation": 8, "request_bytes": 80, "b_bytes": 0,
                                    "result_bytes": 32, "error_result": "32 zero bytes",
                                    "clock_sampling": False,
                                    "backing_output_minimum": 80, "backing_workspace_minimum": 32,
                                    "staged_request_tail": "output bytes 48..79 cleared after core return"},
            "request": "HBAOCMD1 + little-endian u32(op,a_bytes,b_bytes,0) + a + b",
            "response": "HBAORES1 + little-endian u32(core_status,payload_bytes) + payload",
            "claims": {"application_dispatch_and_validation_in_hia": True,
                       "native_hia_compiler_executed": True, "hosted_build_and_file_custody": True,
                       "runtime_python_required": False, "runtime_rust_required": False,
                       "runtime_libc_required": False, "external_linker_used": False,
                       "fallback_used": False, "network_service_implemented": False,
                       "persistent_store_implemented": False, "full_heptabao_rewrite_complete": False},
        }
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.mkdir(mode=0o700)
        created = []
        try:
            for name, data, mode in (
                ("heptabao-kernel", executable_bytes, 0o500),
                ("program.hepta", assembly, 0o400),
                ("build.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode(), 0o400),
            ):
                path = destination / name
                with path.open("xb") as stream:
                    created.append(path)
                    stream.write(data)
                path.chmod(mode)
                if path.read_bytes() != data:
                    raise ValueError("Native CLI publication readback differs")
        except BaseException:
            for path in reversed(created):
                path.unlink()
            destination.rmdir()
            raise
    return destination / "heptabao-kernel"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--compiler", type=Path)
    parser.add_argument("--cold-report", type=Path)
    parser.add_argument("--toolchain", type=Path)
    args = parser.parse_args(argv)
    print(build_cli(args.output, compiler=args.compiler, cold_report=args.cold_report, toolchain=args.toolchain))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

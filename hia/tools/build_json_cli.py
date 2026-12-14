"""Build source-bound standalone Linux x86-64 raw JSON Reject or LastWins decoders.

The admitted HIA compiler emits the complete ELF with the existing selfhost_exec
transport. Its first HIA function consumes one raw JSON document from stdin and
returns the actual HIADATA1 arena on stdout. Python only owns build inputs and
publication; it never decodes the application payload or generates host code.

The fixed process profile is 512 KiB input, 8192 value nodes and value depth 32
(root zero). Input, output and workspace are separate 1 MiB syscall-transport
buffers. The command requires output >=983104 and workspace >=131072 before
writing. It uses those buffers directly, with no HIA allocation. LastWins admits
all input syntax and values before compacting the final retained tree in HIA.
After parsing and any compaction,
it clears the workspace and the unpublished output tail on success, or both
entire buffers on error. A failed entry precheck changes neither output buffer.
This dedicated process adapter is not the general atomic domain_json_decode
API: its internal working output may change before a parse failure is returned.

Exit 0 writes one arena; syntax/Unicode errors and Reject duplicates exit 2, profile or
capacity errors exit 3, I/O/mmap errors exit 4, and arguments exit 64. All parse
and profile failures write no stdout. An I/O failure can follow a partial write.
Number and literal ranges in HIADATA1 refer to the original stdin bytes, which
the caller must retain. This does not materialize a foreign Value or implement
the network service or its larger JSON profiles. LastWins and Reject are
separate fixed-policy binaries; the existing default remains Reject.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import tempfile

from hia.tools.build_cli import _require_source_identity
from hia.tools.native import _load_sources
from hia.tools.toolchain import HEPTA_COMMIT, REPOSITORY_ROOT, load_toolchain, verify_toolchain

SOURCES = tuple(REPOSITORY_ROOT / "hia" / "src" / name
                for name in ("json_command.hepta", "domain_json_parser.hepta"))
LASTWINS_SOURCES = tuple(REPOSITORY_ROOT / "hia" / "src" / name for name in (
    "json_lastwins_command.hepta", "domain_json_parser.hepta",
    "domain_json_lastwins_parser.hepta", "domain_json_lastwins_compact.hepta"))
COMPACTION_FUNCTIONS = tuple("domain_json_lastwins_" + name for name in (
    "load", "store", "copy_forward", "zero", "key_compare", "init", "sort", "mark",
    "map", "records", "pool", "compact"))
PARSER_SOURCE = "examples/hia_bootstrap/agent_data_json.hepta"
TRANSPORT_LIMIT = 1 << 20
INPUT_LIMIT = 524288
NODE_LIMIT = 8192
DEPTH_LIMIT = 32
OUTPUT_MINIMUM = 983104
WORKSPACE_MINIMUM = 131072


def _parser_binding(upstream, actual):
    """Check the frozen parser is exactly the pinned upstream name adaptation."""
    header = b"hia-asm.v1 hepta.hia.program.v8 agent_data_json\n"
    replacement = b"hia-asm.v1 hepta.hia.program.v8 heptabao_domain_json_parser\n"
    if not upstream.startswith(header) or upstream.count(header) != 1:
        raise ValueError("Pinned JSON parser header changed; review parser provenance")
    expected = upstream.replace(header, replacement, 1)
    remap = {}
    for index in range(15):
        name = f"f{index}".encode()
        renamed = f"domain_json_parser_{index}".encode()
        expected, declarations = re.subn(rb"(?m)^fn " + name + rb"\(",
                                         b"fn " + renamed + b"(", expected)
        if declarations != 1:
            raise ValueError("Pinned JSON parser functions changed; review parser provenance")
        expected = expected.replace(b'"function":"' + name + b'"',
                                    b'"function":"' + renamed + b'"')
        remap[name.decode()] = renamed.decode()
    if actual != expected:
        raise ValueError("Frozen JSON parser differs from its pinned upstream name adaptation")
    return {"upstream_path": PARSER_SOURCE,
            "upstream_sha256": sha256(upstream).hexdigest(),
            "upstream_bytes": len(upstream),
            "adapted_sha256": sha256(actual).hexdigest(),
            "adapted_bytes": len(actual), "function_renames": remap,
            "module_rename": ["agent_data_json", "heptabao_domain_json_parser"],
            "other_changes": False}


def _lastwins_parser_binding(base, actual):
    """Bind the two complete parser clones and their exact decoded-key hook."""
    clones = []
    expected = b"hia-asm.v1 hepta.hia.program.v8 heptabao_domain_json_lastwins_parser\n\n"
    for source, target, old_call, new_call in (
        ("domain_json_parser_0", "domain_json_lastwins_parse",
         "domain_json_parser_5", "domain_json_lastwins_preflight"),
        ("domain_json_parser_5", "domain_json_lastwins_preflight",
         "domain_json_parser_9", "domain_json_lastwins_admit_key"),
    ):
        matches = re.findall(rb"(?ms)^fn " + source.encode() + rb"\(.*?^end\n", base)
        if len(matches) != 1:
            raise ValueError("LastWins requires its exact frozen base parser functions")
        original = matches[0]
        renamed = original.replace(b"fn " + source.encode() + b"(",
                                   b"fn " + target.encode() + b"(", 1)
        call = b'"function":"' + old_call.encode() + b'"'
        if renamed.count(call) != 1:
            raise ValueError("LastWins parser clone call site changed")
        renamed = renamed.replace(call, b'"function":"' + new_call.encode() + b'"', 1)
        expected += renamed
        clones.append({"source_function": source, "new_function": target,
                       "original_sha256": sha256(original).hexdigest(),
                       "new_sha256": sha256(renamed).hexdigest(),
                       "call_redirect": {old_call: new_call}, "call_occurrences": 1})
    hook = (b"fn domain_json_lastwins_admit_key(input:readbuf,keys:mutbuf,state:mutbuf,slots:u64,scope:u64,start:u64) -> (u64) effects(read,write,trap) entry(entry)\n"
            b"block entry(input:readbuf,keys:mutbuf,state:mutbuf,slots:u64,scope:u64,start:u64)\n"
            b'  accepted:u64 = const() {"value":0}\n  ret(accepted)\nend\n')
    expected += b"\n" + hook
    if actual != expected:
        raise ValueError("LastWins parser differs from its exact frozen clone and key hook")
    return {"base_sha256": sha256(base).hexdigest(),
            "adapted_sha256": sha256(actual).hexdigest(), "adapted_bytes": len(actual),
            "clones": clones, "admit_key_sha256": sha256(hook).hexdigest(),
            "all_input_values_validated_before_compaction": True}


def _require_fixed_entry(document, duplicate_policy="Reject"):
    if duplicate_policy not in {"Reject", "LastWins"}:
        raise ValueError("JSON CLI duplicate policy must be Reject or LastWins")
    expected = [f"domain_json_parser_{i}" for i in range(15)]
    if duplicate_policy == "LastWins":
        expected += ["domain_json_lastwins_parse", "domain_json_lastwins_preflight",
                     "domain_json_lastwins_admit_key", *COMPACTION_FUNCTIONS]
    first = document["functions"][0]
    if (first["name"] != "command"
            or [p["type"] for p in first["params"]] != ["readbuf", "mutbuf", "mutbuf"]
            or first["returns"] != ["u32"] or "exports" in document
            or [f["name"] for f in document["functions"][1:]] != expected):
        raise ValueError("JSON CLI requires its exact fixed-policy three-buffer source graph")
    for function in document["functions"]:
        if set(function["effects"]) - {"read", "write", "trap"}:
            raise ValueError("JSON CLI must use only its fixed transport buffers")
        for block in function["blocks"]:
            for operation in block["ops"]:
                if operation["op"].startswith(("owner.", "alloc.", "loan.")):
                    raise ValueError("JSON CLI must not allocate or create local owner loans")


def build_json_cli(output, *, compiler=None, cold_report=None, toolchain=None, sources=None,
                   duplicate_policy="Reject"):
    """Publish a new directory only after an admitted compiler emits a real ELF."""
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        raise ValueError("The standalone JSON decoder requires Linux x86-64")
    if duplicate_policy not in {"Reject", "LastWins"}:
        raise ValueError("JSON CLI duplicate policy must be Reject or LastWins")
    root = load_toolchain(toolchain)
    compiler = compiler or os.environ.get("HEPTABAO_HIA_COMPILER")
    cold_report = cold_report or os.environ.get("HEPTABAO_HIA_COLD_REPORT")
    if compiler is None or cold_report is None:
        raise ValueError("An explicit HIA compiler and matching complete cold report are required; "
                         "set HEPTABAO_HIA_COMPILER and HEPTABAO_HIA_COLD_REPORT or pass both paths")
    compiler, cold_report = Path(compiler).resolve(), Path(cold_report).resolve()
    destination = Path(output).resolve()
    if destination.exists():
        raise FileExistsError("JSON CLI output directory already exists; no files were replaced")
    defaults = LASTWINS_SOURCES if duplicate_policy == "LastWins" else SOURCES
    selected = tuple(Path(source).resolve() for source in (defaults if sources is None else sources))
    if len(selected) != len(defaults) or len(set(selected)) != len(defaults):
        raise ValueError("JSON CLI build requires its complete fixed-policy source order")
    raw_sources = {path: path.read_bytes() for path in selected}
    upstream_path = root / PARSER_SOURCE
    upstream_bytes = upstream_path.read_bytes()
    parser_binding = _parser_binding(upstream_bytes, raw_sources[selected[1]])
    lastwins_binding = (_lastwins_parser_binding(raw_sources[selected[1]], raw_sources[selected[2]])
                       if duplicate_policy == "LastWins" else None)
    executable_name = "heptabao-json-lastwins" if duplicate_policy == "LastWins" else "heptabao-json"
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
    _require_fixed_entry(document, duplicate_policy)
    document["module"] = "selfhost_exec"
    linked = verify_program(document)
    assembly = render_assembly(linked).encode()
    with tempfile.TemporaryDirectory(prefix="heptabao-hia-json-cli-build-") as temporary:
        work = Path(temporary)
        captured_compiler = work / "compiler.image.bin"
        captured_compiler.write_bytes(compiler_bytes)
        image, receipt = compile_stage(work, executable_name, captured_compiler, assembly,
                                       output_extension=".elf")
        executable_bytes = image.read_bytes()
        inspection = inspect_executable(executable_bytes)
        if (compiler.read_bytes() != compiler_bytes or cold_report.read_bytes() != cold_bytes
                or any(path.read_bytes() != before for path, before in raw_sources.items())
                or upstream_path.read_bytes() != upstream_bytes or current_sources() != admitted):
            raise ValueError("Native JSON CLI build inputs changed before publication")
        verify_toolchain(root)
        report = {
            "schema": "heptabao.hia.json-cli-build.v1",
            "status": "NATIVE_JSON_CLI_BUILT",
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
            "parser_binding": parser_binding,
            "lastwins_parser_binding": lastwins_binding,
            "transport": {"owner": "Hepta selfhost_exec",
                          "source": "tools/hia_selfhost_cli.py",
                          "source_sha256": admitted["tools/hia_selfhost_cli.py"],
                          "input_limit": TRANSPORT_LIMIT, "output_limit": TRANSPORT_LIMIT,
                          "workspace_bytes": TRANSPORT_LIMIT,
                          "exit_codes": {"success": 0, "invalid_json_or_duplicate": 2,
                                         "profile_or_capacity": 3, "io_or_mmap_failure": 4,
                                         "unexpected_argument": 64},
                          "sigpipe": "inherited; a closed output pipe may terminate with SIGPIPE"},
            "json_profile": {"duplicate_key_policy": duplicate_policy, "input_limit": INPUT_LIMIT,
                             "node_limit": NODE_LIMIT, "value_depth_limit": DEPTH_LIMIT,
                             "root_depth": 0, "output_minimum": OUTPUT_MINIMUM,
                             "workspace_minimum": WORKSPACE_MINIMUM,
                             "maximum_arena_bytes": OUTPUT_MINIMUM,
                             "input": "raw JSON UTF-8 bytes",
                             "output": "HIADATA1 arena; original input retained by caller for numeric/literal ranges",
                             "dynamic_hia_allocations": 0,
                             "entry_precheck_failure": "neither output nor workspace is modified",
                             "parse_failure": "output and workspace are cleared; stdout is empty",
                             "success_cleanup": "workspace and unpublished output tail are cleared",
                             "general_atomic_decoder_api": False},
            "claims": {"application_json_decoding_in_hia": True,
                       "frozen_parser_exact_upstream_name_adaptation": True,
                       "native_hia_compiler_executed": True, "hosted_build_and_file_custody": True,
                       "runtime_python_required": False, "runtime_rust_required": False,
                       "runtime_libc_required": False, "external_linker_used": False,
                       "fallback_used": False, "network_service_implemented": False,
                       "last_wins_implemented": duplicate_policy == "LastWins", "foreign_value_materialization": False,
                       "full_heptabao_rewrite_complete": False},
        }
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.mkdir(mode=0o700)
        created = []
        try:
            for name, data, mode in (
                (executable_name, executable_bytes, 0o500),
                ("program.hepta", assembly, 0o400),
                ("build.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode(), 0o400),
            ):
                path = destination / name
                with path.open("xb") as stream:
                    created.append(path)
                    stream.write(data)
                path.chmod(mode)
                if path.read_bytes() != data:
                    raise ValueError("Native JSON CLI publication readback differs")
        except BaseException:
            for path in reversed(created):
                path.unlink()
            destination.rmdir()
            raise
    return destination / executable_name


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--compiler", type=Path)
    parser.add_argument("--cold-report", type=Path)
    parser.add_argument("--toolchain", type=Path)
    parser.add_argument("--duplicate-policy", choices=("Reject", "LastWins"), default="Reject")
    args = parser.parse_args(argv)
    print(build_json_cli(args.output, compiler=args.compiler, cold_report=args.cold_report,
                         toolchain=args.toolchain, duplicate_policy=args.duplicate_policy))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

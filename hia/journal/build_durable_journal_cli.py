"""Build the fixed journal session using cold-compiled HIA policy and encoders.

No assembler, object copier, external linker, or preassembled transport template
participates. Python checks source custody and passes the policy image to the
native HIA encoder; HIA emits the transport, resolves labels and authors ELF.
"""
from pathlib import Path
from hashlib import sha256
import argparse
import importlib.util
import json
import os
import struct
import sys

ROOT = Path(__file__).resolve().parent
MAGIC = int.from_bytes(b'HIAJRN01', 'little')


def sha(raw):
    return sha256(raw).hexdigest()


def source_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def build(output, *, toolchain, compiler, cold_report, repo, policy_root=ROOT):
    sys.path.insert(0, str(repo))
    from hia.tools.toolchain import load_toolchain, verify_toolchain
    selected = load_toolchain(toolchain)
    from tools.build_hia_json_preflight import admit_cold_build, current_sources
    from tools.qualify_hia_selfhost import compile_stage, invoke
    from tools.qualify_hia_selfhost_cli import inspect_executable
    from hepta.hia_agent_assembly import _parse_assembly_document, render_assembly
    from hepta.hia_program import verify_program

    output, compiler, cold_report, policy_root = [Path(p).resolve()
        for p in (output, compiler, cold_report, policy_root)]
    if output.exists():
        raise FileExistsError(output)
    source_paths = [policy_root / 'generate_durable_journal.py',
                    policy_root / 'durable_journal_policy.hepta',
                    ROOT / 'generate_durable_journal_transport.py',
                    ROOT / 'durable_journal_transport_program.py',
                    ROOT / 'durable_journal_transport.hepta',
                    Path(__file__).resolve()]
    pins = {p: p.read_bytes() for p in [compiler, cold_report, *source_paths]}
    admitted = admit_cold_build(pins[compiler], pins[cold_report])

    def custody():
        if any(p.read_bytes() != raw for p, raw in pins.items()):
            raise ValueError('Journal compiler, report or application source changed')
        if current_sources() != admitted:
            raise ValueError('Journal complete cold source closure changed')
        verify_toolchain(selected)

    policy_source_path = policy_root / 'durable_journal_policy.hepta'
    policy_author = source_module('journal_policy_regeneration', policy_root / 'generate_durable_journal.py')
    if '\n'.join(policy_author.code).encode() != pins[policy_source_path]:
        raise ValueError('Journal policy is not the exact authoring output')
    transport_author = source_module('journal_transport_regeneration', ROOT / 'generate_durable_journal_transport.py')
    transport_text, authoring = transport_author.generate(
        policy_root / 'generate_durable_journal.py', ROOT / 'durable_journal_transport_program.py')
    if transport_text.encode() != pins[ROOT / 'durable_journal_transport.hepta']:
        raise ValueError('Journal HIA transport is not the exact symbolic authoring output')

    full_document = _parse_assembly_document(pins[policy_source_path])
    original = verify_program(full_document)
    functions = full_document['functions']
    entries = [fn for fn in functions if fn['name'] == 'durable_journal_step']
    if len(entries) != 1:
        raise ValueError('Journal needs one actual policy step entry')
    ordered = [*entries, *(fn for fn in functions if fn['name'] != 'durable_journal_step')]
    if sorted(ordered, key=lambda f: f['name']) != sorted(functions, key=lambda f: f['name']):
        raise ValueError('Policy source functions changed during entry reordering')
    policy = verify_program({'schema': 'hepta.hia.program.v8', 'module': 'durable_journal_policy',
                             'functions': ordered})
    transport_document = _parse_assembly_document(pins[ROOT / 'durable_journal_transport.hepta'])
    if transport_document['functions'][0]['name'] != 'durable_journal_transport_pack':
        raise ValueError('HIA transport packer must be its native entry')
    transport = verify_program(transport_document)
    custody()
    output.mkdir(mode=0o700)
    policy_source = render_assembly(policy).encode()
    transport_source = render_assembly(transport).encode()
    (output / 'policy-input.hepta').write_bytes(policy_source)
    (output / 'transport-input.hepta').write_bytes(transport_source)
    policy_image, policy_receipt = compile_stage(output, 'policy', compiler, policy_source)
    custody()
    transport_image, transport_receipt = compile_stage(output, 'transport', compiler, transport_source)
    custody()
    policy_raw = policy_image.read_bytes()
    frame = struct.pack('<QQ', MAGIC, len(policy_raw)) + policy_raw
    result, raw = invoke(output, 'native-pack', transport_image, frame)
    count = result.get('core_u32')
    if result.get('status') != 'returned' or not isinstance(count, int) or not 0 < count <= len(raw):
        raise ValueError('Native HIA transport encoder refused: ' + repr(result))
    image = raw[:count]
    inspection = inspect_executable(image)
    policy_at = len(image) - len(policy_raw)
    if policy_at < 176 or policy_at % 16 or image[policy_at:] != policy_raw:
        raise ValueError('HIA-produced policy placement or bytes differ')
    if struct.unpack_from('<HHI', image, 16) != (2, 62, 1):
        raise ValueError('HIA transport did not emit Linux x86-64 ET_EXEC')
    entry, phoff = struct.unpack_from('<QQ', image, 24)
    entsize, phnum = struct.unpack_from('<HH', image, 54)
    if entry != 0x400000 + 176 or phoff != 64 or entsize != 56 or phnum != 2:
        raise ValueError('HIA-produced ELF header differs from fixed platform profile')
    headers = [struct.unpack_from('<IIQQQQQQ', image, phoff + i * entsize) for i in range(phnum)]
    if any(h[0] in (2, 3) or h[1] & 1 and h[1] & 2 for h in headers):
        raise ValueError('Journal ELF contains an interpreter, dynamic segment or W+X mapping')
    if headers[0][5:7] != (len(image), len(image)):
        raise ValueError('HIA-produced file and memory lengths differ')
    custody()
    executable = output / 'heptabao-journal'
    executable.write_bytes(image)
    executable.chmod(0o500)
    if executable.read_bytes() != image:
        raise ValueError('Journal executable publication readback changed')
    custody()
    artifacts = {p.name: {'bytes': p.stat().st_size, 'sha256': sha(p.read_bytes())}
                 for p in sorted(output.iterdir()) if p.is_file()}
    report = {
        'schema': 'heptabao.hia.journal-session-build.v1',
        'status': 'NATIVE_JOURNAL_SESSION_BUILT',
        'application_inputs': {str(p): {'bytes': len(pins[p]), 'sha256': sha(pins[p])}
                               for p in source_paths},
        'toolchain': verify_toolchain(selected), 'compiler_sha256': sha(pins[compiler]),
        'cold_report_sha256': sha(pins[cold_report]), 'complete_cold_sources': admitted,
        'original_core_sha256': original.sha256, 'policy_core_sha256': policy.sha256,
        'transport_core_sha256': transport.sha256, 'original_functions_retained': len(ordered),
        'policy_compile': policy_receipt, 'transport_compile': transport_receipt,
        'native_pack': result, 'authoring': authoring,
        'policy_image_sha256': sha(policy_raw),
        'transport_image_sha256': sha(transport_image.read_bytes()),
        'layout': {'elf_entry_offset': 176, 'policy_image_offset': policy_at},
        'executable': inspection, 'executable_sha256': sha(image), 'artifacts': artifacts,
        'claims': {
            'fixed_transport_instructions_encoded_by_hia': True,
            'labels_and_rel32_resolved_by_hia': True,
            'elf_packed_by_hia': True, 'business_policy_executed_in_hia': True,
            'full_cold_contract_admitted': True, 'all_policy_source_functions_retained': True,
            'host_assembler_used': False, 'host_objcopy_used': False,
            'host_linker_used': False, 'assembled_transport_template_used': False,
            'runtime_python_required': False, 'runtime_rust_required': False,
            'runtime_libc_required': False, 'compiler_limits_changed': False,
            'generic_linear_fd_ownership_claimed': False,
            'whole_durable_backend_replaced': False, 'production_server_activated': False,
            'full_rewrite_complete': False,
        },
    }
    (output / 'build.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return executable


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--repo', type=Path, default=ROOT.parents[1])
    parser.add_argument('--policy-root', type=Path, default=ROOT)
    parser.add_argument('--toolchain', type=Path, default=os.environ.get('HEPTABAO_HIA_TOOLCHAIN'))
    parser.add_argument('--compiler', type=Path, default=os.environ.get('HEPTABAO_HIA_COMPILER'))
    parser.add_argument('--cold-report', type=Path, default=os.environ.get('HEPTABAO_HIA_COLD_REPORT'))
    args = parser.parse_args()
    print(build(args.output, toolchain=args.toolchain, compiler=args.compiler,
                cold_report=args.cold_report, repo=args.repo, policy_root=args.policy_root))


if __name__ == '__main__':
    main()

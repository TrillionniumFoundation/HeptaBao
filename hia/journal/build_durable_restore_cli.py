"""Build a two-image journal/restore session from pinned HIA sources.

No assembler, object copier, external linker, or preassembled transport template
participates. Python checks source custody and passes the policy image to the
native HIA encoder; HIA emits the transport, resolves both image labels and authors ELF.
"""
from pathlib import Path
from hashlib import sha256
import argparse
import ast
import json
import os
import struct
import sys
import types

ROOT = Path(__file__).resolve().parent
MAGIC = int.from_bytes(b'HIAJRM02', 'little')
HEADER_BYTES = 24
CAPACITY = 1 << 20
ELF_ENTRY_OFFSET = 176
RESTORE_PROFILES = {
    'queries': ('generate_durable_restore.py', 'durable_restore_policy.hepta',
                'durable_restore_step'),
    'finish': ('generate_finish_restore.py', 'durable_finish_restore_policy.hepta',
               'durable_restore_finish_step'),
}


def sha(raw):
    return sha256(raw).hexdigest()


def restore_profile_sources(profile, root):
    """Select a named, repository-owned policy and its actual native entry."""
    if type(profile) is not str or profile not in RESTORE_PROFILES:
        raise ValueError('Unknown restore policy profile')
    generator, source, entry = RESTORE_PROFILES[profile]
    root = Path(root).resolve()
    return root / generator, root / source, entry


def authoring_sources(generator_bytes, repo):
    """Pin a literal additional source closure before executing its author."""
    declarations = []
    for node in ast.parse(generator_bytes).body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and t.id == 'AUTHORING_SOURCES' for t in targets):
                declarations.append(node.value)
    if len(declarations) > 1:
        raise ValueError('Duplicate restore authoring source declaration')
    names = ast.literal_eval(declarations[0]) if declarations else ()
    if type(names) not in (list, tuple) or any(type(name) is not str for name in names):
        raise ValueError('Restore authoring sources must be a literal path list')
    if len(names) != len(set(names)):
        raise ValueError('Duplicate restore authoring source path')
    repo, paths = Path(repo).resolve(), []
    for name in names:
        relative = Path(name)
        if not name or relative.is_absolute() or '..' in relative.parts or relative.as_posix() != name:
            raise ValueError('Restore authoring source must be canonical and repository-relative')
        path = (repo / relative).resolve()
        if not path.is_relative_to(repo) or not path.is_file():
            raise ValueError('Restore authoring source is outside the repository or missing')
        paths.append(path)
    return paths


def pack_input(journal_image, restore_image):
    """Frame two images; machine-code emission belongs to the HIA packer."""
    if type(journal_image) is not bytes or type(restore_image) is not bytes:
        raise TypeError('Compiled policy images must be bytes')
    if not journal_image or not restore_image:
        raise ValueError('Both compiled policy images are required')
    if HEADER_BYTES + len(journal_image) + len(restore_image) > CAPACITY:
        raise ValueError('Two-image packet exceeds the unchanged native input bound')
    return struct.pack('<QQQ', MAGIC, len(journal_image), len(restore_image)) + journal_image + restore_image


def validate_pack_receipt(receipt, raw, frame, encoder):
    if (type(receipt) is not dict or type(raw) is not bytes
            or receipt.get('status') != 'returned'
            or type(receipt.get('abi_status')) is not int or receipt['abi_status'] != 0
            or type(receipt.get('core_u32')) is not int
            or not 0 < receipt['core_u32'] <= min(CAPACITY, len(raw))
            or receipt.get('source_unchanged') is not True
            or type(receipt.get('forbidden_compiler_modules_loaded')) is not list
            or receipt['forbidden_compiler_modules_loaded'] != []
            or receipt.get('input_sha256') != sha(frame)
            or type(receipt.get('input_bytes')) is not int or receipt['input_bytes'] != len(frame)
            or receipt.get('artifact_sha256') != sha(encoder)
            or receipt.get('image_sha256') != sha(encoder)
            or receipt.get('source_sha256') != sha(frame)
            or receipt.get('output_sha256') != sha(raw)
            or type(receipt.get('result_u64')) is not int
            or receipt['result_u64'] != receipt['core_u32']
            or receipt.get('return_encoding') != 'zero-extended-u32'
            or receipt.get('format') != 'flat-x86-64'):
        raise ValueError('Native two-image HIA packer did not return a bound successful receipt')
    return raw[:receipt['core_u32']]


def validate_layout(image, journal_image, restore_image):
    """Inspect actual ELF and exact policy placement without producing code."""
    if type(image) is not bytes or not ELF_ENTRY_OFFSET < len(image) <= CAPACITY:
        raise ValueError('Invalid native restore ELF extent')
    if image[:16] != b'\x7fELF\x02\x01\x01' + bytes(9) or struct.unpack_from('<HHI', image, 16) != (2, 62, 1):
        raise ValueError('Restore transport must emit the fixed Linux x86-64 ELF profile')
    if struct.unpack_from('<QQQIHHHHHH', image, 24) != (0x400000 + ELF_ENTRY_OFFSET, 64, 0, 0, 64, 56, 2, 0, 0, 0):
        raise ValueError('Restore transport ELF header differs from the fixed profile')
    headers = [struct.unpack_from('<IIQQQQQQ', image, 64 + i * 56) for i in range(2)]
    if headers != [(1, 5, 0, 0x400000, 0x400000, len(image), len(image), 4096),
                   (0x6474e551, 6, 0, 0, 0, 0, 0, 16)]:
        raise ValueError('Restore transport segments differ from RX/non-executable-stack profile')
    if not journal_image or not restore_image:
        raise ValueError('Missing compiled policy image')
    restore_at = len(image) - len(restore_image)
    journal_at = restore_at - ((len(journal_image) + 15) & ~15)
    journal_end = journal_at + len(journal_image)
    if (journal_at <= ELF_ENTRY_OFFSET or journal_at % 16 or restore_at % 16
            or journal_end > restore_at
            or image[journal_at:journal_end] != journal_image
            or image[restore_at:] != restore_image
            or image[journal_end:restore_at] != bytes(restore_at - journal_end)):
        raise ValueError('HIA image placement, ordering, alignment, padding or bytes differ')
    return {'elf_entry_offset': ELF_ENTRY_OFFSET, 'policy_image_offset': journal_at,
            'policy_image_bytes': len(journal_image), 'restore_policy_image_offset': restore_at,
            'restore_policy_image_bytes': len(restore_image), 'policy_alignment': 16, 'image_count': 2}


def source_module(name, path, raw):
    """Execute the captured source bytes; cached bytecode is never consulted."""
    result = types.ModuleType(name)
    result.__file__ = str(Path(path).resolve())
    result.__package__ = ''
    exec(compile(raw, result.__file__, 'exec', dont_inherit=True), result.__dict__)
    return result


def bind_compiled_image(path, receipt, pins):
    """Bind each product immediately before invoking another compiler stage."""
    path = Path(path).resolve()
    raw = path.read_bytes()
    if (type(receipt) is not dict or type(receipt.get('produced_bytes')) is not int
            or receipt['produced_bytes'] != len(raw)
            or receipt.get('produced_sha256') != sha(raw)
            or type(receipt.get('produced_image')) is not str
            or Path(receipt['produced_image']).resolve() != path
            or type(receipt.get('core_u32')) is not int
            or receipt['core_u32'] != len(raw)
            or receipt.get('status') != 'returned'
            or type(receipt.get('abi_status')) is not int or receipt['abi_status'] != 0):
        raise ValueError('Compiled policy image differs from its production receipt')
    pins[path] = raw
    return raw


def build(output, *, toolchain, compiler, cold_report, repo, policy_root=ROOT,
          restore_policy_root=ROOT, transport_root=ROOT, restore_profile='queries'):
    repo = Path(repo).resolve()
    sys.path.insert(0, str(repo))
    selector_path = repo / 'hia/tools/toolchain.py'
    selector_raw = selector_path.read_bytes()
    existing_selector = sys.modules.get('hia.tools.toolchain')
    if existing_selector is not None:
        filename = getattr(existing_selector, '__file__', None)
        if filename is None or Path(filename).resolve() != selector_path:
            raise ValueError('A toolchain selector from another repository is already loaded')
    selector = source_module('restore_selected_toolchain', selector_path, selector_raw)
    selected = selector.load_toolchain(toolchain)
    verify_toolchain = selector.verify_toolchain
    from tools.build_hia_json_preflight import admit_cold_build, current_sources
    from tools.qualify_hia_selfhost import compile_stage, invoke
    from tools.qualify_hia_selfhost_cli import inspect_executable
    from hepta.hia_agent_assembly import _parse_assembly_document, render_assembly
    from hepta.hia_program import verify_program

    output, compiler, cold_report, repo, policy_root, restore_policy_root, transport_root = [Path(p).resolve()
        for p in (output, compiler, cold_report, repo, policy_root, restore_policy_root, transport_root)]
    if output.exists():
        raise FileExistsError(output)
    if restore_policy_root.name != 'journal' or restore_policy_root.parent.name != 'hia':
        raise ValueError('Restore policy root must be the selected hia/journal directory')
    restore_repository = restore_policy_root.parents[1]
    restore_generator, restore_source_path, restore_entry = restore_profile_sources(
        restore_profile, restore_policy_root)
    generator_raw = restore_generator.read_bytes()
    source_paths = [policy_root / 'generate_durable_journal.py',
                    policy_root / 'durable_journal_policy.hepta',
                    restore_generator, restore_source_path,
                    restore_policy_root / 'generate_durable_journal.py',
                    transport_root / 'generate_durable_restore_transport.py',
                    transport_root / 'durable_restore_transport_program.py',
                    transport_root / 'durable_restore_transport.hepta',
                    transport_root / 'durable_restore_transport.authoring.json',
                    selector_path, Path(__file__).resolve(),
                    *authoring_sources(generator_raw, restore_repository)]
    source_paths = list(dict.fromkeys(source_paths))
    pins = {p: p.read_bytes() for p in [compiler, cold_report, *source_paths]}
    if pins[restore_generator] != generator_raw:
        raise ValueError('Restore authoring source changed before closure admission')
    if pins[selector_path] != selector_raw:
        raise ValueError('Toolchain selector changed during admission')
    produced = {}
    admitted = admit_cold_build(pins[compiler], pins[cold_report])

    def custody():
        if any(p.read_bytes() != raw for p, raw in pins.items()):
            raise ValueError('Journal compiler, report or application source changed')
        if any(p.read_bytes() != raw for p, raw in produced.items()):
            raise ValueError('A produced image changed during a later build stage')
        if current_sources() != admitted:
            raise ValueError('Journal complete cold source closure changed')
        verify_toolchain(selected)

    custody()
    policy_source_path = policy_root / 'durable_journal_policy.hepta'
    policy_generator = policy_root / 'generate_durable_journal.py'
    policy_author = source_module('journal_policy_regeneration', policy_generator, pins[policy_generator])
    if '\n'.join(policy_author.code).encode() != pins[policy_source_path]:
        raise ValueError('Journal policy is not the exact authoring output')
    restore_author = source_module('restore_policy_regeneration', restore_generator, pins[restore_generator])
    if '\n'.join(restore_author.code).encode() != pins[restore_source_path]:
        raise ValueError('Restore policy is not the exact authoring output')
    transport_generator = transport_root / 'generate_durable_restore_transport.py'
    transport_author = source_module('restore_transport_regeneration', transport_generator, pins[transport_generator])
    transport_text, authoring = transport_author.generate(
        policy_root / 'generate_durable_journal.py', transport_root / 'durable_restore_transport_program.py')
    if transport_text.encode() != pins[transport_root / 'durable_restore_transport.hepta']:
        raise ValueError('Restore HIA transport is not the exact symbolic authoring output')
    if json.loads(pins[transport_root / 'durable_restore_transport.authoring.json']) != authoring:
        raise ValueError('Restore authoring metadata differs from regenerated metadata')
    labels = authoring.get('labels', {})
    if (type(labels) is not dict or type(labels.get('_policy')) is not int
            or type(labels.get('_restore_policy')) is not int
            or labels['_policy'] == labels['_restore_policy']):
        raise ValueError('Two distinct HIA policy labels are required')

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
    restore_document = _parse_assembly_document(pins[restore_source_path])
    restore_original = verify_program(restore_document)
    restore_functions = restore_document['functions']
    restore_entries = [fn for fn in restore_functions if fn['name'] == restore_entry]
    if len(restore_entries) != 1:
        raise ValueError('Restore needs one actual policy step entry')
    restore_ordered = [*restore_entries, *(fn for fn in restore_functions if fn['name'] != restore_entry)]
    if sorted(restore_ordered, key=lambda f: f['name']) != sorted(restore_functions, key=lambda f: f['name']):
        raise ValueError('Restore functions changed during entry reordering')
    restore = verify_program({'schema': 'hepta.hia.program.v8', 'module': 'durable_restore_policy',
                              'functions': restore_ordered})
    transport_document = _parse_assembly_document(pins[transport_root / 'durable_restore_transport.hepta'])
    if transport_document['functions'][0]['name'] != 'durable_restore_transport_pack':
        raise ValueError('HIA transport packer must be its native entry')
    transport = verify_program(transport_document)
    custody()
    output.mkdir(mode=0o700)
    policy_source = render_assembly(policy).encode()
    restore_source = render_assembly(restore).encode()
    transport_source = render_assembly(transport).encode()
    (output / 'policy-input.hepta').write_bytes(policy_source)
    (output / 'restore-policy-input.hepta').write_bytes(restore_source)
    (output / 'transport-input.hepta').write_bytes(transport_source)
    policy_image, policy_receipt = compile_stage(output, 'policy', compiler, policy_source)
    policy_raw = bind_compiled_image(policy_image, policy_receipt, produced)
    custody()
    restore_image, restore_receipt = compile_stage(output, 'restore-policy', compiler, restore_source)
    restore_raw = bind_compiled_image(restore_image, restore_receipt, produced)
    custody()
    transport_image, transport_receipt = compile_stage(output, 'transport', compiler, transport_source)
    encoder_raw = bind_compiled_image(transport_image, transport_receipt, produced)
    custody()
    frame = pack_input(policy_raw, restore_raw)
    result, raw = invoke(output, 'native-pack', transport_image, frame)
    custody()
    image = validate_pack_receipt(result, raw, frame, encoder_raw)
    layout = validate_layout(image, policy_raw, restore_raw)
    inspection = inspect_executable(image)
    custody()
    executable = output / 'heptabao-journal-restore'
    executable.write_bytes(image)
    executable.chmod(0o400)
    if executable.read_bytes() != image:
        raise ValueError('Journal executable publication readback changed')
    custody()
    artifacts = {p.name: {'bytes': p.stat().st_size, 'sha256': sha(p.read_bytes())}
                 for p in sorted(output.iterdir()) if p.is_file()}
    report = {
        'schema': 'heptabao.hia.journal-restore-session-build.v1',
        'status': 'NATIVE_JOURNAL_RESTORE_SESSION_BUILT',
        'restore_profile': restore_profile, 'restore_entry': restore_entry,
        'application_inputs': {str(p): {'bytes': len(pins[p]), 'sha256': sha(pins[p])}
                               for p in source_paths},
        'toolchain': verify_toolchain(selected), 'compiler_sha256': sha(pins[compiler]),
        'cold_report_sha256': sha(pins[cold_report]), 'complete_cold_sources': admitted,
        'original_core_sha256': original.sha256, 'policy_core_sha256': policy.sha256,
        'restore_original_core_sha256': restore_original.sha256,
        'restore_policy_core_sha256': restore.sha256,
        'transport_core_sha256': transport.sha256, 'original_functions_retained': len(ordered),
        'restore_functions_retained': len(restore_ordered),
        'policy_compile': policy_receipt, 'transport_compile': transport_receipt,
        'restore_policy_compile': restore_receipt,
        'native_pack': result, 'authoring': authoring,
        'policy_image_sha256': sha(policy_raw),
        'restore_policy_image_sha256': sha(restore_raw),
        'transport_image_sha256': sha(encoder_raw),
        'packet': {'magic': 'HIAJRM02', 'header_bytes': HEADER_BYTES, 'input_bytes': len(frame),
                   'input_sha256': sha(frame), 'image_count': 2, 'native_input_bound': CAPACITY},
        'layout': layout,
        'executable': inspection, 'executable_sha256': sha(image), 'artifacts': artifacts,
        'claims': {
            'fixed_transport_instructions_encoded_by_hia': True,
            'both_image_labels_and_rel32_resolved_by_hia': True,
            'elf_packed_by_hia': True, 'business_policy_executed_in_hia': True,
            'full_cold_contract_admitted': True, 'all_policy_source_functions_retained': True,
            'all_restore_source_functions_retained': True,
            'host_assembler_used': False, 'host_objcopy_used': False,
            'host_linker_used': False, 'assembled_transport_template_used': False,
            'runtime_python_required': False, 'runtime_rust_required': False,
            'runtime_libc_required': False, 'compiler_limits_changed': False,
            'generic_linear_fd_ownership_claimed': False,
            'whole_durable_backend_replaced': False, 'production_server_activated': False,
            'full_rewrite_complete': False,
        },
    }
    custody()
    (output / 'build.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    executable.chmod(0o500)
    return executable


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--repo', type=Path, default=ROOT.parents[1])
    parser.add_argument('--policy-root', type=Path, default=ROOT)
    parser.add_argument('--restore-policy-root', type=Path, default=ROOT)
    parser.add_argument('--restore-profile', choices=tuple(RESTORE_PROFILES), default='queries')
    parser.add_argument('--transport-root', type=Path, default=ROOT)
    parser.add_argument('--toolchain', type=Path, default=os.environ.get('HEPTABAO_HIA_TOOLCHAIN'))
    parser.add_argument('--compiler', type=Path, default=os.environ.get('HEPTABAO_HIA_COMPILER'))
    parser.add_argument('--cold-report', type=Path, default=os.environ.get('HEPTABAO_HIA_COLD_REPORT'))
    args = parser.parse_args()
    if any(path is None for path in (args.toolchain, args.compiler, args.cold_report)):
        parser.error('Pinned toolchain, compiler and matching cold report are required')
    print(build(args.output, toolchain=args.toolchain, compiler=args.compiler,
                cold_report=args.cold_report, repo=args.repo, policy_root=args.policy_root,
                restore_policy_root=args.restore_policy_root, transport_root=args.transport_root,
                restore_profile=args.restore_profile))


if __name__ == '__main__':
    main()

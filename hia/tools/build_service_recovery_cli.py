"""Build the complete bounded ServiceCore recovery operation as a native ELF.

The build selects the unchanged resolve_unknown call closure and makes read
reborrows explicit. All modifications reverse to the exact original Core.
Only scalar/void-returning callees are eligible. Normal selfhost limits apply.
The executable handles one combined 1 MiB snapshot packet; it does not provide
the complete handle operation, a network listener, or persistent storage.
"""
from __future__ import annotations
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import argparse, json, os, platform, tempfile
from hia.tools.toolchain import HEPTA_COMMIT, REPOSITORY_ROOT, load_toolchain, verify_toolchain
SOURCE_NAMES = ('service_recovery_command', 'domain', 'token', 'token_store', 'identity', 'namespace', 'policy', 'policy_store', 'mount', 'mount_store', 'kv', 'telemetry', 'operator', 'service_request_registry', 'service_core')
SOURCES = tuple((REPOSITORY_ROOT / 'hia/src' / (name + '.hepta') for name in SOURCE_NAMES))
ENTRY = 'service_core_recovery_command'
INPUT_LIMIT = 1048576

def recovery_closure(raw_sources):
    from hepta.hia_agent_assembly import _parse_assembly_document, render_assembly
    from hepta.hia_program import verify_program
    driver = raw_sources[0]
    sources = {str(i): raw for i, raw in enumerate(raw_sources[1:])}
    functions = [f for raw in [driver, *sources.values()] for f in _parse_assembly_document(raw)['functions']]
    full = verify_program({'schema': 'hepta.hia.program.v8', 'module': 'heptabao_recovery_source', 'functions': functions})
    by_name = {f['name']: f for f in functions}
    pending = ['service_core_recovery_command']
    reachable = set()
    while pending:
        name = pending.pop()
        if name in reachable:
            continue
        if name not in by_name:
            raise ValueError('Unresolved callee ' + name)
        reachable.add(name)
        pending.extend((op['attrs']['function'] for b in by_name[name]['blocks'] for op in b['ops'] if op['op'] == 'call'))
    retained = [deepcopy(f) for f in functions if f['name'] in reachable]
    before = deepcopy(retained)
    edits = []
    count = 0
    scalars = {'bool', 'u8', 'u16', 'u32', 'u64', 'i8', 'i16', 'i32', 'i64', 'usize', 'isize', 'f32', 'f64'}
    for fn in retained:
        types = {}
        for v in [*fn['params'], *(v for b in fn['blocks'] for v in b['params']), *(v for b in fn['blocks'] for op in b['ops'] for v in op['out'])]:
            if v['name'] in types and types[v['name']] != v['type']:
                raise ValueError('Ambiguous SSA type')
            types[v['name']] = v['type']
        serial = 0
        for block in fn['blocks']:
            expanded = []
            for index, original in enumerate(block['ops']):
                op = deepcopy(original)
                pre = []
                post = []
                views = {}
                changes = []
                if op['op'] == 'call':
                    callee = by_name[op['attrs']['function']]
                    for i, (value, param) in enumerate(zip(op['args'], callee['params'])):
                        if types[value] == param['type']:
                            continue
                        if (types[value], param['type']) != ('mutbuf', 'readbuf') or any((t not in scalars for t in callee['returns'])):
                            raise ValueError('Unreviewed conversion')
                        if value not in views:
                            serial += 1
                            view = 'recovery_call_read_' + str(serial)
                            if view in types:
                                raise ValueError('Loan name collision')
                            types[view] = 'readbuf'
                            views[value] = view
                            pre.append({'op': 'borrow.read', 'args': [value], 'out': [{'name': view, 'type': 'readbuf'}], 'attrs': {}})
                        op['args'][i] = views[value]
                        changes.append({'argument': i, 'parent': value, 'view': views[value]})
                        count += 1
                    post = [{'op': 'loan.end', 'args': [v], 'out': [], 'attrs': {}} for v in reversed(list(views.values()))]
                if changes:
                    edits.append({'function': fn['name'], 'block': block['id'], 'original_operation': index, 'before': original, 'after': op, 'pre': pre, 'post': post, 'arguments': changes})
                expanded.extend([*pre, op, *post])
            block['ops'] = expanded
    restored = deepcopy(retained)
    changes = {(e['function'], e['block'], e['original_operation']): e for e in edits}
    for fn, oldfn in zip(restored, before):
        for block, oldblock in zip(fn['blocks'], oldfn['blocks']):
            oldops = []
            at = 0
            for index, oldop in enumerate(oldblock['ops']):
                edit = changes.get((fn['name'], block['id'], index))
                expected = [*edit['pre'], edit['after'], *edit['post']] if edit else [oldop]
                if block['ops'][at:at + len(expected)] != expected:
                    raise ValueError('Reversal failed')
                oldops.append(deepcopy(oldop))
                at += len(expected)
            if at != len(block['ops']):
                raise ValueError('Extra operations')
            block['ops'] = oldops
    if restored != before:
        raise ValueError('Changes beyond read reborrows')
    checked = verify_program({'schema': 'hepta.hia.program.v8', 'module': 'selfhost_exec', 'functions': retained})
    assembly = render_assembly(checked).encode()
    first = retained[0]
    if first['name'] != ENTRY or [p['type'] for p in first['params']] != ['readbuf', 'mutbuf', 'mutbuf'] or first['returns'] != ['u32']:
        raise ValueError('Recovery executable needs the exact three-buffer entry')
    evidence = {'retained_functions': [f['name'] for f in retained], 'functions': len(retained), 'blocks': sum((len(f['blocks']) for f in retained)), 'instructions': sum((len(b['ops']) for f in retained for b in f['blocks'])), 'explicit_read_arguments': count, 'explicit_call_sites': len(edits), 'reversible_to_original_core': True, 'edits': edits}
    return (full, checked, assembly, evidence)

def build_service_recovery_cli(output, *, compiler=None, cold_report=None, toolchain=None, sources=None):
    if platform.system() != 'Linux' or platform.machine().lower() not in {'x86_64', 'amd64'}:
        raise ValueError('The recovery executable requires Linux x86-64')
    root = load_toolchain(toolchain)
    compiler = compiler or os.environ.get('HEPTABAO_HIA_COMPILER')
    cold_report = cold_report or os.environ.get('HEPTABAO_HIA_COLD_REPORT')
    if compiler is None or cold_report is None:
        raise ValueError('An explicit HIA compiler and matching complete cold report are required')
    compiler, cold_report = (Path(compiler).resolve(), Path(cold_report).resolve())
    destination = Path(output).resolve()
    if destination.exists():
        raise FileExistsError('Recovery output already exists; no files were replaced')
    selected = tuple((Path(p).resolve() for p in (SOURCES if sources is None else sources)))
    if len(selected) != len(SOURCE_NAMES) or len(set(selected)) != len(selected):
        raise ValueError('Recovery build needs the framer and complete ServiceCore sources')
    raw_sources = {p: p.read_bytes() for p in selected}
    compiler_bytes, cold_bytes = (compiler.read_bytes(), cold_report.read_bytes())
    from tools.build_hia_json_preflight import admit_cold_build, current_sources
    from tools.qualify_hia_selfhost import compile_stage
    from tools.qualify_hia_selfhost_cli import inspect_executable
    admitted = admit_cold_build(compiler_bytes, cold_bytes)
    full, linked, assembly, transformation = recovery_closure(list(raw_sources.values()))
    identities = [{'path': str(p), 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()} for p, raw in raw_sources.items()]
    with tempfile.TemporaryDirectory(prefix='heptabao-recovery-cli-build-') as temporary:
        work = Path(temporary)
        captured = work / 'compiler.image.bin'
        captured.write_bytes(compiler_bytes)
        image, receipt = compile_stage(work, 'service-recovery', captured, assembly, output_extension='.elf')
        executable = image.read_bytes()
        inspection = inspect_executable(executable)
        if compiler.read_bytes() != compiler_bytes or cold_report.read_bytes() != cold_bytes or any((p.read_bytes() != raw for p, raw in raw_sources.items())) or (current_sources() != admitted):
            raise ValueError('Qualified recovery inputs changed before publication')
        verify_toolchain(root)
        report = {'schema': 'heptabao.hia.service-recovery-cli-build.v1', 'status': 'NATIVE_SERVICE_RECOVERY_CLI_BUILT', 'toolchain_commit': HEPTA_COMMIT, 'compiler_sha256': sha256(compiler_bytes).hexdigest(), 'cold_report_sha256': sha256(cold_bytes).hexdigest(), 'cold_source_manifest_sha256': sha256(json.dumps(admitted, sort_keys=True, separators=(',', ':')).encode()).hexdigest(), 'application_sources': identities, 'full_source_core_sha256': full.sha256, 'linked_core_sha256': linked.sha256, 'linked_assembly_sha256': sha256(assembly).hexdigest(), 'transformation': transformation, 'executable': inspection, 'native_compile_receipt': receipt, 'transport': {'owner': 'Hepta selfhost_exec', 'source': 'tools/hia_selfhost_cli.py', 'source_sha256': admitted['tools/hia_selfhost_cli.py'], 'input_limit': INPUT_LIMIT, 'output_limit': INPUT_LIMIT, 'workspace_bytes': INPUT_LIMIT, 'one_request_per_process': True, 'exit_codes': {'returned_frame': 0, 'input_capacity': 3, 'io_or_mmap_failure': 4, 'unexpected_argument': 64}}, 'request': 'HRQ1 + u32(ref_bytes,resolution,registry_bytes,reconciliation_bytes,control_bytes,output_bytes,0) + payloads', 'response': 'HRP1 + u32(status,registry_bytes,reconciliation_bytes,control_bytes,output_bytes) + complete updated buffers', 'malformed_frame_response': 'HRE1 + u32(0x8002ffff)', 'claims': {'whole_resolve_unknown_closure': True, 'application_business_logic_in_hia': True, 'native_hia_compiler_executed': True, 'hosted_build_and_file_custody': True, 'runtime_python_required': False, 'runtime_rust_required': False, 'runtime_libc_required': False, 'external_linker_used': False, 'fallback_used': False, 'whole_service_handle_implemented': False, 'network_service_implemented': False, 'persistent_store_implemented': False, 'original_independent_maximum_buffers': False, 'full_heptabao_rewrite_complete': False}}
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.mkdir(mode=448)
        created = []
        try:
            for name, data, mode in [('heptabao-recovery', executable, 320), ('program.hepta', assembly, 256), ('build.json', (json.dumps(report, indent=2, sort_keys=True) + '\n').encode(), 256)]:
                path = destination / name
                with path.open('xb') as stream:
                    created.append(path)
                    stream.write(data)
                path.chmod(mode)
                if path.read_bytes() != data:
                    raise ValueError('Recovery publication readback differs')
        except BaseException:
            for path in reversed(created):
                path.unlink()
            destination.rmdir()
            raise
    return destination / 'heptabao-recovery'

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--cold-report', type=Path)
    parser.add_argument('--toolchain', type=Path)
    args = parser.parse_args(argv)
    print(build_service_recovery_cli(args.output, compiler=args.compiler, cold_report=args.cold_report, toolchain=args.toolchain))
    return 0
if __name__ == '__main__':
    raise SystemExit(main())

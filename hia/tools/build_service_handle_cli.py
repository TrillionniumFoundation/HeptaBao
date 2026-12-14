"""Build the complete bounded ServiceCore handle command as a native ELF.

The selected full-source cold compiler builds the ordinary typed object
producer and linker. Explicit manifest selections perform object emission
and linking in HIA. The host checks custody and serializes declared inputs.
This command operates on one combined snapshot packet; it is not a server.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import struct
import tempfile

from hia.tools import service_modules
from hia.tools.toolchain import HEPTA_COMMIT, REPOSITORY_ROOT, load_toolchain, verify_toolchain

ENTRY = service_modules.ENTRY
INPUT_LIMIT = 1 << 20
SOURCE_NAMES = service_modules.SOURCE_NAMES
SOURCES = tuple(REPOSITORY_ROOT / 'hia/src' / (name + '.hepta') for name in SOURCE_NAMES)


def _sha(value):
    return sha256(value).hexdigest()


def _json(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def inspect_handle_executable(raw, descriptor):
    """Check all segments of the complete HCL1 static ELF transport."""
    if len(raw) < 1024 or raw[:16] != b'\x7fELF\x02\x01\x01' + bytes(9):
        raise ValueError('The handle command is not a canonical ELF64 executable')
    header = struct.unpack_from('<HHIQQQIHHHHHH', raw, 16)
    expected = (2, 62, 1, 0x400000 + descriptor['os_entry'], 64, 0,
                int.from_bytes(b'HCL1', 'little'), 64, 56, 3, 0, 0, 0)
    if header != expected or descriptor['mode'] != 'stdio' or descriptor['image_bytes'] != len(raw):
        raise ValueError('The linked handle ELF header/descriptor differs')
    load, data, stack = [struct.unpack_from('<IIQQQQQQ', raw, 64 + 56 * i) for i in range(3)]
    if load != (1, 5, 0, 0x400000, 0x400000, descriptor['rx_end'], descriptor['rx_end'], 4096):
        raise ValueError('The linked executable RX extent differs')
    if (data[0:2] != (1, 6) or data[2] < descriptor['rx_end'] or data[2] % 4096
            or data[3] != 0x400000 + data[2] or data[4] != data[3]
            or data[5] > data[6] or data[2] + data[5] != len(raw) or data[7] != 4096):
        raise ValueError('The linked executable RW extent differs')
    if stack != (0x6474e551, 6, 0, 0, 0, 0, 0, 16):
        raise ValueError('The linked executable stack is not non-executable')
    return {'elf_type': 'ET_EXEC', 'machine': 'EM_X86_64', 'entry': header[3],
            'program_headers': ['PT_LOAD_RX', 'PT_LOAD_RW', 'PT_GNU_STACK_RW'],
            'interpreter': None, 'dynamic_loader': False, 'libc': False,
            'bytes': len(raw), 'sha256': _sha(raw)}


def _publish(destination, artifacts, final_check):
    """Create only a new directory; write the receipt last and read back all bytes."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.mkdir(mode=0o700)
    files, directories = [], []
    try:
        names = sorted(name for name in artifacts if name != 'build.json') + ['build.json']
        for name in names:
            relative = Path(name)
            if relative.is_absolute() or '..' in relative.parts:
                raise ValueError('Artifact path escapes the new build directory')
            target = destination / relative
            parents = []
            parent = target.parent
            while parent != destination and not parent.exists():
                parents.append(parent)
                parent = parent.parent
            for parent in reversed(parents):
                parent.mkdir(mode=0o700)
                directories.append(parent)
            with target.open('xb') as stream:
                files.append(target)
                stream.write(artifacts[name])
            target.chmod(0o500 if name == 'heptabao-handle' else 0o400)
            if target.read_bytes() != artifacts[name]:
                raise ValueError('Published handle build differs on readback')
        final_check()
    except BaseException:
        for path in reversed(files):
            path.unlink()
        for path in reversed(directories):
            path.rmdir()
        destination.rmdir()
        raise


def build_service_handle_cli(output, *, compiler=None, cold_report=None, toolchain=None, sources=None):
    if platform.system() != 'Linux' or platform.machine().lower() not in {'x86_64', 'amd64'}:
        raise ValueError('The handle executable requires Linux x86-64')
    root = load_toolchain(toolchain)
    compiler = compiler or os.environ.get('HEPTABAO_HIA_COMPILER')
    cold_report = cold_report or os.environ.get('HEPTABAO_HIA_COLD_REPORT')
    if compiler is None or cold_report is None:
        raise ValueError('An explicit compiler and matching complete cold report are required')
    compiler, cold_report = Path(compiler).resolve(), Path(cold_report).resolve()
    destination = Path(output).resolve()
    if destination.exists():
        raise FileExistsError('Handle output already exists; no files were replaced')
    selected = tuple(Path(path).resolve() for path in (SOURCES if sources is None else sources))
    if len(selected) != len(SOURCE_NAMES) or len(set(selected)) != len(selected):
        raise ValueError('The build needs the framer and every natural ServiceCore source')
    snapshots = {path: path.read_bytes() for path in selected}
    scripts = {Path(__file__).resolve(): Path(__file__).read_bytes(),
               Path(service_modules.__file__).resolve(): Path(service_modules.__file__).read_bytes()}
    compiler_raw, cold_raw = compiler.read_bytes(), cold_report.read_bytes()
    from tools.build_hia_json_preflight import admit_cold_build, current_sources
    from tools.build_hia_core_loan_module_object import build as build_object_producer
    from tools.build_hia_core_loan_module_linker import build as build_typed_linker
    from hepta.hia_core_loan_module_object_native import ObjectImageSelection, module_packet, typed_symbol
    from hepta.hia_core_loan_module_linker_native import LinkerImageSelection, link_packet, linked_descriptor

    admitted = admit_cold_build(compiler_raw, cold_raw)
    def check_inputs():
        if (compiler.read_bytes() != compiler_raw or cold_report.read_bytes() != cold_raw
                or any(path.read_bytes() != raw for path, raw in snapshots.items())
                or any(path.read_bytes() != raw for path, raw in scripts.items())
                or current_sources() != admitted):
            raise ValueError('Qualified handle build inputs changed')
        verify_toolchain(root)

    check_inputs()
    plan = service_modules.map_service_sources(dict(zip(SOURCE_NAMES, snapshots.values(), strict=True)))
    proof_raw = _json(plan.proof)
    artifacts = dict(plan.artifacts)
    check_inputs()
    with tempfile.TemporaryDirectory(prefix='heptabao-handle-cli-build-') as temporary:
        work = Path(temporary)
        producer_manifest = build_object_producer(work / 'producer', compiler, cold_report)
        linker_manifest = build_typed_linker(work / 'linker', compiler, cold_report)
        producer_raw, linker_raw = producer_manifest.read_bytes(), linker_manifest.read_bytes()
        producer = ObjectImageSelection(str(producer_manifest), _sha(producer_raw))
        linker = LinkerImageSelection(str(linker_manifest), _sha(linker_raw))
        producer_identity, linker_identity = dict(producer.identity), dict(linker.identity)
        if any(identity['compiler_sha256'] != _sha(compiler_raw)
               for identity in (producer_identity, linker_identity)):
            raise ValueError('The selected producer/linker used another compiler')
        check_inputs()
        objects, object_rows = [], []
        modules = {row['module']: row for row in plan.proof['modules']}
        for name in plan.proof['dependency_order']:
            module = modules[name]
            source = artifacts[module['producer_source']['path']]
            wire = artifacts[module['producer_packet']['path']]
            imports = [(r['alias'], r['module'], r['name'], r['parameter_codes'],
                        r['result_code'], r['effect_mask']) for r in module['imports']]
            exports = [(r['local'], r['name']) for r in module['exports']]
            if module_packet(name, source, imports, exports) != wire:
                raise ValueError('Mapper and selected producer packet contracts differ')
            for row in [*module['imports'], *module['exports']]:
                target = row.get('module', name)
                symbol = typed_symbol(target, row['name'], row['parameter_codes'],
                                      row['result_code'], row['effect_mask']).decode('ascii')
                if symbol != row['typed_symbol']:
                    raise ValueError('The selected producer typed symbol differs')
            # The ordinary selected native image owns every body/type/effect
            # decision. It consumes metadata imports, never proof stub bodies.
            obj = producer.emit_module(wire)
            object_path = 'objects/' + name + '.o'
            artifacts[object_path] = obj
            objects.append(obj)
            object_rows.append({'module': name, 'object_path': object_path,
                                'object_bytes': len(obj), 'object_sha256': _sha(obj),
                                'source_sha256': _sha(source), 'packet_sha256': _sha(wire),
                                'counts': module['counts'],
                                'local_plus_import_count': module['local_plus_import_count'],
                                'imports': module['imports'], 'exports': module['exports']})
        if len(objects) != len(service_modules.NAMES):
            raise ValueError('A natural source module was omitted')
        check_inputs()
        wire = link_packet(objects, plan.proof['typed_entry'].encode('ascii'), mode='stdio')
        payload = linker.link(wire)
        descriptor = linked_descriptor(payload, mode='stdio')
        executable = payload[:descriptor['image_bytes']]
        inspection = inspect_handle_executable(executable, descriptor)
        producer.check()
        linker.check()
        check_inputs()
        if _json(plan.proof) != proof_raw or any(artifacts[name] != raw for name, raw in plan.artifacts.items()):
            raise ValueError('Checked module plan changed during native compilation')
        artifacts['mapping.json'] = proof_raw
        artifacts['link-packet.bin'] = wire
        artifacts['linked-payload.bin'] = payload
        artifacts['heptabao-handle'] = executable
        for label in ('producer', 'linker'):
            for path in sorted((work / label).iterdir()):
                if path.is_file():
                    artifacts[label + '/' + path.name] = path.read_bytes()

        producer.check()
        linker.check()
        report = {
            'schema': 'heptabao.hia.service-handle-cli-build.v1',
            'status': 'NATIVE_SERVICE_HANDLE_CLI_BUILT',
            'toolchain_commit': HEPTA_COMMIT,
            'toolchain': verify_toolchain(root),
            'compiler_sha256': _sha(compiler_raw),
            'cold_report_sha256': _sha(cold_raw),
            'complete_cold_source_manifest': admitted,
            'cold_source_manifest_sha256': _sha(service_modules.canonical(admitted)),
            'application_sources': [
                {'name': name, 'path': str(path), 'bytes': len(snapshots[path]),
                 'sha256': _sha(snapshots[path])}
                for name, path in zip(SOURCE_NAMES, selected, strict=True)],
            'build_scripts': [{'path': str(path), 'bytes': len(raw), 'sha256': _sha(raw)}
                              for path, raw in scripts.items()],
            'full_source_core_sha256': plan.proof['original_core_sha256'],
            'transformed_core_sha256': plan.proof['transformed_core_sha256'],
            'full_source_graph': plan.proof['original_graph'],
            'transformed_graph': plan.proof['transformed_graph'],
            'mapping': {'path': 'mapping.json', 'bytes': len(proof_raw), 'sha256': _sha(proof_raw),
                        'reconstruction': plan.proof['reconstruction'],
                        'all_original_functions_retained': True,
                        'all_original_signatures_unchanged': True,
                        'read_call_sites': len(plan.proof['core_loan_edits']),
                        'read_arguments': len(plan.proof['original_implicit_read_arguments']),
                        'cross_module_import_declarations': plan.proof['cross_module_import_declarations'],
                        'distinct_cross_module_callees': plan.proof['distinct_cross_module_callees']},
            'modules': object_rows,
            'dependency_order': plan.proof['dependency_order'],
            'typed_entry': plan.proof['typed_entry'],
            'producer': {'manifest_path': 'producer/manifest.json',
                         'manifest_sha256': _sha(producer_raw),
                         'identity_during_build': producer_identity,
                         'manifest': json.loads(producer_raw),
                         'ordinary_build': json.loads(artifacts['producer/build.json'])},
            'linker': {'manifest_path': 'linker/manifest.json',
                       'manifest_sha256': _sha(linker_raw),
                       'identity_during_build': linker_identity,
                       'manifest': json.loads(linker_raw),
                       'ordinary_build': json.loads(artifacts['linker/build.json'])},
            'native_link': {'packet_sha256': _sha(wire), 'packet_bytes': len(wire),
                            'payload_sha256': _sha(payload), 'payload_bytes': len(payload),
                            'descriptor': descriptor},
            'executable': inspection,
            'transport': {'owner': 'Hepta native typed linker stdio entry',
                          'source': 'examples/hia_bootstrap/core_loan_module_linker.hepta',
                          'source_sha256': admitted['examples/hia_bootstrap/core_loan_module_linker.hepta'],
                          'input_limit': INPUT_LIMIT, 'output_limit': INPUT_LIMIT,
                          'workspace_bytes': INPUT_LIMIT, 'one_request_per_process': True,
                          'entry_parameters': ['readbuf', 'mutbuf', 'mutbuf'], 'result': 'u32'},
            'request': 'HHQ1 + u32(query,config,kv,telemetry,registry,reconciliation,control,output,0) + u64(now) + payloads',
            'response': 'HHP1 + u32(status,kv,telemetry,registry,reconciliation,control,output) + complete updated buffers',
            'malformed_frame_response': 'HHE1 + u32(0x8003ffff)',
            'claims': {'whole_service_handle_implemented': True,
                       'all_original_service_source_functions_retained': True,
                       'application_business_logic_in_hia': True,
                       'full_cold_contract_admitted': True,
                       'ordinary_native_producer_and_linker_builders_used': True,
                       'native_hia_compiler_executed': True,
                       'hosted_build_and_file_custody': True,
                       'runtime_python_required': False, 'runtime_rust_required': False,
                       'runtime_libc_required': False, 'external_linker_used': False,
                       'fallback_used': False, 'prototype_image_used': False,
                       'compiler_limits_changed': False,
                       'network_service_implemented': False, 'persistent_store_implemented': False,
                       'production_server_activated': False,
                       'original_independent_maximum_buffers': False,
                       'elf_pre_unmap_erasure_observed': False,
                       'full_heptabao_rewrite_complete': False},
        }
        report['artifacts'] = {
            name: {'bytes': len(raw), 'sha256': _sha(raw)}
            for name, raw in sorted(artifacts.items())}
        artifacts['build.json'] = _json(report)
        def final_check():
            producer.check()
            linker.check()
            check_inputs()
        final_check()
        _publish(destination, artifacts, final_check)
    return destination / 'heptabao-handle'


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--cold-report', type=Path)
    parser.add_argument('--toolchain', type=Path)
    args = parser.parse_args(argv)
    print(build_service_handle_cli(args.output, compiler=args.compiler,
                                  cold_report=args.cold_report, toolchain=args.toolchain))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

"""Compile the finish policy with the unchanged, source-admitted compiler."""
from pathlib import Path
import argparse
import gzip
import hashlib
import json
import sys
import time
import traceback
import types

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
BASE = ROOT.parent
JOURNAL = ROOT / 'hia/journal'
PIN = BASE / 'load_transport_work/local-toolchain-a4'
COMPILER = BASE / 'load_transport_work/native-inputs-v1/B3.image.bin'
COLD = BASE / 'load_transport_work/native-inputs-v1/cold.json'
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build-dir', type=Path, required=True)
    parser.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(BASE / 'restore_profile_work/candidate'))
    from hia.tools.toolchain import load_toolchain, verify_toolchain
    load_toolchain(PIN)
    from tools.build_hia_json_preflight import admit_cold_build, current_sources
    from tools.qualify_hia_selfhost import compile_stage
    from hepta.hia_agent_assembly import _parse_assembly_document, render_assembly
    from hepta.hia_program import verify_program

    names = ('generate_finish_restore.py', 'durable_finish_restore_policy.hepta',
             'generate_durable_restore.py', 'durable_restore_policy.hepta',
             'generate_durable_journal.py')
    paths = [COMPILER, COLD, Path(__file__).resolve(), *(JOURNAL / name for name in names)]
    pins = {path: path.read_bytes() for path in paths}
    assert sha(pins[COMPILER]) == '31d464eb02a3ae42ddbefdacad0a9aa78a09a291aee3d43021665340b2e474f9'
    assert sha(pins[COLD]) == '9dcedcde80ed72617d119c52d6d2e6ce3bf7d00aa74a36d23ae87f713acde26b'
    admitted = admit_cold_build(pins[COMPILER], pins[COLD])
    assert len(admitted) == 1151 and current_sources() == admitted
    author = types.ModuleType('exact_finish_restore_authoring')
    author.__file__ = str(JOURNAL / 'generate_finish_restore.py')
    exec(compile(pins[Path(author.__file__)], author.__file__, 'exec'), author.__dict__)
    source = pins[JOURNAL / 'durable_finish_restore_policy.hepta']
    assert '\n'.join(author.code).encode() == source
    document = _parse_assembly_document(source)
    core = verify_program(document)
    ordered = sorted(document['functions'], key=lambda item: item['name'] != author.ENTRY)
    canonical = render_assembly(verify_program({**document, 'functions': ordered})).encode()
    args.build_dir.mkdir(mode=0o700)
    (args.build_dir / 'policy-input.hepta').write_bytes(canonical)
    report = {
        'schema': 'heptabao.finish-restore-policy-native-component.v1',
        'status': 'RUNNING', 'entry': author.ENTRY, 'functions': len(ordered),
        'instructions': sum(line.startswith(b'  ') and b' = ' in line for line in source.splitlines()),
        'complete_core_sha256': core.sha256, 'source_sha256': sha(source),
        'canonical_sha256': sha(canonical), 'old_query_functions_preserved': 21,
        'limits_changed': False, 'complete_method_qualification_claimed': False,
    }
    started = time.monotonic()
    try:
        image, receipt = compile_stage(args.build_dir, 'policy', COMPILER, canonical)
        report['native_compile'] = receipt
        report['image'] = {'path': str(image), 'bytes': image.stat().st_size, 'sha256': sha(image.read_bytes())}
        assert all(path.read_bytes() == raw for path, raw in pins.items())
        assert current_sources() == admitted
        report['toolchain'] = verify_toolchain(PIN)
        report['status'] = 'NATIVE_POLICY_COMPONENT_PASS'
    except BaseException:
        report['status'] = 'FAIL'
        report['exception'] = traceback.format_exc()
        raise
    finally:
        report['elapsed_seconds'] = time.monotonic() - started
        report['inputs'] = {str(path): {'bytes': len(raw), 'sha256': sha(raw)} for path, raw in pins.items()}
        raw = (json.dumps(report, sort_keys=True, indent=2) + '\n').encode()
        (args.build_dir / 'component.json').write_bytes(raw)
        args.receipt.write_bytes(gzip.compress(raw, mtime=0))
        print(json.dumps({key: value for key, value in report.items() if key not in ('native_compile', 'inputs', 'toolchain')}))


if __name__ == '__main__':
    main()

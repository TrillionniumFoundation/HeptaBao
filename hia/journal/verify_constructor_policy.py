"""Injected constructor phases in full Core, optionally versus its cold image.

This performs no filesystem cleanup. Actual native/original-Rust sessions are
verified separately; errno and metadata in this file are explicit test inputs.
"""
from pathlib import Path
from hashlib import sha256
import argparse
import ctypes
import json
import os
import re
import struct
import sys

MASK = (1 << 64) - 1
OUT, COMPONENT, LEAF, REPLY, STAT = 262208, 131072, 262192, 262176, 256


def sha(raw): return sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repository', 'toolchain', 'source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--native-build', type=Path)
    parser.add_argument('--original-rust-source-root', type=Path,
                        help='Explicit read-only original source location when the loader checkout is partial')
    args = parser.parse_args()
    repo, source = args.repository.resolve(), args.source.resolve()
    os.environ['HEPTABAO_HIA_TOOLCHAIN'] = str(args.toolchain.resolve())
    sys.path.insert(0, str(repo))
    from hia.tools.toolchain import load_toolchain, verify_toolchain
    selected = load_toolchain(args.toolchain)
    from hepta.hia_agent_assembly import _parse_assembly_document
    from hepta.hia_program import verify_program
    from hepta.hia_program_runtime import _Machine, _Owner, _View
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    original_root = (args.original_rust_source_root or repo).resolve()
    original_backend = original_root / 'crates/heptabao-durable-service/src/backend.rs'
    immutable = original_root / 'crates/heptabao-durable-service/src/immutable_cipher_store.rs'
    guard = original_root / 'crates/heptabao-filesystem-guard/src/immutable.rs'
    pins = {p: p.read_bytes() for p in (source, original_backend, immutable, guard)}
    first = re.search(r'fn cleanup_stale_temps.*?for leaf in \[(.*?)\]', pins[original_backend].decode(), re.S)
    ordinary = re.findall(r'"([^"]+)"', first[1])
    literal = re.search(r'const TEMPORARY_LEAF: &str = "([^"]+)";', pins[immutable].decode())[1]
    batch = re.search(r'const BATCH_TEMPORARIES:.*?= \[(.*?)\];', pins[immutable].decode(), re.S)
    names = ordinary + [literal] + re.findall(r'"([^"]+)"', batch[1])
    assert names == ['state.tmp', 'ledger.tmp', 'journal.tmp', 'native-v6-object.tmp'] + [f'native-v6-batch-{i}.tmp' for i in range(32)]
    assert len(names) == len(set(names)) == 36
    document = _parse_assembly_document(pins[source]); core = verify_program(document)
    native = None
    if args.native_build:
        build = args.native_build.resolve()
        for filename in ('build.json', 'policy-input.hepta', 'policy.image.bin'):
            path = build / filename; pins[path] = path.read_bytes()
        ordered = _parse_assembly_document(pins[build / 'policy-input.hepta'])
        assert ordered['functions'][0]['name'] == 'durable_journal_step'
        assert sorted(document['functions'], key=lambda f: f['name']) == sorted(ordered['functions'], key=lambda f: f['name'])
        verify_program(ordered)
        receipt = json.loads(pins[build / 'build.json'])
        for filename in ('policy-input.hepta', 'policy.image.bin'):
            assert sha(pins[build / filename]) == receipt['artifacts'][filename]['sha256']
        image = pins[build / 'policy.image.bin']
        native = NativeHiaJsonImage(image, sha(image))
    rows = []

    def run(label, output, work, *, action=None, status=None, phase=None, index=None, atomic=False):
        inputs = [b'/injected/constructor/root', bytes(output), bytes(work)]
        machine = _Machine(core, 8000000, 16 * 1024 * 1024, None, 256)
        owners = [_Owner(-i-1, bytearray(raw)) for i, raw in enumerate(inputs)]
        views = [_View(owner, i != 0) for i, owner in enumerate(owners)]
        returned = machine.invoke(machine.functions['durable_journal_step'], views)
        after = [bytes(owner.data) for owner in owners]
        assert len(returned) == 1 and after[0] == inputs[0], label
        assert not machine.owners and not machine.chains and machine.loans_started == machine.loans_ended, label
        assert all(o.active and v.active for o, v in zip(owners, views)), label
        if native:
            buffers = [ctypes.create_string_buffer(raw, max(1, len(raw))) for raw in inputs]
            actual = native._entry(*[x for b, raw in zip(buffers, inputs) for x in (b, len(raw))])
            assert actual == returned[0], (label, actual, returned)
            assert [b.raw[:len(raw)] for b, raw in zip(buffers, inputs)] == after, label
        if action is not None: assert returned[0] == action, (label, returned, action)
        if status is not None:
            assert after[1][REPLY:REPLY+4] == b'HJR1', label
            assert struct.unpack_from('<I', after[1], REPLY+4)[0] == status, label
        if phase is not None: assert struct.unpack_from('<Q', after[2], 0)[0] == phase, label
        if index is not None: assert struct.unpack_from('<Q', after[2], 152)[0] == index, label
        if atomic: assert inputs == after, label
        resources = machine.report('durable_journal_step', 'returned', returned, external_roots=tuple(owners))['resources']
        rows.append({'label': label, 'action': returned[0], 'status_checked': status,
                     'input_sha256': [sha(raw) for raw in inputs], 'output_sha256': [sha(raw) for raw in after],
                     'native_compared': native is not None, 'resources': resources})
        return bytearray(after[1]), bytearray(after[2])

    def state(phase, index, result=0, metadata=None):
        out, work = bytearray(b'\xa5' * OUT), bytearray(1024)
        out[LEAF:LEAF+12] = b'journal.hbj\0'
        for offset, value in {0: phase, 72: 17, 80: 19, 96: result & MASK, 152: index}.items():
            struct.pack_into('<Q', work, offset, value)
        values = {0: 17, 8: 19, 24: 0x4000}; values.update(metadata or {})
        for offset, value in values.items(): struct.pack_into('<Q', work, STAT+offset, value)
        return out, work

    def case(label, phase_number, cleanup_index, result=0, metadata=None, **expected):
        return run(label, *state(phase_number, cleanup_index, result, metadata), **expected)

    report = {'schema': 'heptabao.journal.constructor-injected-phases.v1', 'status': 'RUNNING',
              'source_sha256': sha(pins[source]), 'complete_core_sha256': core.sha256,
              'functions': len(document['functions']), 'canonical_original_names': names,
              'injected_phase_results_are_not_real_kernel_faults': True,
              'core_step_budget_per_call': 8000000, 'cases': rows}
    if args.output.exists(): raise FileExistsError(args.output)
    try:
        for exists in (False, True):
            label = 'all existing' if exists else 'all absent'
            out, work = run(label + ' guard enters cleanup', *state(8, MASK), action=4, phase=27, index=0)
            for index, name in enumerate(names):
                out, work = run(label + ' preverify ' + name, out, work, action=19, phase=28, index=index)
                assert bytes(out[COMPONENT:COMPONENT+64]).split(b'\0', 1)[0] == name.encode()
                struct.pack_into('<Q', work, 96, 0 if exists else MASK-1)
                out, work = run(label + ' unlink ' + name, out, work)
                struct.pack_into('<Q', work, 96, 0)
                if index >= 3:
                    if exists:
                        out, work = run(label + ' sync preverify ' + name, out, work, action=20, phase=30)
                        out, work = run(label + ' directory fsync ' + name, out, work, action=4, phase=31)
                    out, work = run(label + ' final verify ' + name, out, work,
                                    action=15 if index == 35 else 4,
                                    phase=9 if index == 35 else 27, index=index+1,
                                    status=0 if index == 35 else None)
                assert out[LEAF:LEAF+12] == b'journal.hbj\0'
            assert struct.unpack_from('<Q', work, 120)[0] == 0
        faults = [(-5, {}), (-4, {}), (0, {0: 18}), (0, {8: 20}), (0, {24: 0x8000})]
        for index in (0, 2, 3, 35):
            for result, metadata in faults:
                case('pre-unlink '+str((index,result,metadata)), 27, index, result, metadata,
                     action=17, status=5 if index < 3 else 4, phase=24)
            for errno in (1, 4, 5, 13, 21):
                case('unlink failure '+str((index,errno)), 28, index, -errno,
                     action=17, status=5 if index < 3 else 11, phase=24)
        for phase in (29, 31, 32):
            for index in (3, 35):
                for result, metadata in faults:
                    case('post-unlink verification '+str((phase,index,result,metadata)), phase, index,
                         result, metadata, action=17, status=4 if phase == 32 else 11, phase=24)
        for index in (3, 35):
            case('directory sync EINTR '+str(index), 30, index, -4, action=20, phase=30, atomic=True)
            for errno in (5, 13, 22):
                case('directory sync failure '+str((index,errno)), 30, index, -errno,
                     action=17, status=11, phase=24)
        for phase in range(27, 33):
            for index in (36, MASK, *((0, 2) if phase >= 29 else ())):
                case('invalid private cleanup state '+str((phase,index)), phase, index,
                     action=0xffffffff, atomic=True)
        case('outer guard IO before cleanup', 8, MASK, -5, action=17, status=5, phase=24, index=MASK)
        case('outer guard identity before cleanup', 8, MASK, metadata={8: 20}, action=17, status=1, phase=24, index=MASK)
        out, work = state(8, 0)
        run('short output atomic refusal', out[:-1], work, action=0xffffffff, atomic=True)
        run('short work atomic refusal', out, work[:-1], action=0xffffffff, atomic=True)
        assert all(path.read_bytes() == raw for path, raw in pins.items())
        report['toolchain'] = verify_toolchain(selected)
        report['status'] = 'PASS'
    except BaseException as exc:
        report.update(status='FAIL', error=repr(exc))
        raise
    finally:
        report.update(case_count=len(rows), native_comparison_count=sum(row['native_compared'] for row in rows),
                      inputs={str(p): {'bytes': len(raw), 'sha256': sha(raw)} for p, raw in pins.items()})
        with args.output.open('x') as output: json.dump(report, output, sort_keys=True, indent=2); output.write('\n')
        print(json.dumps({key: report[key] for key in ('status','case_count','native_comparison_count')}), flush=True)


if __name__ == '__main__': main()

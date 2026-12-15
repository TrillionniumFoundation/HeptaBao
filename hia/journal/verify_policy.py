"""Source-bound Core VM versus the actual cold-built journal policy image.

These cases inject phase observations. They do not pretend to be real kernel
faults; verify_journal.py separately exercises real sessions and original Rust.
"""
from pathlib import Path
from hashlib import sha256
import argparse
import ctypes
import json
import os
import struct
import sys

MASK = (1 << 64) - 1
OUT, REPLY, REQUEST, STAT = 262208, 262176, 262144, 256


def sha(raw): return sha256(raw).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('repository', 'toolchain', 'build', 'source', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args(); repo, build = a.repository.resolve(), a.build.resolve()
    os.environ['HEPTABAO_HIA_TOOLCHAIN'] = str(a.toolchain.resolve())
    sys.path.insert(0, str(repo))
    from hia.tools.toolchain import load_toolchain, verify_toolchain
    selected = load_toolchain(a.toolchain)
    from hepta.hia_agent_assembly import _parse_assembly_document
    from hepta.hia_program import verify_program
    from hepta.hia_program_runtime import _Machine, _Owner, _View
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    paths = [a.source.resolve(), build / 'build.json', build / 'policy-input.hepta', build / 'policy.image.bin']
    pins = {p: p.read_bytes() for p in paths}
    receipt = json.loads(pins[build / 'build.json'])
    for name in ('policy-input.hepta', 'policy.image.bin'):
        if 'artifacts' in receipt:
            assert sha(pins[build / name]) == receipt['artifacts'][name]['sha256']
    original = _parse_assembly_document(pins[a.source.resolve()])
    transformed = _parse_assembly_document(pins[build / 'policy-input.hepta'])
    original_core, core = verify_program(original), verify_program(transformed)
    assert sorted(original['functions'], key=lambda f: f['name']) == sorted(transformed['functions'], key=lambda f: f['name'])
    assert transformed['functions'][0]['name'] == 'durable_journal_step'
    raw = pins[build / 'policy.image.bin']; native = NativeHiaJsonImage(raw, sha(raw))
    rows = []

    def exercise(label, phase, *, result=0, action=None, status=None, overrides=None,
                 metadata=None, root=b'/synthetic/root', header=None, out_size=OUT,
                 work_size=1024, expect=None, unchanged=False):
        out, work = bytearray(b'\xa5' * OUT), bytearray(1024)
        values = {0: phase, 8: 1, 16: 4, 24: 2, 32: 3, 40: 0, 48: 7,
                  56: len(root), 64: len(root), 72: 17, 80: 19, 88: 0,
                  96: result & MASK, 104: 0, 112: 0, 120: 0, 128: 3, 136: 0, 144: 1}
        values.update(overrides or {})
        mode = 0x4000 if phase in (1, 4, 5, 8, 13, 14, 17, 26) else 0x8000
        stats = {0: 17, 8: 19, 16: 1, 24: mode, 48: 4}; stats.update(metadata or {})
        for offset, value in values.items(): struct.pack_into('<Q', work, offset, value & MASK)
        for offset, value in stats.items(): struct.pack_into('<Q', work, STAT + offset, value & MASK)
        if header is not None: out[REQUEST:REQUEST + len(header)] = header
        inputs = [bytes(root), bytes(out[:out_size]), bytes(work[:work_size])]
        buffers = [ctypes.create_string_buffer(b, max(1, len(b))) for b in inputs]
        arguments = [x for b, original_bytes in zip(buffers, inputs) for x in (b, len(original_bytes))]
        native_result = native._entry(*arguments)
        native_after = [b.raw[:len(old)] for b, old in zip(buffers, inputs)]
        machine = _Machine(core, 8000000, 16 * 1024 * 1024, None, 256)
        owners = [_Owner(-i-1, bytearray(b)) for i, b in enumerate(inputs)]
        views = [_View(owner, i != 0) for i, owner in enumerate(owners)]
        result_values = machine.invoke(machine.functions['durable_journal_step'], views)
        core_after = [bytes(owner.data) for owner in owners]
        assert native_result == result_values[0], (label, native_result, result_values)
        assert native_after == core_after, label
        assert native_after[0] == inputs[0], label
        assert not machine.owners and not machine.chains and machine.loans_started == machine.loans_ended, label
        assert all(o.active and v.active for o, v in zip(owners, views)), label
        if action is not None: assert native_result == action, (label, native_result, action)
        if status is not None:
            assert native_after[1][REPLY:REPLY+4] == b'HJR1', label
            actual = struct.unpack_from('<I', native_after[1], REPLY + 4)[0]
            assert actual == status, (label, actual, status)
        for offset, value in (expect or {}).items():
            assert struct.unpack_from('<Q', native_after[2], offset)[0] == value, (label, offset)
        if unchanged: assert native_after == inputs, label
        observation = machine.report('durable_journal_step', 'returned', result_values, external_roots=tuple(owners))
        rows.append({'label': label, 'phase': phase, 'injected_syscall_result': result,
            'action': native_result, 'status_checked': status,
            'input_sha256': [sha(b) for b in inputs], 'output_sha256': [sha(b) for b in native_after],
            'complete_native_core_buffers_equal': True, 'resources': observation['resources']})

    exercise('short output atomic refusal', 0, out_size=OUT-1, action=0xffffffff, unchanged=True)
    exercise('short state atomic refusal', 0, work_size=1023, action=0xffffffff, unchanged=True)
    for phase in (12, 102, MASK): exercise('unknown phase '+str(phase), phase, action=0xffffffff, unchanged=True)
    for root in (b'', b'relative', b'/' * 131072): exercise('root profile '+str(len(root)), 0, root=root, action=17, status=1)
    exercise('absolute root begins exists', 0, action=18, expect={0: 25})
    for errno in (2, 4, 13, 20, 36): exercise('exists negative '+str(errno), 25, result=-errno, action=17, status=1)
    exercise('exists success', 25, action=1, expect={0: 26})
    for phase in (1, 26):
        for errno in (2, 4, 13): exercise('lstat error '+str((phase, errno)), phase, result=-errno, action=17, status=5)
        exercise('lstat non-directory '+str(phase), phase, metadata={24: 0xa000}, action=17, status=1)
    exercise('validate root then independent guard lstat', 26, action=1, expect={0: 1})
    exercise('guard records identity', 1, action=2, expect={0: 2, 72: 17, 80: 19})
    for phase in (2, 3):
        for errno in (20, 40): exercise('walk unsafe '+str((phase, errno)), phase, result=-errno, action=17, status=1)
        for errno in (2, 13): exercise('walk IO '+str((phase, errno)), phase, result=-errno, action=17, status=5)
    exercise('opened mismatch still reads after path', 4, metadata={8: 20}, action=1, expect={0: 5, 144: 0})
    exercise('after path IO before identity mismatch', 5, result=-5, overrides={144: 0}, action=17, status=5)
    exercise('after path confirms changed identity', 5, overrides={144: 0}, action=17, status=1)
    exercise('matching before/opened/after identities', 5, action=5, expect={0: 6})
    exercise('writer lock acquired', 6, action=4, expect={0: 8})
    exercise('writer lock first bounded retry', 6, result=-11, action=6, expect={0: 7, 88: 1})
    exercise('writer lock exhausted', 6, result=-11, overrides={88: 32}, action=17, status=8)
    exercise('writer lock other error', 6, result=-5, action=17, status=5)
    for phase, mismatch_code, next_action in ((13, 1, 4), (14, 5, 7), (17, 5, 8)):
        exercise('root verify valid '+str(phase), phase, action=next_action)
        exercise('root verify raw IO '+str(phase), phase, result=-5, action=15, status=5)
        for delta in ({0: 18}, {8: 20}, {24: 0x8000}):
            exercise('root verify identity layer '+str((phase,delta)), phase, metadata=delta, action=15, status=mismatch_code)
    exercise('missing journal', 15, result=-2, action=15, status=3)
    for errno in (4, 5, 13): exercise('journal open IO '+str(errno), 15, result=-errno, action=15, status=5)
    exercise('opened journal descriptor zero valid', 15, action=8, expect={0: 16})
    exercise('regular single-link guard', 16, action=4, expect={0: 17})
    for delta in ({16: 0}, {16: 2}, {24: 0x4000}, {24: 0x1000}):
        exercise('guard rejects leaf '+str(delta), 16, metadata=delta, action=15, status=5)
    exercise('outer file metadata IO', 18, result=-5, action=15, status=5)
    exercise('outer file type corrupt', 18, metadata={24: 0x4000}, action=15, status=4)
    exercise('physical capacity precedes expected offset', 18, metadata={48: (64 << 20)+1}, action=15, status=10)
    exercise('stale writer exact byte length', 18, metadata={48: 3}, action=15, status=9)
    exercise('append admitted only after guards', 18, action=11, expect={0: 19, 48: 7, 128: 3})
    exercise('truncate admitted only after guards', 18, overrides={8: 2}, action=14, expect={0: 23, 48: 2})
    exercise('bounded read prepared', 18, overrides={8: 3}, action=13, expect={0: 22, 48: 4, 128: (64 << 20)+1})
    for value in (0, -5, 4): exercise('write unknown '+str(value), 19, result=value, action=15, status=11)
    exercise('write EINTR retry unchanged progress', 19, result=-4, action=11, expect={0: 19, 40: 0, 128: 3})
    exercise('write real short progress', 19, result=1, action=11, expect={0: 19, 40: 1, 128: 2})
    exercise('write completed then fsync', 19, result=3, action=12, expect={0: 20, 40: 3, 128: 0})
    for phase, retry, following, next_phase in ((20, 12, 8, 21), (23, 14, 12, 20)):
        exercise('sync/truncate EINTR '+str(phase), phase, result=-4, action=retry, expect={0: phase})
        exercise('sync/truncate unknown '+str(phase), phase, result=-5, action=15, status=11)
        exercise('sync/truncate success '+str(phase), phase, action=following, expect={0: next_phase})
    for length in (6, 8): exercise('post-write unexpected length '+str(length), 21, metadata={48: length}, action=15, status=11)
    exercise('post-write metadata IO', 21, result=-5, action=15, status=11)
    exercise('post-write length confirmed', 21, metadata={48: 7}, action=15, status=0)
    exercise('read EINTR retry', 22, result=-4, action=13, expect={0: 22})
    exercise('read error IO', 22, result=-5, action=15, status=5)
    exercise('read mismatched EOF corrupt', 22, action=15, status=4)
    exercise('read exceeds announced read budget corrupt', 22, result=4, action=15, status=4)
    exercise('read partial accumulation', 22, result=3, overrides={128: 100}, action=13, expect={0: 22, 40: 3})
    exercise('read exact captured length EOF', 22, overrides={40: 7}, action=15, status=0)
    exercise('read bound plus one corrupt', 22, result=1,
        overrides={40: 64 << 20, 48: 64 << 20, 128: 1}, action=15, status=4)
    for value in (0, -4, -5): exercise('close errors ignored after release '+str(value), 24, result=value, action=15, expect={0: 9})
    exercise('stdout failure finishes with transport error', 9, result=-32, action=16, expect={136: 74})
    exercise('terminal ACK then finish', 9, overrides={120: 1}, action=16)

    def header(op, expected=0, target=0, length=0):
        return struct.pack('<4sIQQQ', b'HJQ1', op, expected, target, length)
    exercise('capture payload before any method action', 10, result=32,
        header=header(1, 4, length=3), action=10, expect={0: 11})
    exercise('capture complete then root verify', 11, result=3, action=4, expect={0: 13})
    exercise('partial capture malformed before method', 11, result=2, action=17, status=0x80030001, expect={136: 64})
    exercise('zero append capacity before guard', 10, result=32, header=header(1), action=15, status=10)
    exercise('full width append capacity before guard', 11, result=3, overrides={16: MASK}, action=15, status=10)
    exercise('full width truncate capacity before guard', 10, result=32, header=header(2, MASK), action=15, status=10)
    exercise('oversize declared payload no read or mutation', 10, result=32,
        header=header(1, length=(64 << 20)+1), action=17, status=10)
    for raw in (b'\0' * 32, header(0), header(9), header(1, target=1),
                header(2, length=1), header(3, expected=1), header(4, target=1)):
        exercise('malformed fields '+sha(raw)[:12], 10, result=32, header=raw,
                 action=17, status=0x80030001, expect={136: 64})
    exercise('close command releases root before reply', 10, result=32, header=header(4),
             action=17, status=0, expect={0: 24, 120: 1})

    assert all(path.read_bytes() == raw for path, raw in pins.items())
    verify_toolchain(selected)
    report = {'schema': 'heptabao.journal.policy-core-native.v1', 'status': 'PASS',
        'case_count': len(rows), 'cases': rows,
        'scope': 'injected policy phase observations, not real kernel faults',
        'full_original_core_sha256': original_core.sha256,
        'compiled_core_sha256': core.sha256, 'functions_retained': len(original['functions']),
        'function_bodies_exact_only_entry_order_changed': True,
        'source_and_build': {str(path): {'bytes': len(raw), 'sha256': sha(raw)} for path, raw in pins.items()},
        'toolchain': verify_toolchain(selected), 'core_step_budget': 8000000,
        'all_buffers_compared_byte_for_byte': True, 'generic_linear_fd_ownership_claimed': False}
    with a.output.open('x') as output: output.write(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': 'PASS', 'cases': len(rows), 'functions': len(original['functions'])}), flush=True)


if __name__ == '__main__': main()

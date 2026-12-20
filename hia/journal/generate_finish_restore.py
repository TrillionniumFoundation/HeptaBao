"""Append the original FileBackend::finish_restore policy to the frozen query image.

The original 21 functions are preserved byte for byte. This authoring program
does not perform persistence; the HIA continuation receives syscall observations
and owns admission, byte equality, ordering, error priority, and cleanup policy.
"""
from pathlib import Path
import hashlib
import json
import re
import types

ROOT = Path(__file__).resolve().parent
AUTHORING_SOURCES = (
    'hia/journal/generate_durable_restore.py',
    'hia/journal/durable_restore_policy.hepta',
    'hia/journal/generate_durable_journal.py',
)
FROZEN = {
    'generate_durable_journal.py': '087008684538f6ca961bac9b0d36ad533ef2925234c8bdec5d016926aff058c2',
    'generate_durable_restore.py': 'b57fbc3c2ce7d40cb648118f31fb6598cf2c6876764c17f4a755c4b62778df49',
    'durable_restore_policy.hepta': '57d240d3be1a19bfab5389deee071c0f155d53e67728709257c3c704b3f6e920',
}
MAXIMUM = 64 << 20
MAX_INTENT = 8192
COMPONENT, INTENT_BYTES, REQUEST, REPLY, LEAF = 131072, 204800, 262144, 262176, 262192
OUT_BYTES, WORK_BYTES = 262208, 1024
PHASE, OP, EXPECTED, TARGET, LENGTH, OFFSET, NEXT = range(0, 56, 8)
RESULT, FLAGS, END, IO_LENGTH, EXIT, MODE = 96, 104, 120, 128, 136, 160
SIZES, INDEX, PUBLISHED, STAT = 216, 240, 248, 256
INTENT_LENGTH, CAPTURE_INDEX, COOKIE, BORROWED, ERROR, CLOSE_CONTINUE, CLEAN_INDEX = range(704, 760, 8)
COOKIE_VALUE = 0x31465248
READ_FLAGS, CREATE_FLAGS = 0xA0800, 0xA08C1
INVALID_ROOT, MISSING, CORRUPT, IO, STALE, CAPACITY, UNKNOWN = 1, 3, 4, 5, 9, 10, 11
MALFORMED, INVALID_PRIVATE = 0x80030001, 0xFFFFFFFF
READ_LENGTH, CAPTURE, COMPARE, WRITE_CAPTURE = 41, 42, 43, 44
ENTRY = 'durable_restore_finish_step'
PHASES = {
    120: 'intent_length', 121: 'capture_input', 122: 'method_root',
    123: 'read_root', 124: 'read_open_guard', 125: 'read_open',
    126: 'read_guard_metadata', 127: 'read_open_post_guard', 128: 'read_metadata',
    129: 'read_current', 130: 'compare_current', 131: 'close_file',
    132: 'commit_root', 133: 'temp_unlink_guard', 134: 'temp_unlink',
    135: 'temp_open_guard', 136: 'temp_open', 137: 'temp_guard_metadata',
    138: 'temp_open_post_guard', 139: 'write_temp', 140: 'sync_temp',
    141: 'failed_write_cleanup_guard', 142: 'failed_write_cleanup_unlink',
    143: 'commit_second_root', 144: 'rename_guard', 145: 'rename_temp',
    146: 'sync_publication_guard', 147: 'sync_publication', 148: 'sync_publication_post_guard',
    149: 'stage_cleanup_guard', 150: 'stage_cleanup_unlink',
    151: 'cleanup_sync_guard', 152: 'cleanup_sync', 153: 'cleanup_sync_post_guard',
}


def context():
    pins = {name: (ROOT / name).read_bytes() for name in FROZEN}
    for name, expected in FROZEN.items():
        if hashlib.sha256(pins[name]).hexdigest() != expected:
            raise ValueError('Frozen finish dependency changed: ' + name)
    module = types.ModuleType('frozen_restore_query_author')
    module.__file__ = str(ROOT / 'generate_durable_restore.py')
    exec(compile(pins['generate_durable_restore.py'], module.__file__, 'exec'), module.__dict__)
    if '\n'.join(module.code).encode() != pins['durable_restore_policy.hepta']:
        raise ValueError('Frozen query source does not regenerate')
    return module._author, module._F, pins['durable_restore_policy.hepta']


def append_finish(m, F):
    ps = [('out', 'mutbuf'), ('work', 'mutbuf')]

    def root_ok(f, work):
        return f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')),
                      f.call('root_matches', 'bool', work))

    def packed(f, out, offset, value):
        for at in range(0, len(value), 8):
            part = value[at:at + 8]
            if len(part) == 8:
                f.wc(out, offset + at, int.from_bytes(part, 'little'))
            else:
                for i, byte in enumerate(part):
                    f.unit('buffer.store', out, f.c(offset + at + i), f.c(byte, 'u8'))

    f = F('finish_reply', ps + [('status', 'u32'), ('terminal', 'u64')])
    out, work = 'entry_out', 'entry_work'
    packed(f, out, LEAF, b'journal.hbj\0')
    for at in (COOKIE, BORROWED, ERROR, CLOSE_CONTINUE):
        f.wc(work, at, 0)
    f.branch(f.cmp('eq', 'entry_terminal', f.c(0, 'u64')), 'ordinary',
             (out, work, 'entry_status'), 'terminal', (out, work, 'entry_status'))
    out, work, code = f.b('terminal', ps + [('status', 'u32')])
    # The original operation-11 wire ends an over-capacity exchange normally.
    # Malformed/truncated framing keeps its separate exit-64 contract.
    f.branch(f.cmp('eq', code, f.c(CAPACITY, 'u32')), 'capacity_exit',
             (out, work, code), 'framing_exit', (out, work, code))
    out, work, code = f.b('capacity_exit', ps + [('status', 'u32')])
    f.jump('terminal_reply', out, work, code, f.c(0, 'u64'))
    out, work, code = f.b('framing_exit', ps + [('status', 'u32')])
    f.jump('terminal_reply', out, work, code, f.c(64, 'u64'))
    out, work, code, exit_code = f.b('terminal_reply', ps + [('status', 'u32'), ('exit_code', 'u64')])
    f.w(work, EXIT, exit_code)
    f.reply(out, work, code, end=1)
    out, work, code = f.b('ordinary', ps + [('status', 'u32')])
    f.reply(out, work, code)
    f.end()

    f = F('finish_close', ps + [('status', 'u32'), ('following', 'u64')])
    f.w('entry_work', ERROR, f.cast('entry_status', 'u64'))
    f.w('entry_work', CLOSE_CONTINUE, 'entry_following')
    f.go('entry_work', 131, 29)
    f.end()

    f = F('finish_names', [('out', 'mutbuf'), ('index', 'u64'), ('temporary', 'bool')])
    f.branch(f.cmp('lt', 'entry_index', f.c(3, 'u64')), 'pick_0',
             ('entry_out', 'entry_index', 'entry_temporary'), 'bad')
    for i, (active, temporary) in enumerate(((b'state.hbs\0', b'state.tmp\0'),
                                            (b'ledger.hbl\0', b'ledger.tmp\0'),
                                            (b'journal.hbj\0', b'journal.tmp\0'))):
        out, index, temp = f.b('pick_' + str(i), [('out', 'mutbuf'), ('index', 'u64'), ('temporary', 'bool')])
        f.branch(f.cmp('eq', index, f.c(i, 'u64')), 'name_' + str(i), (out, temp),
                 'pick_' + str(i + 1) if i != 2 else 'bad',
                 (out, index, temp) if i != 2 else ())
        out, temp = f.b('name_' + str(i), [('out', 'mutbuf'), ('temporary', 'bool')])
        packed(f, out, COMPONENT, temporary)
        f.branch(temp, 'temporary_' + str(i), (out,), 'active_' + str(i), (out,))
        for label, name in (('temporary_', temporary), ('active_', active)):
            (out,) = f.b(label + str(i), [('out', 'mutbuf')])
            packed(f, out, LEAF, name)
            f.retc(0)
    f.b('bad'); f.retc(INVALID_PRIVATE); f.end()

    f = F('finish_length', [('work', 'readbuf'), ('index', 'u64')], 'u64', 'read,trap')
    f.branch(f.cmp('lt', 'entry_index', f.c(3, 'u64')), 'read',
             ('entry_work', 'entry_index'), 'bad')
    work, index = f.b('read', [('work', 'readbuf'), ('index', 'u64')])
    at = f.add(f.c(SIZES), f.v('usize', 'int.mul.wrap', f.cast(index), f.c(8)))
    f.ret(f.call('read64', 'u64', work, at))
    f.b('bad'); f.retc((1 << 64) - 1, 'u64'); f.end()

    f = F('finish_capture_next', ps)
    out, work = 'entry_out', 'entry_work'; index = f.r(work, CAPTURE_INDEX)
    f.branch(f.cmp('eq', index, f.c(0, 'u64')), 'intent', (work,),
             'replacement', (work, index))
    (work,) = f.b('intent', [('work', 'mutbuf')])
    f.w(work, LENGTH, f.r(work, INTENT_LENGTH)); f.w(work, IO_LENGTH, f.r(work, INTENT_LENGTH))
    f.go(work, 121, CAPTURE)
    work, index = f.b('replacement', [('work', 'mutbuf'), ('index', 'u64')])
    length = f.call('finish_length', 'u64', work, f.sub(index, f.c(1, 'u64')))
    f.w(work, LENGTH, length); f.w(work, IO_LENGTH, length)
    f.go(work, 121, CAPTURE); f.end()

    f = F('finish_commit_begin', ps)
    out, work = 'entry_out', 'entry_work'; published = f.r(work, PUBLISHED)
    index = f.v('u64', 'select', f.cmp('eq', published, f.c(2, 'u64')),
                f.c(0, 'u64'), f.add(published, f.c(1, 'u64')))
    f.w(work, INDEX, index)
    f.w(work, LENGTH, f.call('finish_length', 'u64', work, index))
    for at in (OFFSET, NEXT, IO_LENGTH, ERROR, CLOSE_CONTINUE): f.wc(work, at, 0)
    f.call('finish_names', 'u32', out, index, f.c(True, 'bool'))
    f.go(work, 132, 4); f.end()

    f = F('finish_cleanup_next', ps)
    out, work = 'entry_out', 'entry_work'; index = f.r(work, CLEAN_INDEX)
    f.branch(f.cmp('lt', index, f.c(6, 'u64')), 'remove', (out, work, index), 'sync', (work,))
    out, work, index = f.b('remove', ps + [('index', 'u64')])
    f.w(work, INDEX, index)
    # Frozen names maps op11 indices 0..5 to OLD then NEW, unchanged.
    f.call('names', 'u32', out, work); f.go(work, 149, 4)
    (work,) = f.b('sync', [('work', 'mutbuf')]); f.go(work, 151, 4); f.end()

    f = F('finish_equal', [('input', 'readbuf'), ('out', 'readbuf'), ('work', 'readbuf')], effects='read,trap')
    inp, out, work = 'entry_input', 'entry_out', 'entry_work'
    length = f.r(work, INTENT_LENGTH)
    shape = f.both(f.cmp('eq', f.size(inp), f.cast(f.r(work, OFFSET))),
                  f.cmp('eq', f.r(work, OFFSET), f.r(work, LENGTH)),
                  f.cmp('eq', f.r(work, LENGTH), f.r(work, NEXT)),
                  f.cmp('eq', f.r(work, IO_LENGTH), f.sub(f.c(MAXIMUM + 1, 'u64'), f.r(work, OFFSET))))
    f.branch(shape, 'length', (inp, out, length), 'bad')
    inp, out, length = f.b('length', [('input', 'readbuf'), ('out', 'readbuf'), ('length', 'u64')])
    f.branch(f.cmp('eq', f.size(inp), f.cast(length)), 'loop',
             (inp, out, f.c(0), f.cast(length)), 'different')
    eqps = [('input', 'readbuf'), ('out', 'readbuf'), ('at', 'usize'), ('end', 'usize')]
    inp, out, at, end = f.b('loop', eqps)
    f.branch(f.cmp('ge', f.sub(end, at), f.c(8)), 'word', (inp, out, at, end), 'tail', (inp, out, at, end))
    inp, out, at, end = f.b('word', eqps)
    left = f.call('read64', 'u64', inp, at)
    right = f.call('read64', 'u64', out, f.add(f.c(INTENT_BYTES), at))
    f.branch(f.cmp('eq', left, right), 'loop', (inp, out, f.add(at, f.c(8)), end), 'different')
    inp, out, at, end = f.b('tail', eqps)
    f.branch(f.cmp('eq', at, end), 'equal', (), 'byte', (inp, out, at, end))
    inp, out, at, end = f.b('byte', eqps)
    same = f.cmp('eq', f.load(inp, at), f.load(out, f.add(f.c(INTENT_BYTES), at)))
    f.branch(same, 'tail', (inp, out, f.add(at, f.c(1)), end), 'different')
    f.b('equal'); f.retc(1)
    f.b('different'); f.retc(0)
    f.b('bad'); f.retc(INVALID_PRIVATE); f.end()

    f = F('finish_admit', [('out', 'readbuf'), ('work', 'readbuf'), ('borrowed', 'u64')], 'bool', 'read,trap')
    out, work = 'entry_out', 'entry_work'; phase = f.r(work, PHASE)
    error, following = f.r(work, ERROR), f.r(work, CLOSE_CONTINUE)
    io_cleanup = f.both(f.cmp('ge', phase, f.c(141, 'u64')), f.cmp('le', phase, f.c(142, 'u64')),
                        f.cmp('eq', error, f.c(IO, 'u64')), f.cmp('eq', following, f.c(0, 'u64')))
    close_error = f.both(f.cmp('eq', phase, f.c(131, 'u64')), f.cmp('eq', following, f.c(0, 'u64')),
                        f.v('bool', 'bool.or', f.cmp('eq', error, f.c(IO, 'u64')),
                            f.v('bool', 'bool.or', f.cmp('eq', error, f.c(CORRUPT, 'u64')),
                                f.cmp('eq', error, f.c(CAPACITY, 'u64')))))
    allowed_error = f.v('bool', 'bool.or', f.cmp('eq', error, f.c(0, 'u64')),
                        f.v('bool', 'bool.or', io_cleanup, close_error))
    ordinary_cont = f.cmp('eq', following, f.c(0, 'u64'))
    close_cont = f.both(f.cmp('eq', phase, f.c(131, 'u64')), f.cmp('le', following, f.c(2, 'u64')))
    compare_cont = f.both(f.cmp('eq', phase, f.c(130, 'u64')), f.cmp('eq', following, f.c(1, 'u64')))
    allowed_cont = f.v('bool', 'bool.or', ordinary_cont, f.v('bool', 'bool.or', close_cont, compare_cont))
    valid = f.both(
        f.cmp('eq', f.r(work, COOKIE), f.c(COOKIE_VALUE, 'u64')),
        f.cmp('eq', f.r(work, OP), f.c(11, 'u64')),
        f.cmp('eq', f.r(work, BORROWED), 'entry_borrowed'),
        f.cmp('le', f.r(work, MODE), f.c(1, 'u64')),
        *(f.cmp('eq', f.r(work, at), f.c(0, 'u64')) for at in (EXPECTED, TARGET, END, 544, 640)),
        *(f.cmp('le', f.r(work, at), f.c(MAXIMUM, 'u64')) for at in (INTENT_LENGTH, LENGTH, NEXT, SIZES, SIZES + 8, SIZES + 16)),
        f.cmp('le', f.r(work, OFFSET), f.c(MAXIMUM + 1, 'u64')),
        f.cmp('le', f.r(work, IO_LENGTH), f.c(MAXIMUM + 1, 'u64')),
        f.cmp('le', f.r(work, CAPTURE_INDEX), f.c(4, 'u64')),
        f.cmp('le', f.r(work, PUBLISHED), f.c(3, 'u64')),
        f.cmp('le', f.r(work, INDEX), f.c(5, 'u64')),
        f.cmp('le', f.r(work, CLEAN_INDEX), f.c(6, 'u64')),
        allowed_error, allowed_cont)
    f.branch(valid, 'method', (out, work, phase), 'no')
    out, work, phase = f.b('method', [('out', 'readbuf'), ('work', 'readbuf'), ('phase', 'u64')])
    f.branch(f.cmp('ge', phase, f.c(123, 'u64')), 'intent', (out, work), 'yes')
    out, work = f.b('intent', [('out', 'readbuf'), ('work', 'readbuf')])
    valid = f.both(f.cmp('eq', f.r(work, CAPTURE_INDEX), f.c(4, 'u64')),
                  f.cmp('ge', f.r(work, INTENT_LENGTH), f.c(4, 'u64')),
                  f.cmp('le', f.r(work, INTENT_LENGTH), f.c(MAX_INTENT, 'u64')),
                  f.cmp('eq', f.call('read32', 'u32', out, f.c(INTENT_BYTES)),
                        f.c(int.from_bytes(b'HBR1', 'little'), 'u32')))
    f.ret(valid)
    f.b('yes'); f.retc(True, 'bool')
    f.b('no'); f.retc(False, 'bool'); f.end()

    f = F('finish_request', ps)
    out, work = 'entry_out', 'entry_work'
    lengths = [f.r(out, REQUEST + at) for at in (8, 16, 24)]
    f.branch(f.both(*(f.cmp('le', x, f.c(MAXIMUM, 'u64')) for x in lengths)),
             'accept', (out, work, *lengths), 'capacity', (out, work))
    out, work, *lengths = f.b('accept', ps + [('snapshot', 'u64'), ('ledger', 'u64'), ('journal', 'u64')])
    f.wc(work, OP, 11)
    for at in (EXPECTED, TARGET, LENGTH, OFFSET, NEXT, FLAGS, END, IO_LENGTH, INDEX, PUBLISHED,
               440, 544, 640, 648, 656, 664, 672, 680, 688,
               INTENT_LENGTH, CAPTURE_INDEX, BORROWED, ERROR, CLOSE_CONTINUE, CLEAN_INDEX):
        f.wc(work, at, 0)
    for at, value in zip((SIZES, SIZES + 8, SIZES + 16), lengths): f.w(work, at, value)
    f.wc(work, COOKIE, COOKIE_VALUE); f.go(work, 120, READ_LENGTH)
    out, work = f.b('capacity', ps)
    f.ret(f.call('finish_reply', 'u32', out, work, f.c(CAPACITY, 'u32'), f.c(1, 'u64')))
    f.end()

    f = F('finish_read_run', ps)
    out, work = 'entry_out', 'entry_work'; phase = f.r(work, PHASE)
    for number in range(120, 132):
        f.branch(f.cmp('eq', phase, f.c(number, 'u64')), 'phase_' + str(number), (out, work),
                 'pick_' + str(number + 1), (out, work, phase))
        out, work, phase = f.b('pick_' + str(number + 1), ps + [('phase', 'u64')])
    f.retc(INVALID_PRIVATE)

    def checked(number, checks=()):
        out, work = f.b('phase_' + str(number), ps)
        conditions = checks(f, out, work) if callable(checks) else checks
        if conditions:
            f.branch(f.both(*conditions), 'valid_' + str(number), (out, work), 'bad')
            out, work = f.b('valid_' + str(number), ps)
        return out, work

    def reply(out, work, code, terminal=0):
        f.ret(f.call('finish_reply', 'u32', out, work,
                     f.c(code, 'u32') if isinstance(code, int) else code, f.c(terminal, 'u64')))

    def close(out, work, code, following=0):
        f.ret(f.call('finish_close', 'u32', out, work, f.c(code, 'u32'), f.c(following, 'u64')))

    def zero(f, work, *ats):
        return [f.cmp('eq', f.r(work, at), f.c(0, 'u64')) for at in ats]

    def read_complete(f, out, work):
        return [f.cmp('eq', f.r(work, OFFSET), f.r(work, LENGTH)),
                f.cmp('eq', f.r(work, NEXT), f.r(work, LENGTH)),
                f.cmp('eq', f.r(work, IO_LENGTH), f.sub(f.c(MAXIMUM + 1, 'u64'), f.r(work, OFFSET))),
                f.cmp('eq', f.r(work, FLAGS), f.c(READ_FLAGS, 'u64')),
                *zero(f, work, PUBLISHED, INDEX, CLEAN_INDEX, ERROR)]

    def read_before(f, out, work, opened=False):
        return [*zero(f, work, LENGTH, OFFSET, NEXT, IO_LENGTH, PUBLISHED, INDEX,
                      CLEAN_INDEX, ERROR, CLOSE_CONTINUE),
                f.cmp('eq', f.r(work, FLAGS), f.c(READ_FLAGS if opened else 0, 'u64'))]

    def commit_state(f, out, work, completed=False):
        published, index = f.r(work, PUBLISHED), f.r(work, INDEX)
        wanted = f.v('u64', 'select', f.cmp('eq', published, f.c(2, 'u64')),
                     f.c(0, 'u64'), f.add(published, f.c(1, 'u64')))
        valid = [f.cmp('lt', published, f.c(3, 'u64')), f.cmp('eq', index, wanted),
                 f.cmp('eq', f.r(work, LENGTH), f.call('finish_length', 'u64', work, index)),
                 *zero(f, work, NEXT, CLEAN_INDEX)]
        if completed:
            valid += [f.cmp('eq', f.r(work, OFFSET), f.r(work, LENGTH)),
                      f.cmp('eq', f.r(work, IO_LENGTH), f.c(0, 'u64'))]
        return valid

    def direct_root(number, success, checks=()):
        out, work = checked(number, checks)
        f.branch(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')),
                 'direct_match_' + str(number), (out, work), 'io_reply', (out, work))
        out, work = f.b('direct_match_' + str(number), ps)
        f.branch(f.call('root_matches', 'bool', work), 'direct_ok_' + str(number),
                 (out, work), 'invalid_reply', (out, work))
        out, work = f.b('direct_ok_' + str(number), ps)
        success(out, work)

    def end_run(kind):
        for label, status in (('io_reply', IO), ('invalid_reply', INVALID_ROOT), ('stale_reply', STALE),
                              ('unknown_reply', UNKNOWN), ('ok_reply', 0)):
            if kind == 'read' and label in ('unknown_reply', 'ok_reply'): continue
            if kind == 'write' and label == 'stale_reply': continue
            out, work = f.b(label, ps); reply(out, work, status)
        for label, status in (('io_close', IO), ('corrupt_close', CORRUPT), ('capacity_close', CAPACITY)):
            if kind == 'write' and label != 'io_close': continue
            out, work = f.b(label, ps); close(out, work, status)
        for label, status in (('malformed', MALFORMED), ('capacity_terminal', CAPACITY)):
            if kind == 'write': continue
            out, work = f.b(label, ps); reply(out, work, status, 1)
        f.b('bad'); f.retc(INVALID_PRIVATE); f.end()

    out, work = checked(120, lambda f, o, w: zero(f, w, INTENT_LENGTH, CAPTURE_INDEX, PUBLISHED, INDEX,
                                                 CLEAN_INDEX, LENGTH, OFFSET, NEXT, IO_LENGTH, ERROR, CLOSE_CONTINUE))
    f.branch(f.cmp('eq', f.r(work, RESULT), f.c(8, 'u64')), 'read_length', (out, work), 'malformed', (out, work))
    out, work = f.b('read_length', ps); length = f.r(out, COMPONENT)
    f.branch(f.cmp('le', length, f.c(MAXIMUM, 'u64')), 'capture_first', (out, work, length), 'capacity_terminal', (out, work))
    out, work, length = f.b('capture_first', ps + [('length', 'u64')])
    f.w(work, INTENT_LENGTH, length); f.ret(f.call('finish_capture_next', 'u32', out, work))

    out, work = checked(121, lambda f, o, w: [f.cmp('lt', f.r(w, CAPTURE_INDEX), f.c(4, 'u64')),
                                            *zero(f, w, OFFSET, NEXT, PUBLISHED, INDEX, CLEAN_INDEX, ERROR, CLOSE_CONTINUE)])
    index = f.r(work, CAPTURE_INDEX)
    f.branch(f.cmp('eq', index, f.c(0, 'u64')), 'captured_intent', (out, work, index), 'captured_replacement', (out, work, index))
    out, work, index = f.b('captured_intent', ps + [('index', 'u64')])
    f.jump('capture_shape', out, work, index, f.r(work, INTENT_LENGTH))
    out, work, index = f.b('captured_replacement', ps + [('index', 'u64')])
    f.jump('capture_shape', out, work, index, f.call('finish_length', 'u64', work, f.sub(index, f.c(1, 'u64'))))
    out, work, index, length = f.b('capture_shape', ps + [('index', 'u64'), ('length', 'u64')])
    valid = f.both(f.cmp('eq', f.r(work, LENGTH), length), f.cmp('eq', f.r(work, IO_LENGTH), length))
    f.branch(valid, 'capture_result', (out, work, index, length), 'bad')
    out, work, index, length = f.b('capture_result', ps + [('index', 'u64'), ('length', 'u64')])
    f.branch(f.cmp('eq', f.r(work, RESULT), length), 'capture_advance', (out, work, index), 'malformed', (out, work))
    out, work, index = f.b('capture_advance', ps + [('index', 'u64')])
    index = f.add(index, f.c(1, 'u64')); f.w(work, CAPTURE_INDEX, index)
    f.branch(f.cmp('lt', index, f.c(4, 'u64')), 'capture_next', (out, work), 'method_begin', (work,))
    out, work = f.b('capture_next', ps); f.ret(f.call('finish_capture_next', 'u32', out, work))
    (work,) = f.b('method_begin', [('work', 'mutbuf')]); f.go(work, 122, 4)

    out, work = checked(122, lambda f, o, w: [f.cmp('eq', f.r(w, CAPTURE_INDEX), f.c(4, 'u64')),
                                            f.cmp('eq', f.r(w, LENGTH), f.r(w, SIZES + 16)),
                                            f.cmp('eq', f.r(w, IO_LENGTH), f.r(w, LENGTH)),
                                            *zero(f, w, OFFSET, NEXT, PUBLISHED, INDEX, CLEAN_INDEX, ERROR, CLOSE_CONTINUE, FLAGS)])
    f.branch(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), 'initial_match', (out, work), 'io_reply', (out, work))
    out, work = f.b('initial_match', ps)
    f.branch(f.call('root_matches', 'bool', work), 'intent_shape', (out, work), 'invalid_reply', (out, work))
    out, work = f.b('intent_shape', ps); length = f.r(work, INTENT_LENGTH)
    f.branch(f.both(f.cmp('ge', length, f.c(4, 'u64')), f.cmp('le', length, f.c(MAX_INTENT, 'u64'))),
             'intent_magic', (out, work), 'stale_reply', (out, work))
    out, work = f.b('intent_magic', ps)
    magic = f.call('read32', 'u32', out, f.c(INTENT_BYTES))
    f.branch(f.cmp('eq', magic, f.c(int.from_bytes(b'HBR1', 'little'), 'u32')), 'read_begin', (out, work), 'stale_reply', (out, work))
    out, work = f.b('read_begin', ps)
    for at in (LENGTH, OFFSET, NEXT, IO_LENGTH): f.wc(work, at, 0)
    f.call('finish_names', 'u32', out, f.c(0, 'u64'), f.c(False, 'bool'))
    f.go(work, 123, 4)

    direct_root(123, lambda o, w: f.go(w, 124, 4), read_before)
    out, work = checked(124, read_before)
    f.branch(root_ok(f, work), 'read_open', (work,), 'io_reply', (out, work))
    (work,) = f.b('read_open', [('work', 'mutbuf')]); f.wc(work, FLAGS, READ_FLAGS); f.go(work, 125, 7)
    out, work = checked(125, lambda f, o, w: read_before(f, o, w, True))
    value = f.r(work, RESULT)
    f.branch(f.cmp('lt', value, f.c(1 << 63, 'u64')), 'read_opened', (work,), 'read_open_failed', (out, work, value))
    (work,) = f.b('read_opened', [('work', 'mutbuf')]); f.go(work, 126, 8)
    out, work, value = f.b('read_open_failed', ps + [('result', 'u64')])
    code = f.v('u32', 'select', f.cmp('eq', value, f.c((1 << 64) - 2, 'u64')), f.c(MISSING, 'u32'), f.c(IO, 'u32'))
    reply(out, work, code)

    out, work = checked(126, lambda f, o, w: read_before(f, o, w, True))
    mode = f.v('u64', 'bit.and', f.r(work, STAT + 24), f.c(0xF000, 'u64'))
    valid = f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')),
                  f.cmp('eq', mode, f.c(0x8000, 'u64')), f.cmp('eq', f.r(work, STAT + 16), f.c(1, 'u64')))
    f.branch(valid, 'open_stat_ok', (work,), 'io_close', (out, work))
    (work,) = f.b('open_stat_ok', [('work', 'mutbuf')]); f.go(work, 127, 4)
    out, work = checked(127, lambda f, o, w: read_before(f, o, w, True))
    f.branch(root_ok(f, work), 'read_metadata', (work,), 'io_close', (out, work))
    (work,) = f.b('read_metadata', [('work', 'mutbuf')]); f.go(work, 128, 8)
    out, work = checked(128, lambda f, o, w: read_before(f, o, w, True))
    f.branch(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), 'read_type', (out, work), 'io_close', (out, work))
    out, work = f.b('read_type', ps)
    mode = f.v('u64', 'bit.and', f.r(work, STAT + 24), f.c(0xF000, 'u64'))
    f.branch(f.cmp('eq', mode, f.c(0x8000, 'u64')), 'read_capacity', (out, work), 'corrupt_close', (out, work))
    out, work = f.b('read_capacity', ps); length = f.r(work, STAT + 48)
    f.branch(f.cmp('le', length, f.c(MAXIMUM, 'u64')), 'read_ready', (work, length), 'capacity_close', (out, work))
    work, length = f.b('read_ready', [('work', 'mutbuf'), ('length', 'u64')])
    f.w(work, LENGTH, length); f.w(work, NEXT, length); f.wc(work, OFFSET, 0); f.wc(work, IO_LENGTH, MAXIMUM + 1)
    f.go(work, 129, 13)

    out, work = checked(129, lambda f, o, w: [f.cmp('le', f.r(w, OFFSET), f.c(MAXIMUM, 'u64')),
                                            f.cmp('eq', f.r(w, NEXT), f.r(w, LENGTH)),
                                            f.cmp('eq', f.r(w, FLAGS), f.c(READ_FLAGS, 'u64')),
                                            *zero(f, w, PUBLISHED, INDEX, CLEAN_INDEX, ERROR, CLOSE_CONTINUE),
                                            f.cmp('eq', f.r(w, IO_LENGTH), f.sub(f.c(MAXIMUM + 1, 'u64'), f.r(w, OFFSET)))])
    value = f.r(work, RESULT)
    f.branch(f.cmp('eq', value, f.c((1 << 64) - 4, 'u64')), 'read_again', (work,), 'read_sign', (out, work, value))
    (work,) = f.b('read_again', [('work', 'mutbuf')]); f.go(work, 129, 13)
    out, work, value = f.b('read_sign', ps + [('result', 'u64')])
    f.branch(f.cmp('lt', value, f.c(1 << 63, 'u64')), 'read_bound', (out, work, value), 'io_close', (out, work))
    out, work, value = f.b('read_bound', ps + [('result', 'u64')])
    f.branch(f.cmp('le', value, f.r(work, IO_LENGTH)), 'read_advance', (out, work, value), 'bad')
    out, work, value = f.b('read_advance', ps + [('result', 'u64')])
    offset = f.add(f.r(work, OFFSET), value); f.w(work, OFFSET, offset)
    f.w(work, IO_LENGTH, f.sub(f.c(MAXIMUM + 1, 'u64'), offset))
    ended = f.v('bool', 'bool.or', f.cmp('eq', value, f.c(0, 'u64')), f.cmp('eq', offset, f.c(MAXIMUM + 1, 'u64')))
    f.branch(ended, 'read_eof', (out, work, offset), 'read_again', (work,))
    out, work, offset = f.b('read_eof', ps + [('offset', 'u64')])
    f.branch(f.cmp('eq', offset, f.r(work, LENGTH)), 'read_close', (out, work), 'corrupt_close', (out, work))
    out, work = f.b('read_close', ps); close(out, work, 0, 1)

    out, work = checked(130, lambda f, o, w: [*read_complete(f, o, w),
                                            f.cmp('eq', f.r(w, CLOSE_CONTINUE), f.c(1, 'u64')),
                                            *zero(f, w, PUBLISHED, INDEX, CLEAN_INDEX, ERROR)])
    result = f.r(work, RESULT)
    f.branch(f.cmp('le', result, f.c(1, 'u64')), 'comparison', (out, work, result), 'bad')
    out, work, result = f.b('comparison', ps + [('result', 'u64')])
    f.branch(f.cmp('eq', result, f.c(1, 'u64')), 'first_commit', (out, work), 'stale_reply', (out, work))
    out, work = f.b('first_commit', ps); f.ret(f.call('finish_commit_begin', 'u32', out, work))

    out, work = checked(131)
    error, following = f.r(work, ERROR), f.r(work, CLOSE_CONTINUE)
    f.branch(f.cmp('eq', following, f.c(0, 'u64')), 'closed_error', (out, work, error), 'closed_success', (out, work, error, following))
    out, work, error = f.b('closed_error', ps + [('error', 'u64')])
    f.branch(f.cmp('ne', error, f.c(0, 'u64')), 'closed_reply', (out, work, error), 'bad')
    out, work, error = f.b('closed_reply', ps + [('error', 'u64')]); reply(out, work, f.cast(error, 'u32'))
    out, work, error, following = f.b('closed_success', ps + [('error', 'u64'), ('following', 'u64')])
    f.branch(f.cmp('eq', error, f.c(0, 'u64')), 'closed_select', (out, work, following), 'bad')
    out, work, following = f.b('closed_select', ps + [('following', 'u64')])
    f.branch(f.cmp('eq', following, f.c(1, 'u64')), 'closed_read', (out, work), 'closed_temp', (out, work))
    out, work = f.b('closed_read', ps)
    f.branch(f.both(*read_complete(f, out, work)), 'compare_request', (work,), 'bad')
    (work,) = f.b('compare_request', [('work', 'mutbuf')]); f.go(work, 130, COMPARE)
    out, work = f.b('closed_temp', ps)
    f.branch(f.both(*commit_state(f, out, work, True)), 'rename_prepare', (out, work), 'bad')
    out, work = f.b('rename_prepare', ps); f.wc(work, CLOSE_CONTINUE, 0); f.go(work, 143, 4)
    end_run('read')

    f = F('finish_write_run', ps)
    out, work = 'entry_out', 'entry_work'; phase = f.r(work, PHASE)
    for number in range(132, 154):
        f.branch(f.cmp('eq', phase, f.c(number, 'u64')), 'phase_' + str(number), (out, work),
                 'pick_' + str(number + 1), (out, work, phase))
        out, work, phase = f.b('pick_' + str(number + 1), ps + [('phase', 'u64')])
    f.retc(INVALID_PRIVATE)

    direct_root(132, lambda o, w: f.go(w, 133, 4),
                lambda f, o, w: [*commit_state(f, o, w), *zero(f, w, OFFSET, IO_LENGTH)])
    out, work = checked(133, lambda f, o, w: commit_state(f, o, w))
    f.branch(root_ok(f, work), 'unlink_request', (work,), 'io_reply', (out, work))
    (work,) = f.b('unlink_request', [('work', 'mutbuf')]); f.go(work, 134, 19)
    out, work = checked(134, lambda f, o, w: commit_state(f, o, w))
    result = f.r(work, RESULT)
    valid = f.v('bool', 'bool.or', f.cmp('eq', result, f.c(0, 'u64')), f.cmp('eq', result, f.c((1 << 64) - 2, 'u64')))
    f.branch(valid, 'temp_guard', (work,), 'io_reply', (out, work))
    (work,) = f.b('temp_guard', [('work', 'mutbuf')]); f.go(work, 135, 4)
    out, work = checked(135, lambda f, o, w: commit_state(f, o, w))
    f.branch(root_ok(f, work), 'temp_open', (work,), 'io_reply', (out, work))
    (work,) = f.b('temp_open', [('work', 'mutbuf')]); f.wc(work, FLAGS, CREATE_FLAGS); f.go(work, 136, 7)
    out, work = checked(136, lambda f, o, w: [*commit_state(f, o, w), f.cmp('eq', f.r(w, FLAGS), f.c(CREATE_FLAGS, 'u64'))])
    f.branch(f.cmp('lt', f.r(work, RESULT), f.c(1 << 63, 'u64')), 'temp_opened', (work,), 'io_reply', (out, work))
    (work,) = f.b('temp_opened', [('work', 'mutbuf')]); f.go(work, 137, 8)
    out, work = checked(137, lambda f, o, w: [*commit_state(f, o, w), *zero(f, w, OFFSET, IO_LENGTH),
                                            f.cmp('eq', f.r(w, FLAGS), f.c(CREATE_FLAGS, 'u64'))])
    mode = f.v('u64', 'bit.and', f.r(work, STAT + 24), f.c(0xF000, 'u64'))
    valid = f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')),
                  f.cmp('eq', mode, f.c(0x8000, 'u64')), f.cmp('eq', f.r(work, STAT + 16), f.c(1, 'u64')))
    f.branch(valid, 'open_stat_ok', (work,), 'io_close', (out, work))
    (work,) = f.b('open_stat_ok', [('work', 'mutbuf')]); f.go(work, 138, 4)
    out, work = checked(138, lambda f, o, w: commit_state(f, o, w))
    f.branch(root_ok(f, work), 'write_begin', (work,), 'io_close', (out, work))
    (work,) = f.b('write_begin', [('work', 'mutbuf')]); length = f.r(work, LENGTH)
    f.w(work, IO_LENGTH, length)
    f.branch(f.cmp('eq', length, f.c(0, 'u64')), 'sync_request', (work,), 'write_request', (work,))
    (work,) = f.b('sync_request', [('work', 'mutbuf')]); f.go(work, 140, 12)
    (work,) = f.b('write_request', [('work', 'mutbuf')]); f.go(work, 139, WRITE_CAPTURE)

    out, work = checked(139, lambda f, o, w: [*commit_state(f, o, w),
                                            f.cmp('lt', f.r(w, OFFSET), f.r(w, LENGTH)),
                                            f.cmp('eq', f.r(w, IO_LENGTH), f.sub(f.r(w, LENGTH), f.r(w, OFFSET)))])
    result = f.r(work, RESULT)
    f.branch(f.cmp('eq', result, f.c((1 << 64) - 4, 'u64')), 'write_request', (work,), 'write_sign', (out, work, result))
    out, work, result = f.b('write_sign', ps + [('result', 'u64')])
    valid = f.both(f.cmp('gt', result, f.c(0, 'u64')), f.cmp('lt', result, f.c(1 << 63, 'u64')))
    f.branch(valid, 'write_bound', (out, work, result), 'write_failed', (out, work))
    out, work, result = f.b('write_bound', ps + [('result', 'u64')])
    f.branch(f.cmp('le', result, f.r(work, IO_LENGTH)), 'write_advance', (work, result), 'bad')
    work, result = f.b('write_advance', [('work', 'mutbuf'), ('result', 'u64')])
    offset = f.add(f.r(work, OFFSET), result); remaining = f.sub(f.r(work, LENGTH), offset)
    f.w(work, OFFSET, offset); f.w(work, IO_LENGTH, remaining)
    f.branch(f.cmp('eq', remaining, f.c(0, 'u64')), 'sync_request', (work,), 'write_request', (work,))

    out, work = checked(140, lambda f, o, w: commit_state(f, o, w, True))
    f.branch(f.cmp('eq', f.r(work, RESULT), f.c((1 << 64) - 4, 'u64')),
             'file_sync_retry', (), 'file_sync_result', (out, work))
    f.b('file_sync_retry'); f.retc(12)
    out, work = f.b('file_sync_result', ps)
    f.branch(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), 'temp_synced', (out, work), 'write_failed', (out, work))
    out, work = f.b('temp_synced', ps); close(out, work, 0, 2)
    out, work = f.b('write_failed', ps)
    f.wc(work, ERROR, IO); f.wc(work, CLOSE_CONTINUE, 0); f.go(work, 141, 4)
    out, work = checked(141, lambda f, o, w: [*commit_state(f, o, w), f.cmp('eq', f.r(w, ERROR), f.c(IO, 'u64'))])
    f.branch(root_ok(f, work), 'failed_unlink', (work,), 'io_close', (out, work))
    (work,) = f.b('failed_unlink', [('work', 'mutbuf')]); f.go(work, 142, 19)
    out, work = checked(142, lambda f, o, w: [*commit_state(f, o, w), f.cmp('eq', f.r(w, ERROR), f.c(IO, 'u64'))])
    close(out, work, IO)

    def before_rename(out, work):
        f.call('finish_names', 'u32', out, f.r(work, INDEX), f.c(False, 'bool'))
        f.go(work, 144, 4)
    direct_root(143, before_rename, lambda f, o, w: commit_state(f, o, w, True))
    for number, next_phase, action in ((144, 145, 28), (146, 147, 20)):
        out, work = checked(number, lambda f, o, w: commit_state(f, o, w, True))
        f.branch(root_ok(f, work), 'publication_guard_ok_' + str(number), (work,), 'unknown_reply', (out, work))
        (work,) = f.b('publication_guard_ok_' + str(number), [('work', 'mutbuf')]); f.go(work, next_phase, action)
    for number, next_phase in ((145, 146), (147, 148)):
        out, work = checked(number, lambda f, o, w: commit_state(f, o, w, True))
        if number == 147:
            f.branch(f.cmp('eq', f.r(work, RESULT), f.c((1 << 64) - 4, 'u64')),
                     'publication_sync_retry', (), 'publication_sync_result', (out, work))
            f.b('publication_sync_retry'); f.retc(20)
            out, work = f.b('publication_sync_result', ps)
        f.branch(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')),
                 'publication_ok_' + str(number), (work,), 'unknown_reply', (out, work))
        (work,) = f.b('publication_ok_' + str(number), [('work', 'mutbuf')]); f.go(work, next_phase, 4)
    out, work = checked(148, lambda f, o, w: commit_state(f, o, w, True))
    f.branch(root_ok(f, work), 'publication_advance', (out, work), 'unknown_reply', (out, work))
    out, work = f.b('publication_advance', ps)
    published = f.add(f.r(work, PUBLISHED), f.c(1, 'u64')); f.w(work, PUBLISHED, published)
    f.branch(f.cmp('lt', published, f.c(3, 'u64')), 'next_commit', (out, work), 'cleanup_begin', (out, work))
    out, work = f.b('next_commit', ps); f.ret(f.call('finish_commit_begin', 'u32', out, work))
    out, work = f.b('cleanup_begin', ps); f.wc(work, CLEAN_INDEX, 0)
    f.ret(f.call('finish_cleanup_next', 'u32', out, work))

    def cleanup_state(f, out, work, final=False):
        return [f.cmp('eq', f.r(work, PUBLISHED), f.c(3, 'u64')),
                f.cmp('eq' if final else 'lt', f.r(work, CLEAN_INDEX), f.c(6, 'u64')),
                *( [] if final else [f.cmp('eq', f.r(work, INDEX), f.r(work, CLEAN_INDEX))]),
                *zero(f, work, ERROR, CLOSE_CONTINUE)]
    out, work = checked(149, lambda f, o, w: cleanup_state(f, o, w))
    f.branch(root_ok(f, work), 'cleanup_unlink', (work,), 'cleanup_advance', (out, work))
    (work,) = f.b('cleanup_unlink', [('work', 'mutbuf')]); f.go(work, 150, 19)
    out, work = checked(150, lambda f, o, w: cleanup_state(f, o, w))
    f.jump('cleanup_advance', out, work)
    out, work = f.b('cleanup_advance', ps)
    f.w(work, CLEAN_INDEX, f.add(f.r(work, CLEAN_INDEX), f.c(1, 'u64')))
    f.ret(f.call('finish_cleanup_next', 'u32', out, work))
    out, work = checked(151, lambda f, o, w: cleanup_state(f, o, w, True))
    f.branch(root_ok(f, work), 'cleanup_sync', (work,), 'ok_reply', (out, work))
    (work,) = f.b('cleanup_sync', [('work', 'mutbuf')]); f.go(work, 152, 20)
    out, work = checked(152, lambda f, o, w: cleanup_state(f, o, w, True))
    f.branch(f.cmp('eq', f.r(work, RESULT), f.c((1 << 64) - 4, 'u64')),
             'cleanup_sync_retry', (), 'cleanup_sync_result', (out, work))
    f.b('cleanup_sync_retry'); f.retc(20)
    out, work = f.b('cleanup_sync_result', ps)
    f.branch(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), 'cleanup_sync_after', (work,), 'ok_reply', (out, work))
    (work,) = f.b('cleanup_sync_after', [('work', 'mutbuf')]); f.go(work, 153, 4)
    out, work = checked(153, lambda f, o, w: cleanup_state(f, o, w, True))
    reply(out, work, 0)

    end_run('write')

    f = F('finish_run', ps)
    out, work = 'entry_out', 'entry_work'
    f.branch(f.cmp('lt', f.r(work, PHASE), f.c(132, 'u64')), 'read', (out, work), 'write', (out, work))
    out, work = f.b('read', ps); f.ret(f.call('finish_read_run', 'u32', out, work))
    out, work = f.b('write', ps); f.ret(f.call('finish_write_run', 'u32', out, work)); f.end()

    entryps = [('input', 'readbuf'), ('out', 'mutbuf'), ('work', 'mutbuf')]
    f = F('finish_step', entryps)
    inp, out, work = 'entry_input', 'entry_out', 'entry_work'
    f.branch(f.cmp('ge', f.size(work), f.c(8)), 'phase', (inp, out, work), 'legacy', (inp, out, work))
    inp, out, work = f.b('phase', entryps); phase = f.r(work, PHASE)
    owned = f.both(f.cmp('ge', phase, f.c(120, 'u64')), f.cmp('le', phase, f.c(155, 'u64')))
    f.branch(owned, 'owned_size', (inp, out, work, phase), 'header_size', (inp, out, work, phase))
    sizeps = entryps + [('phase', 'u64')]
    inp, out, work, phase = f.b('owned_size', sizeps)
    valid = f.both(f.cmp('ge', f.size(work), f.c(WORK_BYTES)), f.cmp('ge', f.size(out), f.c(OUT_BYTES)))
    f.branch(valid, 'owned_kind', (inp, out, work, phase), 'bad')
    inp, out, work, phase = f.b('owned_kind', sizeps)
    borrowed = f.both(f.cmp('eq', phase, f.c(130, 'u64')), f.cmp('eq', f.r(work, BORROWED), f.c(1, 'u64')))
    f.branch(borrowed, 'borrowed', (inp, out, work), 'ordinary', (out, work))
    inp, out, work = f.b('borrowed', entryps)
    valid = f.both(f.call('finish_admit', 'bool', out, work, f.c(1, 'u64')),
                  f.cmp('eq', f.r(work, CLOSE_CONTINUE), f.c(1, 'u64')),
                  *zero(f, work, PUBLISHED, INDEX, CLEAN_INDEX, ERROR))
    f.branch(valid, 'compare', (inp, out, work), 'bad')
    inp, out, work = f.b('compare', entryps); f.ret(f.call('finish_equal', 'u32', inp, out, work))
    out, work = f.b('ordinary', ps)
    f.branch(f.call('finish_admit', 'bool', out, work, f.c(0, 'u64')), 'run', (out, work), 'bad')
    out, work = f.b('run', ps); f.ret(f.call('finish_run', 'u32', out, work))
    inp, out, work, phase = f.b('header_size', sizeps)
    valid = f.both(f.cmp('ge', f.size(work), f.c(WORK_BYTES)), f.cmp('ge', f.size(out), f.c(OUT_BYTES)),
                  f.cmp('eq', phase, f.c(10, 'u64')))
    f.branch(valid, 'header_result', (inp, out, work), 'legacy', (inp, out, work))
    inp, out, work = f.b('header_result', entryps)
    f.branch(f.cmp('eq', f.r(work, RESULT), f.c(32, 'u64')), 'header', (inp, out, work), 'legacy', (inp, out, work))
    inp, out, work = f.b('header', entryps)
    valid = f.both(f.cmp('eq', f.call('read32', 'u32', out, f.c(REQUEST)), f.c(int.from_bytes(b'HJQ1', 'little'), 'u32')),
                  f.cmp('eq', f.call('read32', 'u32', out, f.c(REQUEST + 4)), f.c(11, 'u32')))
    f.branch(valid, 'request', (out, work), 'legacy', (inp, out, work))
    out, work = f.b('request', ps); f.ret(f.call('finish_request', 'u32', out, work))
    inp, out, work = f.b('legacy', entryps); f.ret(f.call('step', 'u32', inp, out, work))
    f.b('bad'); f.retc(INVALID_PRIVATE); f.end()


_author, _F, _frozen_source = context()
append_finish(_author, _F)
code, signatures = _author.code, _author.signatures


def main():
    raw = '\n'.join(code).encode()
    old_functions = re.findall(rb'^(fn [^(]+.*?^end\n)', _frozen_source, re.M | re.S)
    if len(old_functions) != 21 or any(raw.count(block) != 1 for block in old_functions):
        raise ValueError('Original query functions were changed or duplicated')
    instructions = sum(line.startswith(b'  ') and b' = ' in line for line in raw.splitlines())
    if len(signatures) > 128 or instructions > 8192:
        raise ValueError('Unchanged native module limits exceeded')
    path = ROOT / 'durable_finish_restore_policy.hepta'
    path.write_bytes(raw)
    print(json.dumps({'path': str(path), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
                      'functions': len(signatures), 'instructions': instructions,
                      'old_functions_preserved': 21, 'entry': ENTRY, 'operation': 11,
                      'phases': PHASES, 'limits_changed': False}))


if __name__ == '__main__':
    main()

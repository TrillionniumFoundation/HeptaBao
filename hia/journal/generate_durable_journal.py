"""Author the HIA journal method policy; this file performs no persistence.

The fixed platform adapter supplies actual syscall observations. All admission,
descriptor identity checks, method ordering, short-write progress, and bounded
BackendError classification below execute in checked HIA.
"""
from pathlib import Path
import json

ROOT = Path(__file__).resolve().parent
PREFIX = 'durable_journal_'
MAXIMUM = 64 << 20
PATH_BYTES = 131072
COMPONENT = PATH_BYTES
REQUEST = 2 * PATH_BYTES
REPLY = REQUEST + 32
LEAF = REPLY + 16
OUTPUT_BYTES = LEAF + 16
WORK_BYTES = 1024
PHASE, OP, EXPECTED, TARGET, LENGTH, OFFSET, NEXT = range(0, 56, 8)
ROOTLEN, SCAN, ROOTDEV, ROOTINO, ATTEMPTS = range(56, 96, 8)
RESULT, FLAGS, REPLYLEN, END, IO_LENGTH, EXIT = range(96, 144, 8)
OPENED_MATCH = 144
CLEAN_INDEX = 152
CONSTRUCTOR_MODE = 160
CREATE_CURSOR, CREATE_MISSING = 168, 176
ENUM_REQUEST, ENUM_LEN, ENUM_POS, ENUM_STATUS = 184, 192, 200, 208
ENUM_INCREMENT, ENUM_GROW_THRESHOLD = 768, 24576
STAT = 256
LSTAT_ROOT, OPEN_SLASH, OPEN_COMPONENT, FSTAT_ROOT = 1, 2, 3, 4
FLOCK, SLEEP, OPEN_FILE, FSTAT_FILE = 5, 6, 7, 8
READ_REQUEST, READ_PAYLOAD, WRITE_FILE, FSYNC_FILE = 9, 10, 11, 12
READ_FILE, TRUNCATE_FILE, EMIT, FINISH = 13, 14, 15, 16
RELEASE_ROOT = 17
STAT_ROOT = 18
UNLINK_TEMP, FSYNC_ROOT = 19, 20
MKDIR_CANDIDATE, STAT_CANDIDATE = 21, 22
ENUM_GETFL, ENUM_OPEN, ENUM_READ, ENUM_CLOSE = 23, 24, 25, 26
ROOT_NOT_EMPTY = 2
STAT_LEAF_NOFOLLOW, RENAME_TEMP, CLOSE_FILE = 27, 28, 29
INIT_SNAPSHOT, INIT_LEDGER, INIT_JOURNAL, BUNDLE_INDEX, PUBLISHED = 216, 224, 232, 240, 248
INIT_ERROR, INIT_CLEAN_INDEX, INIT_CLEAN_END, INIT_CLEAN_NEXT, INIT_CLOSE_NEXT = 400, 408, 416, 424, 432
INVALID_ROOT, MISSING, CORRUPT, IO, LOCKED, STALE, CAPACITY, UNKNOWN = 1, 3, 4, 5, 8, 9, 10, 11
MALFORMED = 0x80030001
code = ['hia-asm.v1 hepta.hia.program.v8 heptabao_durable_journal', '']
signatures = {}


class F:
    def __init__(self, name, params, ret='u32', effects='read,write,trap'):
        self.name, self.n, self.types = PREFIX + name, 0, {}
        signatures[self.name] = params
        sig = ','.join('entry_' + n + ':' + t for n, t in params)
        code.append(f'fn {self.name}({sig}) -> ({ret}) effects({effects}) entry(entry)')
        self.b('entry', params)

    def b(self, name, params=()):
        names = tuple(name + '_' + n for n, _ in params)
        self.types.update((v, t) for v, (_, t) in zip(names, params))
        code.append('block ' + name + '(' + ','.join(v + ':' + t for v, (_, t) in zip(names, params)) + ')')
        return names

    def v(self, typ, op, *args, attrs=None):
        self.n += 1
        name = 'v' + str(self.n)
        self.types[name] = typ
        code.append('  ' + name + ':' + typ + ' = ' + op + '(' + ','.join(args) + ')' +
                    (' ' + json.dumps(attrs, separators=(',', ':')) if attrs else ''))
        return name

    def c(self, value, typ='usize'):
        return self.v(typ, 'const', attrs={'value': value})

    def unit(self, op, *args, attrs=None):
        code.append('  _ = ' + op + '(' + ','.join(args) + ')' +
                    (' ' + json.dumps(attrs, separators=(',', ':')) if attrs else ''))

    def call(self, name, typ, *args):
        name = PREFIX + name
        loans, actual = [], []
        for arg, (_, formal) in zip(args, signatures[name], strict=True):
            if formal == 'readbuf' and self.types[arg] == 'mutbuf':
                arg = self.v('readbuf', 'borrow.read', arg)
                loans.append(arg)
            actual.append(arg)
        if typ:
            value = self.v(typ, 'call', *actual, attrs={'function': name})
        else:
            self.unit('call', *actual, attrs={'function': name})
            value = None
        for loan in loans:
            self.unit('loan.end', loan)
        return value

    def jump(self, target, *args):
        code.append('  jump ' + target + '(' + ','.join(args) + ')')

    def branch(self, test, yes, ya, no, na=()):
        code.append('  branch ' + test + ' ' + yes + '(' + ','.join(ya) + ') ' + no + '(' + ','.join(na) + ')')

    def ret(self, *args):
        code.append('  ret(' + ','.join(args) + ')')

    def retc(self, value, typ='u32'):
        self.ret(self.c(value, typ))

    def end(self):
        code.extend(['end', ''])

    def cast(self, value, typ='usize'):
        return self.v(typ, 'int.cast', value, attrs={'mode': 'wrap'})

    def cmp(self, op, a, b):
        return self.v('bool', 'compare.' + op, a, b)

    def both(self, *args):
        value = args[0]
        for other in args[1:]:
            value = self.v('bool', 'bool.and', value, other)
        return value

    def add(self, a, b):
        assert self.types[a] == self.types[b]
        return self.v(self.types[a], 'int.add.wrap', a, b)

    def sub(self, a, b):
        assert self.types[a] == self.types[b]
        return self.v(self.types[a], 'int.sub.wrap', a, b)

    def size(self, value):
        return self.v('usize', 'buffer.len', value)

    def load(self, source, offset):
        return self.v('u8', 'buffer.load', source, offset)

    def r(self, source, offset):
        return self.call('read64', 'u64', source, self.c(offset))

    def w(self, dest, offset, value):
        self.call('write64', '', dest, self.c(offset), value)

    def wc(self, dest, offset, value):
        self.w(dest, offset, self.c(value, 'u64'))

    def go(self, work, phase, action):
        self.wc(work, PHASE, phase)
        self.retc(action)

    def reply(self, out, work, status, length=0, body=0, end=0):
        vals = [self.c(status, 'u32') if isinstance(status, int) else status]
        vals += [self.c(v, 'u64') if isinstance(v, int) else v for v in (length, body, end)]
        self.ret(self.call('reply', 'u32', out, work, *vals))


for bits in (32, 64):
    typ = 'u' + str(bits)
    f = F('read' + str(bits), [('s', 'readbuf'), ('p', 'usize')], typ, 'read,trap')
    value = f.c(0, typ)
    for i in range(bits // 8):
        byte = f.cast(f.load('entry_s', f.add('entry_p', f.c(i))), typ)
        if i:
            byte = f.v(typ, 'int.shl.checked', byte, f.c(i * 8, typ))
        value = f.v(typ, 'bit.or', value, byte)
    f.ret(value); f.end()
    f = F('write' + str(bits), [('s', 'mutbuf'), ('p', 'usize'), ('value', typ)], '', 'write,trap')
    for i in range(bits // 8):
        value = 'entry_value' if not i else f.v(typ, 'int.shr.checked', 'entry_value', f.c(i * 8, typ))
        f.unit('buffer.store', 'entry_s', f.add('entry_p', f.c(i)), f.cast(value, 'u8'))
    f.ret(); f.end()

f = F('append_admission', [('expected', 'u64'), ('length', 'u64')], effects='trap')
ok = f.both(f.cmp('ne', 'entry_length', f.c(0, 'u64')),
            f.cmp('le', 'entry_length', f.c(MAXIMUM, 'u64')),
            f.cmp('le', 'entry_expected', f.c(MAXIMUM, 'u64')))
f.branch(ok, 'sum', ('entry_expected', 'entry_length'), 'capacity')
expected, length = f.b('sum', [('expected', 'u64'), ('length', 'u64')])
f.branch(f.cmp('le', f.add(expected, length), f.c(MAXIMUM, 'u64')), 'ok', (), 'capacity')
f.b('ok'); f.retc(0); f.b('capacity'); f.retc(CAPACITY); f.end()

f = F('truncate_admission', [('expected', 'u64'), ('target', 'u64')], effects='trap')
ok = f.both(f.cmp('le', 'entry_target', 'entry_expected'), f.cmp('le', 'entry_expected', f.c(MAXIMUM, 'u64')))
f.branch(ok, 'ok', (), 'capacity'); f.b('ok'); f.retc(0); f.b('capacity'); f.retc(CAPACITY); f.end()

f = F('reply', [('out', 'mutbuf'), ('work', 'mutbuf'), ('status', 'u32'), ('length', 'u64'), ('body', 'u64'), ('end', 'u64')])
f.call('write32', '', 'entry_out', f.c(REPLY), f.c(int.from_bytes(b'HJR1', 'little'), 'u32'))
f.call('write32', '', 'entry_out', f.c(REPLY + 4), 'entry_status')
f.w('entry_out', REPLY + 8, 'entry_length')
f.w('entry_work', REPLYLEN, f.add('entry_body', f.c(16, 'u64')))
f.w('entry_work', END, 'entry_end')
f.branch(f.cmp('eq', 'entry_end', f.c(0, 'u64')), 'emit', ('entry_work',), 'release', ('entry_work',))
(work,) = f.b('emit', [('work', 'mutbuf')]); f.go(work, 9, EMIT)
(work,) = f.b('release', [('work', 'mutbuf')]); f.go(work, 24, RELEASE_ROOT); f.end()

f = F('root_matches', [('work', 'readbuf')], 'bool', 'read,trap')
mode = f.v('u64', 'bit.and', f.r('entry_work', STAT + 24), f.c(0xF000, 'u64'))
f.ret(f.both(f.cmp('eq', mode, f.c(0x4000, 'u64')),
             f.cmp('eq', f.r('entry_work', STAT), f.r('entry_work', ROOTDEV)),
             f.cmp('eq', f.r('entry_work', STAT + 8), f.r('entry_work', ROOTINO))))
f.end()

f = F('component', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.jump('skip', 'entry_out', 'entry_work', f.cast(f.r('entry_work', SCAN)), f.cast(f.r('entry_work', ROOTLEN)))
ps = [('out', 'mutbuf'), ('work', 'mutbuf'), ('pos', 'usize'), ('end', 'usize')]
out, work, pos, end = f.b('skip', ps)
f.branch(f.cmp('eq', pos, end), 'done', (), 'skip_byte', (out, work, pos, end))
out, work, pos, end = f.b('skip_byte', ps)
f.branch(f.cmp('eq', f.load(out, pos), f.c(47, 'u8')), 'skip', (out, work, f.add(pos, f.c(1)), end), 'scan', (out, work, pos, end, pos))
ps2 = ps + [('start', 'usize')]
out, work, pos, end, start = f.b('scan', ps2)
f.branch(f.cmp('eq', pos, end), 'part', (out, work, pos, end, start), 'scan_byte', (out, work, pos, end, start))
out, work, pos, end, start = f.b('scan_byte', ps2)
f.branch(f.cmp('eq', f.load(out, pos), f.c(47, 'u8')), 'part', (out, work, pos, end, start), 'scan', (out, work, f.add(pos, f.c(1)), end, start))
out, work, pos, end, start = f.b('part', ps2)
count = f.sub(pos, start)
f.branch(f.cmp('eq', count, f.c(1)), 'dot', (out, work, pos, end, start), 'pair', (out, work, pos, end, start, count))
out, work, pos, end, start = f.b('dot', ps2)
f.branch(f.cmp('eq', f.load(out, start), f.c(46, 'u8')), 'skip', (out, work, pos, end), 'copy', (out, work, pos, start, f.c(1)))
out, work, pos, end, start, count = f.b('pair', ps2 + [('count', 'usize')])
f.branch(f.cmp('eq', count, f.c(2)), 'parent', (out, work, pos, start, count), 'copy', (out, work, pos, start, count))
cp = [('out', 'mutbuf'), ('work', 'mutbuf'), ('pos', 'usize'), ('start', 'usize'), ('count', 'usize')]
out, work, pos, start, count = f.b('parent', cp)
parent = f.both(f.cmp('eq', f.load(out, start), f.c(46, 'u8')), f.cmp('eq', f.load(out, f.add(start, f.c(1))), f.c(46, 'u8')))
f.branch(parent, 'invalid', (), 'copy', (out, work, pos, start, count))
out, work, pos, start, count = f.b('copy', cp)
f.unit('buffer.move_within', out, f.c(COMPONENT), start, count)
f.unit('buffer.store', out, f.add(f.c(COMPONENT), count), f.c(0, 'u8'))
f.w(work, SCAN, f.cast(pos, 'u64')); f.retc(1)
f.b('done'); f.retc(2); f.b('invalid'); f.retc(0); f.end()

f = F('walk', [('out', 'mutbuf'), ('work', 'mutbuf')])
part = f.call('component', 'u32', 'entry_out', 'entry_work')
f.branch(f.cmp('eq', part, f.c(0, 'u32')), 'bad', ('entry_out', 'entry_work'), 'which', ('entry_work', part))
out, work = f.b('bad', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.reply(out, work, INVALID_ROOT, end=1)
work, part = f.b('which', [('work', 'mutbuf'), ('part', 'u32')]); f.branch(f.cmp('eq', part, f.c(1, 'u32')), 'more', (work,), 'done', (work,))
(work,) = f.b('more', [('work', 'mutbuf')]); f.go(work, 3, OPEN_COMPONENT)
(work,) = f.b('done', [('work', 'mutbuf')]); f.go(work, 4, FSTAT_ROOT); f.end()

f = F('method_start', [('out', 'mutbuf'), ('work', 'mutbuf')])
op = f.r('entry_work', OP)
f.branch(f.cmp('eq', op, f.c(4, 'u64')), 'close', ('entry_out', 'entry_work'), 'append', ('entry_out', 'entry_work', op))
out, work = f.b('close', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.reply(out, work, 0, end=1)
out, work, op = f.b('append', [('out', 'mutbuf'), ('work', 'mutbuf'), ('op', 'u64')])
f.branch(f.cmp('eq', op, f.c(1, 'u64')), 'check_append', (out, work), 'truncate', (out, work, op))
out, work = f.b('check_append', [('out', 'mutbuf'), ('work', 'mutbuf')])
rc = f.call('append_admission', 'u32', f.r(work, EXPECTED), f.r(work, LENGTH))
f.branch(f.cmp('eq', rc, f.c(0, 'u32')), 'ready', (work,), 'refuse', (out, work, rc))
out, work, op = f.b('truncate', [('out', 'mutbuf'), ('work', 'mutbuf'), ('op', 'u64')])
f.branch(f.cmp('eq', op, f.c(2, 'u64')), 'check_truncate', (out, work), 'ready', (work,))
out, work = f.b('check_truncate', [('out', 'mutbuf'), ('work', 'mutbuf')])
rc = f.call('truncate_admission', 'u32', f.r(work, EXPECTED), f.r(work, TARGET))
f.branch(f.cmp('eq', rc, f.c(0, 'u32')), 'ready', (work,), 'refuse', (out, work, rc))
out, work, rc = f.b('refuse', [('out', 'mutbuf'), ('work', 'mutbuf'), ('rc', 'u32')]); f.reply(out, work, rc)
(work,) = f.b('ready', [('work', 'mutbuf')]); f.go(work, 13, FSTAT_ROOT); f.end()

# The remaining phases are small checked functions, dispatched by the entry.
PHASES = []


def phase(number):
    PHASES.append(number)
    return F('phase_' + str(number), [('input', 'readbuf'), ('out', 'mutbuf'), ('work', 'mutbuf')])


P = [('input', 'readbuf'), ('out', 'mutbuf'), ('work', 'mutbuf')]
I, O, W = 'entry_input', 'entry_out', 'entry_work'


def phase_error(f, status=IO, end=0):
    out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')])
    f.reply(out, work, status, end=end)


def stat_check(f, phase_number, action, end=0, identity_error=INVALID_ROOT):
    ok = f.both(f.cmp('eq', f.r(W, RESULT), f.c(0, 'u64')), f.call('root_matches', 'bool', W))
    f.branch(ok, 'ok', (W,), 'failure', (O, W, f.r(W, RESULT)))
    (work,) = f.b('ok', [('work', 'mutbuf')]); f.go(work, phase_number, action)
    out, work, result = f.b('failure', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
    status = f.v('u32', 'select', f.cmp('eq', result, f.c(0, 'u64')), f.c(identity_error, 'u32'), f.c(IO, 'u32'))
    f.reply(out, work, status, end=end)



# Rust 1.98 Path::parent removes the last meaningful component and trims only
# ignored trailing components. Internal bytes remain the original path prefix.
f = F('create_trim_end', [('path', 'readbuf'), ('end', 'usize')], 'usize', 'read,trap')
f.jump('trim', 'entry_path', 'entry_end')
path, end = f.b('trim', [('path', 'readbuf'), ('end', 'usize')])
f.branch(f.cmp('le', end, f.c(1)), 'done', (end,), 'scan', (path, end, end))
ps = [('path', 'readbuf'), ('end', 'usize'), ('pos', 'usize')]
path, end, pos = f.b('scan', ps)
f.branch(f.cmp('eq', pos, f.c(1)), 'part', (path, end, pos), 'byte', (path, end, pos))
path, end, pos = f.b('byte', ps)
previous = f.sub(pos, f.c(1))
f.branch(f.cmp('eq', f.load(path, previous), f.c(47, 'u8')), 'part', (path, end, pos),
         'scan', (path, end, previous))
path, end, pos = f.b('part', ps)
count = f.sub(end, pos)
f.branch(f.cmp('eq', count, f.c(0)), 'drop', (path, pos), 'single', (path, end, pos, count))
path, end, pos, count = f.b('single', ps + [('count', 'usize')])
f.branch(f.cmp('eq', count, f.c(1)), 'dot', (path, end, pos), 'done', (end,))
path, end, pos = f.b('dot', ps)
f.branch(f.cmp('eq', f.load(path, pos), f.c(46, 'u8')), 'drop', (path, pos), 'done', (end,))
path, pos = f.b('drop', [('path', 'readbuf'), ('pos', 'usize')])
following = f.v('usize', 'select', f.cmp('gt', pos, f.c(1)), f.sub(pos, f.c(1)), f.c(1))
f.jump('trim', path, following)
(end,) = f.b('done', [('end', 'usize')]); f.ret(end); f.end()

f = F('create_parent_end', [('path', 'readbuf'), ('end', 'usize')], 'usize', 'read,trap')
end = f.call('create_trim_end', 'usize', 'entry_path', 'entry_end')
f.branch(f.cmp('le', end, f.c(1)), 'none', (), 'scan', ('entry_path', end))
path, pos = f.b('scan', [('path', 'readbuf'), ('pos', 'usize')])
f.branch(f.cmp('eq', pos, f.c(1)), 'parent', (path, pos), 'byte', (path, pos))
path, pos = f.b('byte', [('path', 'readbuf'), ('pos', 'usize')])
previous = f.sub(pos, f.c(1))
f.branch(f.cmp('eq', f.load(path, previous), f.c(47, 'u8')), 'parent', (path, pos), 'scan', (path, previous))
path, pos = f.b('parent', [('path', 'readbuf'), ('pos', 'usize')])
remaining = f.v('usize', 'select', f.cmp('gt', pos, f.c(1)), f.sub(pos, f.c(1)), f.c(1))
f.ret(f.call('create_trim_end', 'usize', path, remaining))
f.b('none'); f.retc(0, 'usize'); f.end()

f = F('create_ancestor_end', [('path', 'readbuf'), ('end', 'usize'), ('index', 'u64')], 'usize', 'read,trap')
f.jump('next', 'entry_path', 'entry_end', 'entry_index')
ps = [('path', 'readbuf'), ('end', 'usize'), ('index', 'u64')]
path, end, index = f.b('next', ps)
f.branch(f.cmp('eq', index, f.c(0, 'u64')), 'done', (end,), 'parent', (path, end, index))
path, end, index = f.b('parent', ps)
f.branch(f.cmp('eq', end, f.c(0)), 'done', (end,), 'step', (path, end, index))
path, end, index = f.b('step', ps)
parent = f.call('create_parent_end', 'usize', path, end)
f.jump('next', path, parent, f.sub(index, f.c(1, 'u64')))
(end,) = f.b('done', [('end', 'usize')]); f.ret(end); f.end()

f = F('create_copy_candidate', [('out', 'mutbuf'), ('end', 'usize')], '', 'read,write,trap')
f.unit('buffer.move_within', 'entry_out', f.c(COMPONENT), f.c(0), 'entry_end')
f.unit('buffer.store', 'entry_out', f.add(f.c(COMPONENT), 'entry_end'), f.c(0, 'u8'))
f.ret(); f.end()

# The original Ancestors iterator is Copy. Recompute its kth prefix from the
# untouched original path on descent; no host path algorithm or path stack.
f = F('create_descend', [('out', 'mutbuf'), ('work', 'mutbuf')])
missing = f.r('entry_work', CREATE_MISSING)
f.branch(f.cmp('eq', missing, f.c(0, 'u64')), 'guard', ('entry_work',),
         'next', ('entry_out', 'entry_work', missing))
(work,) = f.b('guard', [('work', 'mutbuf')]); f.go(work, 1, LSTAT_ROOT)
out, work, missing = f.b('next', [('out', 'mutbuf'), ('work', 'mutbuf'), ('missing', 'u64')])
index = f.sub(missing, f.c(1, 'u64'))
end = f.call('create_ancestor_end', 'usize', out, f.cast(f.r(work, ROOTLEN)), index)
valid = f.both(f.cmp('gt', end, f.c(0)), f.cmp('lt', end, f.c(PATH_BYTES)),
               f.cmp('le', f.cast(end, 'u64'), f.r(work, ROOTLEN)))
f.branch(valid, 'candidate', (out, work, index, end), 'bad')
out, work, index, end = f.b('candidate', [('out', 'mutbuf'), ('work', 'mutbuf'), ('index', 'u64'), ('end', 'usize')])
f.branch(f.cmp('gt', f.call('create_parent_end', 'usize', out, end), f.c(0)),
         'make', (out, work, index, end), 'bad')
out, work, index, end = f.b('make', [('out', 'mutbuf'), ('work', 'mutbuf'), ('index', 'u64'), ('end', 'usize')])
f.call('create_copy_candidate', '', out, end)
f.w(work, CREATE_MISSING, index); f.w(work, CREATE_CURSOR, f.cast(end, 'u64'))
f.go(work, 35, MKDIR_CANDIDATE)
f.b('bad'); f.retc(0xFFFFFFFF); f.end()

f = F('create_ascending', [('out', 'mutbuf'), ('work', 'mutbuf')])
end = f.cast(f.r('entry_work', CREATE_CURSOR))
parent = f.call('create_parent_end', 'usize', 'entry_out', end)
f.branch(f.cmp('eq', parent, f.c(0)), 'descend', ('entry_out', 'entry_work'),
         'make', ('entry_out', 'entry_work', end))
out, work = f.b('descend', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('create_descend', 'u32', out, work))
out, work, end = f.b('make', [('out', 'mutbuf'), ('work', 'mutbuf'), ('end', 'usize')])
f.call('create_copy_candidate', '', out, end); f.go(work, 33, MKDIR_CANDIDATE); f.end()

f = F('create_begin', [('out', 'mutbuf'), ('work', 'mutbuf')])
length = f.r('entry_work', ROOTLEN)
valid = f.both(f.cmp('gt', length, f.c(0, 'u64')), f.cmp('lt', length, f.c(PATH_BYTES, 'u64')))
f.branch(valid, 'begin', ('entry_out', 'entry_work', length), 'bad')
out, work, length = f.b('begin', [('out', 'mutbuf'), ('work', 'mutbuf'), ('length', 'u64')])
f.wc(work, CREATE_MISSING, 0); f.w(work, CREATE_CURSOR, length)
f.ret(f.call('create_ascending', 'u32', out, work))
f.b('bad'); f.retc(0xFFFFFFFF); f.end()

# rustix 1.1.6 reserves len+768 when len<24576, then resizes to Vec capacity.
# Capacity is a scalar policy state; the existing COMPONENT region is its store.
f = F('enum_more', [('out', 'mutbuf'), ('work', 'mutbuf')])
length, capacity = f.r('entry_work', ENUM_LEN), f.r('entry_work', ENUM_REQUEST)
valid = f.both(f.cmp('le', length, capacity), f.cmp('le', capacity, f.c(PATH_BYTES, 'u64')))
f.branch(valid, 'reserve', ('entry_out', 'entry_work', length, capacity), 'bad')
ps = [('out', 'mutbuf'), ('work', 'mutbuf'), ('length', 'u64'), ('capacity', 'u64')]
out, work, length, capacity = f.b('reserve', ps)
f.branch(f.cmp('lt', length, f.c(ENUM_GROW_THRESHOLD, 'u64')), 'required',
         (out, work, length, capacity), 'resize', (out, work, length, capacity))
out, work, length, capacity = f.b('required', ps)
required = f.add(length, f.c(ENUM_INCREMENT, 'u64'))
f.branch(f.cmp('gt', required, capacity), 'grow', (out, work, length, capacity, required),
         'resize', (out, work, length, capacity))
out, work, length, capacity, required = f.b('grow', ps + [('required', 'u64')])
twice = f.add(capacity, capacity)
grown = f.v('u64', 'select', f.cmp('gt', twice, required), twice, required)
f.jump('resize', out, work, length, grown)
out, work, length, capacity = f.b('resize', ps)
valid = f.both(f.cmp('gt', capacity, f.c(0, 'u64')), f.cmp('le', capacity, f.c(PATH_BYTES, 'u64')))
f.branch(valid, 'zero', (out, work, f.cast(length), f.cast(capacity)), 'bad')
zp = [('out', 'mutbuf'), ('work', 'mutbuf'), ('position', 'usize'), ('end', 'usize')]
out, work, position, end = f.b('zero', zp)
f.branch(f.cmp('eq', position, end), 'read', (work, end), 'byte', (out, work, position, end))
out, work, position, end = f.b('byte', zp)
f.unit('buffer.store', out, f.add(f.c(COMPONENT), position), f.c(0, 'u8'))
f.jump('zero', out, work, f.add(position, f.c(1)), end)
work, end = f.b('read', [('work', 'mutbuf'), ('end', 'usize')])
f.w(work, ENUM_REQUEST, f.cast(end, 'u64')); f.go(work, 40, ENUM_READ)
f.b('bad'); f.retc(0xFFFFFFFF); f.end()

f = F('enum_finish', [('out', 'mutbuf'), ('work', 'mutbuf'), ('status', 'u32')])
f.w('entry_work', ENUM_STATUS, f.cast('entry_status', 'u64'))
f.go('entry_work', 41, ENUM_CLOSE); f.end()

# 0 means a malformed private/kernel record, 1 means '.' or '..', and 2 means
# any other byte name. d_type, inode, offset and UTF-8 do not filter entries.
f = F('enum_name_kind', [('out', 'readbuf'), ('position', 'usize'), ('length', 'usize')], 'u32', 'read,trap')
valid = f.both(f.cmp('le', 'entry_position', 'entry_length'),
               f.cmp('le', 'entry_length', f.c(PATH_BYTES)),
               f.cmp('ge', f.size('entry_out'), f.add(f.c(COMPONENT), 'entry_length')))
f.branch(valid, 'header', ('entry_out', 'entry_position', 'entry_length'), 'bad')
ep = [('out', 'readbuf'), ('position', 'usize'), ('length', 'usize')]
out, position, length = f.b('header', ep)
f.branch(f.cmp('ge', f.sub(length, position), f.c(24)), 'record', (out, position, length), 'bad')
out, position, length = f.b('record', ep)
word = f.call('read32', 'u32', out, f.add(f.c(COMPONENT + 16), position))
record = f.cast(f.v('u32', 'bit.and', word, f.c(0xFFFF, 'u32')))
valid = f.both(f.cmp('ge', record, f.c(24)), f.cmp('le', record, f.sub(length, position)))
start = f.add(position, f.c(19))
f.branch(valid, 'scan', (out, start, f.add(position, record), start), 'bad')
np = [('out', 'readbuf'), ('start', 'usize'), ('length', 'usize'), ('cursor', 'usize')]
out, start, length, cursor = f.b('scan', np)
f.branch(f.cmp('eq', cursor, length), 'bad', (), 'byte', (out, start, length, cursor))
out, start, length, cursor = f.b('byte', np)
f.branch(f.cmp('eq', f.load(out, f.add(f.c(COMPONENT), cursor)), f.c(0, 'u8')),
         'name', (out, start, f.sub(cursor, start)), 'scan', (out, start, length, f.add(cursor, f.c(1))))
out, start, count = f.b('name', [('out', 'readbuf'), ('start', 'usize'), ('count', 'usize')])
f.branch(f.cmp('eq', count, f.c(0)), 'bad', (), 'name_length', (out, start, count))
out, start, count = f.b('name_length', [('out', 'readbuf'), ('start', 'usize'), ('count', 'usize')])
f.branch(f.cmp('eq', count, f.c(1)), 'one', (out, start), 'two_length', (out, start, count))
out, start = f.b('one', [('out', 'readbuf'), ('start', 'usize')])
f.branch(f.cmp('eq', f.load(out, f.add(f.c(COMPONENT), start)), f.c(46, 'u8')), 'dot', (), 'other')
out, start, count = f.b('two_length', [('out', 'readbuf'), ('start', 'usize'), ('count', 'usize')])
f.branch(f.cmp('eq', count, f.c(2)), 'two', (out, start), 'other')
out, start = f.b('two', [('out', 'readbuf'), ('start', 'usize')])
dotdot = f.both(f.cmp('eq', f.load(out, f.add(f.c(COMPONENT), start)), f.c(46, 'u8')),
                f.cmp('eq', f.load(out, f.add(f.c(COMPONENT + 1), start)), f.c(46, 'u8')))
f.branch(dotdot, 'dot', (), 'other')
f.b('dot'); f.retc(1); f.b('other'); f.retc(2); f.b('bad'); f.retc(0); f.end()

f = F('enum_scan', [('out', 'mutbuf'), ('work', 'mutbuf'), ('length', 'usize'), ('position', 'usize')])
f.jump('next', 'entry_out', 'entry_work', 'entry_length', 'entry_position')
sp = [('out', 'mutbuf'), ('work', 'mutbuf'), ('length', 'usize'), ('position', 'usize')]
out, work, length, position = f.b('next', sp)
f.branch(f.cmp('eq', position, length), 'more', (out, work, length, position), 'remaining', (out, work, length, position))
out, work, length, position = f.b('remaining', sp)
f.branch(f.cmp('lt', f.sub(length, position), f.c(24)), 'bad', (), 'item', (out, work, length, position))
out, work, length, position = f.b('item', sp)
kind = f.call('enum_name_kind', 'u32', out, position, length)
f.branch(f.cmp('eq', kind, f.c(0, 'u32')), 'bad', (), 'advance', (out, work, length, position, kind))
out, work, length, position, kind = f.b('advance', sp + [('kind', 'u32')])
word = f.call('read32', 'u32', out, f.add(f.c(COMPONENT + 16), position))
record = f.cast(f.v('u32', 'bit.and', word, f.c(0xFFFF, 'u32')))
following = f.add(position, record)
f.branch(f.cmp('eq', kind, f.c(1, 'u32')), 'next', (out, work, length, following),
         'nonempty', (out, work, length, following))
out, work, length, position = f.b('more', sp)
f.w(work, ENUM_LEN, f.cast(length, 'u64')); f.w(work, ENUM_POS, f.cast(position, 'u64'))
f.ret(f.call('enum_more', 'u32', out, work))
out, work, length, position = f.b('nonempty', sp)
f.w(work, ENUM_LEN, f.cast(length, 'u64')); f.w(work, ENUM_POS, f.cast(position, 'u64'))
f.ret(f.call('enum_finish', 'u32', out, work, f.c(ROOT_NOT_EMPTY, 'u32')))
f.b('bad'); f.retc(0xFFFFFFFF); f.end()

# Names are fixed reserved leaves. COMPONENT is free after the root walk.
f = F('cleanup_name', [('out', 'mutbuf'), ('index', 'u64')], '', 'write,trap')
fixed = (b'state.tmp\0', b'ledger.tmp\0', b'journal.tmp\0', b'native-v6-object.tmp\0')
for index, name in enumerate(fixed):
    out, value = ('entry_out', 'entry_index') if index == 0 else f.b('pick_' + str(index), [('out', 'mutbuf'), ('index', 'u64')])
    f.branch(f.cmp('eq', value, f.c(index, 'u64')), 'fixed_' + str(index), (out,),
             'pick_' + str(index + 1) if index < 3 else 'batch', (out, value))
    (out,) = f.b('fixed_' + str(index), [('out', 'mutbuf')])
    for offset, byte in enumerate(name):
        f.unit('buffer.store', out, f.c(COMPONENT + offset), f.c(byte, 'u8'))
    f.ret()
out, value = f.b('batch', [('out', 'mutbuf'), ('index', 'u64')])
prefix = b'native-v6-batch-'
for offset, byte in enumerate(prefix):
    f.unit('buffer.store', out, f.c(COMPONENT + offset), f.c(byte, 'u8'))
number = f.sub(value, f.c(4, 'u64'))
f.branch(f.cmp('lt', number, f.c(10, 'u64')), 'one', (out, number), 'two', (out, number))
out, number = f.b('one', [('out', 'mutbuf'), ('number', 'u64')])
f.unit('buffer.store', out, f.c(COMPONENT + len(prefix)), f.cast(f.add(number, f.c(48, 'u64')), 'u8'))
f.jump('suffix', out, f.c(COMPONENT + len(prefix) + 1))
out, number = f.b('two', [('out', 'mutbuf'), ('number', 'u64')])
tens = f.v('u64', 'int.div.checked', number, f.c(10, 'u64'))
ones = f.v('u64', 'int.rem.checked', number, f.c(10, 'u64'))
f.unit('buffer.store', out, f.c(COMPONENT + len(prefix)), f.cast(f.add(tens, f.c(48, 'u64')), 'u8'))
f.unit('buffer.store', out, f.c(COMPONENT + len(prefix) + 1), f.cast(f.add(ones, f.c(48, 'u64')), 'u8'))
f.jump('suffix', out, f.c(COMPONENT + len(prefix) + 2))
out, pos = f.b('suffix', [('out', 'mutbuf'), ('pos', 'usize')])
for offset, byte in enumerate(b'.tmp\0'):
    f.unit('buffer.store', out, f.add(pos, f.c(offset)), f.c(byte, 'u8'))
f.ret(); f.end()

f = F('cleanup_prepare', [('out', 'mutbuf'), ('work', 'mutbuf')])
index = f.r('entry_work', CLEAN_INDEX)
f.branch(f.cmp('lt', index, f.c(36, 'u64')), 'name', ('entry_out', 'entry_work', index), 'end', ('entry_out', 'entry_work', index))
out, work, index = f.b('name', [('out', 'mutbuf'), ('work', 'mutbuf'), ('index', 'u64')])
f.call('cleanup_name', '', out, index); f.go(work, 27, FSTAT_ROOT)
out, work, index = f.b('end', [('out', 'mutbuf'), ('work', 'mutbuf'), ('index', 'u64')])
f.branch(f.cmp('eq', index, f.c(36, 'u64')), 'complete', (out, work), 'bad')
out, work = f.b('complete', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.branch(f.cmp('eq', f.r(work, CONSTRUCTOR_MODE), f.c(1, 'u64')), 'enumerate', (work,), 'ready', (out, work))
(work,) = f.b('enumerate', [('work', 'mutbuf')]); f.go(work, 37, FSTAT_ROOT)
out, work = f.b('ready', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.reply(out, work, 0)
f.b('bad'); f.retc(0xFFFFFFFF); f.end()

f = F('cleanup_advance', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.w('entry_work', CLEAN_INDEX, f.add(f.r('entry_work', CLEAN_INDEX), f.c(1, 'u64')))
f.ret(f.call('cleanup_prepare', 'u32', 'entry_out', 'entry_work')); f.end()

def cleanup_phase(number, *, immutable_only=False):
    f = phase(number)
    index = f.r(W, CLEAN_INDEX)
    valid = f.cmp('lt', index, f.c(36, 'u64'))
    if immutable_only:
        valid = f.both(valid, f.cmp('ge', index, f.c(3, 'u64')))
    f.branch(valid, 'active', (O, W), 'bad')
    f.b('bad'); f.retc(0xFFFFFFFF)
    out, work = f.b('active', [('out', 'mutbuf'), ('work', 'mutbuf')])
    return f, out, work

def cleanup_verify(number, following=None, action=None, *, immutable_only=True, status=UNKNOWN):
    f, out, work = cleanup_phase(number, immutable_only=immutable_only)
    ok = f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), f.call('root_matches', 'bool', work))
    f.branch(ok, 'ok', (out, work), 'error', (out, work))
    out, work = f.b('ok', [('out', 'mutbuf'), ('work', 'mutbuf')])
    if following is None:
        f.ret(f.call('cleanup_advance', 'u32', out, work))
    else:
        f.go(work, following, action)
    out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')])
    if status is None:
        status_code = f.v('u32', 'select', f.cmp('lt', f.r(work, CLEAN_INDEX), f.c(3, 'u64')), f.c(IO, 'u32'), f.c(CORRUPT, 'u32'))
    else:
        status_code = status
    f.reply(out, work, status_code, end=1); f.end()

cleanup_verify(27, 28, UNLINK_TEMP, immutable_only=False, status=None)
f, out, work = cleanup_phase(28)
index, result = f.r(work, CLEAN_INDEX), f.r(work, RESULT)
f.branch(f.cmp('lt', index, f.c(3, 'u64')), 'ordinary', (out, work, result), 'immutable', (out, work, result))
out, work, result = f.b('ordinary', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
ok = f.v('bool', 'bool.or', f.cmp('eq', result, f.c(0, 'u64')), f.cmp('eq', result, f.c((1 << 64) - 2, 'u64')))
f.branch(ok, 'advance', (out, work), 'io', (out, work))
out, work, result = f.b('immutable', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('eq', result, f.c(0, 'u64')), 'sync_verify', (work,), 'absent', (out, work, result))
(work,) = f.b('sync_verify', [('work', 'mutbuf')]); f.go(work, 29, FSTAT_ROOT)
out, work, result = f.b('absent', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('eq', result, f.c((1 << 64) - 2, 'u64')), 'absence_verify', (work,), 'unknown', (out, work))
(work,) = f.b('absence_verify', [('work', 'mutbuf')]); f.go(work, 32, FSTAT_ROOT)
out, work = f.b('advance', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.ret(f.call('cleanup_advance', 'u32', out, work))
for label, status in (('io', IO), ('unknown', UNKNOWN)):
    out, work = f.b(label, [('out', 'mutbuf'), ('work', 'mutbuf')]); f.reply(out, work, status, end=1)
f.end()
cleanup_verify(29, 30, FSYNC_ROOT)
f, out, work = cleanup_phase(30, immutable_only=True)
result = f.r(work, RESULT)
f.branch(f.cmp('eq', result, f.c((1 << 64) - 4, 'u64')), 'retry', (work,), 'result', (out, work, result))
(work,) = f.b('retry', [('work', 'mutbuf')]); f.go(work, 30, FSYNC_ROOT)
out, work, result = f.b('result', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('eq', result, f.c(0, 'u64')), 'post_verify', (work,), 'error', (out, work))
(work,) = f.b('post_verify', [('work', 'mutbuf')]); f.go(work, 31, FSTAT_ROOT)
phase_error(f, UNKNOWN, 1); f.end()
cleanup_verify(31)
cleanup_verify(32, status=CORRUPT)


def create_phase(number):
    f = phase(number)
    length, cursor, missing = f.r(W, ROOTLEN), f.r(W, CREATE_CURSOR), f.r(W, CREATE_MISSING)
    valid = f.both(f.cmp('eq', f.r(W, CONSTRUCTOR_MODE), f.c(1, 'u64')),
                   f.cmp('gt', length, f.c(0, 'u64')), f.cmp('lt', length, f.c(PATH_BYTES, 'u64')),
                   f.cmp('gt', cursor, f.c(0, 'u64')), f.cmp('le', cursor, length), f.cmp('le', missing, length))
    f.branch(valid, 'shape', (O, W, length, cursor, missing), 'bad')
    out, work, length, cursor, missing = f.b('shape', [('out', 'mutbuf'), ('work', 'mutbuf'),
        ('length', 'u64'), ('cursor', 'u64'), ('missing', 'u64')])
    end = f.call('create_ancestor_end', 'usize', out, f.cast(length), missing)
    parent = f.call('create_parent_end', 'usize', out, f.cast(cursor))
    valid = f.both(f.cmp('eq', f.load(out, f.c(0)), f.c(47, 'u8')),
                   f.cmp('eq', f.cast(end, 'u64'), cursor), f.cmp('gt', parent, f.c(0)))
    f.branch(valid, 'active', (out, work), 'bad')
    f.b('bad'); f.retc(0xFFFFFFFF)
    out, work = f.b('active', [('out', 'mutbuf'), ('work', 'mutbuf')])
    return f, out, work

f, out, work = create_phase(33)
result = f.r(work, RESULT)
f.branch(f.cmp('eq', result, f.c(0, 'u64')), 'descend', (out, work), 'missing', (out, work, result))
out, work, result = f.b('missing', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('eq', result, f.c((1 << 64)-2, 'u64')), 'ascend', (out, work), 'exists', (out, work, result))
out, work = f.b('ascend', [('out', 'mutbuf'), ('work', 'mutbuf')])
parent = f.call('create_parent_end', 'usize', out, f.cast(f.r(work, CREATE_CURSOR)))
f.w(work, CREATE_CURSOR, f.cast(parent, 'u64'))
f.w(work, CREATE_MISSING, f.add(f.r(work, CREATE_MISSING), f.c(1, 'u64')))
f.ret(f.call('create_ascending', 'u32', out, work))
out, work, result = f.b('exists', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('eq', result, f.c((1 << 64)-17, 'u64')), 'is_dir', (work,), 'error', (out, work))
(work,) = f.b('is_dir', [('work', 'mutbuf')]); f.go(work, 34, STAT_CANDIDATE)
out, work = f.b('descend', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('create_descend', 'u32', out, work))
phase_error(f, IO, 1); f.end()

for number in (34, 36):
    f, out, work = create_phase(number)
    mode = f.v('u64', 'bit.and', f.r(work, STAT + 24), f.c(0xF000, 'u64'))
    directory = f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')),
                       f.cmp('eq', mode, f.c(0x4000, 'u64')))
    f.branch(directory, 'descend', (out, work), 'error', (out, work))
    out, work = f.b('descend', [('out', 'mutbuf'), ('work', 'mutbuf')])
    f.ret(f.call('create_descend', 'u32', out, work))
    phase_error(f, IO, 1); f.end()

f, out, work = create_phase(35)
result = f.r(work, RESULT)
f.branch(f.cmp('eq', result, f.c(0, 'u64')), 'descend', (out, work), 'exists', (out, work, result))
out, work, result = f.b('exists', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('eq', result, f.c((1 << 64)-17, 'u64')), 'is_dir', (work,), 'error', (out, work))
(work,) = f.b('is_dir', [('work', 'mutbuf')]); f.go(work, 36, STAT_CANDIDATE)
out, work = f.b('descend', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('create_descend', 'u32', out, work))
phase_error(f, IO, 1); f.end()

def enum_phase(number):
    f = phase(number)
    valid = f.both(f.cmp('eq', f.r(W, CONSTRUCTOR_MODE), f.c(1, 'u64')),
                   f.cmp('eq', f.r(W, CLEAN_INDEX), f.c(36, 'u64')))
    f.branch(valid, 'active', (O, W), 'bad')
    f.b('bad'); f.retc(0xFFFFFFFF)
    out, work = f.b('active', [('out', 'mutbuf'), ('work', 'mutbuf')])
    return f, out, work

f, out, work = enum_phase(37)
verified = f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), f.call('root_matches', 'bool', work))
f.branch(verified, 'flags', (work,), 'error', (out, work))
(work,) = f.b('flags', [('work', 'mutbuf')]); f.go(work, 38, ENUM_GETFL)
phase_error(f, IO, 1); f.end()

f, out, work = enum_phase(38)
result = f.r(work, RESULT)
f.branch(f.cmp('lt', result, f.c(1 << 63, 'u64')), 'open', (work, result), 'error', (out, work))
work, result = f.b('open', [('work', 'mutbuf'), ('result', 'u64')])
f.w(work, FLAGS, result); f.go(work, 39, ENUM_OPEN)
phase_error(f, IO, 1); f.end()

f, out, work = enum_phase(39)
f.branch(f.cmp('lt', f.r(work, RESULT), f.c(1 << 63, 'u64')), 'read', (out, work), 'error', (out, work))
out, work = f.b('read', [('out', 'mutbuf'), ('work', 'mutbuf')])
for offset in (ENUM_REQUEST, ENUM_LEN, ENUM_POS, ENUM_STATUS): f.wc(work, offset, 0)
f.ret(f.call('enum_more', 'u32', out, work))
phase_error(f, IO, 1); f.end()

f, out, work = enum_phase(40)
capacity, length, position = f.r(work, ENUM_REQUEST), f.r(work, ENUM_LEN), f.r(work, ENUM_POS)
valid = f.both(f.cmp('gt', capacity, f.c(0, 'u64')), f.cmp('le', capacity, f.c(PATH_BYTES, 'u64')),
               f.cmp('le', length, capacity), f.cmp('le', position, length))
f.branch(valid, 'result', (out, work, f.r(work, RESULT)), 'bad')
out, work, result = f.b('result', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('eq', result, f.c((1 << 64)-4, 'u64')), 'retry', (work,), 'eof', (out, work, result))
(work,) = f.b('retry', [('work', 'mutbuf')]); f.go(work, 40, ENUM_READ)
out, work, result = f.b('eof', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
eof = f.v('bool', 'bool.or', f.cmp('eq', result, f.c(0, 'u64')), f.cmp('eq', result, f.c((1 << 64)-2, 'u64')))
f.branch(eof, 'empty', (out, work), 'error_or_data', (out, work, result))
out, work, result = f.b('error_or_data', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('lt', result, f.c(1 << 63, 'u64')), 'size', (out, work, result), 'io', (out, work))
out, work, result = f.b('size', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
valid = f.both(f.cmp('ge', result, f.c(24, 'u64')), f.cmp('le', result, f.r(work, ENUM_REQUEST)))
f.branch(valid, 'scan', (out, work, result), 'bad')
out, work, result = f.b('scan', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.ret(f.call('enum_scan', 'u32', out, work, f.cast(result), f.c(0)))
out, work = f.b('empty', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('enum_finish', 'u32', out, work, f.c(0, 'u32')))
out, work = f.b('io', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('enum_finish', 'u32', out, work, f.c(IO, 'u32'))); f.end()

f, out, work = enum_phase(41)
status = f.r(work, ENUM_STATUS)
f.branch(f.cmp('eq', status, f.c(0, 'u64')), 'ready', (out, work), 'failure', (out, work, status))
out, work, status = f.b('failure', [('out', 'mutbuf'), ('work', 'mutbuf'), ('status', 'u64')])
valid = f.v('bool', 'bool.or', f.cmp('eq', status, f.c(ROOT_NOT_EMPTY, 'u64')), f.cmp('eq', status, f.c(IO, 'u64')))
f.branch(valid, 'release', (out, work, status), 'bad')
out, work, status = f.b('release', [('out', 'mutbuf'), ('work', 'mutbuf'), ('status', 'u64')])
f.reply(out, work, f.cast(status, 'u32'), end=1)
out, work = f.b('ready', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.reply(out, work, 0); f.end()


# Complete FileBackend::initialize_empty policy. The runtime only transports
# three separately admitted opaque byte regions and actual syscall results.
f = F('initialize_capacity', [('snapshot', 'u64'), ('ledger', 'u64'), ('journal', 'u64')], effects='trap')
valid = f.both(*(f.cmp('le', 'entry_' + name, f.c(MAXIMUM, 'u64')) for name in ('snapshot', 'ledger', 'journal')))
f.branch(valid, 'ok', (), 'capacity')
f.b('ok'); f.retc(0); f.b('capacity'); f.retc(CAPACITY); f.end()

f = F('initialize_length', [('work', 'readbuf'), ('index', 'u64')], 'u64', 'read,trap')
for index, offset in enumerate((INIT_SNAPSHOT, INIT_LEDGER, INIT_JOURNAL)):
    work, value = ('entry_work', 'entry_index') if index == 0 else f.b('pick_' + str(index), [('work', 'readbuf'), ('index', 'u64')])
    f.branch(f.cmp('eq', value, f.c(index, 'u64')), 'length_' + str(index), (work,),
             'pick_' + str(index+1) if index < 2 else 'bad', (work, value) if index < 2 else ())
    (work,) = f.b('length_' + str(index), [('work', 'readbuf')]); f.ret(f.r(work, offset))
f.b('bad'); f.retc((1 << 64)-1, 'u64'); f.end()

f = F('initialize_names', [('out', 'mutbuf'), ('index', 'u64'), ('temporary', 'bool')])
valid = f.both(f.cmp('ge', f.size('entry_out'), f.c(OUTPUT_BYTES)), f.cmp('lt', 'entry_index', f.c(3, 'u64')))
f.branch(valid, 'pick_0', ('entry_out', 'entry_index', 'entry_temporary'), 'bad')
for index, (active, temporary) in enumerate(((b'state.hbs\0', b'state.tmp\0'), (b'ledger.hbl\0', b'ledger.tmp\0'), (b'journal.hbj\0', b'journal.tmp\0'))):
    out, value, is_temp = f.b('pick_' + str(index), [('out', 'mutbuf'), ('index', 'u64'), ('temporary', 'bool')])
    f.branch(f.cmp('eq', value, f.c(index, 'u64')), 'name_' + str(index), (out, is_temp),
             'pick_' + str(index+1) if index < 2 else 'bad', (out, value, is_temp) if index < 2 else ())
    out, is_temp = f.b('name_' + str(index), [('out', 'mutbuf'), ('temporary', 'bool')])
    for at, byte in enumerate(temporary): f.unit('buffer.store', out, f.c(COMPONENT+at), f.c(byte, 'u8'))
    f.branch(is_temp, 'temp_' + str(index), (out,), 'active_' + str(index), (out,))
    for label, name in (('temp_', temporary), ('active_', active)):
        (out,) = f.b(label + str(index), [('out', 'mutbuf')])
        for at, byte in enumerate(name): f.unit('buffer.store', out, f.c(LEAF+at), f.c(byte, 'u8'))
        f.retc(0)
f.b('bad'); f.retc(0xFFFFFFFF); f.end()

f = F('initialize_reply', [('out', 'mutbuf'), ('work', 'mutbuf'), ('status', 'u32')])
for at, byte in enumerate(b'journal.hbj\0'):
    f.unit('buffer.store', 'entry_out', f.c(LEAF+at), f.c(byte, 'u8'))
# Method failures retain the existing root owner, including OutcomeUnknown.
f.reply('entry_out', 'entry_work', 'entry_status'); f.end()

f = F('initialize_temp_prepare', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.call('initialize_names', 'u32', 'entry_out', f.r('entry_work', BUNDLE_INDEX), f.c(True, 'bool'))
f.go('entry_work', 46, FSTAT_ROOT); f.end()

f = F('initialize_publish_prepare', [('out', 'mutbuf'), ('work', 'mutbuf')])
index = f.r('entry_work', PUBLISHED)
f.w('entry_work', BUNDLE_INDEX, index)
f.call('initialize_names', 'u32', 'entry_out', index, f.c(False, 'bool'))
f.go('entry_work', 55, FSTAT_ROOT); f.end()

# NEXT=0 means reply with the retained error; NEXT=1 means close the current
# still-open failed file before cleaning earlier successful temporary names.
f = F('initialize_cleanup_next', [('out', 'mutbuf'), ('work', 'mutbuf')])
start, end, following, error = (f.r('entry_work', offset) for offset in (INIT_CLEAN_INDEX, INIT_CLEAN_END, INIT_CLEAN_NEXT, INIT_ERROR))
valid_error = f.v('bool', 'bool.or', f.cmp('eq', error, f.c(IO, 'u64')), f.cmp('eq', error, f.c(UNKNOWN, 'u64')))
valid_following = f.v('bool', 'bool.or', f.cmp('eq', following, f.c(0, 'u64')), f.cmp('eq', error, f.c(IO, 'u64')))
valid = f.both(f.cmp('le', start, end), f.cmp('le', end, f.c(3, 'u64')), f.cmp('le', following, f.c(1, 'u64')), valid_error, valid_following)
f.branch(valid, 'range', ('entry_out', 'entry_work', start, end, following), 'bad')
out, work, start, end, following = f.b('range', [('out', 'mutbuf'), ('work', 'mutbuf'), ('start', 'u64'), ('end', 'u64'), ('following', 'u64')])
f.branch(f.cmp('lt', start, end), 'remove', (out, work, start), 'done', (out, work, following))
out, work, start = f.b('remove', [('out', 'mutbuf'), ('work', 'mutbuf'), ('start', 'u64')])
f.call('initialize_names', 'u32', out, start, f.c(True, 'bool'))
f.go(work, 60, FSTAT_ROOT)
out, work, following = f.b('done', [('out', 'mutbuf'), ('work', 'mutbuf'), ('following', 'u64')])
f.branch(f.cmp('eq', following, f.c(0, 'u64')), 'reply', (out, work), 'close', (work,))
out, work = f.b('reply', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_reply', 'u32', out, work, f.cast(f.r(work, INIT_ERROR), 'u32')))
(work,) = f.b('close', [('work', 'mutbuf')])
f.wc(work, INIT_CLOSE_NEXT, 1); f.go(work, 54, CLOSE_FILE)
f.b('bad'); f.retc(0xFFFFFFFF); f.end()

f = F('initialize_cleanup_start', [('out', 'mutbuf'), ('work', 'mutbuf'), ('start', 'u64'), ('end', 'u64'), ('following', 'u64')])
for offset, name in ((INIT_CLEAN_INDEX, 'start'), (INIT_CLEAN_END, 'end'), (INIT_CLEAN_NEXT, 'following')):
    f.w('entry_work', offset, 'entry_' + name)
f.ret(f.call('initialize_cleanup_next', 'u32', 'entry_out', 'entry_work')); f.end()

# kind0: no current FD. kind1: opened-file postcheck failed, preserve its leaf.
# kind2: write/fsync failed, attempt current unlink while its FD is still live.
f = F('initialize_temp_failure', [('out', 'mutbuf'), ('work', 'mutbuf'), ('kind', 'u32')])
f.branch(f.cmp('le', 'entry_kind', f.c(2, 'u32')), 'active', ('entry_out', 'entry_work', 'entry_kind'), 'bad')
out, work, kind = f.b('active', [('out', 'mutbuf'), ('work', 'mutbuf'), ('kind', 'u32')])
f.wc(work, INIT_ERROR, IO)
f.branch(f.cmp('eq', kind, f.c(2, 'u32')), 'current', (out, work), 'which', (out, work, kind))
out, work = f.b('current', [('out', 'mutbuf'), ('work', 'mutbuf')])
index = f.r(work, BUNDLE_INDEX)
f.ret(f.call('initialize_cleanup_start', 'u32', out, work, index, f.add(index, f.c(1, 'u64')), f.c(1, 'u64')))
out, work, kind = f.b('which', [('out', 'mutbuf'), ('work', 'mutbuf'), ('kind', 'u32')])
f.branch(f.cmp('eq', kind, f.c(1, 'u32')), 'close', (work,), 'previous', (out, work))
(work,) = f.b('close', [('work', 'mutbuf')]); f.wc(work, INIT_CLOSE_NEXT, 1); f.go(work, 54, CLOSE_FILE)
out, work = f.b('previous', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_cleanup_start', 'u32', out, work, f.c(0, 'u64'), f.r(work, BUNDLE_INDEX), f.c(0, 'u64')))
f.b('bad'); f.retc(0xFFFFFFFF); f.end()

f = F('initialize_entry_next', [('out', 'mutbuf'), ('work', 'mutbuf')])
index = f.r('entry_work', BUNDLE_INDEX)
f.branch(f.cmp('lt', index, f.c(3, 'u64')), 'check_entry', ('entry_out', 'entry_work', index), 'done', ('entry_out', 'entry_work', index))
out, work, index = f.b('check_entry', [('out', 'mutbuf'), ('work', 'mutbuf'), ('index', 'u64')])
f.call('initialize_names', 'u32', out, index, f.c(False, 'bool'))
f.go(work, 44, FSTAT_ROOT)
out, work, index = f.b('done', [('out', 'mutbuf'), ('work', 'mutbuf'), ('index', 'u64')])
f.branch(f.cmp('eq', index, f.c(3, 'u64')), 'prepare', (out, work), 'bad')
out, work = f.b('prepare', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.wc(work, BUNDLE_INDEX, 0)
f.ret(f.call('initialize_temp_prepare', 'u32', out, work))
f.b('bad'); f.retc(0xFFFFFFFF); f.end()

f = F('initialize_begin', [('out', 'mutbuf'), ('work', 'mutbuf')])
admission = f.call('initialize_capacity', 'u32', *(f.r('entry_work', at) for at in (INIT_SNAPSHOT, INIT_LEDGER, INIT_JOURNAL)))
f.branch(f.cmp('eq', admission, f.c(0, 'u32')), 'verify', ('entry_work',), 'capacity', ('entry_out', 'entry_work', admission))
(work,) = f.b('verify', [('work', 'mutbuf')])
for at in (BUNDLE_INDEX, PUBLISHED, INIT_ERROR, INIT_CLEAN_INDEX, INIT_CLEAN_END, INIT_CLEAN_NEXT, INIT_CLOSE_NEXT): f.wc(work, at, 0)
f.go(work, 43, FSTAT_ROOT)
out, work, admission = f.b('capacity', [('out', 'mutbuf'), ('work', 'mutbuf'), ('admission', 'u32')])
f.ret(f.call('initialize_reply', 'u32', out, work, admission)); f.end()

f = F('initialize_read_next', [('out', 'mutbuf'), ('work', 'mutbuf')])
index = f.r('entry_work', BUNDLE_INDEX)
f.branch(f.cmp('lt', index, f.c(3, 'u64')), 'read', ('entry_work', index), 'end', ('entry_out', 'entry_work', index))
work, index = f.b('read', [('work', 'mutbuf'), ('index', 'u64')])
f.w(work, LENGTH, f.call('initialize_length', 'u64', work, index))
f.go(work, 42, READ_PAYLOAD)
out, work, index = f.b('end', [('out', 'mutbuf'), ('work', 'mutbuf'), ('index', 'u64')])
f.branch(f.cmp('eq', index, f.c(3, 'u64')), 'begin', (out, work), 'bad')
out, work = f.b('begin', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_begin', 'u32', out, work))
f.b('bad'); f.retc(0xFFFFFFFF); f.end()

f = F('initialize_header', [('out', 'mutbuf'), ('work', 'mutbuf'), ('snapshot', 'u64'), ('ledger', 'u64'), ('journal', 'u64')])
rc = f.call('initialize_capacity', 'u32', 'entry_snapshot', 'entry_ledger', 'entry_journal')
fields = [('out', 'mutbuf'), ('work', 'mutbuf'), ('snapshot', 'u64'), ('ledger', 'u64'), ('journal', 'u64')]
f.branch(f.cmp('eq', rc, f.c(0, 'u32')), 'save', tuple('entry_' + n for n, _ in fields), 'capacity', ('entry_out', 'entry_work'))
out, work, snapshot, ledger, journal = f.b('save', fields)
for at, value in ((INIT_SNAPSHOT, snapshot), (INIT_LEDGER, ledger), (INIT_JOURNAL, journal)): f.w(work, at, value)
f.wc(work, OP, 5); f.wc(work, BUNDLE_INDEX, 0); f.wc(work, PUBLISHED, 0)
f.wc(work, OFFSET, 0); f.wc(work, NEXT, 0)
f.ret(f.call('initialize_read_next', 'u32', out, work))
# Overlong wire declarations are rejected before capture; unread body cannot
# be interpreted as the next header. Actual method errors use initialize_reply.
out, work = f.b('capacity', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.reply(out, work, CAPACITY, end=1); f.end()

f = F('initialize_temp_ready', [('out', 'mutbuf'), ('work', 'mutbuf')])
length = f.call('initialize_length', 'u64', 'entry_work', f.r('entry_work', BUNDLE_INDEX))
f.wc('entry_work', OFFSET, 0); f.w('entry_work', NEXT, length); f.w('entry_work', IO_LENGTH, length)
f.branch(f.cmp('eq', length, f.c(0, 'u64')), 'sync', ('entry_work',), 'write', ('entry_work',))
(work,) = f.b('sync', [('work', 'mutbuf')]); f.go(work, 53, FSYNC_FILE)
(work,) = f.b('write', [('work', 'mutbuf')]); f.go(work, 52, WRITE_FILE); f.end()

f = F('initialize_publish_failure', [('out', 'mutbuf'), ('work', 'mutbuf')])
published = f.r('entry_work', PUBLISHED)
error = f.v('u64', 'select', f.cmp('eq', published, f.c(0, 'u64')), f.c(IO, 'u64'), f.c(UNKNOWN, 'u64'))
f.w('entry_work', INIT_ERROR, error)
f.ret(f.call('initialize_cleanup_start', 'u32', 'entry_out', 'entry_work', published, f.c(3, 'u64'), f.c(0, 'u64'))); f.end()

def initialize_phase(number, *, publication=False, cleanup=False):
    f = phase(number)
    capacity = f.call('initialize_capacity', 'u32', *(f.r(W, at) for at in (INIT_SNAPSHOT, INIT_LEDGER, INIT_JOURNAL)))
    index, published = f.r(W, BUNDLE_INDEX), f.r(W, PUBLISHED)
    valid = f.both(f.cmp('eq', f.r(W, OP), f.c(5, 'u64')), f.cmp('eq', capacity, f.c(0, 'u32')),
                   f.cmp('lt', index, f.c(3, 'u64')), f.cmp('lt', published, f.c(3, 'u64')))
    if publication:
        valid = f.both(valid, f.cmp('eq', index, published))
    elif not cleanup:
        valid = f.both(valid, f.cmp('eq', published, f.c(0, 'u64')))
    f.branch(valid, 'active', (O, W), 'bad')
    f.b('bad'); f.retc(0xFFFFFFFF)
    out, work = f.b('active', [('out', 'mutbuf'), ('work', 'mutbuf')])
    return f, out, work

def initialize_error(f, out, work, status):
    f.ret(f.call('initialize_reply', 'u32', out, work, f.c(status, 'u32')))

f, out, work = initialize_phase(42)
length = f.call('initialize_length', 'u64', work, f.r(work, BUNDLE_INDEX))
f.branch(f.cmp('eq', f.r(work, LENGTH), length), 'captured', (out, work, length), 'bad')
out, work, length = f.b('captured', [('out', 'mutbuf'), ('work', 'mutbuf'), ('length', 'u64')])
f.branch(f.cmp('eq', f.r(work, RESULT), length), 'next', (out, work), 'malformed', (out, work))
out, work = f.b('next', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.w(work, BUNDLE_INDEX, f.add(f.r(work, BUNDLE_INDEX), f.c(1, 'u64')))
f.ret(f.call('initialize_read_next', 'u32', out, work))
out, work = f.b('malformed', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.wc(work, EXIT, 64); f.reply(out, work, MALFORMED, end=1); f.end()

f, out, work = initialize_phase(43)
f.branch(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), 'identity', (out, work), 'io', (out, work))
out, work = f.b('identity', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.branch(f.call('root_matches', 'bool', work), 'entries', (out, work), 'invalid', (out, work))
out, work = f.b('entries', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_entry_next', 'u32', out, work))
for label, status in (('io', IO), ('invalid', INVALID_ROOT)):
    out, work = f.b(label, [('out', 'mutbuf'), ('work', 'mutbuf')]); initialize_error(f, out, work, status)
f.end()

f, out, work = initialize_phase(44)
ok = f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), f.call('root_matches', 'bool', work))
f.branch(ok, 'stat', (work,), 'error', (out, work))
(work,) = f.b('stat', [('work', 'mutbuf')]); f.go(work, 45, STAT_LEAF_NOFOLLOW)
out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')]); initialize_error(f, out, work, IO); f.end()

f, out, work = initialize_phase(45)
result = f.r(work, RESULT)
f.branch(f.cmp('eq', result, f.c(0, 'u64')), 'present', (out, work), 'absent', (out, work, result))
out, work, result = f.b('absent', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('eq', result, f.c((1 << 64)-2, 'u64')), 'next', (out, work), 'error', (out, work))
out, work = f.b('next', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.w(work, BUNDLE_INDEX, f.add(f.r(work, BUNDLE_INDEX), f.c(1, 'u64')))
f.ret(f.call('initialize_entry_next', 'u32', out, work))
for label, status in (('present', ROOT_NOT_EMPTY), ('error', IO)):
    out, work = f.b(label, [('out', 'mutbuf'), ('work', 'mutbuf')]); initialize_error(f, out, work, status)
f.end()

f, out, work = initialize_phase(46)
ok = f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), f.call('root_matches', 'bool', work))
f.branch(ok, 'unlink', (work,), 'error', (out, work))
(work,) = f.b('unlink', [('work', 'mutbuf')]); f.go(work, 47, UNLINK_TEMP)
out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_temp_failure', 'u32', out, work, f.c(0, 'u32'))); f.end()

f, out, work = initialize_phase(47)
result = f.r(work, RESULT)
ok = f.v('bool', 'bool.or', f.cmp('eq', result, f.c(0, 'u64')), f.cmp('eq', result, f.c((1 << 64)-2, 'u64')))
f.branch(ok, 'open_verify', (work,), 'error', (out, work))
(work,) = f.b('open_verify', [('work', 'mutbuf')]); f.go(work, 48, FSTAT_ROOT)
out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_temp_failure', 'u32', out, work, f.c(0, 'u32'))); f.end()

f, out, work = initialize_phase(48)
ok = f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), f.call('root_matches', 'bool', work))
f.branch(ok, 'open', (work,), 'error', (out, work))
(work,) = f.b('open', [('work', 'mutbuf')]); f.wc(work, FLAGS, 0xA88C1); f.go(work, 49, OPEN_FILE)
out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_temp_failure', 'u32', out, work, f.c(0, 'u32'))); f.end()

f, out, work = initialize_phase(49)
f.branch(f.cmp('lt', f.r(work, RESULT), f.c(1 << 63, 'u64')), 'metadata', (work,), 'error', (out, work))
(work,) = f.b('metadata', [('work', 'mutbuf')]); f.go(work, 50, FSTAT_FILE)
out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_temp_failure', 'u32', out, work, f.c(0, 'u32'))); f.end()

f, out, work = initialize_phase(50)
mode = f.v('u64', 'bit.and', f.r(work, STAT + 24), f.c(0xF000, 'u64'))
ok = f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')),
           f.cmp('eq', mode, f.c(0x8000, 'u64')), f.cmp('eq', f.r(work, STAT + 16), f.c(1, 'u64')))
f.branch(ok, 'post_verify', (work,), 'error', (out, work))
(work,) = f.b('post_verify', [('work', 'mutbuf')]); f.go(work, 51, FSTAT_ROOT)
out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_temp_failure', 'u32', out, work, f.c(1, 'u32'))); f.end()

f, out, work = initialize_phase(51)
ok = f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), f.call('root_matches', 'bool', work))
f.branch(ok, 'write', (out, work), 'error', (out, work))
out, work = f.b('write', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_temp_ready', 'u32', out, work))
out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_temp_failure', 'u32', out, work, f.c(1, 'u32'))); f.end()

f, out, work = initialize_phase(52)
length = f.call('initialize_length', 'u64', work, f.r(work, BUNDLE_INDEX))
offset, remaining = f.r(work, OFFSET), f.r(work, IO_LENGTH)
shape = f.both(f.cmp('lt', offset, length), f.cmp('eq', remaining, f.sub(length, offset)),
               f.cmp('eq', f.r(work, NEXT), length))
f.branch(shape, 'result', (out, work, f.r(work, RESULT), remaining), 'bad')
out, work, result, remaining = f.b('result', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64'), ('remaining', 'u64')])
f.branch(f.cmp('eq', result, f.c((1 << 64)-4, 'u64')), 'retry', (work,), 'positive', (out, work, result, remaining))
(work,) = f.b('retry', [('work', 'mutbuf')]); f.go(work, 52, WRITE_FILE)
out, work, result, remaining = f.b('positive', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64'), ('remaining', 'u64')])
progress = f.both(f.cmp('gt', result, f.c(0, 'u64')), f.cmp('lt', result, f.c(1 << 63, 'u64')))
f.branch(progress, 'count', (out, work, result, remaining), 'error', (out, work))
out, work, result, remaining = f.b('count', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64'), ('remaining', 'u64')])
f.branch(f.cmp('le', result, remaining), 'advance', (work, result, remaining), 'bad')
work, result, remaining = f.b('advance', [('work', 'mutbuf'), ('result', 'u64'), ('remaining', 'u64')])
left = f.sub(remaining, result)
f.w(work, OFFSET, f.add(f.r(work, OFFSET), result)); f.w(work, IO_LENGTH, left)
f.branch(f.cmp('eq', left, f.c(0, 'u64')), 'sync', (work,), 'retry', (work,))
(work,) = f.b('sync', [('work', 'mutbuf')]); f.go(work, 53, FSYNC_FILE)
out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_temp_failure', 'u32', out, work, f.c(2, 'u32'))); f.end()

f, out, work = initialize_phase(53)
length = f.call('initialize_length', 'u64', work, f.r(work, BUNDLE_INDEX))
shape = f.both(f.cmp('eq', f.r(work, OFFSET), length), f.cmp('eq', f.r(work, NEXT), length),
               f.cmp('eq', f.r(work, IO_LENGTH), f.c(0, 'u64')))
f.branch(shape, 'result', (out, work, f.r(work, RESULT)), 'bad')
out, work, result = f.b('result', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('eq', result, f.c((1 << 64)-4, 'u64')), 'retry', (work,), 'complete', (out, work, result))
(work,) = f.b('retry', [('work', 'mutbuf')]); f.go(work, 53, FSYNC_FILE)
out, work, result = f.b('complete', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('eq', result, f.c(0, 'u64')), 'close', (work,), 'error', (out, work))
(work,) = f.b('close', [('work', 'mutbuf')]); f.wc(work, INIT_CLOSE_NEXT, 0); f.go(work, 54, CLOSE_FILE)
out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_temp_failure', 'u32', out, work, f.c(2, 'u32'))); f.end()

f, out, work = initialize_phase(54)
following = f.r(work, INIT_CLOSE_NEXT)
valid = f.both(f.cmp('le', following, f.c(1, 'u64')),
    f.v('bool', 'bool.or', f.cmp('eq', following, f.c(0, 'u64')), f.cmp('eq', f.r(work, INIT_ERROR), f.c(IO, 'u64'))))
f.branch(valid, 'after_close', (out, work, following), 'bad')
out, work, following = f.b('after_close', [('out', 'mutbuf'), ('work', 'mutbuf'), ('following', 'u64')])
# Ignore the raw close result, matching File's Drop. Do not retry EINTR.
f.branch(f.cmp('eq', following, f.c(1, 'u64')), 'failed', (out, work), 'success', (out, work))
out, work = f.b('failed', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_cleanup_start', 'u32', out, work, f.c(0, 'u64'), f.r(work, BUNDLE_INDEX), f.c(0, 'u64')))
out, work = f.b('success', [('out', 'mutbuf'), ('work', 'mutbuf')])
index = f.add(f.r(work, BUNDLE_INDEX), f.c(1, 'u64')); f.w(work, BUNDLE_INDEX, index)
f.branch(f.cmp('lt', index, f.c(3, 'u64')), 'temp', (out, work), 'publish', (out, work))
out, work = f.b('temp', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_temp_prepare', 'u32', out, work))
out, work = f.b('publish', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_publish_prepare', 'u32', out, work)); f.end()

f, out, work = initialize_phase(55, publication=True)
ok = f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), f.call('root_matches', 'bool', work))
f.branch(ok, 'rename', (work,), 'error', (out, work))
(work,) = f.b('rename', [('work', 'mutbuf')]); f.go(work, 56, RENAME_TEMP)
out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_publish_failure', 'u32', out, work)); f.end()

f, out, work = initialize_phase(56, publication=True)
f.branch(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), 'sync_verify', (work,), 'error', (out, work))
(work,) = f.b('sync_verify', [('work', 'mutbuf')]); f.go(work, 57, FSTAT_ROOT)
out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_publish_failure', 'u32', out, work)); f.end()

f, out, work = initialize_phase(57, publication=True)
ok = f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), f.call('root_matches', 'bool', work))
f.branch(ok, 'sync', (work,), 'error', (out, work))
(work,) = f.b('sync', [('work', 'mutbuf')]); f.go(work, 58, FSYNC_ROOT)
out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')]); initialize_error(f, out, work, UNKNOWN); f.end()

f, out, work = initialize_phase(58, publication=True)
result = f.r(work, RESULT)
f.branch(f.cmp('eq', result, f.c((1 << 64)-4, 'u64')), 'retry', (work,), 'result', (out, work, result))
(work,) = f.b('retry', [('work', 'mutbuf')]); f.go(work, 58, FSYNC_ROOT)
out, work, result = f.b('result', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('eq', result, f.c(0, 'u64')), 'post_verify', (work,), 'error', (out, work))
(work,) = f.b('post_verify', [('work', 'mutbuf')]); f.go(work, 59, FSTAT_ROOT)
out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')]); initialize_error(f, out, work, UNKNOWN); f.end()

f, out, work = initialize_phase(59, publication=True)
ok = f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), f.call('root_matches', 'bool', work))
f.branch(ok, 'advance', (out, work), 'error', (out, work))
out, work = f.b('advance', [('out', 'mutbuf'), ('work', 'mutbuf')])
published = f.add(f.r(work, PUBLISHED), f.c(1, 'u64')); f.w(work, PUBLISHED, published)
f.branch(f.cmp('lt', published, f.c(3, 'u64')), 'publish', (out, work), 'done', (out, work))
out, work = f.b('publish', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_publish_prepare', 'u32', out, work))
out, work = f.b('done', [('out', 'mutbuf'), ('work', 'mutbuf')]); initialize_error(f, out, work, 0)
out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')]); initialize_error(f, out, work, UNKNOWN); f.end()

def initialize_cleanup_phase(number):
    f, out, work = initialize_phase(number, cleanup=True)
    index, end, following, error = (f.r(work, at) for at in (INIT_CLEAN_INDEX, INIT_CLEAN_END, INIT_CLEAN_NEXT, INIT_ERROR))
    valid_error = f.v('bool', 'bool.or', f.cmp('eq', error, f.c(IO, 'u64')), f.cmp('eq', error, f.c(UNKNOWN, 'u64')))
    valid_following = f.v('bool', 'bool.or', f.cmp('eq', following, f.c(0, 'u64')), f.cmp('eq', error, f.c(IO, 'u64')))
    valid = f.both(f.cmp('lt', index, end), f.cmp('le', end, f.c(3, 'u64')),
                   f.cmp('le', following, f.c(1, 'u64')), valid_error, valid_following)
    f.branch(valid, 'cleanup', (out, work), 'bad')
    out, work = f.b('cleanup', [('out', 'mutbuf'), ('work', 'mutbuf')])
    return f, out, work

f, out, work = initialize_cleanup_phase(60)
ok = f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), f.call('root_matches', 'bool', work))
f.branch(ok, 'unlink', (work,), 'next', (out, work))
(work,) = f.b('unlink', [('work', 'mutbuf')]); f.go(work, 61, UNLINK_TEMP)
out, work = f.b('next', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.w(work, INIT_CLEAN_INDEX, f.add(f.r(work, INIT_CLEAN_INDEX), f.c(1, 'u64')))
f.ret(f.call('initialize_cleanup_next', 'u32', out, work)); f.end()

f, out, work = initialize_cleanup_phase(61)
# Cleanup unlink results are intentionally ignored, including EINTR.
f.w(work, INIT_CLEAN_INDEX, f.add(f.r(work, INIT_CLEAN_INDEX), f.c(1, 'u64')))
f.ret(f.call('initialize_cleanup_next', 'u32', out, work)); f.end()


# FileBackend::load -> read_bundle preserves three independent read_artifact
# calls, then one final direct verify and BackendBundle capacity validation.
# Transport owns the mapped bytes. The policy owns admission, metadata order,
# read progress and all BackendError choices.
RETAIN_LOADED_BODY, EMIT_LOADED_BUNDLE = 30, 31
LOAD_ERROR = 440

f = F('load_select', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.call('initialize_names', 'u32', 'entry_out', f.r('entry_work', BUNDLE_INDEX), f.c(False, 'bool'))
for at in (LENGTH, OFFSET, NEXT, IO_LENGTH, LOAD_ERROR): f.wc('entry_work', at, 0)
f.go('entry_work', 62, FSTAT_ROOT); f.end()

f = F('load_header', [('out', 'mutbuf'), ('work', 'mutbuf'), ('expected', 'u64'), ('target', 'u64'), ('length', 'u64')])
valid = f.both(*(f.cmp('eq', 'entry_' + n, f.c(0, 'u64')) for n in ('expected', 'target', 'length')))
f.branch(valid, 'begin', ('entry_out', 'entry_work'), 'bad', ('entry_out', 'entry_work'))
out, work = f.b('begin', [('out', 'mutbuf'), ('work', 'mutbuf')])
for at in (EXPECTED, TARGET, INIT_SNAPSHOT, INIT_LEDGER, INIT_JOURNAL, BUNDLE_INDEX): f.wc(work, at, 0)
f.wc(work, OP, 6)
f.ret(f.call('load_select', 'u32', out, work))
out, work = f.b('bad', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.wc(work, EXIT, 64); f.reply(out, work, MALFORMED, end=1); f.end()

f = F('load_close', [('out', 'mutbuf'), ('work', 'mutbuf'), ('status', 'u32')])
f.w('entry_work', LOAD_ERROR, f.cast('entry_status', 'u64'))
f.go('entry_work', 70, CLOSE_FILE); f.end()

f = F('load_save_length', [('work', 'mutbuf'), ('length', 'u64')])
index = f.r('entry_work', BUNDLE_INDEX)
f.branch(f.both(f.cmp('lt', index, f.c(3, 'u64')), f.cmp('le', 'entry_length', f.c(MAXIMUM, 'u64'))),
         'pick_0', ('entry_work', index, 'entry_length'), 'bad')
for i, at in enumerate((INIT_SNAPSHOT, INIT_LEDGER, INIT_JOURNAL)):
    work, index, length = f.b('pick_' + str(i), [('work', 'mutbuf'), ('index', 'u64'), ('length', 'u64')])
    f.branch(f.cmp('eq', index, f.c(i, 'u64')), 'save_' + str(i), (work, length),
             'pick_' + str(i+1) if i<2 else 'bad', (work, index, length) if i<2 else ())
    work, length = f.b('save_' + str(i), [('work', 'mutbuf'), ('length', 'u64')])
    f.w(work, at, length); f.retc(0)
f.b('bad'); f.retc(0xffffffff); f.end()

f = F('load_finish', [('out', 'mutbuf'), ('work', 'mutbuf')])
total = f.c(24, 'u64')
for i, at in enumerate((INIT_SNAPSHOT, INIT_LEDGER, INIT_JOURNAL)):
    length = f.r('entry_work', at)
    f.w('entry_out', COMPONENT + i*8, length)
    total = f.add(total, length)
for i, byte in enumerate(b'journal.hbj\0'):
    f.unit('buffer.store', 'entry_out', f.c(LEAF+i), f.c(byte, 'u8'))
f.call('write32', '', 'entry_out', f.c(REPLY), f.c(int.from_bytes(b'HJR1', 'little'), 'u32'))
f.call('write32', '', 'entry_out', f.c(REPLY+4), f.c(0, 'u32'))
f.w('entry_out', REPLY+8, total)
f.w('entry_work', REPLYLEN, f.add(total, f.c(16, 'u64')))
f.wc('entry_work', END, 0); f.wc('entry_work', PHASE, 9)
f.retc(EMIT_LOADED_BUNDLE); f.end()

def load_phase(number):
    f = phase(number)
    index, error = f.r(W, BUNDLE_INDEX), f.r(W, LOAD_ERROR)
    valid_index = f.cmp('eq', index, f.c(2, 'u64')) if number==71 else f.cmp('lt', index, f.c(3, 'u64'))
    valid_error = f.cmp('eq', error, f.c(0, 'u64'))
    if number==70:
        for code_ in (CORRUPT, IO, CAPACITY):
            valid_error = f.v('bool', 'bool.or', valid_error, f.cmp('eq', error, f.c(code_, 'u64')))
    valid = f.both(f.cmp('eq', f.r(W, OP), f.c(6, 'u64')), valid_index, valid_error,
                  *(f.cmp('le', f.r(W, at), f.c(MAXIMUM, 'u64')) for at in (INIT_SNAPSHOT, INIT_LEDGER, INIT_JOURNAL)))
    f.branch(valid, 'active', (O, W), 'bad')
    f.b('bad'); f.retc(0xffffffff)
    out, work = f.b('active', [('out', 'mutbuf'), ('work', 'mutbuf')])
    return f, out, work

def load_reply(f, out, work, code):
    f.ret(f.call('initialize_reply', 'u32', out, work, f.c(code, 'u32')))

def load_close(f, out, work, code):
    f.ret(f.call('load_close', 'u32', out, work, f.c(code, 'u32')))

# The first verification belongs to FileBackend itself. Its root identity/type
# errors remain InvalidRoot; nested guard failures below are std::io::Error.
f, out, work = load_phase(62)
f.branch(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), 'identity', (out, work), 'io', (out, work))
out, work = f.b('identity', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.branch(f.call('root_matches', 'bool', work), 'guard', (work,), 'invalid', (out, work))
(work,) = f.b('guard', [('work', 'mutbuf')]); f.go(work, 63, FSTAT_ROOT)
for label, code_ in (('io', IO), ('invalid', INVALID_ROOT)):
    out, work = f.b(label, [('out', 'mutbuf'), ('work', 'mutbuf')]); load_reply(f, out, work, code_)
f.end()

f, out, work = load_phase(63)
ok = f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), f.call('root_matches', 'bool', work))
f.branch(ok, 'open', (work,), 'error', (out, work))
(work,) = f.b('open', [('work', 'mutbuf')]); f.wc(work, FLAGS, 0xA0800); f.go(work, 64, OPEN_FILE)
out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')]); load_reply(f, out, work, IO); f.end()

f, out, work = load_phase(64)
result = f.r(work, RESULT)
f.branch(f.cmp('lt', result, f.c(1<<63, 'u64')), 'opened', (work,), 'failed', (out, work, result))
(work,) = f.b('opened', [('work', 'mutbuf')]); f.go(work, 65, FSTAT_FILE)
out, work, result = f.b('failed', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
code_ = f.v('u32', 'select', f.cmp('eq', result, f.c((1<<64)-2, 'u64')), f.c(MISSING, 'u32'), f.c(IO, 'u32'))
f.ret(f.call('initialize_reply', 'u32', out, work, code_)); f.end()

f, out, work = load_phase(65)
mode = f.v('u64', 'bit.and', f.r(work, STAT+24), f.c(0xF000, 'u64'))
ok = f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')),
            f.cmp('eq', mode, f.c(0x8000, 'u64')), f.cmp('eq', f.r(work, STAT+16), f.c(1, 'u64')))
f.branch(ok, 'guard', (work,), 'error', (out, work))
(work,) = f.b('guard', [('work', 'mutbuf')]); f.go(work, 66, FSTAT_ROOT)
out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')]); load_close(f, out, work, IO); f.end()

f, out, work = load_phase(66)
ok = f.both(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), f.call('root_matches', 'bool', work))
f.branch(ok, 'metadata', (work,), 'error', (out, work))
(work,) = f.b('metadata', [('work', 'mutbuf')]); f.go(work, 67, FSTAT_FILE)
out, work = f.b('error', [('out', 'mutbuf'), ('work', 'mutbuf')]); load_close(f, out, work, IO); f.end()

f, out, work = load_phase(67)
f.branch(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), 'type', (out, work), 'io', (out, work))
out, work = f.b('type', [('out', 'mutbuf'), ('work', 'mutbuf')])
mode = f.v('u64', 'bit.and', f.r(work, STAT+24), f.c(0xF000, 'u64'))
f.branch(f.cmp('eq', mode, f.c(0x8000, 'u64')), 'capacity', (out, work), 'corrupt', (out, work))
out, work = f.b('capacity', [('out', 'mutbuf'), ('work', 'mutbuf')])
length = f.r(work, STAT+48)
f.branch(f.cmp('le', length, f.c(MAXIMUM, 'u64')), 'read', (work, length), 'full', (out, work))
work, length = f.b('read', [('work', 'mutbuf'), ('length', 'u64')])
f.w(work, NEXT, length); f.w(work, LENGTH, length); f.wc(work, OFFSET, 0)
f.wc(work, IO_LENGTH, MAXIMUM+1); f.go(work, 68, READ_FILE)
for label, code_ in (('io', IO), ('corrupt', CORRUPT), ('full', CAPACITY)):
    out, work = f.b(label, [('out', 'mutbuf'), ('work', 'mutbuf')]); load_close(f, out, work, code_)
f.end()

f, out, work = load_phase(68)
offset, remaining, length = (f.r(work, at) for at in (OFFSET, IO_LENGTH, NEXT))
shape = f.both(f.cmp('le', offset, f.c(MAXIMUM, 'u64')),
               f.cmp('eq', remaining, f.sub(f.c(MAXIMUM+1, 'u64'), offset)),
               f.cmp('le', length, f.c(MAXIMUM, 'u64')), f.cmp('eq', f.r(work, LENGTH), length))
f.branch(shape, 'read_result', (out, work), 'bad')
out, work = f.b('read_result', [('out', 'mutbuf'), ('work', 'mutbuf')])
result = f.r(work, RESULT)
f.branch(f.cmp('eq', result, f.c((1<<64)-4, 'u64')), 'again', (work,), 'sign', (out, work, result))
(work,) = f.b('again', [('work', 'mutbuf')]); f.go(work, 68, READ_FILE)
out, work, result = f.b('sign', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('lt', result, f.c(1<<63, 'u64')), 'count', (out, work, result), 'io', (out, work))
out, work, result = f.b('count', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('le', result, f.r(work, IO_LENGTH)), 'advance', (out, work, result), 'bad')
out, work, result = f.b('advance', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
offset = f.add(f.r(work, OFFSET), result)
f.w(work, OFFSET, offset); f.w(work, IO_LENGTH, f.sub(f.c(MAXIMUM+1, 'u64'), offset))
finished = f.v('bool', 'bool.or', f.cmp('eq', result, f.c(0, 'u64')), f.cmp('eq', offset, f.c(MAXIMUM+1, 'u64')))
f.branch(finished, 'length', (out, work, offset), 'again', (work,))
out, work, offset = f.b('length', [('out', 'mutbuf'), ('work', 'mutbuf'), ('offset', 'u64')])
f.branch(f.cmp('eq', offset, f.r(work, NEXT)), 'retain', (work, offset), 'corrupt', (out, work))
work, offset = f.b('retain', [('work', 'mutbuf'), ('offset', 'u64')])
f.call('load_save_length', 'u32', work, offset); f.go(work, 69, RETAIN_LOADED_BODY)
for label, code_ in (('io', IO), ('corrupt', CORRUPT)):
    out, work = f.b(label, [('out', 'mutbuf'), ('work', 'mutbuf')]); load_close(f, out, work, code_)
f.end()

f, out, work = load_phase(69)
length = f.call('initialize_length', 'u64', work, f.r(work, BUNDLE_INDEX))
shape = f.both(f.cmp('eq', f.r(work, OFFSET), length), f.cmp('eq', f.r(work, NEXT), length),
               f.cmp('eq', f.r(work, LENGTH), length),
               f.cmp('eq', f.r(work, IO_LENGTH), f.sub(f.c(MAXIMUM+1, 'u64'), length)))
f.branch(shape, 'retained', (out, work), 'bad')
out, work = f.b('retained', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.branch(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), 'close', (out, work), 'io', (out, work))
out, work = f.b('close', [('out', 'mutbuf'), ('work', 'mutbuf')]); load_close(f, out, work, 0)
out, work = f.b('io', [('out', 'mutbuf'), ('work', 'mutbuf')]); load_close(f, out, work, IO); f.end()

f, out, work = load_phase(70)
error = f.r(work, LOAD_ERROR)
f.branch(f.cmp('eq', error, f.c(0, 'u64')), 'following', (out, work), 'failure', (out, work, error))
out, work, error = f.b('failure', [('out', 'mutbuf'), ('work', 'mutbuf'), ('error', 'u64')])
f.ret(f.call('initialize_reply', 'u32', out, work, f.cast(error, 'u32')))
out, work = f.b('following', [('out', 'mutbuf'), ('work', 'mutbuf')])
index = f.r(work, BUNDLE_INDEX)
f.branch(f.cmp('lt', index, f.c(2, 'u64')), 'next', (out, work, index), 'final', (work,))
out, work, index = f.b('next', [('out', 'mutbuf'), ('work', 'mutbuf'), ('index', 'u64')])
f.w(work, BUNDLE_INDEX, f.add(index, f.c(1, 'u64')))
f.ret(f.call('load_select', 'u32', out, work))
(work,) = f.b('final', [('work', 'mutbuf')]); f.go(work, 71, FSTAT_ROOT); f.end()

f, out, work = load_phase(71)
f.branch(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), 'identity', (out, work), 'io', (out, work))
out, work = f.b('identity', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.branch(f.call('root_matches', 'bool', work), 'emit', (out, work), 'invalid', (out, work))
out, work = f.b('emit', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.ret(f.call('load_finish', 'u32', out, work))
for label, code_ in (('io', IO), ('invalid', INVALID_ROOT)):
    out, work = f.b(label, [('out', 'mutbuf'), ('work', 'mutbuf')]); load_reply(f, out, work, code_)
f.end()


# Complete FileBackend::publish_checkpoint continuation. The incoming expected
# and replacement byte regions remain owned by the fixed platform transport.
# HIA checks their capacities and compares every loaded byte. A mismatch is
# remembered while all later artifacts and the final root verification run,
# preserving read_bundle error precedence before StaleWriter is returned.
CHECKPOINT_EXPECTED = (448, 456, 464)
CHECKPOINT_REPLACEMENT = (472, 480, 488)
CHECKPOINT_GROUP, CHECKPOINT_EQUAL, CHECKPOINT_BORROWED = 496, 504, 544
READ_CHECKPOINT_LENGTHS, READ_CHECKPOINT_BODY, COMPARE_CHECKPOINT_BODY = 32, 33, 34

f = F('checkpoint_length', [('work', 'readbuf'), ('group', 'u64'), ('index', 'u64')], 'u64', 'read,trap')
valid = f.both(f.cmp('le', 'entry_group', f.c(1, 'u64')), f.cmp('lt', 'entry_index', f.c(3, 'u64')))
f.branch(valid, 'read', ('entry_work', 'entry_group', 'entry_index'), 'bad')
work, group, index = f.b('read', [('work', 'readbuf'), ('group', 'u64'), ('index', 'u64')])
offset = f.add(f.c(CHECKPOINT_EXPECTED[0], 'u64'), f.add(
    f.v('u64', 'int.mul.wrap', group, f.c(24, 'u64')),
    f.v('u64', 'int.mul.wrap', index, f.c(8, 'u64'))))
f.ret(f.call('read64', 'u64', work, f.cast(offset)))
f.b('bad'); f.retc((1 << 64)-1, 'u64'); f.end()

f = F('checkpoint_equal', [('left', 'readbuf'), ('right', 'mutbuf'), ('work', 'mutbuf')], effects='read,trap')
length = f.size('entry_left')
f.branch(f.cmp('eq', length, f.size('entry_right')), 'chunks',
         ('entry_left', 'entry_right', length, f.c(0)), 'unequal')
equal_params = [('left', 'readbuf'), ('right', 'mutbuf'), ('length', 'usize'), ('position', 'usize')]
left, right, length, position = f.b('chunks', equal_params)
f.branch(f.cmp('ge', f.sub(length, position), f.c(16)), 'group',
         (left, right, length, position), 'tail', (left, right, length, position))
left, right, length, position = f.b('group', equal_params)
difference = f.c(0, 'u8')
for index in range(16):
    at = position if index == 0 else f.add(position, f.c(index))
    different = f.v('u8', 'bit.xor', f.load(left, at), f.load(right, at))
    difference = f.v('u8', 'bit.or', difference, different)
f.branch(f.cmp('eq', difference, f.c(0, 'u8')), 'chunks',
         (left, right, length, f.add(position, f.c(16))), 'unequal')
left, right, length, position = f.b('tail', equal_params)
f.branch(f.cmp('lt', position, length), 'byte', (left, right, length, position), 'equal')
left, right, length, position = f.b('byte', equal_params)
f.branch(f.cmp('eq', f.load(left, position), f.load(right, position)), 'tail',
         (left, right, length, f.add(position, f.c(1))), 'unequal')
f.b('equal'); f.retc(1); f.b('unequal'); f.retc(0); f.end()

f = F('checkpoint_borrowed_compare', P)
index = f.r(W, BUNDLE_INDEX)
valid = f.both(f.cmp('eq', f.r(W, OP), f.c(7, 'u64')),
    f.cmp('eq', f.r(W, PHASE), f.c(81, 'u64')),
    f.cmp('eq', f.r(W, CHECKPOINT_BORROWED), f.c(1, 'u64')),
    f.cmp('eq', f.r(W, CHECKPOINT_GROUP), f.c(1, 'u64')),
    f.cmp('le', f.r(W, CHECKPOINT_EQUAL), f.c(1, 'u64')),
    f.cmp('lt', index, f.c(3, 'u64')),
    *(f.cmp('le', f.r(W, at), f.c(MAXIMUM, 'u64')) for at in CHECKPOINT_EXPECTED + CHECKPOINT_REPLACEMENT),
    f.cmp('le', f.size(I), f.c(MAXIMUM)), f.cmp('le', f.size(O), f.c(MAXIMUM)))
f.branch(valid, 'shape', (I, O, W, index), 'bad')
inp, out, work, index = f.b('shape', P + [('index', 'u64')])
expected = f.call('checkpoint_length', 'u64', work, f.c(0, 'u64'), index)
current = f.call('initialize_length', 'u64', work, index)
shape = f.both(f.cmp('eq', f.cast(f.size(inp), 'u64'), expected),
    f.cmp('eq', f.cast(f.size(out), 'u64'), current),
    f.cmp('eq', f.r(work, OFFSET), current), f.cmp('eq', f.r(work, NEXT), current),
    f.cmp('eq', f.r(work, LENGTH), current),
    f.cmp('eq', f.r(work, IO_LENGTH), f.sub(f.c(MAXIMUM+1, 'u64'), current)))
f.branch(shape, 'compare', (inp, out, work), 'bad')
inp, out, work = f.b('compare', P)
f.ret(f.call('checkpoint_equal', 'u32', inp, out, work))
f.b('bad'); f.retc(0xffffffff); f.end()

f = F('checkpoint_capture_next', [('out', 'mutbuf'), ('work', 'mutbuf')])
length = f.call('checkpoint_length', 'u64', 'entry_work',
               f.r('entry_work', CHECKPOINT_GROUP), f.r('entry_work', BUNDLE_INDEX))
f.w('entry_work', LENGTH, length); f.w('entry_work', IO_LENGTH, length)
f.wc('entry_work', OFFSET, 0); f.wc('entry_work', NEXT, 0)
f.go('entry_work', 73, READ_CHECKPOINT_BODY); f.end()

f = F('checkpoint_header', [('out', 'mutbuf'), ('work', 'mutbuf'),
                           ('snapshot', 'u64'), ('ledger', 'u64'), ('journal', 'u64')])
capacity = f.call('initialize_capacity', 'u32', 'entry_snapshot', 'entry_ledger', 'entry_journal')
params = [('out', 'mutbuf'), ('work', 'mutbuf'), ('snapshot', 'u64'), ('ledger', 'u64'), ('journal', 'u64')]
f.branch(f.cmp('eq', capacity, f.c(0, 'u32')), 'save',
         tuple('entry_' + name for name, _ in params), 'capacity', ('entry_out', 'entry_work'))
out, work, snapshot, ledger, journal = f.b('save', params)
for at, value in zip(CHECKPOINT_EXPECTED, (snapshot, ledger, journal)): f.w(work, at, value)
for at in CHECKPOINT_REPLACEMENT + (CHECKPOINT_GROUP, CHECKPOINT_BORROWED, BUNDLE_INDEX,
                                   OFFSET, NEXT, LOAD_ERROR): f.wc(work, at, 0)
f.wc(work, OP, 7); f.wc(work, CHECKPOINT_EQUAL, 1); f.wc(work, LENGTH, 24); f.wc(work, IO_LENGTH, 24)
f.go(work, 72, READ_CHECKPOINT_LENGTHS)
out, work = f.b('capacity', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.reply(out, work, CAPACITY, end=1); f.end()

f = F('checkpoint_load_begin', [('out', 'mutbuf'), ('work', 'mutbuf')])
action = f.call('load_header', 'u32', 'entry_out', 'entry_work',
                f.c(0, 'u64'), f.c(0, 'u64'), f.c(0, 'u64'))
f.wc('entry_work', OP, 7); f.wc('entry_work', PHASE, 74); f.ret(action); f.end()

f = F('checkpoint_publish_begin', [('out', 'mutbuf'), ('work', 'mutbuf')])
for target, source in zip((INIT_SNAPSHOT, INIT_LEDGER, INIT_JOURNAL), CHECKPOINT_REPLACEMENT):
    f.w('entry_work', target, f.r('entry_work', source))
for at in (BUNDLE_INDEX, PUBLISHED, INIT_ERROR, INIT_CLEAN_INDEX, INIT_CLEAN_END,
           INIT_CLEAN_NEXT, INIT_CLOSE_NEXT, LOAD_ERROR): f.wc('entry_work', at, 0)
f.go('entry_work', 84, FSTAT_ROOT); f.end()

f = F('checkpoint_after_load', [('out', 'mutbuf'), ('work', 'mutbuf'), ('action', 'u32')])
f.wc('entry_work', OP, 7)
f.branch(f.cmp('eq', 'entry_action', f.c(EMIT_LOADED_BUNDLE, 'u32')), 'completed',
         ('entry_out', 'entry_work'), 'retain_or_action', ('entry_out', 'entry_work', 'entry_action'))
out, work = f.b('completed', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.branch(f.cmp('eq', f.r(work, CHECKPOINT_EQUAL), f.c(1, 'u64')),
         'publish', (out, work), 'stale', (out, work))
out, work = f.b('publish', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('checkpoint_publish_begin', 'u32', out, work))
out, work = f.b('stale', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('initialize_reply', 'u32', out, work, f.c(STALE, 'u32')))
out, work, action = f.b('retain_or_action', [('out', 'mutbuf'), ('work', 'mutbuf'), ('action', 'u32')])
f.branch(f.cmp('eq', action, f.c(RETAIN_LOADED_BODY, 'u32')), 'compare', (work,), 'phase', (work, action))
(work,) = f.b('compare', [('work', 'mutbuf')]); f.go(work, 81, COMPARE_CHECKPOINT_BODY)
work, action = f.b('phase', [('work', 'mutbuf'), ('action', 'u32')])
number = f.r(work, PHASE)
f.branch(f.cmp('eq', number, f.c(9, 'u64')), 'returned', (action,), 'range', (work, action, number))
work, action, number = f.b('range', [('work', 'mutbuf'), ('action', 'u32'), ('number', 'u64')])
valid = f.both(f.cmp('ge', number, f.c(62, 'u64')), f.cmp('le', number, f.c(71, 'u64')))
f.branch(valid, 'translate', (work, action, number), 'bad')
work, action, number = f.b('translate', [('work', 'mutbuf'), ('action', 'u32'), ('number', 'u64')])
f.w(work, PHASE, f.add(number, f.c(12, 'u64'))); f.ret(action)
(action,) = f.b('returned', [('action', 'u32')]); f.ret(action)
f.b('bad'); f.retc(0xffffffff); f.end()

f = F('checkpoint_after_initialize', [('out', 'mutbuf'), ('work', 'mutbuf'), ('action', 'u32')])
f.wc('entry_work', OP, 7); number = f.r('entry_work', PHASE)
f.branch(f.cmp('eq', number, f.c(9, 'u64')), 'returned', ('entry_action',),
         'range', ('entry_work', 'entry_action', number))
work, action, number = f.b('range', [('work', 'mutbuf'), ('action', 'u32'), ('number', 'u64')])
valid = f.both(f.cmp('ge', number, f.c(46, 'u64')), f.cmp('le', number, f.c(61, 'u64')))
f.branch(valid, 'translate', (work, action, number), 'bad')
work, action, number = f.b('translate', [('work', 'mutbuf'), ('action', 'u32'), ('number', 'u64')])
f.w(work, PHASE, f.add(number, f.c(39, 'u64'))); f.ret(action)
(action,) = f.b('returned', [('action', 'u32')]); f.ret(action)
f.b('bad'); f.retc(0xffffffff); f.end()

# A single continuation router keeps the existing 117-function baseline
# within the pinned native profile. Reused load and publication bodies retain
# their exact HIA bytes; only the private operation/phase selector is adapted
# while the checked call is executing. The transport always observes op7.
f = F('checkpoint_step', P)
number, index, group, equality = (f.r(W, at) for at in (PHASE, BUNDLE_INDEX, CHECKPOINT_GROUP, CHECKPOINT_EQUAL))
valid = f.both(f.cmp('eq', f.r(W, OP), f.c(7, 'u64')),
    f.cmp('eq', f.r(W, CHECKPOINT_BORROWED), f.c(0, 'u64')),
    f.cmp('ge', number, f.c(72, 'u64')), f.cmp('le', number, f.c(100, 'u64')),
    f.cmp('lt', index, f.c(3, 'u64')), f.cmp('le', group, f.c(1, 'u64')),
    f.cmp('le', equality, f.c(1, 'u64')),
    *(f.cmp('le', f.r(W, at), f.c(MAXIMUM, 'u64')) for at in CHECKPOINT_EXPECTED + CHECKPOINT_REPLACEMENT))
route_params = P + [('number', 'u64'), ('index', 'u64'), ('group', 'u64'), ('equality', 'u64')]
f.branch(valid, 'which', (I, O, W, number, index, group, equality), 'bad')
inp, out, work, number, index, group, equality = f.b('which', route_params)
f.branch(f.cmp('eq', number, f.c(72, 'u64')), 'table_shape',
         (out, work, index, group, equality), 'capture_or_method',
         (inp, out, work, number, index, group, equality))

out, work, index, group, equality = f.b('table_shape',
    [('out', 'mutbuf'), ('work', 'mutbuf'), ('index', 'u64'), ('group', 'u64'), ('equality', 'u64')])
valid = f.both(f.cmp('eq', index, f.c(0, 'u64')), f.cmp('eq', group, f.c(0, 'u64')),
               f.cmp('eq', equality, f.c(1, 'u64')))
f.branch(valid, 'table_result', (out, work), 'bad')
out, work = f.b('table_result', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.branch(f.cmp('eq', f.r(work, RESULT), f.c(24, 'u64')), 'table_lengths', (out, work), 'malformed', (out, work))
out, work = f.b('table_lengths', [('out', 'mutbuf'), ('work', 'mutbuf')])
lengths = tuple(f.r(out, COMPONENT+i*8) for i in range(3))
capacity = f.call('initialize_capacity', 'u32', *lengths)
params = [('out', 'mutbuf'), ('work', 'mutbuf'), ('snapshot', 'u64'), ('ledger', 'u64'), ('journal', 'u64')]
f.branch(f.cmp('eq', capacity, f.c(0, 'u32')), 'table_save', (out, work, *lengths), 'capacity', (out, work))
out, work, snapshot, ledger, journal = f.b('table_save', params)
for at, value in zip(CHECKPOINT_REPLACEMENT, (snapshot, ledger, journal)): f.w(work, at, value)
f.ret(f.call('checkpoint_capture_next', 'u32', out, work))

inp, out, work, number, index, group, equality = f.b('capture_or_method', route_params)
f.branch(f.cmp('eq', number, f.c(73, 'u64')), 'capture_guard', (out, work, equality),
         'method_guard', (inp, out, work, number, group, equality))
out, work, equality = f.b('capture_guard', [('out', 'mutbuf'), ('work', 'mutbuf'), ('equality', 'u64')])
f.branch(f.cmp('eq', equality, f.c(1, 'u64')), 'capture_shape', (out, work), 'bad')
out, work = f.b('capture_shape', [('out', 'mutbuf'), ('work', 'mutbuf')])
index, group = f.r(work, BUNDLE_INDEX), f.r(work, CHECKPOINT_GROUP)
length = f.call('checkpoint_length', 'u64', work, group, index)
f.branch(f.cmp('eq', f.r(work, LENGTH), length), 'capture_result', (out, work, length), 'bad')
out, work, length = f.b('capture_result', [('out', 'mutbuf'), ('work', 'mutbuf'), ('length', 'u64')])
f.branch(f.cmp('eq', f.r(work, RESULT), length), 'capture_advance', (out, work), 'malformed', (out, work))
out, work = f.b('capture_advance', [('out', 'mutbuf'), ('work', 'mutbuf')])
index = f.r(work, BUNDLE_INDEX)
f.branch(f.cmp('lt', index, f.c(2, 'u64')), 'capture_next', (out, work, index), 'capture_group', (out, work))
out, work, index = f.b('capture_next', [('out', 'mutbuf'), ('work', 'mutbuf'), ('index', 'u64')])
f.w(work, BUNDLE_INDEX, f.add(index, f.c(1, 'u64')))
f.ret(f.call('checkpoint_capture_next', 'u32', out, work))
out, work = f.b('capture_group', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.branch(f.cmp('eq', f.r(work, CHECKPOINT_GROUP), f.c(0, 'u64')),
         'capture_replacement', (out, work), 'capture_finished', (out, work))
out, work = f.b('capture_replacement', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.wc(work, CHECKPOINT_GROUP, 1); f.wc(work, BUNDLE_INDEX, 0)
f.ret(f.call('checkpoint_capture_next', 'u32', out, work))
out, work = f.b('capture_finished', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.ret(f.call('checkpoint_load_begin', 'u32', out, work))

method_params = P + [('number', 'u64'), ('group', 'u64'), ('equality', 'u64')]
inp, out, work, number, group, equality = f.b('method_guard', method_params)
f.branch(f.cmp('eq', group, f.c(1, 'u64')), 'method_kind',
         (inp, out, work, number, equality), 'bad')
inp, out, work, number, equality = f.b('method_kind', P + [('number', 'u64'), ('equality', 'u64')])
f.branch(f.cmp('le', number, f.c(83, 'u64')), 'load_kind', (inp, out, work, number),
         'publication_shape', (inp, out, work, number, equality))
inp, out, work, number = f.b('load_kind', P + [('number', 'u64')])
f.branch(f.cmp('eq', number, f.c(81, 'u64')), 'load_comparison', (inp, out, work),
         'load_pick_62', (inp, out, work, number))

inp, out, work = f.b('load_comparison', P)
comparison = f.r(work, RESULT)
f.branch(f.cmp('le', comparison, f.c(1, 'u64')), 'load_comparison_call',
         (inp, out, work, comparison), 'bad')
inp, out, work, comparison = f.b('load_comparison_call', P + [('comparison', 'u64')])
f.wc(work, RESULT, 0); f.wc(work, OP, 6); f.wc(work, PHASE, 69)
action = f.call('phase_69', 'u32', inp, out, work)
f.w(work, RESULT, comparison)
f.branch(f.cmp('eq', action, f.c(CLOSE_FILE, 'u32')), 'load_accumulate',
         (out, work, action, comparison), 'load_translate', (out, work, action))
out, work, action, comparison = f.b('load_accumulate',
    [('out', 'mutbuf'), ('work', 'mutbuf'), ('action', 'u32'), ('comparison', 'u64')])
f.w(work, CHECKPOINT_EQUAL, f.v('u64', 'bit.and', f.r(work, CHECKPOINT_EQUAL), comparison))
f.jump('load_translate', out, work, action)
out, work, action = f.b('load_translate', [('out', 'mutbuf'), ('work', 'mutbuf'), ('action', 'u32')])
f.ret(f.call('checkpoint_after_load', 'u32', out, work, action))

load_phases = [i for i in range(62, 72) if i != 69]
for cursor, original_phase in enumerate(load_phases):
    inp, out, work, number = f.b('load_pick_' + str(original_phase), P + [('number', 'u64')])
    following = 'load_pick_' + str(load_phases[cursor+1]) if cursor+1 < len(load_phases) else 'bad'
    args = (inp, out, work, number) if cursor+1 < len(load_phases) else ()
    f.branch(f.cmp('eq', number, f.c(original_phase+12, 'u64')),
             'load_call_' + str(original_phase), (inp, out, work), following, args)
    inp, out, work = f.b('load_call_' + str(original_phase), P)
    f.wc(work, OP, 6); f.wc(work, PHASE, original_phase)
    action = f.call('phase_' + str(original_phase), 'u32', inp, out, work)
    f.ret(f.call('checkpoint_after_load', 'u32', out, work, action))

inp, out, work, number, equality = f.b('publication_shape', P + [('number', 'u64'), ('equality', 'u64')])
valid = f.both(f.cmp('eq', equality, f.c(1, 'u64')),
    *(f.cmp('eq', f.r(work, target), f.r(work, source))
      for target, source in zip((INIT_SNAPSHOT, INIT_LEDGER, INIT_JOURNAL), CHECKPOINT_REPLACEMENT)))
f.branch(valid, 'publication_kind', (inp, out, work, number), 'bad')
inp, out, work, number = f.b('publication_kind', P + [('number', 'u64')])
f.branch(f.cmp('eq', number, f.c(84, 'u64')), 'publication_begin_shape', (out, work),
         'publication_pick_46', (inp, out, work, number))
out, work = f.b('publication_begin_shape', [('out', 'mutbuf'), ('work', 'mutbuf')])
valid = f.both(f.cmp('eq', f.r(work, BUNDLE_INDEX), f.c(0, 'u64')),
               f.cmp('eq', f.r(work, PUBLISHED), f.c(0, 'u64')))
f.branch(valid, 'publication_result', (out, work), 'bad')
out, work = f.b('publication_result', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.branch(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')), 'publication_identity', (out, work), 'io', (out, work))
out, work = f.b('publication_identity', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.branch(f.call('root_matches', 'bool', work), 'publication_prepare', (out, work), 'invalid', (out, work))
out, work = f.b('publication_prepare', [('out', 'mutbuf'), ('work', 'mutbuf')])
action = f.call('initialize_temp_prepare', 'u32', out, work)
f.ret(f.call('checkpoint_after_initialize', 'u32', out, work, action))

for original_phase in range(46, 62):
    inp, out, work, number = f.b('publication_pick_' + str(original_phase), P + [('number', 'u64')])
    following = 'publication_pick_' + str(original_phase+1) if original_phase < 61 else 'bad'
    args = (inp, out, work, number) if original_phase < 61 else ()
    f.branch(f.cmp('eq', number, f.c(original_phase+39, 'u64')),
             'publication_call_' + str(original_phase), (inp, out, work), following, args)
    inp, out, work = f.b('publication_call_' + str(original_phase), P)
    f.wc(work, OP, 5); f.wc(work, PHASE, original_phase)
    action = f.call('phase_' + str(original_phase), 'u32', inp, out, work)
    f.ret(f.call('checkpoint_after_initialize', 'u32', out, work, action))

for label, status in (('io', IO), ('invalid', INVALID_ROOT)):
    out, work = f.b(label, [('out', 'mutbuf'), ('work', 'mutbuf')])
    f.ret(f.call('initialize_reply', 'u32', out, work, f.c(status, 'u32')))
out, work = f.b('capacity', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.reply(out, work, CAPACITY, end=1)
out, work = f.b('malformed', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.wc(work, EXIT, 64); f.reply(out, work, MALFORMED, end=1)
f.b('bad'); f.retc(0xffffffff); f.end()


# The original method verifies the descriptor, then returns its stored identity.
# One helper consumes the remaining function slot in the fixed native profile.
EMIT_RESTORE_PROFILE = 35
RESTORE_PROFILE_PHASE = 101
f = F('restore_profile', P)
valid = f.both(f.cmp('eq', f.r(W, OP), f.c(8, 'u64')),
    f.cmp('eq', f.r(W, PHASE), f.c(RESTORE_PROFILE_PHASE, 'u64')),
    *(f.cmp('eq', f.r(W, at), f.c(0, 'u64'))
      for at in (EXPECTED, TARGET, LENGTH, OFFSET, NEXT, END, CHECKPOINT_BORROWED)))
f.branch(valid, 'stat_result', (O, W), 'bad')
out, work = f.b('stat_result', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.branch(f.cmp('eq', f.r(work, RESULT), f.c(0, 'u64')),
         'identity_guard', (out, work), 'io', (out, work))
out, work = f.b('identity_guard', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.branch(f.call('root_matches', 'bool', work), 'identity_bytes', (out, work),
         'invalid', (out, work))
out, work = f.b('identity_bytes', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.w(out, COMPONENT, f.r(work, ROOTDEV))
f.w(out, COMPONENT + 8, f.r(work, ROOTINO))
f.call('reply', 'u32', out, work, f.c(0, 'u32'), f.c(16, 'u64'),
       f.c(16, 'u64'), f.c(0, 'u64'))
f.retc(EMIT_RESTORE_PROFILE)
out, work = f.b('io', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.reply(out, work, IO)
out, work = f.b('invalid', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.reply(out, work, INVALID_ROOT)
f.b('bad'); f.retc(0xffffffff); f.end()


f = phase(0)
size = f.size(I)
f.branch(f.both(f.cmp('gt', size, f.c(0)), f.cmp('lt', size, f.c(PATH_BYTES))), 'root', (I, O, W, size), 'error', (O, W))
inp, out, work, size = f.b('root', P + [('size', 'usize')])
f.branch(f.cmp('eq', f.load(inp, f.c(0)), f.c(47, 'u8')), 'copy', (inp, out, work, size), 'error', (out, work))
inp, out, work, size = f.b('copy', P + [('size', 'usize')])
f.unit('buffer.copy_range', out, inp, f.c(0), f.c(0), size)
f.unit('buffer.store', out, size, f.c(0, 'u8'))
for i, byte in enumerate(b'journal.hbj\0'):
    f.unit('buffer.store', out, f.c(LEAF + i), f.c(byte, 'u8'))
f.w(work, ROOTLEN, f.cast(size, 'u64')); f.wc(work, SCAN, 1); f.wc(work, ATTEMPTS, 0); f.wc(work, EXIT, 0)
f.go(work, 25, STAT_ROOT); phase_error(f, INVALID_ROOT, 1); f.end()

# FileBackend::validate_root first follows the path for Path::exists, then
# performs its own symlink_metadata. ExclusiveDirectory::open_unix performs
# another independent lstat immediately before the anchored component walk.
f = phase(25)
f.branch(f.cmp('eq', f.r(W, RESULT), f.c(0, 'u64')), 'exists', (W,), 'missing', (O, W))
(work,) = f.b('exists', [('work', 'mutbuf')]); f.go(work, 26, LSTAT_ROOT)
out, work = f.b('missing', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.branch(f.cmp('eq', f.r(work, CONSTRUCTOR_MODE), f.c(1, 'u64')), 'create', (out, work), 'error', (out, work))
out, work = f.b('create', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.ret(f.call('create_begin', 'u32', out, work))
phase_error(f, INVALID_ROOT, 1); f.end()

f = phase(26)
f.branch(f.cmp('eq', f.r(W, RESULT), f.c(0, 'u64')), 'type', (O, W), 'io', (O, W))
out, work = f.b('type', [('out', 'mutbuf'), ('work', 'mutbuf')])
mode = f.v('u64', 'bit.and', f.r(work, STAT + 24), f.c(0xF000, 'u64'))
f.branch(f.cmp('eq', mode, f.c(0x4000, 'u64')), 'guard', (work,), 'error', (out, work))
(work,) = f.b('guard', [('work', 'mutbuf')]); f.go(work, 1, LSTAT_ROOT)
out, work = f.b('io', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.reply(out, work, IO, end=1)
phase_error(f, INVALID_ROOT, 1); f.end()

f = phase(1)
result = f.r(W, RESULT)
f.branch(f.cmp('eq', result, f.c(0, 'u64')), 'type', (O, W), 'io', (O, W, result))
out, work = f.b('type', [('out', 'mutbuf'), ('work', 'mutbuf')])
mode = f.v('u64', 'bit.and', f.r(work, STAT + 24), f.c(0xF000, 'u64'))
f.branch(f.cmp('eq', mode, f.c(0x4000, 'u64')), 'save', (work,), 'error', (out, work))
(work,) = f.b('save', [('work', 'mutbuf')]); f.w(work, ROOTDEV, f.r(work, STAT)); f.w(work, ROOTINO, f.r(work, STAT + 8)); f.go(work, 2, OPEN_SLASH)
out, work, result = f.b('io', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.reply(out, work, IO, end=1); phase_error(f, INVALID_ROOT, 1); f.end()

for n in (2, 3):
    f = phase(n)
    result = f.r(W, RESULT)
    f.branch(f.cmp('lt', result, f.c(1 << 63, 'u64')), 'walk', (O, W), 'io', (O, W, result))
    out, work = f.b('walk', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.ret(f.call('walk', 'u32', out, work))
    out, work, result = f.b('io', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
    bad_type = f.v('bool', 'bool.or', f.cmp('eq', result, f.c((1 << 64) - 20, 'u64')), f.cmp('eq', result, f.c((1 << 64) - 40, 'u64')))
    status = f.v('u32', 'select', bad_type, f.c(INVALID_ROOT, 'u32'), f.c(IO, 'u32'))
    f.reply(out, work, status, end=1); f.end()

f = phase(4)
f.branch(f.cmp('eq', f.r(W, RESULT), f.c(0, 'u64')), 'opened', (W,), 'error', (O, W))
(work,) = f.b('opened', [('work', 'mutbuf')])
matches = f.call('root_matches', 'bool', work)
f.w(work, OPENED_MATCH, f.v('u64', 'select', matches, f.c(1, 'u64'), f.c(0, 'u64')))
f.go(work, 5, LSTAT_ROOT); phase_error(f, IO, 1); f.end()

f = phase(5)
f.branch(f.cmp('eq', f.r(W, RESULT), f.c(0, 'u64')), 'identity', (O, W), 'error', (O, W))
out, work = f.b('identity', [('out', 'mutbuf'), ('work', 'mutbuf')])
ok = f.both(f.call('root_matches', 'bool', work), f.cmp('eq', f.r(work, OPENED_MATCH), f.c(1, 'u64')))
f.branch(ok, 'lock', (work,), 'changed', (out, work))
(work,) = f.b('lock', [('work', 'mutbuf')]); f.go(work, 6, FLOCK)
out, work = f.b('changed', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.reply(out, work, INVALID_ROOT, end=1)
phase_error(f, IO, 1); f.end()

f = phase(6)
result = f.r(W, RESULT)
f.branch(f.cmp('eq', result, f.c(0, 'u64')), 'locked', (W,), 'error_kind', (O, W, result))
(work,) = f.b('locked', [('work', 'mutbuf')]); f.go(work, 8, FSTAT_ROOT)
out, work, result = f.b('error_kind', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('eq', result, f.c((1 << 64) - 11, 'u64')), 'busy', (out, work), 'error', (out, work))
out, work = f.b('busy', [('out', 'mutbuf'), ('work', 'mutbuf')]); attempts = f.r(work, ATTEMPTS)
f.branch(f.cmp('lt', attempts, f.c(32, 'u64')), 'retry', (work, attempts), 'exhausted', (out, work))
work, attempts = f.b('retry', [('work', 'mutbuf'), ('attempts', 'u64')]); f.w(work, ATTEMPTS, f.add(attempts, f.c(1, 'u64'))); f.go(work, 7, SLEEP)
out, work = f.b('exhausted', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.reply(out, work, LOCKED, end=1)
phase_error(f, IO, 1); f.end()

f = phase(7)
f.branch(f.cmp('eq', f.r(W, RESULT), f.c(0, 'u64')), 'again', (W,), 'error', (O, W))
(work,) = f.b('again', [('work', 'mutbuf')]); f.go(work, 6, FLOCK)
phase_error(f, IO, 1); f.end()

f = phase(8)
ok = f.both(f.cmp('eq', f.r(W, RESULT), f.c(0, 'u64')), f.call('root_matches', 'bool', W))
f.branch(ok, 'ready', (O, W), 'failure', (O, W, f.r(W, RESULT)))
out, work = f.b('ready', [('out', 'mutbuf'), ('work', 'mutbuf')])
f.wc(work, CLEAN_INDEX, 0); f.ret(f.call('cleanup_prepare', 'u32', out, work))
out, work, result = f.b('failure', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
status = f.v('u32', 'select', f.cmp('eq', result, f.c(0, 'u64')), f.c(INVALID_ROOT, 'u32'), f.c(IO, 'u32'))
f.reply(out, work, status, end=1); f.end()

f = phase(9)
f.branch(f.cmp('eq', f.r(W, RESULT), f.c(0, 'u64')), 'emitted', (W,), 'io', (W,))
(work,) = f.b('io', [('work', 'mutbuf')]); f.wc(work, EXIT, 74); f.retc(FINISH)
(work,) = f.b('emitted', [('work', 'mutbuf')])
f.branch(f.cmp('eq', f.r(work, END), f.c(0, 'u64')), 'next', (work,), 'finish')
(work,) = f.b('next', [('work', 'mutbuf')]); f.go(work, 10, READ_REQUEST)
f.b('finish'); f.retc(FINISH); f.end()

f = phase(10)
result = f.r(W, RESULT)
f.branch(f.cmp('eq', result, f.c(0, 'u64')), 'eof', (), 'length', (O, W, result))
f.b('eof'); f.retc(FINISH)
out, work, result = f.b('length', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('eq', result, f.c(32, 'u64')), 'header', (out, work), 'bad', (out, work))
out, work = f.b('header', [('out', 'mutbuf'), ('work', 'mutbuf')])
magic = f.call('read32', 'u32', out, f.c(REQUEST))
op = f.cast(f.call('read32', 'u32', out, f.c(REQUEST + 4)), 'u64')
expected, target, length = (f.r(out, REQUEST + i) for i in (8, 16, 24))
ok = f.both(f.cmp('eq', magic, f.c(int.from_bytes(b'HJQ1', 'little'), 'u32')), f.cmp('ge', op, f.c(1, 'u64')), f.cmp('le', op, f.c(8, 'u64')))
hp = [('out', 'mutbuf'), ('work', 'mutbuf'), ('op', 'u64'), ('expected', 'u64'), ('target', 'u64'), ('length', 'u64')]
f.branch(ok, 'which_operation', (out, work, op, expected, target, length), 'bad', (out, work))
out, work, op, expected, target, length = f.b('which_operation', hp)
f.branch(f.cmp('eq', op, f.c(8, 'u64')), 'restore_profile_fields',
         (out, work, expected, target, length), 'checkpoint_or_load',
         (out, work, op, expected, target, length))
out, work, expected, target, length = f.b('restore_profile_fields',
    [('out', 'mutbuf'), ('work', 'mutbuf'), ('expected', 'u64'), ('target', 'u64'), ('length', 'u64')])
valid = f.both(*(f.cmp('eq', value, f.c(0, 'u64')) for value in (expected, target, length)))
f.branch(valid, 'restore_profile_verify', (work,), 'bad', (out, work))
(work,) = f.b('restore_profile_verify', [('work', 'mutbuf')])
f.wc(work, OP, 8)
for offset in (EXPECTED, TARGET, LENGTH, OFFSET, NEXT, END, CHECKPOINT_BORROWED): f.wc(work, offset, 0)
f.go(work, RESTORE_PROFILE_PHASE, FSTAT_ROOT)
out, work, op, expected, target, length = f.b('checkpoint_or_load', hp)
f.branch(f.cmp('eq', op, f.c(7, 'u64')), 'checkpoint', (out, work, expected, target, length),
         'load_or_fields', (out, work, op, expected, target, length))
out, work, snapshot, ledger, journal = f.b('checkpoint', [('out', 'mutbuf'), ('work', 'mutbuf'),
    ('snapshot', 'u64'), ('ledger', 'u64'), ('journal', 'u64')])
f.ret(f.call('checkpoint_header', 'u32', out, work, snapshot, ledger, journal))
out, work, op, expected, target, length = f.b('load_or_fields', hp)
f.branch(f.cmp('eq', op, f.c(6, 'u64')), 'load', (out, work, expected, target, length),
         'initialize_or_fields', (out, work, op, expected, target, length))
out, work, expected, target, length = f.b('load', [('out', 'mutbuf'), ('work', 'mutbuf'),
    ('expected', 'u64'), ('target', 'u64'), ('length', 'u64')])
f.ret(f.call('load_header', 'u32', out, work, expected, target, length))
out, work, op, expected, target, length = f.b('initialize_or_fields', hp)
f.branch(f.cmp('eq', op, f.c(5, 'u64')), 'initialize', (out, work, expected, target, length),
         'fields', (out, work, op, expected, target, length))
out, work, snapshot, ledger, journal = f.b('initialize', [('out', 'mutbuf'), ('work', 'mutbuf'),
    ('snapshot', 'u64'), ('ledger', 'u64'), ('journal', 'u64')])
f.ret(f.call('initialize_header', 'u32', out, work, snapshot, ledger, journal))
out, work, op, expected, target, length = f.b('fields', hp)
is_append = f.cmp('eq', op, f.c(1, 'u64'))
is_truncate = f.cmp('eq', op, f.c(2, 'u64'))
is_plain = f.cmp('ge', op, f.c(3, 'u64'))
append_ok = f.v('bool', 'bool.or', f.v('bool', 'bool.not', is_append), f.cmp('eq', target, f.c(0, 'u64')))
payload_ok = f.v('bool', 'bool.or', is_append, f.cmp('eq', length, f.c(0, 'u64')))
plain_ok = f.v('bool', 'bool.or', f.v('bool', 'bool.not', is_plain), f.both(f.cmp('eq', expected, f.c(0, 'u64')), f.cmp('eq', target, f.c(0, 'u64'))))
f.branch(f.both(append_ok, payload_ok, plain_ok), 'bound', (out, work, op, expected, target, length), 'bad', (out, work))
out, work, op, expected, target, length = f.b('bound', hp)
f.branch(f.cmp('le', length, f.c(MAXIMUM, 'u64')), 'save', (out, work, op, expected, target, length), 'too_long', (out, work))
out, work, op, expected, target, length = f.b('save', hp)
for offset, value in ((OP, op), (EXPECTED, expected), (TARGET, target), (LENGTH, length)):
    f.w(work, offset, value)
f.wc(work, OFFSET, 0); f.wc(work, NEXT, 0)
f.branch(f.cmp('ne', length, f.c(0, 'u64')), 'payload', (work,), 'method', (out, work))
(work,) = f.b('payload', [('work', 'mutbuf')]); f.go(work, 11, READ_PAYLOAD)
out, work = f.b('method', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.ret(f.call('method_start', 'u32', out, work))
out, work = f.b('too_long', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.reply(out, work, CAPACITY, end=1)
out, work = f.b('bad', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.wc(work, EXIT, 64); f.reply(out, work, MALFORMED, end=1); f.end()

f = phase(11)
f.branch(f.cmp('eq', f.r(W, RESULT), f.r(W, LENGTH)), 'method', (O, W), 'bad', (O, W))
out, work = f.b('method', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.ret(f.call('method_start', 'u32', out, work))
out, work = f.b('bad', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.wc(work, EXIT, 64); f.reply(out, work, MALFORMED, end=1); f.end()

f = phase(13); stat_check(f, 14, FSTAT_ROOT); f.end()
f = phase(14)
ok = f.both(f.cmp('eq', f.r(W, RESULT), f.c(0, 'u64')), f.call('root_matches', 'bool', W))
f.branch(ok, 'flags', (W,), 'failure', (O, W, f.r(W, RESULT)))
(work,) = f.b('flags', [('work', 'mutbuf')]); op = f.r(work, OP)
access = f.v('u64', 'select', f.cmp('eq', op, f.c(1, 'u64')), f.c(0x401, 'u64'), f.c(1, 'u64'))
access = f.v('u64', 'select', f.cmp('eq', op, f.c(3, 'u64')), f.c(0, 'u64'), access)
f.w(work, FLAGS, f.v('u64', 'bit.or', access, f.c(0xA0800, 'u64')))
f.go(work, 15, OPEN_FILE)
out, work, result = f.b('failure', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.reply(out, work, IO); f.end()

f = phase(15); result = f.r(W, RESULT)
f.branch(f.cmp('lt', result, f.c(1 << 63, 'u64')), 'stat', (W,), 'failure', (O, W, result))
(work,) = f.b('stat', [('work', 'mutbuf')]); f.go(work, 16, FSTAT_FILE)
out, work, result = f.b('failure', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
status = f.v('u32', 'select', f.cmp('eq', result, f.c((1 << 64) - 2, 'u64')), f.c(MISSING, 'u32'), f.c(IO, 'u32'))
f.reply(out, work, status); f.end()

f = phase(16)
mode = f.v('u64', 'bit.and', f.r(W, STAT + 24), f.c(0xF000, 'u64'))
ok = f.both(f.cmp('eq', f.r(W, RESULT), f.c(0, 'u64')), f.cmp('eq', mode, f.c(0x8000, 'u64')), f.cmp('eq', f.r(W, STAT + 16), f.c(1, 'u64')))
f.branch(ok, 'root', (W,), 'error', (O, W))
(work,) = f.b('root', [('work', 'mutbuf')]); f.go(work, 17, FSTAT_ROOT)
phase_error(f); f.end()
f = phase(17); stat_check(f, 18, FSTAT_FILE, identity_error=IO); f.end()

f = phase(18)
f.branch(f.cmp('eq', f.r(W, RESULT), f.c(0, 'u64')), 'type', (O, W), 'io', (O, W))
out, work = f.b('type', [('out', 'mutbuf'), ('work', 'mutbuf')])
mode = f.v('u64', 'bit.and', f.r(work, STAT + 24), f.c(0xF000, 'u64'))
f.branch(f.cmp('eq', mode, f.c(0x8000, 'u64')), 'capacity', (out, work), 'corrupt', (out, work))
out, work = f.b('capacity', [('out', 'mutbuf'), ('work', 'mutbuf')]); length = f.r(work, STAT + 48)
f.branch(f.cmp('le', length, f.c(MAXIMUM, 'u64')), 'operation', (out, work, length), 'full', (out, work))
out, work, length = f.b('operation', [('out', 'mutbuf'), ('work', 'mutbuf'), ('length', 'u64')]); op = f.r(work, OP)
f.branch(f.cmp('eq', op, f.c(3, 'u64')), 'read', (work, length), 'expected', (out, work, length, op))
work, length = f.b('read', [('work', 'mutbuf'), ('length', 'u64')]); f.w(work, NEXT, length); f.wc(work, IO_LENGTH, MAXIMUM + 1); f.go(work, 22, READ_FILE)
out, work, length, op = f.b('expected', [('out', 'mutbuf'), ('work', 'mutbuf'), ('length', 'u64'), ('op', 'u64')])
f.branch(f.cmp('eq', length, f.r(work, EXPECTED)), 'dispatch', (work, op, length), 'stale', (out, work))
work, op, length = f.b('dispatch', [('work', 'mutbuf'), ('op', 'u64'), ('length', 'u64')])
f.branch(f.cmp('eq', op, f.c(1, 'u64')), 'write', (work, length), 'truncate', (work,))
work, length = f.b('write', [('work', 'mutbuf'), ('length', 'u64')]); payload = f.r(work, LENGTH); f.w(work, NEXT, f.add(length, payload)); f.w(work, IO_LENGTH, payload); f.go(work, 19, WRITE_FILE)
(work,) = f.b('truncate', [('work', 'mutbuf')]); f.w(work, NEXT, f.r(work, TARGET)); f.go(work, 23, TRUNCATE_FILE)
for label, status in [('io', IO), ('corrupt', CORRUPT), ('full', CAPACITY), ('stale', STALE)]:
    out, work = f.b(label, [('out', 'mutbuf'), ('work', 'mutbuf')]); f.reply(out, work, status)
f.end()

f = phase(19); result = f.r(W, RESULT)
f.branch(f.cmp('eq', result, f.c((1 << 64) - 4, 'u64')), 'again', (W,), 'count', (O, W, result))
(work,) = f.b('again', [('work', 'mutbuf')]); f.go(work, 19, WRITE_FILE)
out, work, result = f.b('count', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
remaining = f.r(work, IO_LENGTH)
f.branch(f.both(f.cmp('gt', result, f.c(0, 'u64')), f.cmp('le', result, remaining)), 'advance', (work, result, remaining), 'error', (out, work))
work, result, remaining = f.b('advance', [('work', 'mutbuf'), ('result', 'u64'), ('remaining', 'u64')])
offset = f.add(f.r(work, OFFSET), result); remaining = f.sub(remaining, result)
f.w(work, OFFSET, offset); f.w(work, IO_LENGTH, remaining)
f.branch(f.cmp('eq', remaining, f.c(0, 'u64')), 'sync', (work,), 'again', (work,))
(work,) = f.b('sync', [('work', 'mutbuf')]); f.go(work, 20, FSYNC_FILE)
phase_error(f, UNKNOWN); f.end()

for number, following, action in [(20, 21, FSTAT_FILE), (23, 20, FSYNC_FILE)]:
    f = phase(number)
    result = f.r(W, RESULT)
    f.branch(f.cmp('eq', result, f.c((1 << 64) - 4, 'u64')), 'retry', (W,), 'result', (O, W, result))
    (work,) = f.b('retry', [('work', 'mutbuf')]); f.go(work, number, FSYNC_FILE if number == 20 else TRUNCATE_FILE)
    out, work, result = f.b('result', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
    f.branch(f.cmp('eq', result, f.c(0, 'u64')), 'ok', (work,), 'error', (out, work))
    (work,) = f.b('ok', [('work', 'mutbuf')]); f.go(work, following, action)
    phase_error(f, UNKNOWN); f.end()

f = phase(21)
ok = f.both(f.cmp('eq', f.r(W, RESULT), f.c(0, 'u64')), f.cmp('eq', f.r(W, STAT + 48), f.r(W, NEXT)))
f.branch(ok, 'done', (O, W), 'error', (O, W))
out, work = f.b('done', [('out', 'mutbuf'), ('work', 'mutbuf')]); f.reply(out, work, 0, length=f.r(work, NEXT))
phase_error(f, UNKNOWN); f.end()

f = phase(22); result = f.r(W, RESULT)
f.branch(f.cmp('eq', result, f.c((1 << 64) - 4, 'u64')), 'again', (W,), 'result', (O, W, result))
(work,) = f.b('again', [('work', 'mutbuf')]); f.go(work, 22, READ_FILE)
out, work, result = f.b('result', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('lt', result, f.c(1 << 63, 'u64')), 'count', (out, work, result), 'io', (out, work))
out, work, result = f.b('count', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
f.branch(f.cmp('le', result, f.r(work, IO_LENGTH)), 'advance', (out, work, result), 'corrupt', (out, work))
out, work, result = f.b('advance', [('out', 'mutbuf'), ('work', 'mutbuf'), ('result', 'u64')])
offset = f.add(f.r(work, OFFSET), result); f.w(work, OFFSET, offset)
f.w(work, IO_LENGTH, f.sub(f.c(MAXIMUM + 1, 'u64'), offset))
finished = f.v('bool', 'bool.or', f.cmp('eq', result, f.c(0, 'u64')), f.cmp('eq', offset, f.c(MAXIMUM + 1, 'u64')))
f.branch(finished, 'finish', (out, work, offset), 'again', (work,))
out, work, offset = f.b('finish', [('out', 'mutbuf'), ('work', 'mutbuf'), ('offset', 'u64')])
f.branch(f.cmp('eq', offset, f.r(work, NEXT)), 'done', (out, work, offset), 'corrupt', (out, work))
out, work, offset = f.b('done', [('out', 'mutbuf'), ('work', 'mutbuf'), ('offset', 'u64')]); f.reply(out, work, 0, length=offset, body=offset)
for label, status in [('io', IO), ('corrupt', CORRUPT)]:
    out, work = f.b(label, [('out', 'mutbuf'), ('work', 'mutbuf')]); f.reply(out, work, status)
f.end()

f = phase(24)
# File Drop ignores close errors. The descriptor is already released before ACK.
f.go(W, 9, EMIT); f.end()

f = F('step', P)
# Only this explicitly borrowed call reads expected/current payload buffers.
# Ordinary method dispatch continues to use the fixed root/output/work ABI.
f.branch(f.cmp('ge', f.size(W), f.c(WORK_BYTES)), 'entry_kind', (I, O, W), 'bad')
inp, out, work = f.b('entry_kind', P)
borrowed = f.both(f.cmp('eq', f.r(work, OP), f.c(7, 'u64')),
                  f.cmp('eq', f.r(work, CHECKPOINT_BORROWED), f.c(1, 'u64')))
f.branch(borrowed, 'borrowed_comparison', (inp, out, work), 'ordinary', (inp, out, work))
inp, out, work = f.b('borrowed_comparison', P)
f.ret(f.call('checkpoint_borrowed_compare', 'u32', inp, out, work))
inp, out, work = f.b('ordinary', P)
f.branch(f.cmp('ge', f.size(out), f.c(OUTPUT_BYTES)), 'mode', (inp, out, work), 'bad')
inp, out, work = f.b('mode', P)
f.branch(f.cmp('le', f.r(work, CONSTRUCTOR_MODE), f.c(1, 'u64')), 'restore_profile_kind', (inp, out, work), 'bad')
inp, out, work = f.b('restore_profile_kind', P)
f.branch(f.cmp('eq', f.r(work, PHASE), f.c(RESTORE_PROFILE_PHASE, 'u64')),
         'restore_profile_call', (inp, out, work), 'checkpoint_kind', (inp, out, work))
inp, out, work = f.b('restore_profile_call', P)
f.ret(f.call('restore_profile', 'u32', inp, out, work))
inp, out, work = f.b('checkpoint_kind', P)
number = f.r(work, PHASE)
checkpoint = f.both(f.cmp('ge', number, f.c(72, 'u64')), f.cmp('le', number, f.c(100, 'u64')))
f.branch(checkpoint, 'checkpoint_call', (inp, out, work), 'dispatch_0', (inp, out, work))
inp, out, work = f.b('checkpoint_call', P)
f.ret(f.call('checkpoint_step', 'u32', inp, out, work))
ordered = sorted(PHASES)
for index, number in enumerate(ordered):
    inp, out, work = f.b('dispatch_' + str(index), P)
    f.branch(f.cmp('eq', f.r(work, PHASE), f.c(number, 'u64')), 'call_' + str(number), (inp, out, work),
             'dispatch_' + str(index + 1) if index + 1 < len(ordered) else 'bad',
             (inp, out, work) if index + 1 < len(ordered) else ())
    inp, out, work = f.b('call_' + str(number), P)
    f.ret(f.call('phase_' + str(number), 'u32', inp, out, work))
f.b('bad'); f.retc(0xFFFFFFFF); f.end()


def main():
    path = ROOT / 'durable_journal_policy.hepta'
    path.write_text('\n'.join(code))
    print(json.dumps({'path': str(path), 'bytes': path.stat().st_size,
                      'functions': len(signatures), 'phases': sorted(set(ordered) | set(range(72, 102))), 'routed_phases': list(range(72, 101)), 'restore_profile_phase': RESTORE_PROFILE_PHASE}))


if __name__ == '__main__':
    main()

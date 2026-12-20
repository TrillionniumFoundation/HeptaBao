"""Author the bounded two-policy restore transport in executable HIA.

No assembler output is read or embedded.  The symbolic program supplies typed
register, immediate and memory operands.  HIA computes REX/ModRM/SIB fields,
emits instruction bytes, records labels, resolves signed rel32 references in a
second pass, and packs two actual compiled policies behind an ELF entry point.
HIAJRM02 admits exactly two nonempty images in a bounded 24-byte length frame.
The original HIAJRN01 generator is a separate, unchanged implementation.

The separate decoder reviews instruction semantics and both embedded images.
This fixed Linux adapter does not add a general linear file-descriptor type.
"""
from pathlib import Path
import argparse
import json
import struct
from types import ModuleType

ROOT = Path(__file__).resolve().parent
MAGIC = int.from_bytes(b'HIAJRM02', 'little')
HEADER_BYTES = 176
FRAME_BYTES = 24
MAX_BYTES = 1048576
REGISTERS = dict(zip(('rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
                      'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15'), range(16)))
CONDITIONS = {'b': 2, 'ae': 3, 'e': 4, 'z': 4, 'ne': 5, 'be': 6,
              'a': 7, 's': 8, 'ns': 9}
RR_OPCODES = {'mov': 0x89, 'xor': 0x31, 'cmp': 0x39,
              'test': 0x85, 'sub': 0x29, 'add': 0x01, 'and': 0x21, 'or': 0x09}


def module(name, path):
    path = Path(path).resolve()
    value = ModuleType(name)
    value.__file__ = str(path)
    value.__package__ = ''
    exec(compile(path.read_bytes(), str(path), 'exec'), value.__dict__)
    return value


def generate(policy_generator, program_path):
    gen = module('restore_transport_authoring', policy_generator)
    program = module('restore_transport_symbolic', program_path).PROGRAM
    labels = [row[1] for row in program if row[0] == 'label']
    assert labels[0] == '_start' and len(labels) == len(set(labels))
    assert '_policy' not in labels and '_restore_policy' not in labels
    labels.extend(('_policy', '_restore_policy'))
    label_ids = {name: i for i, name in enumerate(labels)}
    # Keep natural transport sections inside the original per-function limits.
    boundaries = [('program_startup', '_start'), ('program_actions', 'dispatch'),
                  ('program_requests', 'read_request'),
                  ('program_load', 'retain_loaded_body'),
                  ('program_checkpoint_io', 'read_checkpoint_lengths'),
                  ('program_checkpoint_compare', 'compare_checkpoint_body'),
                  ('program_finish_io', 'read_finish_intent_length'),
                  ('program_finish_compare', 'compare_finish_snapshot'),
                  ('program_finish_write', 'write_finish_replacement'),
                  ('program_restore_io', 'open_restore_leaf'),
                  ('program_sha_action', 'sha_compress_batch'),
                  ('program_sha_kernel', 'sha256_compress_blocks'),
                  ('program_streams', 'read_exact'), ('program_exit', 'internal_error')]
    offsets = [next(i for i, row in enumerate(program) if row == ('label', label))
               for _, label in boundaries]
    if offsets != sorted(set(offsets)) or offsets[0] != 0:
        raise ValueError('Transport section boundaries changed order')
    sections = [(name, program[start:end]) for (name, _), start, end in zip(
        boundaries, offsets, [*offsets[1:], len(program)])]
    if [row for _, rows in sections for row in rows] != program:
        raise ValueError('Transport sectioning changed the symbolic instruction program')
    # Every supported instruction is at most 32 bytes, including immediate and
    # displacement fields.  This conservative bound admits the first layout
    # pass before any output stores; no instruction-specific host bytes exist.
    code_bound = HEADER_BYTES + len(program) * 32
    work_bytes = len(labels) * 8
    gen.PREFIX = 'durable_restore_transport_'
    gen.signatures = {}
    gen.code = ['hia-asm.v1 hepta.hia.program.v8 heptabao_durable_restore_transport', '']
    emitters = {'byte', 'imm32', 'imm64', 'rex', 'rr', 'mem', 'mov_imm',
                'stack', 'mark', 'reference', 'program'}
    emitters.update(name for name, _ in sections)

    class F(gen.F):
        """Thread the HIA emission flag through every instruction helper."""
        def __init__(self, name, params, *args, **kwargs):
            if name in emitters:
                params = [*params, ('emit', 'u32')]
            super().__init__(name, params, *args, **kwargs)

        def b(self, name, params=()):
            self.block_constants = {}
            values = super().b(name, params)
            self.emission_flag = next((value for value, (label, _) in zip(values, params)
                                       if label == 'emit'), None)
            return values

        def c(self, value, typ='usize'):
            key = (typ, value)
            if key not in self.block_constants:
                self.block_constants[key] = super().c(value, typ)
            return self.block_constants[key]

        def call(self, name, typ, *args):
            if name in emitters:
                arity = len(gen.signatures[gen.PREFIX + name])
                if len(args) == arity - 1:
                    if self.emission_flag is None:
                        raise ValueError('Emission flag is not in the current block: ' + name)
                    args = (*args, self.emission_flag)
            return super().call(name, typ, *args)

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

    def bits(f, value, mask):
        return f.v('usize', 'bit.and', value, f.c(mask))

    def shift(f, value, count, direction='left'):
        return f.v('usize', 'int.shl.checked' if direction == 'left' else 'int.shr.checked',
                   value, f.c(count))

    def combine(f, *values):
        out = values[0]
        for value in values[1:]:
            out = f.v('usize', 'bit.or', out, value)
        return out

    f = F('byte', [('out', 'mutbuf'), ('pos', 'usize'), ('value', 'u8')], 'usize', 'write,trap')
    f.branch(f.cmp('eq', 'entry_emit', f.c(0, 'u32')), 'skip', ('entry_pos',),
             'store', ('entry_out', 'entry_pos', 'entry_value'))
    (pos,) = f.b('skip', [('pos', 'usize')]); f.ret(f.add(pos, f.c(1)))
    out, pos, value = f.b('store', [('out', 'mutbuf'), ('pos', 'usize'), ('value', 'u8')])
    f.unit('buffer.store', out, pos, value)
    f.ret(f.add(pos, f.c(1))); f.end()
    for width in (32, 64):
        f = F('imm' + str(width), [('out', 'mutbuf'), ('pos', 'usize'), ('value', 'u' + str(width))],
              'usize', 'write,trap')
        f.branch(f.cmp('eq', 'entry_emit', f.c(0, 'u32')), 'skip', ('entry_pos',),
                 'store', ('entry_out', 'entry_pos', 'entry_value'))
        (pos,) = f.b('skip', [('pos', 'usize')]); f.ret(f.add(pos, f.c(width // 8)))
        out, pos, value = f.b('store', [('out', 'mutbuf'), ('pos', 'usize'), ('value', 'u' + str(width))])
        f.call('write' + str(width), '', out, pos, value)
        f.ret(f.add(pos, f.c(width // 8))); f.end()

    # REX.W/R/X/B are derived from semantic width and register operands in HIA.
    f = F('rex', [('out', 'mutbuf'), ('pos', 'usize'), ('wide', 'usize'),
                 ('reg', 'usize'), ('index', 'usize'), ('base', 'usize')], 'usize', 'write,trap')
    rex = combine(f, f.c(0x40), shift(f, bits(f, 'entry_wide', 1), 3),
                  shift(f, bits(f, shift(f, 'entry_reg', 3, 'right'), 1), 2),
                  shift(f, bits(f, shift(f, 'entry_index', 3, 'right'), 1), 1),
                  bits(f, shift(f, 'entry_base', 3, 'right'), 1))
    f.branch(f.cmp('eq', rex, f.c(0x40)), 'none', ('entry_pos',),
             'emit', ('entry_out', 'entry_pos', f.cast(rex, 'u8'), 'entry_emit'))
    (pos,) = f.b('none', [('pos', 'usize')]); f.ret(pos)
    out, pos, value, mode = f.b('emit', [('out', 'mutbuf'), ('pos', 'usize'), ('value', 'u8'), ('emit', 'u32')])
    f.ret(f.call('byte', 'usize', out, pos, value)); f.end()

    f = F('rr', [('out', 'mutbuf'), ('pos', 'usize'), ('opcode', 'u8'),
                ('wide', 'usize'), ('reg', 'usize'), ('rm', 'usize')], 'usize', 'write,trap')
    p = f.call('rex', 'usize', 'entry_out', 'entry_pos', 'entry_wide', 'entry_reg', f.c(0), 'entry_rm')
    p = f.call('byte', 'usize', 'entry_out', p, 'entry_opcode')
    modrm = combine(f, f.c(0xc0), shift(f, bits(f, 'entry_reg', 7), 3), bits(f, 'entry_rm', 7))
    f.ret(f.call('byte', 'usize', 'entry_out', p, f.cast(modrm, 'u8'))); f.end()

    # A disp32/SIB memory form gives stable instruction length in both passes.
    # index=4 with no REX.X is the architectural no-index encoding; the actual
    # transport never requests rsp as a scaled index.
    f = F('mem', [('out', 'mutbuf'), ('pos', 'usize'), ('opcode', 'u8'),
                 ('wide', 'usize'), ('reg', 'usize'), ('base', 'usize'),
                 ('index', 'usize'), ('disp', 'u32')], 'usize', 'write,trap')
    p = f.call('rex', 'usize', 'entry_out', 'entry_pos', 'entry_wide', 'entry_reg', 'entry_index', 'entry_base')
    p = f.call('byte', 'usize', 'entry_out', p, 'entry_opcode')
    modrm = combine(f, f.c(0x84), shift(f, bits(f, 'entry_reg', 7), 3))
    p = f.call('byte', 'usize', 'entry_out', p, f.cast(modrm, 'u8'))
    sib = combine(f, shift(f, bits(f, 'entry_index', 7), 3), bits(f, 'entry_base', 7))
    p = f.call('byte', 'usize', 'entry_out', p, f.cast(sib, 'u8'))
    f.ret(f.call('imm32', 'usize', 'entry_out', p, 'entry_disp')); f.end()

    f = F('mov_imm', [('out', 'mutbuf'), ('pos', 'usize'), ('wide', 'usize'),
                     ('reg', 'usize'), ('value', 'u64')], 'usize', 'write,trap')
    p = f.call('rex', 'usize', 'entry_out', 'entry_pos', 'entry_wide', f.c(0), f.c(0), 'entry_reg')
    opcode = f.add(f.c(0xb8), bits(f, 'entry_reg', 7))
    p = f.call('byte', 'usize', 'entry_out', p, f.cast(opcode, 'u8'))
    f.branch(f.cmp('eq', 'entry_wide', f.c(0)), 'small', ('entry_out', p, f.cast('entry_value', 'u32'), 'entry_emit'),
             'large', ('entry_out', p, 'entry_value', 'entry_emit'))
    out, p, value, mode = f.b('small', [('out', 'mutbuf'), ('pos', 'usize'), ('value', 'u32'), ('emit', 'u32')])
    f.ret(f.call('imm32', 'usize', out, p, value))
    out, p, value, mode = f.b('large', [('out', 'mutbuf'), ('pos', 'usize'), ('value', 'u64'), ('emit', 'u32')])
    f.ret(f.call('imm64', 'usize', out, p, value)); f.end()

    f = F('stack', [('out', 'mutbuf'), ('pos', 'usize'), ('opcode', 'u8'), ('reg', 'usize')],
          'usize', 'write,trap')
    p = f.call('rex', 'usize', 'entry_out', 'entry_pos', f.c(0), f.c(0), f.c(0), 'entry_reg')
    opcode = f.add(f.cast('entry_opcode'), bits(f, 'entry_reg', 7))
    f.ret(f.call('byte', 'usize', 'entry_out', p, f.cast(opcode, 'u8'))); f.end()

    f = F('mark', [('work', 'mutbuf'), ('pos', 'usize'), ('label', 'usize')], 'usize', 'write,trap')
    f.branch(f.cmp('eq', 'entry_emit', f.c(0, 'u32')), 'skip', ('entry_pos',),
             'store', ('entry_work', 'entry_pos', 'entry_label'))
    (pos,) = f.b('skip', [('pos', 'usize')]); f.ret(pos)
    work, pos, label = f.b('store', [('work', 'mutbuf'), ('pos', 'usize'), ('label', 'usize')])
    offset = shift(f, label, 3)
    f.call('write64', '', work, offset, f.cast(pos, 'u64'))
    f.ret(pos); f.end()
    f = F('reference', [('out', 'mutbuf'), ('pos', 'usize'), ('work', 'readbuf'), ('label', 'usize')],
          'usize', 'read,write,trap')
    f.branch(f.cmp('eq', 'entry_emit', f.c(0, 'u32')), 'skip', ('entry_pos',),
             'resolve', ('entry_out', 'entry_pos', 'entry_work', 'entry_label'))
    (pos,) = f.b('skip', [('pos', 'usize')]); f.ret(f.add(pos, f.c(4)))
    out, pos, work, label = f.b('resolve', [('out', 'mutbuf'), ('pos', 'usize'),
                                          ('work', 'readbuf'), ('label', 'usize')])
    target = f.call('read64', 'u64', work, shift(f, label, 3))
    after = f.cast(f.add(pos, f.c(4)), 'u64')
    delta = f.cast(f.sub(target, after), 'u32')
    f.ret(f.call('imm32', 'usize', out, pos, delta, f.c(1, 'u32'))); f.end()

    for name, rows in sections:
        f = F(name, [('out', 'mutbuf'), ('work', 'mutbuf'), ('position', 'usize')], 'usize')
        pos = 'entry_position'
        out, work = 'entry_out', 'entry_work'

        def c(value, typ='usize'):
            if typ.startswith('u') and typ[1:].isdigit():
                value &= (1 << int(typ[1:])) - 1
            return f.c(value, typ)

        def reg(name):
            return REGISTERS[name]

        def byte(value):
            nonlocal pos
            pos = f.call('byte', 'usize', out, pos, c(value, 'u8'))

        def reference(name):
            nonlocal pos
            pos = f.call('reference', 'usize', out, pos, work, c(label_ids[name]))

        def memory(opcode, width, register, base, index, disp):
            nonlocal pos
            pos = f.call('mem', 'usize', out, pos, c(opcode, 'u8'), c(int(width == 64)),
                         c(register), c(reg(base)), c(4 if index is None else reg(index)), c(disp, 'u32'))

        for row in rows:
            op, *args = row
            if op == 'label':
                pos = f.call('mark', 'usize', work, pos, c(label_ids[args[0]]))
            elif op == 'rr':
                instruction, width, dest, source = args
                pos = f.call('rr', 'usize', out, pos, c(RR_OPCODES[instruction], 'u8'),
                             c(int(width == 64)), c(reg(source)), c(reg(dest)))
            elif op == 'mov_imm':
                width, dest, value = args
                pos = f.call('mov_imm', 'usize', out, pos, c(int(width == 64)), c(reg(dest)), c(value, 'u64'))
            elif op == 'alu_imm':
                instruction, width, dest, value = args
                group = {'add': 0, 'or': 1, 'and': 4, 'sub': 5, 'cmp': 7}[instruction]
                pos = f.call('rr', 'usize', out, pos, c(0x81, 'u8'), c(int(width == 64)), c(group), c(reg(dest)))
                pos = f.call('imm32', 'usize', out, pos, c(value, 'u32'))
            elif op == 'inc':
                width, dest = args
                pos = f.call('rr', 'usize', out, pos, c(0xff, 'u8'), c(int(width == 64)), c(0), c(reg(dest)))
            elif op == 'shift_imm':
                instruction, width, dest, amount = args
                assert width in (32, 64) and 0 < amount < width
                group = {'ror': 1, 'shl': 4, 'shr': 5}[instruction]
                pos = f.call('rr', 'usize', out, pos, c(0xc1, 'u8'), c(int(width == 64)), c(group), c(reg(dest)))
                byte(amount)
            elif op == 'bswap':
                width, dest = args
                assert width == 32
                pos = f.call('rex', 'usize', out, pos, c(0), c(0), c(0), c(reg(dest)))
                byte(0x0f)
                byte(0xc8 + (reg(dest) & 7))
            elif op == 'data32':
                assert 1 <= len(args) <= 8
                for value in args:
                    assert type(value) is int and 0 <= value < (1 << 32)
                    pos = f.call('imm32', 'usize', out, pos, c(value, 'u32'))
            elif op in ('load', 'store', 'lea'):
                width, register, base, index, disp = args
                memory({'load': 0x8b, 'store': 0x89, 'lea': 0x8d}[op], width, reg(register), base, index, disp)
            elif op in ('store_imm', 'cmp_mem_imm'):
                width, base, index, disp, value = args
                assert width in (8, 32, 64)
                opcode = 0xc7 if op == 'store_imm' else (0x80 if width == 8 else 0x81)
                assert op != 'store_imm' or width != 8
                memory(opcode, width, 0 if op == 'store_imm' else 7, base, index, disp)
                if width == 8:
                    byte(value)
                else:
                    assert -(1 << 31) <= value < (1 << 31)
                    pos = f.call('imm32', 'usize', out, pos, c(value, 'u32'))
            elif op == 'lea_label':
                dest, label = args
                pos = f.call('rex', 'usize', out, pos, c(1), c(reg(dest)), c(0), c(0))
                byte(0x8d)
                byte(5 | ((reg(dest) & 7) << 3))
                reference(label)
            elif op in ('push', 'pop'):
                pos = f.call('stack', 'usize', out, pos, c(0x50 if op == 'push' else 0x58, 'u8'), c(reg(args[0])))
            elif op == 'jcc':
                condition, label = args
                byte(0x0f); byte(0x80 | CONDITIONS[condition]); reference(label)
            elif op in ('jmp', 'call'):
                byte(0xe9 if op == 'jmp' else 0xe8); reference(args[0])
            elif op == 'syscall':
                byte(0x0f); byte(0x05)
            elif op == 'ret':
                byte(0xc3)
            elif op == 'cld':
                assert not args
                byte(0xfc)
            elif op == 'rep_movsb':
                assert not args
                byte(0xf3); byte(0xa4)
            elif op == 'data':
                for value in args:
                    byte(value)
            else:
                raise ValueError('Unsupported symbolic instruction: ' + repr(row))
        f.ret(pos); f.end()

    f = F('program', [('out', 'mutbuf'), ('work', 'mutbuf')], 'usize')
    pos = f.c(HEADER_BYTES)
    for name, _ in sections:
        pos = f.call(name, 'usize', 'entry_out', 'entry_work', pos)
    f.ret(pos); f.end()

    f = F('pack', [('input', 'readbuf'), ('output', 'mutbuf'), ('work', 'mutbuf')])
    inp, out, work = 'entry_input', 'entry_output', 'entry_work'
    extent = f.both(f.cmp('ge', f.size(inp), f.c(FRAME_BYTES)),
                    f.cmp('le', f.size(inp), f.c(MAX_BYTES)))
    f.branch(extent, 'header', (inp, out, work), 'invalid')
    inp, out, work = f.b('header', [('input', 'readbuf'), ('output', 'mutbuf'), ('work', 'mutbuf')])
    length = f.r(inp, 8)
    restore_length = f.r(inp, 16)
    remaining = f.cast(f.sub(f.size(inp), f.c(FRAME_BYTES)), 'u64')
    valid = f.both(f.cmp('eq', f.r(inp, 0), f.c(MAGIC, 'u64')),
                   f.cmp('ne', length, f.c(0, 'u64')),
                   f.cmp('ne', restore_length, f.c(0, 'u64')),
                   f.cmp('le', length, remaining),
                   f.cmp('le', restore_length, remaining))
    # Each length is bounded before addition. Neither an overflowing pair nor
    # a truncated body reaches the layout pass or any output/work mutation.
    f.branch(valid, 'total', (inp, out, work, f.cast(length), f.cast(restore_length)), 'invalid')
    inp, out, work, length, restore_length = f.b('total', [
        ('input', 'readbuf'), ('output', 'mutbuf'), ('work', 'mutbuf'),
        ('length', 'usize'), ('restore_length', 'usize')])
    total = f.add(length, restore_length)
    f.branch(f.cmp('eq', total, f.sub(f.size(inp), f.c(FRAME_BYTES))),
             'layout', (inp, out, work, length, restore_length), 'invalid')
    inp, out, work, length, restore_length = f.b('layout', [
        ('input', 'readbuf'), ('output', 'mutbuf'), ('work', 'mutbuf'),
        ('length', 'usize'), ('restore_length', 'usize')])
    # Mode zero traverses exactly the same HIA instruction encoders without
    # touching output or work. Capacity rejection is therefore atomic for both.
    end = f.call('program', 'usize', out, work, f.c(0, 'u32'))
    policy_at = f.v('usize', 'bit.and', f.add(end, f.c(15)), f.c(((1 << 64) - 1) ^ 15))
    policy_end = f.add(policy_at, length)
    restore_at = f.v('usize', 'bit.and', f.add(policy_end, f.c(15)), f.c(((1 << 64) - 1) ^ 15))
    need = f.add(restore_at, restore_length)
    f.branch(f.both(f.cmp('le', end, f.c(code_bound)), f.cmp('le', need, f.size(out)),
                    f.cmp('le', need, f.c(MAX_BYTES)),
                    f.cmp('ge', f.size(work), f.c(work_bytes))),
             'emit', (inp, out, work, length, restore_length, end, policy_at,
                      policy_end, restore_at, need), 'capacity_error')
    inp, out, work, length, restore_length, end, policy_at, policy_end, restore_at, need = f.b('emit', [
        ('input', 'readbuf'), ('output', 'mutbuf'), ('work', 'mutbuf'),
        ('length', 'usize'), ('restore_length', 'usize'), ('end', 'usize'),
        ('policy_at', 'usize'), ('policy_end', 'usize'), ('restore_at', 'usize'), ('need', 'usize')])
    f.unit('buffer.fill_range', work, f.c(0), f.c(work_bytes), f.c(0, 'u8'))
    first_end = f.call('program', 'usize', out, work, f.c(1, 'u32'))
    f.call('mark', 'usize', work, policy_at, f.c(label_ids['_policy']), f.c(1, 'u32'))
    f.call('mark', 'usize', work, restore_at, f.c(label_ids['_restore_policy']), f.c(1, 'u32'))
    repeated_end = f.call('program', 'usize', out, work, f.c(1, 'u32'))
    f.branch(f.both(f.cmp('eq', first_end, end), f.cmp('eq', repeated_end, end)),
             'finish', (inp, out, length, restore_length, end, policy_at,
                        policy_end, restore_at, need), 'invalid')
    inp, out, length, restore_length, end, policy_at, policy_end, restore_at, need = f.b('finish', [
        ('input', 'readbuf'), ('output', 'mutbuf'), ('length', 'usize'),
        ('restore_length', 'usize'), ('end', 'usize'), ('policy_at', 'usize'),
        ('policy_end', 'usize'), ('restore_at', 'usize'), ('need', 'usize')])
    ident = b'\x7fELF\x02\x01\x01' + bytes(9)
    header = ident + struct.pack('<HHIQQQIHHHHHH', 2, 62, 1, 0x400000 + HEADER_BYTES,
                                 64, 0, 0, 64, 56, 2, 0, 0, 0)
    header += struct.pack('<IIQQQQQQ', 1, 5, 0, 0x400000, 0x400000, 0, 0, 4096)
    header += struct.pack('<IIQQQQQQ', 0x6474e551, 6, 0, 0, 0, 0, 0, 16)
    assert len(header) == HEADER_BYTES
    for offset in range(0, HEADER_BYTES, 8):
        f.w(out, offset, f.c(int.from_bytes(header[offset:offset + 8], 'little'), 'u64'))
    f.w(out, 96, f.cast(need, 'u64')); f.w(out, 104, f.cast(need, 'u64'))
    f.unit('buffer.fill_range', out, end, f.sub(policy_at, end), f.c(0, 'u8'))
    f.unit('buffer.copy_range', out, inp, policy_at, f.c(FRAME_BYTES), length)
    f.unit('buffer.fill_range', out, policy_end, f.sub(restore_at, policy_end), f.c(0, 'u8'))
    f.unit('buffer.copy_range', out, inp, restore_at, f.add(f.c(FRAME_BYTES), length), restore_length)
    f.ret(f.cast(need, 'u32'))
    f.b('invalid'); f.retc(0xffffffff)
    f.b('capacity_error'); f.retc(0xfffffffe); f.end()

    entry = next(i for i, line in enumerate(gen.code) if line.startswith('fn durable_restore_transport_pack('))
    text = '\n'.join(gen.code[:2] + gen.code[entry:] + gen.code[2:entry])
    return text, {'schema': 'heptabao.restore-transport-authoring.v2',
                  'packer_magic': 'HIAJRM02', 'packer_header_bytes': FRAME_BYTES,
                  'policy_image_count': 2, 'maximum_input_bytes': MAX_BYTES,
                  'maximum_output_bytes': MAX_BYTES, 'policy_alignment_bytes': 16,
                  'policy_order': ['_policy', '_restore_policy'],
                  'symbolic_rows': len(program), 'labels': label_ids,
                  'conservative_code_end_bound': code_bound, 'work_bytes': work_bytes,
                  'instruction_encoding_and_label_resolution': 'executed in HIA',
                  'capacity_rejection_preserves_output_and_work': True,
                  'layout_pass_has_no_buffer_reads_or_writes': True,
                  'assembled_executable_template_used': False,
                  'general_linear_fd_ownership_claimed': False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--policy-generator', type=Path, default=ROOT / 'generate_durable_journal.py')
    p.add_argument('--program', type=Path, default=ROOT / 'durable_restore_transport_program.py')
    p.add_argument('--output', type=Path, default=ROOT / 'durable_restore_transport.hepta')
    args = p.parse_args()
    text, metadata = generate(args.policy_generator, args.program)
    args.output.write_text(text)
    args.output.with_suffix('.authoring.json').write_text(json.dumps(metadata, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'path': str(args.output), 'bytes': len(text.encode()), **metadata}))


if __name__ == '__main__':
    main()

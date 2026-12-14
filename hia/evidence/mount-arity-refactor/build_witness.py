"""Compile the complete mount graph without changing any fixed selfhost limit.

The third compile is an explicit, reversible call-reborrow control. It is
separate from the canonical mount arity patch and never publishes source.
"""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import argparse
import json
import sys


class Function:
    def __init__(self):
        self.i = 0
        self.lines = ['hia-asm.v1 hepta.hia.program.v8 selfhost_exec',
            'fn command(input:readbuf,output:mutbuf,work:mutbuf) -> (u32) effects(alloc,read,write,trap) entry(entry)',
            'block entry(input:readbuf,output:mutbuf,work:mutbuf)']

    def op(self, typ, opcode, *args, **attrs):
        right = opcode + '(' + ','.join(args) + ')' + (' ' + json.dumps(attrs, separators=(',', ':')) if attrs else '')
        if typ:
            self.i += 1
            value = 'frame_v' + str(self.i)
            self.lines.append('  ' + value + ':' + typ + ' = ' + right)
            return value
        self.lines.append('  _ = ' + right)

    def c(self, value, typ='usize'):
        return self.op(typ, 'const', value=value)

    def add(self, a, b):
        return self.op('usize', 'int.add.wrap', a, b if isinstance(b, str) else self.c(b))

    def cast(self, value, typ):
        return self.op(typ, 'int.cast', value, mode='wrap')

    def call(self, typ, name, *args):
        return self.op(typ, 'call', *args, function=name)

    def block(self, name, args=()):
        values = [name + '_' + n for n, _ in args]
        self.lines.append('block ' + name + '(' + ','.join(v + ':' + t for v, (_, t) in zip(values, args)) + ')')
        return values

    def branch(self, condition, yes, yes_args, no, no_args=()):
        self.lines.append('  branch ' + condition + ' ' + yes + '(' + ','.join(yes_args) + ') ' + no + '(' + ','.join(no_args) + ')')

    def ret(self, value):
        self.lines.append('  ret(' + value + ')')


def driver():
    f = Function()
    f.branch(f.op('bool', 'compare.ge', f.op('usize', 'buffer.len', 'output'), f.c(8)),
             'input', ('input', 'output'), 'no_output')
    i, o = f.block('input', [('input', 'readbuf'), ('output', 'mutbuf')])
    f.branch(f.op('bool', 'compare.ge', f.op('usize', 'buffer.len', i), f.c(20)),
             'header', (i, o), 'bad', (o,))
    i, o = f.block('header', [('input', 'readbuf'), ('output', 'mutbuf')])
    magic = f.call('u32', 'mount_read_u32', i, f.c(0))
    lengths = [f.cast(f.call('u32', 'mount_read_u32', i, f.c(p)), 'usize') for p in (4, 8, 12, 16)]
    total = f.c(20)
    for length in lengths:
        total = f.add(total, length)
    checks = [f.op('bool', 'compare.eq', magic, f.c(int.from_bytes(b'HMC1', 'little'), 'u32')),
              f.op('bool', 'compare.eq', total, f.op('usize', 'buffer.len', i)),
              f.op('bool', 'compare.le', f.add(lengths[3], 8), f.op('usize', 'buffer.len', o))]
    valid = checks[0]
    for check in checks[1:]:
        valid = f.op('bool', 'bool.and', valid, check)
    f.branch(valid, 'execute', (i, o, *lengths), 'bad', (o,))
    i, o, tn, nn, pn, on = f.block('execute', [('input', 'readbuf'), ('output', 'mutbuf'),
        ('table_n', 'usize'), ('namespace_n', 'usize'), ('path_n', 'usize'), ('out_n', 'usize')])
    owners, loans, at = [], [], f.c(20)
    for index, length in enumerate((tn, nn, pn, on)):
        owner = f.op('buffer', 'buffer.new', length)
        loan = f.op('mutbuf', 'borrow.mut', owner)
        f.op(None, 'buffer.copy_range', loan, i, f.c(0), at, length)
        at = f.add(at, length)
        if index < 3:
            f.op(None, 'loan.end', loan)
            loan = f.op('readbuf', 'borrow.read', owner)
        owners.append(owner)
        loans.append(loan)
    status = f.call('u32', 'mount_route', *loans)
    f.call(None, 'mount_write_u32', o, f.c(0), status)
    f.call(None, 'mount_write_u32', o, f.c(4), f.cast(on, 'u32'))
    view = f.op('readbuf', 'borrow.read', loans[3])
    f.op(None, 'buffer.copy_range', o, view, f.c(8), f.c(0), on)
    f.op(None, 'loan.end', view)
    for owner, loan in reversed(list(zip(owners, loans))):
        f.op(None, 'loan.end', loan)
        clear = f.op('mutbuf', 'borrow.mut', owner)
        f.op(None, 'buffer.fill', clear, f.c(0, 'u8'))
        f.op(None, 'loan.end', clear)
        f.op(None, 'owner.drop', owner)
    f.ret(f.cast(f.add(on, 8), 'u32'))
    o, = f.block('bad', [('output', 'mutbuf')])
    f.call(None, 'mount_write_u32', o, f.c(0), f.c(0x8000ffff, 'u32'))
    f.call(None, 'mount_write_u32', o, f.c(4), f.c(0, 'u32'))
    f.ret(f.c(8, 'u32'))
    f.block('no_output')
    f.ret(f.c(0, 'u32'))
    return ('\n'.join([*f.lines, 'end', ''])).encode()


def explicit_control(document):
    transformed = deepcopy(document)
    functions = {f['name']: f for f in transformed['functions']}
    provenance = []
    for fn in transformed['functions']:
        for block in fn['blocks']:
            env = {p['name']: p['type'] for p in block['params']}
            updated = []
            for index, op in enumerate(block['ops']):
                before, after, adjusted = [], [], deepcopy(op)
                if op['op'] == 'call':
                    callee = functions[op['attrs']['function']]
                    for at, (arg, param) in enumerate(zip(op['args'], callee['params'])):
                        if env[arg] == param['type']:
                            continue
                        if (env[arg], param['type']) != ('mutbuf', 'readbuf') or any(
                                t in ('readbuf', 'mutbuf', 'buffer', 'bytes') for t in callee['returns']):
                            raise ValueError('Control cannot adapt this call')
                        name = 'mount_reborrow_control_' + str(len(provenance)) + '_' + str(at)
                        before.append({'op': 'borrow.read', 'args': [arg], 'out': [{'name': name, 'type': 'readbuf'}], 'attrs': {}})
                        after.insert(0, {'op': 'loan.end', 'args': [name], 'out': [], 'attrs': {}})
                        adjusted['args'][at] = name
                if before:
                    provenance.append({'function': fn['name'], 'block': block['id'], 'original_op_index': index,
                                       'original': op, 'replacement': [*before, adjusted, *after]})
                updated += [*before, adjusted, *after]
                env.update((p['name'], p['type']) for p in op['out'])
            block['ops'] = updated
    return transformed, provenance


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repository', 'provenance', 'compiler', 'cold', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(args.repository.resolve()))
    from hia.tools.toolchain import load_toolchain, verify_toolchain
    load_toolchain()
    from hepta.hia_agent_assembly import _parse_assembly_document, render_assembly
    from hepta.hia_program import verify_program
    from tools.build_hia_json_preflight import admit_cold_build, current_sources
    from tools.qualify_hia_selfhost import compile_stage, invoke
    from tools.qualify_hia_selfhost_cli import inspect_executable
    from verify_source import reconstruct_before
    compiler, cold = args.compiler.read_bytes(), args.cold.read_bytes()
    manifest = admit_cold_build(compiler, cold)
    domain = (args.repository / 'hia/src/domain.hepta').read_bytes()
    candidate = (args.repository / 'hia/src/mount.hepta').read_bytes()
    baseline = reconstruct_before(candidate, json.loads(args.provenance.read_bytes()))
    framing = driver()
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'driver.hepta').write_bytes(framing)
    results = []
    for name, raw in [('before', baseline), ('after', candidate)]:
        assembly = framing + b'\n' + domain.split(b'\n', 1)[1] + b'\n' + raw.split(b'\n', 1)[1]
        doc = _parse_assembly_document(assembly)
        checked = verify_program(doc)
        # Selfhost consumes the fixed compact spelling; no blank separator
        # lines. The public renderer re-verifies the exact Core round trip.
        assembly = render_assembly(checked).encode()
        result, output = invoke(args.output, name, args.compiler, assembly)
        results.append({'name': name, 'core_sha256': checked.sha256, 'receipt': result,
                        'source_sha256': sha256(assembly).hexdigest(), 'source_bytes': len(assembly)})
        if name == 'after':
            canonical = doc
    control, changes = explicit_control(canonical)
    if len(changes) != 6:
        raise ValueError('The reviewed six preexisting implicit calls changed')
    checked = verify_program(control)
    assembly = render_assembly(checked).encode()
    (args.output / 'explicit-control.hepta').write_bytes(assembly)
    path, receipt = compile_stage(args.output, 'explicit-control', args.compiler, assembly, output_extension='.elf')
    path.chmod(0o500)
    results.append({'name': 'explicit-control', 'core_sha256': checked.sha256,
                    'receipt': receipt, 'elf': inspect_executable(path.read_bytes()),
                    'source_sha256': sha256(assembly).hexdigest(), 'source_bytes': len(assembly)})
    if current_sources() != manifest or args.compiler.read_bytes() != compiler or args.cold.read_bytes() != cold:
        raise ValueError('Qualified compiler inputs changed')
    report = {'schema': 'heptabao.mount-arity.fixed-selfhost-witness.v1',
              'toolchain': verify_toolchain(), 'compiler_sha256': sha256(compiler).hexdigest(),
              'cold_sha256': sha256(cold).hexdigest(), 'qualification_mode': 'explicit-reuse',
              'candidate_mount_sha256': sha256(candidate).hexdigest(),
              'baseline_mount_sha256': sha256(baseline).hexdigest(),
              'domain_sha256': sha256(domain).hexdigest(), 'observations': results,
              'control_only_explicit_reborrows': changes, 'canonical_source_modified': False,
              'production_cli_claimed': False, 'full_service_selfhost_claimed': False,
              'toolchain_or_budget_modified': False,
              'transport_limit': '1 MiB combined HMC1 frame; complete four original buffers; 5 s per execution'}
    (args.output / 'build.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps([{'name': row['name'], 'core_u32': row['receipt'].get('core_u32'),
                       'workspace_header': row['receipt'].get('workspace_header'),
                       'elf': row.get('elf')} for row in results]))


if __name__ == '__main__':
    main()

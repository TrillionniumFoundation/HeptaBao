"""Independent diagnostic review of the journal ELF instruction semantics.

This tool imports neither the HIA encoder nor its emitter helpers. It reads a
literal PROGRAM, optionally parses its separately authored assembly oracle,
and asks GNU objdump to decode actual ELF bytes. It never assembles, links,
compiles, executes the reviewed executable, or writes a product image.
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess

BASE = 0x400000
ENTRY = 176
NAMES = ('rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
         'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15')
REGS = {}
for width, aliases in (
    (64, NAMES),
    (32, ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi',
          'r8d', 'r9d', 'r10d', 'r11d', 'r12d', 'r13d', 'r14d', 'r15d')),
    (8, ('al', 'cl', 'dl', 'bl', 'spl', 'bpl', 'sil', 'dil',
         'r8b', 'r9b', 'r10b', 'r11b', 'r12b', 'r13b', 'r14b', 'r15b')),
):
    REGS.update({alias: ('reg', name, width) for name, alias in zip(NAMES, aliases)})
CC = {'e': 'e', 'z': 'e', 'ne': 'ne', 'nz': 'ne', 'b': 'b', 'c': 'b',
      'nae': 'b', 'ae': 'ae', 'nb': 'ae', 'nc': 'ae', 'be': 'be',
      'na': 'be', 'a': 'a', 'nbe': 'a', 's': 's', 'ns': 'ns'}
CC_CODE = {'b': 2, 'ae': 3, 'e': 4, 'ne': 5, 'be': 6, 'a': 7, 's': 8, 'ns': 9}


class ReviewError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ReviewError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def numeric(text, names=None):
    names = names or {}

    def evaluate(node):
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, ast.Name) and node.id in names:
            return names[node.id]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
            value = evaluate(node.operand)
            return -value if isinstance(node.op, ast.USub) else value
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub)):
            left, right = evaluate(node.left), evaluate(node.right)
            return left + right if isinstance(node.op, ast.Add) else left - right
        raise ReviewError('Unsupported numeric expression: ' + text)

    return evaluate(ast.parse(text, mode='eval').body)


def load_program(raw):
    values = {}
    for node in ast.parse(raw.decode('utf-8')).body:
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            continue
        require(isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name), 'PROGRAM module must be literal assignments only')
        name = node.targets[0].id
        require(name not in values, 'Duplicate module assignment: ' + name)
        try:
            values[name] = ast.literal_eval(node.value)
        except (ValueError, TypeError) as exc:
            raise ReviewError('Nonliteral module assignment: ' + name) from exc
    program = values.get('PROGRAM')
    require(isinstance(program, (list, tuple)) and program, 'Missing literal PROGRAM')
    return program, values


def register(name, width=None):
    require(name in REGS, 'Unknown register: ' + str(name))
    result = REGS[name]
    if width is not None:
        require(name in NAMES and width in (8, 32, 64), 'Invalid symbolic register/width')
        result = ('reg', name, width)
    return result


def memory(width, base, index, displacement):
    terms = Counter()
    for name in (base, index):
        if name is not None:
            require(name in NAMES or name == 'rip', 'Invalid address register: ' + str(name))
            terms[name] += 1
    return ('mem', width, tuple(sorted(terms.items())), displacement)


def operand(text, names=None):
    text = text.strip().lower() if not names else text.strip()
    if text.lower() in REGS:
        return register(text.lower())
    if '[' not in text:
        return ('imm', numeric(text, names))
    match = re.fullmatch(r'(?:(BYTE|DWORD|QWORD)\s+PTR\s+)?\[([^\]]+)\]', text, re.I)
    require(match is not None, 'Unrecognized memory operand: ' + text)
    width = {'byte': 8, 'dword': 32, 'qword': 64}.get((match[1] or '').lower())
    expression = match[2].replace(' ', '')
    terms, displacement = Counter(), 0
    for sign, token in re.findall(r'([+-]?)([^+-]+)', expression):
        multiplier = -1 if sign == '-' else 1
        parts = token.split('*')
        low = parts[0].lower()
        if low in NAMES or low in ('rip', 'riz', 'eiz'):
            require(len(parts) <= 2, 'Invalid address multiplier')
            scale = numeric(parts[1], names) if len(parts) == 2 else 1
            require(scale in (1, 2, 4, 8), 'Invalid x86 address scale')
            if low not in ('riz', 'eiz'):
                terms[low] += multiplier * scale
        else:
            require(len(parts) == 1, 'Unsupported numeric memory term')
            displacement += multiplier * numeric(token, names)
    require(terms and all(value > 0 for value in terms.values()), 'Invalid memory address terms')
    return ('mem', width, tuple(sorted(terms.items())), displacement)


def normalized(op, operands):
    op = {'movabs': 'mov', 'retq': 'ret'}.get(op.lower(), op.lower())
    operands = list(operands)
    widths = {item[2] for item in operands if item[0] == 'reg'}
    widths |= {item[1] for item in operands if item[0] == 'mem' and item[1] is not None}
    require(len(widths) <= 1, 'Operand width mismatch: ' + repr((op, operands)))
    width = next(iter(widths), None)
    for index, item in enumerate(operands):
        if item[0] == 'mem':
            operands[index] = ('mem', None if op == 'lea' else (item[1] or width), item[2], item[3])
        elif item[0] == 'imm':
            require(width in (8, 32, 64), 'Immediate has no operand width')
            operands[index] = ('imm', item[1] & ((1 << width) - 1))
    return op, tuple(operands)


def symbolic(row):
    require(isinstance(row, (tuple, list)) and row, 'Invalid PROGRAM row')
    op, *args = row
    if op == 'label':
        require(len(args) == 1 and isinstance(args[0], str), 'Invalid label row')
        return 'label', args[0]
    if op == 'data':
        require(all(type(v) is int and 0 <= v <= 255 for v in args), 'Invalid data byte')
        return 'data', bytes(args)
    if op == 'rr':
        instruction, width, dest, source = args
        require(instruction in ('mov', 'xor', 'cmp', 'test', 'sub', 'add'), 'Unsupported rr operation')
        return normalized(instruction, [register(dest, width), register(source, width)])
    if op in ('mov_imm', 'alu_imm'):
        if op == 'mov_imm':
            width, dest, value = args
            instruction = 'mov'
        else:
            instruction, width, dest, value = args
            require(instruction in ('add', 'or', 'sub', 'cmp'), 'Unsupported immediate operation')
        return normalized(instruction, [register(dest, width), ('imm', value)])
    if op == 'inc':
        width, dest = args
        return normalized('inc', [register(dest, width)])
    if op in ('load', 'store', 'lea'):
        width, name, base, index, disp = args
        r, m = register(name, width), memory(None if op == 'lea' else width, base, index, disp)
        return normalized('lea' if op == 'lea' else 'mov', [m, r] if op == 'store' else [r, m])
    if op in ('store_imm', 'cmp_mem_imm'):
        width, base, index, disp, value = args
        return normalized('mov' if op == 'store_imm' else 'cmp',
                          [memory(width, base, index, disp), ('imm', value)])
    if op == 'lea_label':
        dest, label = args
        return 'lea', (register(dest, 64), ('label_address', label))
    if op in ('push', 'pop'):
        require(len(args) == 1, 'Invalid stack instruction')
        return op, (register(args[0], 64),)
    if op == 'jcc':
        condition, label = args
        require(condition in CC, 'Unsupported condition')
        return 'j' + CC[condition], (('label_address', label),)
    if op in ('call', 'jmp'):
        require(len(args) == 1, 'Invalid control transfer')
        return op, (('label_address', args[0]),)
    if op in ('syscall', 'ret'):
        require(not args, 'Unexpected no-operand arguments')
        return op, ()
    raise ReviewError('Unsupported PROGRAM operation: ' + str(op))


def assembly_rows(raw):
    """Parse the independent text oracle; never run an assembler."""
    constants, rows = {}, []
    text = re.sub(r'/\*.*?\*/', '', raw.decode('utf-8'), flags=re.S)
    for number, original in enumerate(text.splitlines(), 1):
        line = original.split('#', 1)[0].strip()
        if not line:
            continue
        if line.startswith(('.intel_syntax ', '.global ')) or line == '.text':
            continue
        if line.startswith('.equ '):
            name, value = line[5:].split(',', 1)
            require(name.strip() not in constants, 'Duplicate assembly constant')
            constants[name.strip()] = numeric(value.strip(), constants)
            continue
        if line.startswith('policy_hole:'):
            require(line.split(':', 1)[1].strip() == '.long 0'
                    and rows and rows[-1] == ('data', b'\xe8'), 'Unexpected policy call placeholder')
            rows[-1] = ('call', (('label_address', '_policy'),))
            continue
        if ':' in line:
            label, line = line.split(':', 1)
            require(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', label) is not None, 'Invalid assembly label')
            rows.append(('label', label))
            line = line.strip()
            if not line:
                continue
        if line.startswith('.byte '):
            values = [numeric(value.strip(), constants) for value in line[6:].split(',')]
            require(all(0 <= value < 256 for value in values), 'Invalid assembly data')
            rows.append(('data', bytes(values)))
            continue
        require(not line.startswith('.'), 'Unhandled assembly directive at line ' + str(number))
        parts = line.split(None, 1)
        op = parts[0].lower()
        args = [value.strip() for value in parts[1].split(',')] if len(parts) > 1 else []
        if op in ('jmp', 'call') or op.startswith('j'):
            require(len(args) == 1 and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', args[0]), 'Invalid assembly branch')
            if op not in ('jmp', 'call'):
                require(op[1:] in CC, 'Unsupported assembly branch condition')
                op = 'j' + CC[op[1:]]
            rows.append((op, (('label_address', args[0]),)))
            continue
        if op == 'lea' and len(args) == 2:
            match = re.fullmatch(r'\[rip\s*\+\s*([A-Za-z_][A-Za-z0-9_]*)\]', args[1])
            if match:
                rows.append(('lea', (register(args[0]), ('label_address', match[1]))))
                continue
        require(op in ('mov', 'xor', 'cmp', 'test', 'sub', 'add', 'or', 'inc', 'lea',
                       'push', 'pop', 'ret', 'syscall'), 'Unsupported assembly instruction: ' + line)
        rows.append(normalized(op, [operand(value, constants) for value in args]))
    return rows, constants


def check_program(program, values, oracle_source=None):
    rows = [symbolic(row) for row in program]
    labels = [value for op, value in rows if op == 'label']
    require(labels and labels[0] == '_start' and len(set(labels)) == len(labels), 'Invalid label sequence')
    require('_policy' not in labels, 'The actual policy has a reserved external label')
    defined = set(labels) | {'_policy'}
    for op, operands in rows:
        if op not in ('label', 'data'):
            for item in operands:
                if item[0] == 'label_address':
                    require(item[1] in defined, 'Unknown target label: ' + item[1])
    if oracle_source is not None:
        require(sha(oracle_source) == values.get('ASSEMBLY_ORACLE_SHA256'), 'Assembly oracle SHA does not match PROGRAM provenance')
        oracle_rows, constants = assembly_rows(oracle_source)
        require(constants == values.get('ABI_CONSTANTS'), 'Assembly ABI constants differ')
        require(len(rows) == len(oracle_rows), 'PROGRAM/assembly row counts differ')
        for index, (expected, observed) in enumerate(zip(rows, oracle_rows)):
            require(expected == observed, 'PROGRAM/assembly semantic mismatch at row '
                    + str(index) + ': ' + repr((expected, observed)))
    return rows


def elf_layout(image, policy):
    require(len(image) >= ENTRY and policy, 'Short ELF or empty policy')
    require(image[:16] == b'\x7fELF\x02\x01\x01' + bytes(9), 'ELF identity differs')
    fields = struct.unpack_from('<HHIQQQIHHHHHH', image, 16)
    require(fields == (2, 62, 1, BASE + ENTRY, 64, 0, 0, 64, 56, 2, 0, 0, 0), 'Unexpected ELF header')
    headers = [struct.unpack_from('<IIQQQQQQ', image, 64 + index * 56) for index in range(2)]
    require(headers[0] == (1, 5, 0, BASE, BASE, len(image), len(image), 4096), 'LOAD segment differs')
    require(headers[1] == (0x6474e551, 6, 0, 0, 0, 0, 0, 16), 'GNU_STACK is not nonexecutable RW')
    require(not any(h[0] in (2, 3) or (h[1] & 3) == 3 for h in headers), 'Dynamic loader or W+X segment')
    policy_at = len(image) - len(policy)
    require(policy_at >= ENTRY and policy_at % 16 == 0, 'Policy placement is unaligned or overlaps ELF header')
    require(image[policy_at:] == policy, 'Embedded policy bytes differ')
    return policy_at, headers


def disassemble(path, objdump, start, stop):
    command = [str(objdump), '-D', '-b', 'binary', '-m', 'i386:x86-64', '-M', 'intel',
               '--wide', '--insn-width=16', '--adjust-vma=' + str(BASE),
               '--start-address=' + str(BASE + start), '--stop-address=' + str(BASE + stop), str(path)]
    result = subprocess.run(command, capture_output=True, text=True,
                            env={'PATH': '', 'LC_ALL': 'C'}, timeout=30, check=False)
    require(result.returncode == 0, 'objdump failed: ' + result.stderr)
    decoded = {}
    for line in result.stdout.splitlines():
        match = re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)(\S.*)$', line)
        if not match:
            continue
        address = int(match[1], 16) - BASE
        raw = bytes.fromhex(match[2])
        text = re.sub(r'<[^>]*>', '', match[3].split('#', 1)[0]).strip()
        require(address not in decoded and raw, 'Repeated/empty disassembler record')
        decoded[address] = (raw, text)
    require(start in decoded, 'objdump did not decode the requested instruction boundary')
    return decoded, result.stdout


def decoded_instruction(text, offset, raw):
    parts = text.split(None, 1)
    op = parts[0].lower()
    args = [value.strip() for value in parts[1].split(',')] if len(parts) > 1 else []
    if op in ('jmp', 'call') or op.startswith('j'):
        require(len(args) == 1 and re.fullmatch(r'(?:0x)?[0-9a-f]+', args[0]), 'Unexpected branch operand: ' + text)
        if op not in ('jmp', 'call'):
            require(op[1:] in CC, 'Unexpected decoded branch condition')
            op = 'j' + CC[op[1:]]
        return op, (('address', int(args[0], 16)),)
    require(op in ('mov', 'movabs', 'xor', 'cmp', 'test', 'sub', 'add', 'or', 'inc',
                   'lea', 'push', 'pop', 'ret', 'retq', 'syscall'), 'Unexpected decoded instruction: ' + text)
    return normalized(op, [operand(value) for value in args])


def relative_target(expected, observed, offset, raw, long_only):
    op, operands = expected
    if op == 'lea':
        require(observed[0] == 'lea' and len(observed[1]) == 2 and observed[1][0] == operands[0], 'RIP LEA destination differs')
        mem = observed[1][1]
        require(mem[0] == 'mem' and mem[1] is None and mem[2] == (('rip', 1),), 'LEA is not RIP relative')
        require(len(raw) == 7 and raw[0] in (0x48, 0x4c) and raw[1] == 0x8d and (raw[2] & 0xc7) == 5, 'Unexpected RIP LEA encoding')
        delta = struct.unpack('<i', raw[-4:])[0]
        require(delta == mem[3], 'Decoded RIP displacement differs')
        return BASE + offset + len(raw) + delta, delta
    require(observed[0] == op and len(observed[1]) == 1 and observed[1][0][0] == 'address', 'Branch opcode/condition differs')
    near = ((op in ('call', 'jmp') and len(raw) == 5 and raw[0] == (0xe8 if op == 'call' else 0xe9)) or (op.startswith('j') and op != 'jmp' and len(raw) == 6 and raw[:2] == bytes((0x0f, 0x80 | CC_CODE[op[1:]]))))
    short = ((op == 'jmp' and len(raw) == 2 and raw[0] == 0xeb) or (op.startswith('j') and op != 'jmp' and len(raw) == 2 and raw[0] == (0x70 | CC_CODE[op[1:]])))
    require(near or (short and not long_only), 'Unexpected relative branch encoding')
    delta = struct.unpack('<i' if near else '<b', raw[-4:] if near else raw[-1:])[0]
    target = BASE + offset + len(raw) + delta
    require(observed[1][0][1] == target, 'Decoded branch address differs from actual bytes')
    return target, delta


def verify_image(path, image, policy, rows, objdump, *, require_long_branches):
    require(len(image) <= 1048576, 'Image exceeds original 1MiB output profile')
    policy_at, headers = elf_layout(image, policy)
    labels, records, references, data = {'_policy': policy_at}, [], [], []
    offset, decoded, listings = ENTRY, {}, []
    for index, expected in enumerate(rows):
        op, operands = expected
        if op == 'label':
            require(operands not in labels, 'Repeated image label')
            labels[operands] = offset
            continue
        if op == 'data':
            require(image[offset:offset + len(operands)] == operands, 'Data differs at row ' + str(index))
            data.append({'offset': offset, 'hex': operands.hex()})
            offset += len(operands)
            decoded = {}
            continue
        require(offset < policy_at, 'Transport overlaps compiled policy')
        if offset not in decoded:
            decoded, listing = disassemble(path, objdump, offset, policy_at)
            listings.append(sha(listing.encode()))
        raw, text = decoded[offset]
        require(1 <= len(raw) <= 15 and image[offset:offset + len(raw)] == raw, 'Disassembler bytes differ from captured image')
        observed = decoded_instruction(text, offset, raw)
        special = [item for item in operands if item[0] == 'label_address']
        if special:
            require(len(special) == 1, 'Multiple targets in one instruction')
            target, delta = relative_target(expected, observed, offset, raw, require_long_branches)
            references.append({'row': index, 'offset': offset, 'label': special[0][1], 'target': target, 'kind': op, 'encoded_bytes': len(raw), 'displacement': delta})
        else:
            require(observed == expected, 'Instruction mismatch at row ' + str(index) + ': ' + repr((expected, observed, text)))
        records.append({'row': index, 'offset': offset, 'bytes': raw.hex(), 'decoded': text, 'semantics': observed})
        offset += len(raw)
    require(labels.get('_start') == ENTRY, '_start differs from ELF entry')
    require(0 <= policy_at - offset <= 15 and image[offset:policy_at] == bytes(policy_at - offset), 'Nonzero or excessive policy padding')
    for reference in references:
        require(reference['target'] == BASE + labels[reference['label']], 'Resolved label target differs: ' + repr(reference))
    require(path.read_bytes() == image, 'ELF changed during disassembly')
    return {'image_sha256': sha(image), 'image_bytes': len(image), 'policy_sha256': sha(policy),
            'policy_offset': policy_at, 'transport_end': offset, 'padding_bytes': policy_at - offset,
            'instruction_count': len(records), 'labels': labels, 'references': references,
            'data': data, 'program_headers': headers, 'instructions': records,
            'objdump_listing_sha256': listings, 'all_instructions_and_targets_match': True,
            'all_policy_bytes_match': True, 'padding_zero': True, 'no_dynamic_or_wx': True}


def build_custody(raw, image, policy, source_name, source_hash):
    report = json.loads(raw)
    require(report.get('executable_sha256') == sha(image), 'Build report image hash differs')
    require(report.get('policy_image_sha256') == sha(policy), 'Build report policy hash differs')
    bound = [v for k, v in report.get('application_inputs', {}).items() if Path(k).name == source_name]
    require(len(bound) == 1 and bound[0].get('sha256') == source_hash, 'Build report source binding differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('program', 'assembly-oracle', 'image', 'policy-image', 'build-report',
                 'oracle-image', 'oracle-policy-image', 'oracle-build-report', 'objdump', 'output'):
        parser.add_argument('--' + name, type=Path, required=name in ('program', 'assembly-oracle', 'output'))
    parser.add_argument('--source-only', action='store_true')
    args = parser.parse_args()
    require(args.source_only or (args.image and args.policy_image), 'ELF and policy required unless source-only')
    require(not args.source_only or not any((args.image, args.policy_image, args.oracle_image)), 'Source-only cannot include images')
    require(not args.oracle_image or args.oracle_policy_image, 'Oracle requires its actual policy image')
    require(not args.output.exists(), 'Review output already exists')
    paths = [p.resolve() for p in (args.program, args.assembly_oracle, args.image, args.policy_image,
             args.build_report, args.oracle_image, args.oracle_policy_image, args.oracle_build_report) if p]
    pins = {p: p.read_bytes() for p in paths}
    read = lambda p: pins[p.resolve()]
    program, values = load_program(read(args.program))
    rows = check_program(program, values, read(args.assembly_oracle))
    report = {'schema': 'heptabao.journal_transport_independent_review.v1',
              'source_program_matches_assembly': True, 'program_rows': len(rows),
              'inputs': {str(p): {'bytes': len(b), 'sha256': sha(b)} for p, b in pins.items()},
              'executable_executed': False, 'compiler_run': False, 'assembler_run': False,
              'encoder_imported': False, 'source_only': args.source_only}
    if not args.source_only:
        objdump = (args.objdump or Path(shutil.which('objdump') or '/usr/bin/objdump')).resolve()
        objdump_raw = objdump.read_bytes()
        report['objdump'] = {'path': str(objdump), 'sha256': sha(objdump_raw)}
        report['hia'] = verify_image(args.image.resolve(), read(args.image), read(args.policy_image), rows, objdump, require_long_branches=True)
        if args.build_report:
            build_custody(read(args.build_report), read(args.image), read(args.policy_image), args.program.name, sha(read(args.program)))
        if args.oracle_image:
            require(read(args.oracle_policy_image) == read(args.policy_image), 'Oracle policy bytes differ')
            report['assembly_oracle'] = verify_image(args.oracle_image.resolve(), read(args.oracle_image), read(args.oracle_policy_image), rows, objdump, require_long_branches=False)
            if args.oracle_build_report:
                build_custody(read(args.oracle_build_report), read(args.oracle_image), read(args.oracle_policy_image), args.assembly_oracle.name, sha(read(args.assembly_oracle)))
        require(objdump.read_bytes() == objdump_raw, 'objdump binary changed during review')
    require(all(p.read_bytes() == b for p, b in pins.items()), 'Review source/image drift')
    report['source_and_image_custody_unchanged'] = True
    report['qualified_new_native_io_profile_claimed'] = False
    with args.output.open('x') as stream:
        json.dump(report, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(json.dumps({'review': str(args.output.resolve()), 'bytes': args.output.stat().st_size,
                      'sha256': sha(args.output.read_bytes()), 'source_only': args.source_only,
                      'instructions': report.get('hia', {}).get('instruction_count')}))


if __name__ == '__main__':
    main()


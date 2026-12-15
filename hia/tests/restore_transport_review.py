"""Independently decode the two-image restore ELF and every relocation.

The existing diagnostic operand grammar is shared; no encoder is imported.
This checks a separately authored assembly oracle, all instructions, both
external image labels, both exact images and both padding gaps. It never
compiles, assembles, links or executes the emitted ELF.
"""
from pathlib import Path
import argparse
import json
import shutil
import struct

from hia.tests import journal_transport_review as grammar

BASE, ENTRY = 0x400000, 176
EXTERNAL = ('_policy', '_restore_policy')
require, sha, load_program = grammar.require, grammar.sha, grammar.load_program


def check_program(program, values, oracle_source=None):
    rows = [grammar.symbolic(row) for row in program]
    labels = [value for op, value in rows if op == 'label']
    require(labels and labels[0] == '_start' and len(labels) == len(set(labels)),
            'Invalid restore label sequence')
    require(not set(labels).intersection(EXTERNAL), 'Reserved external label defined in transport')
    defined = set(labels) | set(EXTERNAL)
    for op, operands in rows:
        if op not in ('label', 'data'):
            for item in operands:
                if item[0] == 'label_address':
                    require(item[1] in defined, 'Unknown restore target: ' + item[1])
    if oracle_source is not None:
        require(sha(oracle_source) == values.get('ASSEMBLY_ORACLE_SHA256'),
                'Restore assembly SHA differs from PROGRAM provenance')
        oracle, constants = grammar.assembly_rows(oracle_source)
        require(constants == values.get('ABI_CONSTANTS'), 'Restore assembly ABI differs')
        require(len(rows) == len(oracle), 'Restore PROGRAM/assembly row counts differ')
        for index, (expected, observed) in enumerate(zip(rows, oracle)):
            require(expected == observed, 'Restore PROGRAM/assembly mismatch at row '
                    + str(index) + ': ' + repr((expected, observed)))
    return rows


def elf_layout(image, journal_policy, restore_policy):
    require(type(image) is bytes and ENTRY < len(image) <= 1048576,
            'Truncated restore ELF or image over the fixed 1 MiB profile')
    require(type(journal_policy) is bytes and type(restore_policy) is bytes
            and journal_policy and restore_policy, 'Two nonempty policy images required')
    require(image[:16] == b'\x7fELF\x02\x01\x01' + bytes(9), 'Restore ELF identity differs')
    fields = struct.unpack_from('<HHIQQQIHHHHHH', image, 16)
    require(fields == (2, 62, 1, BASE + ENTRY, 64, 0, 0, 64, 56, 2, 0, 0, 0),
            'Unexpected restore ELF header')
    headers = [struct.unpack_from('<IIQQQQQQ', image, 64 + index * 56) for index in range(2)]
    require(headers[0] == (1, 5, 0, BASE, BASE, len(image), len(image), 4096),
            'Restore LOAD segment differs')
    require(headers[1] == (0x6474e551, 6, 0, 0, 0, 0, 0, 16),
            'Restore GNU_STACK is not nonexecutable RW')
    require(not any(h[0] in (2, 3) or (h[1] & 3) == 3 for h in headers),
            'Restore ELF has dynamic loading or W+X')
    restore_at = len(image) - len(restore_policy)
    journal_at = restore_at - ((len(journal_policy) + 15) & ~15)
    journal_end = journal_at + len(journal_policy)
    require(ENTRY < journal_at <= journal_end <= restore_at
            and journal_at % 16 == 0 and restore_at % 16 == 0, 'Policy placement differs')
    require(image[journal_at:journal_end] == journal_policy, 'Journal policy bytes differ')
    require(image[restore_at:] == restore_policy, 'Restore policy bytes differ')
    require(0 <= restore_at - journal_end <= 15
            and image[journal_end:restore_at] == bytes(restore_at - journal_end),
            'Nonzero or excessive inter-image padding')
    return journal_at, restore_at, headers


def verify_image(path, image, journal_policy, restore_policy, rows, objdump,
                 *, require_long_branches=True):
    journal_at, restore_at, headers = elf_layout(image, journal_policy, restore_policy)
    labels = {'_policy': journal_at, '_restore_policy': restore_at}
    records, references, data, listings = [], [], [], []
    offset, decoded = ENTRY, {}
    for index, expected in enumerate(rows):
        op, operands = expected
        if op == 'label':
            require(operands not in labels, 'Repeated restore image label')
            labels[operands] = offset
            continue
        if op == 'data':
            require(offset + len(operands) <= journal_at
                    and image[offset:offset + len(operands)] == operands,
                    'Restore data differs at row ' + str(index))
            data.append({'offset': offset, 'hex': operands.hex()})
            offset += len(operands)
            decoded = {}
            continue
        require(offset < journal_at, 'Restore transport overlaps the journal policy')
        if offset not in decoded:
            decoded, listing = grammar.disassemble(path, objdump, offset, journal_at)
            listings.append(sha(listing.encode()))
        raw, text = decoded[offset]
        require(1 <= len(raw) <= 15 and offset + len(raw) <= journal_at
                and image[offset:offset + len(raw)] == raw, 'Restore decoder bytes differ')
        observed = grammar.decoded_instruction(text, offset, raw)
        special = [item for item in operands if item[0] == 'label_address']
        if special:
            require(len(special) == 1, 'Multiple restore targets in one instruction')
            target, delta = grammar.relative_target(expected, observed, offset, raw, require_long_branches)
            references.append({'row': index, 'offset': offset, 'label': special[0][1],
                               'target': target, 'kind': op, 'encoded_bytes': len(raw),
                               'displacement': delta})
        else:
            require(observed == expected, 'Restore instruction mismatch at row ' + str(index)
                    + ': ' + repr((expected, observed, text)))
        records.append({'row': index, 'offset': offset, 'bytes': raw.hex(),
                        'decoded': text, 'semantics': observed})
        offset += len(raw)
    require(labels.get('_start') == ENTRY, 'Restore entry label differs from ELF')
    require(0 <= journal_at - offset <= 15
            and image[offset:journal_at] == bytes(journal_at - offset),
            'Nonzero or excessive transport-to-policy padding')
    for reference in references:
        require(reference['target'] == BASE + labels[reference['label']],
                'Resolved restore target differs: ' + repr(reference))
    calls = {label: sum(r['kind'] == 'call' and r['label'] == label for r in references)
             for label in EXTERNAL}
    require(all(calls.values()), 'A compiled policy entry is never called')
    require(Path(path).read_bytes() == image, 'Restore ELF changed during disassembly')
    return {'image_sha256': sha(image), 'image_bytes': len(image),
            'policy_sha256': sha(journal_policy), 'restore_policy_sha256': sha(restore_policy),
            'policy_offset': journal_at, 'restore_policy_offset': restore_at,
            'transport_end': offset, 'padding_bytes': journal_at - offset,
            'inter_image_padding_bytes': restore_at - journal_at - len(journal_policy),
            'instruction_count': len(records), 'labels': labels, 'references': references,
            'external_policy_calls': calls, 'data': data, 'program_headers': headers,
            'instructions': records, 'objdump_listing_sha256': listings,
            'all_instructions_and_targets_match': True, 'all_policy_bytes_match': True,
            'both_padding_gaps_zero': True, 'no_dynamic_or_wx': True, 'executable_executed': False}


def build_custody(raw, image, journal_policy, restore_policy, source_name, source_hash):
    report = json.loads(raw)
    require(report.get('schema') == 'heptabao.hia.journal-restore-session-build.v1'
            and report.get('status') == 'NATIVE_JOURNAL_RESTORE_SESSION_BUILT',
            'Missing ordinary two-image build report')
    require(report.get('executable_sha256') == sha(image), 'Restore build ELF hash differs')
    require(report.get('policy_image_sha256') == sha(journal_policy), 'Journal policy hash differs')
    require(report.get('restore_policy_image_sha256') == sha(restore_policy), 'Restore policy hash differs')
    for key, policy in (('policy_compile', journal_policy), ('restore_policy_compile', restore_policy)):
        receipt = report.get(key, {})
        require(receipt.get('produced_sha256') == sha(policy)
                and type(receipt.get('produced_bytes')) is int
                and receipt['produced_bytes'] == len(policy), 'Compiled receipt differs: ' + key)
    bound = [v for k, v in report.get('application_inputs', {}).items() if Path(k).name == source_name]
    require(len(bound) == 1 and bound[0].get('sha256') == source_hash,
            'Restore build symbolic-source binding differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('program', 'assembly-oracle', 'image', 'policy-image',
                 'restore-policy-image', 'build-report', 'objdump', 'output'):
        parser.add_argument('--' + name, type=Path,
                            required=name in ('program', 'assembly-oracle', 'output'))
    parser.add_argument('--source-only', action='store_true')
    args = parser.parse_args()
    require(args.source_only or (args.image and args.policy_image and args.restore_policy_image),
            'Two policy images and ELF required unless source-only')
    require(not args.source_only or not any((args.image, args.policy_image, args.restore_policy_image)),
            'Source-only review cannot include images')
    require(not args.output.exists(), 'Restore review output already exists')
    paths = [p.resolve() for p in (args.program, args.assembly_oracle, args.image,
             args.policy_image, args.restore_policy_image, args.build_report,
             Path(__file__), Path(grammar.__file__)) if p]
    pins = {p: p.read_bytes() for p in paths}
    read = lambda p: pins[p.resolve()]
    program, values = load_program(read(args.program))
    rows = check_program(program, values, read(args.assembly_oracle))
    report = {'schema': 'heptabao.restore_transport_independent_review.v2',
              'source_program_matches_assembly': True, 'program_rows': len(rows),
              'inputs': {str(p): {'bytes': len(b), 'sha256': sha(b)} for p, b in pins.items()},
              'executable_executed': False, 'compiler_run': False, 'assembler_run': False,
              'encoder_imported': False, 'source_only': args.source_only}
    if not args.source_only:
        objdump = (args.objdump or Path(shutil.which('objdump') or '/usr/bin/objdump')).resolve()
        objdump_raw = objdump.read_bytes()
        report['objdump'] = {'path': str(objdump), 'sha256': sha(objdump_raw)}
        report['hia'] = verify_image(args.image.resolve(), read(args.image), read(args.policy_image),
                                     read(args.restore_policy_image), rows, objdump)
        if args.build_report:
            build_custody(read(args.build_report), read(args.image), read(args.policy_image),
                          read(args.restore_policy_image), args.program.name, sha(read(args.program)))
        require(objdump.read_bytes() == objdump_raw, 'Diagnostic decoder changed during review')
    require(all(p.read_bytes() == raw for p, raw in pins.items()), 'Restore source/image drift')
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

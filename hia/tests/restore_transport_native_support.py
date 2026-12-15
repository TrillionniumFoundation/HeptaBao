"""Observe the actual two-image packer under unchanged native child limits.

Runs only the pinned packer image, never the resulting restore executable.
The private child preserves the original native loader/ABI/limits and adds
full workspace identity observations. No compiler or assembler is invoked.
"""
from pathlib import Path
import hashlib
import json
import shutil
import struct
import subprocess
import sys

from hia.tests import restore_transport_review as review


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def observe_group(build_root, output, expected_build_sha256, group, observations):
    """Run one disjoint group of 69 actual-native two-image packet controls."""
    root, output = Path(build_root).resolve(), Path(output).resolve()
    child = Path(__file__).with_name('journal_transport_observer_child.py')
    paths = [root / n for n in ('build.json', 'transport.image.bin', 'policy.image.bin', 'restore-policy.image.bin', 'heptabao-journal-restore')]
    paths += [child, Path(__file__).resolve()]
    pins = {path: path.read_bytes() for path in paths}
    require(sha(pins[root / 'build.json']) == expected_build_sha256, 'Build receipt identity changed')
    build = json.loads(pins[root / 'build.json'])
    encoder, policy, restore, executable = (pins[root / n] for n in ('transport.image.bin', 'policy.image.bin', 'restore-policy.image.bin', 'heptabao-journal-restore'))
    require(sha(encoder) == build['transport_image_sha256'], 'Packer image identity changed')
    require(sha(policy) == build['policy_image_sha256'], 'Policy image identity changed')
    require(sha(restore) == build['restore_policy_image_sha256'], 'Restore policy image identity changed')
    require(sha(executable) == build['executable_sha256'], 'Reference ELF identity changed')
    require(build.get('schema') == 'heptabao.hia.journal-restore-session-build.v1'
            and build.get('status') == 'NATIVE_JOURNAL_RESTORE_SESSION_BUILT', 'Ordinary two-image build required')
    matches = [Path(p).resolve() for p in build['application_inputs']
               if Path(p).name == 'durable_restore_transport_program.py']
    require(len(matches) == 1, 'Ambiguous restore PROGRAM binding')
    program_path = matches[0]
    oracle = Path(__file__).with_name('fixtures') / 'restore_transport_oracle.S'
    objdump = Path(shutil.which('objdump') or '/usr/bin/objdump').resolve()
    pins.update({p: p.read_bytes() for p in (program_path, oracle, objdump,
        Path(review.__file__).resolve(), Path(review.grammar.__file__).resolve())})
    program, values = review.load_program(pins[program_path])
    rows = review.check_program(program, values, pins[oracle])
    review.build_custody(pins[root / 'build.json'], executable, policy, restore,
                         program_path.name, sha(pins[program_path]))
    work = build['authoring']['work_bytes']
    need, bound = len(executable), build['authoring']['conservative_code_end_bound']
    magic = int.from_bytes(b'HIAJRM02', 'little')
    packet = lambda first, second: struct.pack('<QQQ', magic, len(first), len(second)) + first + second
    frame = packet(policy, restore)
    invalid, capacity = 0xffffffff, 0xfffffffe
    cases = [(f'short-header-{size}', frame[:size], need + 37, work + 31, invalid, policy, restore)
             for size in range(24)]
    malformed = [
        ('wrong-magic', bytes([frame[0] ^ 1]) + frame[1:]),
        ('old-single-image-magic', b'HIAJRN01' + frame[8:]),
        ('both-empty', struct.pack('<QQQ', magic, 0, 0)),
        ('first-empty', struct.pack('<QQQ', magic, 0, len(restore)) + restore),
        ('second-empty', struct.pack('<QQQ', magic, len(policy), 0) + policy),
        ('first-u64max', struct.pack('<QQQ', magic, (1 << 64) - 1, 1) + b'x'),
        ('second-u64max', struct.pack('<QQQ', magic, 1, (1 << 64) - 1) + b'x'),
        ('both-overflow', struct.pack('<QQQ', magic, (1 << 64) - 1, (1 << 64) - 1) + b'x'),
        ('first-over-bound', struct.pack('<QQQ', magic, (1 << 20) + 1, 1) + b'x'),
        ('second-over-bound', struct.pack('<QQQ', magic, 1, (1 << 20) + 1) + b'x'),
        ('missing-final-byte', frame[:-1]), ('trailing-byte', frame + b'x'),
        ('declared-short', struct.pack('<QQQ', magic, len(policy) - 1, len(restore)) + frame[24:]),
        ('declared-long', struct.pack('<QQQ', magic, len(policy) + 1, len(restore)) + frame[24:]),
    ]
    cases += [(name, data, need + 37, work + 31, invalid, policy, restore) for name, data in malformed]
    cases += [('invalid-before-zero-capacity', b'', 0, 0, invalid, policy, restore)]
    cases += [(name, frame, out_size, work_size, capacity, policy, restore)
              for name, out_size, work_size in (
        ('output-zero', 0, work), ('output-one', 1, work), ('output-header-short', 175, work),
        ('output-code-bound', bound, work), ('output-one-short', need - 1, work),
        ('work-zero', need, 0), ('work-one', need, 1), ('work-one-short', need, work - 1),
        ('both-one-short', need - 1, work - 1), ('profile-output-zero-work', 1 << 20, 0))]
    cases += [('maximum-input-cannot-fit-elf', packet(b'x', bytes((1 << 20) - 25)),
               1 << 20, work, capacity, policy, restore)]
    cases += [(name, frame, out_size, work_size, need, policy, restore)
              for name, out_size, work_size in (
        ('success-reference', 1 << 20, 4096), ('success-exact-capacity', need, work),
        ('success-tail-canaries', need + 37, work + 31))]
    journal_at = build['layout']['policy_image_offset']
    variants = [('success-reversed-distinct-images', restore, policy)]
    variants += [(f'success-alignment-{padding}', policy + bytes(padding), restore)
                 for padding in range(1, 16)]
    for name, first, second in variants:
        count = ((journal_at + len(first) + 15) & ~15) + len(second)
        cases.append((name, packet(first, second), 1 << 20, work + 31, count, first, second))
    require(group in ('rejections', 'success'), 'Unknown native observation group')
    selected = [(index, case) for index, case in enumerate(cases)
                if (case[4] not in (invalid, capacity)) == (group == 'success')]
    require(not output.exists(), 'Observation output directory already exists')
    output.mkdir(mode=0o700)
    passed = []
    for index, (name, source, out_size, work_size, expected, first, second) in selected:
        source_path, output_path = output / (name + '.input.bin'), output / (name + '.output.bin')
        source_path.write_bytes(source)
        initial = (bytes(range(256)) * ((out_size + 255) // 256))[:out_size]
        fill = (53 + index * 17) & 255
        request = {'format': 'flat-x86-64', 'image': str(root / 'transport.image.bin'),
                   'image_sha256': sha(encoder), 'source': str(source_path), 'source_sha256': sha(source),
                   'capacity': out_size, 'workspace_size': work_size, 'workspace_fill': fill,
                   'workspace_observe_prefix': work if expected not in (invalid, capacity) else 0,
                   'output': str(output_path), 'output_initial_hex': initial.hex()}
        request_path = output / (name + '.request.json')
        request_path.write_text(json.dumps(request, sort_keys=True) + '\n')
        run = subprocess.run([sys.executable, '-I', '-S', '-B', str(child), str(request_path)],
            capture_output=True, text=True, env={'PATH': '', 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'}, timeout=3)
        (output / (name + '.stdout.log')).write_text(run.stdout)
        (output / (name + '.stderr.log')).write_text(run.stderr)
        require(run.returncode == 0, name + ': native child failed: ' + run.stderr[-2000:])
        receipt = json.loads(run.stdout)
        require(receipt['status'] == 'returned' and type(receipt['abi_status']) is int
                and receipt['abi_status'] == 0 and type(receipt['core_u32']) is int
                and receipt['core_u32'] == expected and receipt.get('result_u64') == expected,
                name + ': unexpected native return: ' + repr(receipt))
        observed = output_path.read_bytes()
        require(len(observed) == out_size and receipt['source_unchanged'] is True, name + ': input/extent changed')
        require(receipt['forbidden_compiler_modules_loaded'] == [], name + ': compiler module loaded')
        require(receipt['workspace_observed_bytes'] == work_size, name + ': incomplete work observation')
        require(receipt['source_sha256'] == sha(source) and receipt['image_sha256'] == sha(encoder),
                name + ': image/input observation identity changed')
        require(receipt['output_sha256'] == sha(observed), name + ': output observation identity changed')
        workspace_before = sha(bytes([fill]) * work_size)
        diagnostic = None
        if expected in (invalid, capacity):
            require(observed == initial and receipt['output_unchanged'] is True, name + ': rejected output mutated')
            require(receipt['workspace_unchanged'] is True and receipt['workspace_sha256'] == workspace_before,
                    name + ': rejected workspace mutated')
        else:
            emitted = observed[:expected]
            if first == policy and second == restore:
                require(emitted == executable, name + ': successful ELF differs from admitted build')
            require(observed[expected:] == initial[expected:], name + ': successful output tail mutated')
            require(receipt['workspace_suffix_unchanged'] is True, name + ': workspace tail mutated')
            emitted_path = output / (name + '.emitted.elf')
            emitted_path.write_bytes(emitted)
            emitted_path.chmod(0o400)
            decoded = review.verify_image(emitted_path, emitted, first, second, rows, objdump)
            diagnostic = {key: decoded[key] for key in ('image_sha256', 'image_bytes',
                'instruction_count', 'policy_offset', 'restore_policy_offset', 'padding_bytes',
                'inter_image_padding_bytes', 'external_policy_calls',
                'all_instructions_and_targets_match', 'all_policy_bytes_match',
                'both_padding_gaps_zero', 'no_dynamic_or_wx')}
            diagnostic['full_review_sha256'] = sha((json.dumps(decoded, sort_keys=True) + '\n').encode())
        require(all(path.read_bytes() == raw for path, raw in pins.items()), name + ': bound artifact changed')
        passed.append({'name': name, 'source_bytes': len(source), 'output_capacity': out_size,
            'workspace_bytes': work_size, 'expected_u32': expected, 'actual_u32': receipt['core_u32'],
            'source_sha256': sha(source), 'output_before_sha256': sha(initial),
            'output_after_sha256': sha(observed), 'workspace_before_sha256': workspace_before,
            'workspace_after_sha256': receipt['workspace_sha256'],
            'output_unchanged': receipt['output_unchanged'], 'workspace_unchanged': receipt['workspace_unchanged'],
            'workspace_tail_unchanged': receipt['workspace_suffix_unchanged'],
            'source_unchanged': receipt['source_unchanged'], 'native_elapsed_ns': receipt['native_elapsed_ns'],
            'receipt_path': str(output / (name + '.stdout.log')),
            'independent_disassembly': diagnostic, 'emitted_elf_executed': False})
        passed[-1].update(backend='cold-compiled-flat-x86-64', entry='durable_restore_transport_pack',
            group=group, native_call_returned=True, native_calls=1, returncode=run.returncode,
            image_sha256=sha(encoder), build_sha256=expected_build_sha256,
            native_receipt=receipt, receipt_sha256=sha(run.stdout.encode()))
        observations.append(dict(passed[-1]))
    report = {'schema': 'heptabao.restore-packer-admission-review.v2', 'status': 'pass',
        'scope': 'Actual pinned HIA native packer calls; no execution of the produced restore ELF',
        'native_calls': len(selected), 'malformed_refusals': sum(c[4] == invalid for _, c in selected),
        'capacity_refusals': sum(c[4] == capacity for _, c in selected),
        'successful_exact_elf_emissions': sum(c[4] not in (invalid, capacity) for _, c in selected),
        'derived_alignment_images_are_opaque_inputs': True,
        'all_successful_packets_independently_decoded': True,
        'original_child_sha256': '1d298396e97b6d362bcd51121eff1d2f411305133fadb1c974477b2dd9052c29',
        'private_observer_change': 'Adds full workspace SHA256, identity, suffix and extent observations only',
        'limits_unchanged': {'child_cpu_seconds': 10, 'address_bytes': 256 << 20,
            'stack_bytes': 8 << 20, 'file_bytes': 16 << 20, 'open_files': 32,
            'core_dumpable': False, 'source_output_workspace_max': 1 << 20},
        'per_call_parent_timeout_seconds': 3, 'compiler_or_assembler_invocations': 0,
        'required_work_bytes': work, 'reference_elf_bytes': need,
        'bound_artifacts': [{'path': str(path), 'bytes': len(raw), 'sha256': sha(raw)} for path, raw in pins.items()],
        'observations': passed, 'group': group}
    report_path = output / 'review.json'
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report

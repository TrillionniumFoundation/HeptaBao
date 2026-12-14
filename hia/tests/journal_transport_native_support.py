"""Observe rejection atomicity in the actual cold-compiled journal packer.

Runs only the pinned packer image, never the resulting journal executable.
The private child preserves the original native loader/ABI/limits and adds
full workspace identity observations. No compiler or assembler is invoked.
"""
from pathlib import Path
import hashlib
import json
import struct
import subprocess
import sys


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def observe_group(build_root, output, expected_build_sha256, group, observations):
    """Run one disjoint group of the 23 original actual-native packet cases."""
    root, output = Path(build_root).resolve(), Path(output).resolve()
    child = Path(__file__).with_name('journal_transport_observer_child.py')
    paths = [root / n for n in ('build.json', 'transport.image.bin', 'policy.image.bin', 'heptabao-journal')]
    paths += [child, Path(__file__).resolve()]
    pins = {path: path.read_bytes() for path in paths}
    require(sha(pins[root / 'build.json']) == expected_build_sha256, 'Build receipt identity changed')
    build = json.loads(pins[root / 'build.json'])
    encoder, policy, executable = (pins[root / n] for n in ('transport.image.bin', 'policy.image.bin', 'heptabao-journal'))
    require(sha(encoder) == build['transport_image_sha256'], 'Packer image identity changed')
    require(sha(policy) == build['policy_image_sha256'], 'Policy image identity changed')
    require(sha(executable) == build['executable_sha256'], 'Reference ELF identity changed')
    work = build['authoring']['work_bytes']
    need, bound = len(executable), build['authoring']['conservative_code_end_bound']
    magic = int.from_bytes(b'HIAJRN01', 'little')
    packet = struct.pack('<QQ', magic, len(policy)) + policy
    invalid, capacity = 0xffffffff, 0xfffffffe
    cases = [(n, value, need + 19, work + 31, invalid) for n, value in (
        ('empty', b''), ('short-magic', b'HIA'), ('short-header', packet[:15]),
        ('wrong-magic', bytes([packet[0] ^ 1]) + packet[1:]),
        ('zero-length', struct.pack('<QQ', magic, 0)),
        ('declared-short', struct.pack('<QQ', magic, len(policy) - 1) + policy),
        ('declared-long', struct.pack('<QQ', magic, len(policy) + 1) + policy),
        ('declared-u64max', struct.pack('<QQ', magic, (1 << 64) - 1) + b'x'))]
    cases += [('invalid-before-zero-capacities', b'', 0, 0, invalid)]
    cases += [(name, packet, out_size, work_size, capacity) for name, out_size, work_size in (
        ('output-zero', 0, work), ('output-one', 1, work), ('output-header-short', 175, work),
        ('output-conservative-bound', bound, work), ('output-one-short', need - 1, work),
        ('work-zero', need, 0), ('work-one', need, 1), ('work-one-short', need, work - 1),
        ('both-one-short', need - 1, work - 1), ('large-output-zero-work', 1 << 20, 0))]
    maximum_packet = struct.pack('<QQ', magic, (1 << 20) - 16) + bytes((1 << 20) - 16)
    cases += [('exact-input-profile-output-short', maximum_packet, 1 << 20, work, capacity)]
    cases += [(name, packet, out_size, work_size, need) for name, out_size, work_size in (
        ('success-exact', need, work), ('success-tail-canaries', need + 37, work + 31),
        ('success-profile-output', 1 << 20, 4096))]
    require(group in ('rejections', 'success'), 'Unknown native observation group')
    selected = [(index, case) for index, case in enumerate(cases)
                if (case[-1] == need) == (group == 'success')]
    require(not output.exists(), 'Observation output directory already exists')
    output.mkdir(mode=0o700)
    passed = []
    for index, (name, source, out_size, work_size, expected) in selected:
        source_path, output_path = output / (name + '.input.bin'), output / (name + '.output.bin')
        source_path.write_bytes(source)
        initial = (bytes(range(256)) * ((out_size + 255) // 256))[:out_size]
        fill = (53 + index * 17) & 255
        request = {'format': 'flat-x86-64', 'image': str(root / 'transport.image.bin'),
                   'image_sha256': sha(encoder), 'source': str(source_path), 'source_sha256': sha(source),
                   'capacity': out_size, 'workspace_size': work_size, 'workspace_fill': fill,
                   'workspace_observe_prefix': work if expected == need else 0,
                   'output': str(output_path), 'output_initial_hex': initial.hex()}
        request_path = output / (name + '.request.json')
        request_path.write_text(json.dumps(request, sort_keys=True) + '\n')
        run = subprocess.run([sys.executable, '-I', '-S', '-B', str(child), str(request_path)],
            capture_output=True, text=True, env={'PATH': '', 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'}, timeout=3)
        (output / (name + '.stdout.log')).write_text(run.stdout)
        (output / (name + '.stderr.log')).write_text(run.stderr)
        require(run.returncode == 0, name + ': native child failed: ' + run.stderr[-2000:])
        receipt = json.loads(run.stdout)
        require(receipt['status'] == 'returned' and receipt['abi_status'] == 0 and receipt['core_u32'] == expected,
                name + ': unexpected native return: ' + repr(receipt))
        observed = output_path.read_bytes()
        require(len(observed) == out_size and receipt['source_unchanged'] is True, name + ': input/extent changed')
        require(receipt['forbidden_compiler_modules_loaded'] == [], name + ': compiler module loaded')
        require(receipt['workspace_observed_bytes'] == work_size, name + ': incomplete work observation')
        require(receipt['source_sha256'] == sha(source) and receipt['image_sha256'] == sha(encoder),
                name + ': image/input observation identity changed')
        require(receipt['output_sha256'] == sha(observed), name + ': output observation identity changed')
        workspace_before = sha(bytes([fill]) * work_size)
        if expected in (invalid, capacity):
            require(observed == initial and receipt['output_unchanged'] is True, name + ': rejected output mutated')
            require(receipt['workspace_unchanged'] is True and receipt['workspace_sha256'] == workspace_before,
                    name + ': rejected workspace mutated')
        else:
            require(observed[:need] == executable, name + ': successful ELF differs from admitted build')
            require(observed[need:] == initial[need:], name + ': successful output tail mutated')
            require(receipt['workspace_suffix_unchanged'] is True, name + ': workspace tail mutated')
        require(all(path.read_bytes() == raw for path, raw in pins.items()), name + ': bound artifact changed')
        passed.append({'name': name, 'source_bytes': len(source), 'output_capacity': out_size,
            'workspace_bytes': work_size, 'expected_u32': expected, 'actual_u32': receipt['core_u32'],
            'source_sha256': sha(source), 'output_before_sha256': sha(initial),
            'output_after_sha256': sha(observed), 'workspace_before_sha256': workspace_before,
            'workspace_after_sha256': receipt['workspace_sha256'],
            'output_unchanged': receipt['output_unchanged'], 'workspace_unchanged': receipt['workspace_unchanged'],
            'workspace_tail_unchanged': receipt['workspace_suffix_unchanged'],
            'source_unchanged': receipt['source_unchanged'], 'native_elapsed_ns': receipt['native_elapsed_ns'],
            'receipt_path': str(output / (name + '.stdout.log'))})
        passed[-1].update(backend='cold-compiled-flat-x86-64', entry='durable_journal_transport_pack',
            group=group, native_call_returned=True, native_calls=1, returncode=run.returncode,
            image_sha256=sha(encoder), build_sha256=expected_build_sha256,
            native_receipt=receipt, receipt_sha256=sha(run.stdout.encode()))
        observations.append(dict(passed[-1]))
    report = {'schema': 'heptabao.journal-packer-admission-review.v1', 'status': 'pass',
        'scope': 'Actual pinned HIA native packer calls; no execution of the produced journal ELF',
        'native_calls': len(selected), 'malformed_refusals': sum(c[-1] == invalid for _, c in selected),
        'capacity_refusals': sum(c[-1] == capacity for _, c in selected),
        'successful_exact_elf_emissions': sum(c[-1] == need for _, c in selected),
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

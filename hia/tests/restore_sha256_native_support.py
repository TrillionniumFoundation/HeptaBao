"""Check the exact HIA-emitted compression kernel with independent hash oracles.

This helper extracts an already independently decoded subroutine from the
ordinary HIA-produced ELF. It does not generate instructions. The unchanged
private native observer enforces the existing ABI, process bounds and 3-second
per-call deadline. Host hashing appears only in expected test values.
"""
from hashlib import sha256
import json
import math
from pathlib import Path
import shutil
import struct
import subprocess
import sys

from hia.tests import restore_transport_review as review

MASK = (1 << 32) - 1


def primes(count):
    values, candidate = [], 2
    while len(values) < count:
        if all(candidate % prime for prime in values if prime <= math.isqrt(candidate)):
            values.append(candidate)
        candidate += 1
    return values


def cube_root(value):
    low, high = 0, 1 << ((value.bit_length() + 2) // 3)
    while low + 1 < high:
        middle = (low + high) // 2
        if middle ** 3 <= value:
            low = middle
        else:
            high = middle
    return low


# Independent integer-root derivation from the SHA-256 prime definition.
# Production uses separately authored typed constants, not these values.
PRIMES = primes(64)
IV = tuple(math.isqrt(prime << 64) & MASK for prime in PRIMES[:8])
ROUND = tuple(cube_root(prime << 96) & MASK for prime in PRIMES)


def rotate(value, count):
    return ((value >> count) | (value << (32 - count))) & MASK


def reference_compress(data, state):
    if len(data) % 64:
        raise ValueError('Reference requires complete blocks')
    state = tuple(state)
    for offset in range(0, len(data), 64):
        schedule = list(struct.unpack('>16I', data[offset:offset + 64]))
        for index in range(16, 64):
            first, second = schedule[index - 15], schedule[index - 2]
            lower = rotate(first, 7) ^ rotate(first, 18) ^ (first >> 3)
            upper = rotate(second, 17) ^ rotate(second, 19) ^ (second >> 10)
            schedule.append((schedule[index - 16] + lower + schedule[index - 7] + upper) & MASK)
        a, b, c, d, e, f, g, h = state
        for constant, word in zip(ROUND, schedule):
            upper = rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25)
            first = (h + upper + ((e & f) ^ ((~e) & g)) + constant + word) & MASK
            lower = rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22)
            second = (lower + ((a & b) ^ (a & c) ^ (b & c))) & MASK
            a, b, c, d, e, f, g, h = (first + second) & MASK, a, b, c, (d + first) & MASK, e, f, g
        state = tuple((before + after) & MASK for before, after in zip(state, (a,b,c,d,e,f,g,h)))
    return state


def padding(body):
    return body + b'\x80' + bytes((55 - len(body)) % 64) + (len(body) * 8).to_bytes(8, 'big')


def observe_kernel(build_root, output, observations):
    """Execute actual extracted HIA code; preserve full outputs and receipts."""
    root, output = Path(build_root).resolve(), Path(output).resolve()
    require = review.require
    require(not output.exists(), 'Kernel observation output already exists')
    build_raw = (root / 'build.json').read_bytes()
    build = json.loads(build_raw)
    candidates = [Path(name).resolve() for name in build['application_inputs']
                  if Path(name).name == 'durable_restore_transport_program.py']
    require(len(candidates) == 1, 'Ambiguous scalar transport program')
    program_path = candidates[0]
    oracle = Path(__file__).with_name('fixtures') / 'restore_transport_oracle.S'
    child = Path(__file__).with_name('journal_transport_observer_child.py')
    objdump = Path(shutil.which('objdump') or '/usr/bin/objdump').resolve()
    paths = [root / name for name in ('build.json', 'heptabao-journal-restore',
             'policy.image.bin', 'restore-policy.image.bin')]
    paths += [program_path, oracle, child, objdump, Path(__file__).resolve(),
              Path(review.__file__).resolve(), Path(review.grammar.__file__).resolve()]
    pins = {path: path.read_bytes() for path in paths}
    program, values = review.load_program(pins[program_path])
    rows = review.check_program(program, values, pins[oracle])
    image = pins[root / 'heptabao-journal-restore']
    decoded = review.verify_image(root / 'heptabao-journal-restore', image,
        pins[root / 'policy.image.bin'], pins[root / 'restore-policy.image.bin'], rows, objdump)
    review.build_custody(build_raw, image, pins[root / 'policy.image.bin'],
        pins[root / 'restore-policy.image.bin'], program_path.name, sha256(pins[program_path]).hexdigest())
    start, end = decoded['labels']['sha256_compress_blocks'], decoded['labels']['read_exact']
    require(start < decoded['labels']['sha256_constants'] < end, 'Kernel constant placement differs')
    for edge in decoded['references']:
        if start <= edge['offset'] < end:
            require(review.BASE + start <= edge['target'] < review.BASE + end,
                    'Extracted kernel references code or data outside its reviewed extent')
    kernel = image[start:end]
    output.mkdir(mode=0o700)
    kernel_path = output / 'sha256-kernel.image.bin'
    kernel_path.write_bytes(kernel)
    kernel_path.chmod(0o400)
    kernel_sha = sha256(kernel).hexdigest()
    records = []

    def run(name, data, before, expected, status=0):
        source_path, out_path = output / (name + '.input.bin'), output / (name + '.output.bin')
        source_path.write_bytes(data)
        request = {'format': 'flat-x86-64', 'image': str(kernel_path), 'image_sha256': kernel_sha,
            'source': str(source_path), 'source_sha256': sha256(data).hexdigest(),
            'capacity': len(before), 'workspace_size': 1024, 'workspace_fill': 0x73,
            'output_initial_hex': before.hex(), 'output': str(out_path)}
        request_path = output / (name + '.request.json')
        request_path.write_text(json.dumps(request, sort_keys=True) + '\n')
        result = subprocess.run([sys.executable, '-I', '-S', '-B', str(child), str(request_path)],
            capture_output=True, env={'PATH': '', 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'}, timeout=3)
        (output / (name + '.stdout.log')).write_bytes(result.stdout)
        (output / (name + '.stderr.log')).write_bytes(result.stderr)
        require(result.returncode == 0, name + ': native child failed')
        receipt = json.loads(result.stdout)
        actual = out_path.read_bytes()
        require(receipt['status'] == 'returned' and receipt['result_u64'] == status
                and receipt['abi_status'] == 0 and receipt['core_u32'] == status,
                name + ': kernel status differs')
        require(actual == expected, name + ': exact chaining words or preserved tail differ')
        require(receipt['output_sha256'] == sha256(actual).hexdigest()
                and receipt['source_sha256'] == sha256(data).hexdigest()
                and receipt['image_sha256'] == kernel_sha, name + ': receipt binding differs')
        require(receipt['source_unchanged'] is True and receipt['workspace_unchanged'] is True
                and receipt['workspace_observed_bytes'] == 1024
                and receipt['workspace_sha256'] == sha256(bytes([0x73]) * 1024).hexdigest()
                and receipt['forbidden_compiler_modules_loaded'] == [], name + ': source/workspace changed')
        require(all(path.read_bytes() == raw for path, raw in pins.items())
                and kernel_path.read_bytes() == kernel, name + ': reviewed source/image changed')
        record = {'name': name, 'input_bytes': len(data), 'state_capacity': len(before),
            'expected_u32': status, 'exact_output_match': True, 'native_call_returned': True,
            'input_sha256': sha256(data).hexdigest(), 'output_sha256': sha256(actual).hexdigest(),
            'native_receipt': receipt, 'receipt_sha256': sha256(result.stdout).hexdigest(),
            'expected_state_sha256': sha256(expected).hexdigest(), 'native_calls': 1,
            'entry': 'sha256_compress_blocks', 'backend': 'HIA-symbolic-native-instructions'}
        records.append(record)
        observations.append(dict(record))
        return actual

    tail = bytes((i * 29 + 17) & 255 for i in range(31))
    bodies = [b'', b'abc', b'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq']
    bodies += [bytes((i * 13 + n) & 255 for i in range(n))
               for n in (55,56,63,64,65,119,120,127,128,129,1024,8192,65472)]
    for index, body in enumerate(bodies):
        data = padding(body)
        expected_words = reference_compress(data, IV)
        require(struct.pack('>8I', *expected_words) == sha256(body).digest(), 'Independent reference/hashlib mismatch')
        run('hash-vector-' + str(index), data, struct.pack('<8I', *IV) + tail,
            struct.pack('<8I', *expected_words) + tail)
    for blocks in (1,2,3,7,16,63,64,65,1024):
        data = bytes((i * 37 + blocks) & 255 for i in range(blocks * 64))
        state = tuple((0xfedcba98 * (i + 1) + blocks * 0x1234567) & MASK for i in range(8))
        expected = reference_compress(data, state)
        extra = b'' if blocks == 1024 else tail
        run('arbitrary-state-' + str(blocks), data, struct.pack('<8I', *state) + extra,
            struct.pack('<8I', *expected) + extra)
    initial = struct.pack('<8I', *IV) + tail
    for size in (0,1,63,65,127,65535,65537,1048576):
        run('invalid-length-' + str(size), bytes([0x56]) * size, initial, initial, 0xffffffff)
    for size in (0,1,31):
        run('invalid-state-' + str(size), bytes(64), initial[:size], initial[:size], 0xffffffff)
    body = b'a' * 1000000
    wire, state = padding(body), struct.pack('<8I', *IV) + tail
    for number, offset in enumerate(range(0, len(wire), 65536)):
        data = wire[offset:offset + 65536]
        expected = reference_compress(data, struct.unpack('<8I', state[:32]))
        state = run('million-a-batch-' + str(number), data, state, struct.pack('<8I', *expected) + tail)
    require(struct.pack('>8I', *struct.unpack('<8I', state[:32])) == sha256(body).digest(),
            'Million-a digest differs after actual chained native batches')
    report = {'schema': 'heptabao.restore-sha256-native-kernel.v1', 'status': 'PASS',
        'kernel_sha256': kernel_sha, 'kernel_bytes': len(kernel), 'kernel_elf_offset': start,
        'ordinary_build_sha256': sha256(build_raw).hexdigest(), 'executable_sha256': sha256(image).hexdigest(),
        'native_calls': len(records), 'valid_calls': sum(r['expected_u32'] == 0 for r in records),
        'atomic_invalid_calls': sum(r['expected_u32'] != 0 for r in records),
        'all_outputs_exact': True, 'all_inputs_workspaces_unchanged': True,
        'full_method_deadline_claimed': False, 'public_staged_restore_method_claimed': False,
        'host_hashing_scope': 'Independent expected test values only',
        'source_only_constant_oracle': 'Integer square/cube roots of first SHA-256 primes',
        'per_call_deadline_seconds': 3, 'existing_native_observer_unchanged': True,
        'bound_artifacts': {str(path): {'bytes': len(raw), 'sha256': sha256(raw).hexdigest()} for path,raw in pins.items()},
        'observations': records}
    (output / 'result.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report

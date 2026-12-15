"""Bounded component timing of an already reviewed HIA-emitted kernel.

No compiler/parser/encoder is loaded. This diagnostic reuses the fixed native
ABI and observer resource limits; it does not qualify filesystem exchanges.
"""
from pathlib import Path
from hashlib import sha256
import ctypes
import json
import mmap
import resource
import struct
import sys
import time

for kind, limit in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_CPU, 10),
                    (resource.RLIMIT_AS, 256 << 20), (resource.RLIMIT_STACK, 8 << 20),
                    (resource.RLIMIT_FSIZE, 16 << 20), (resource.RLIMIT_NOFILE, 32)):
    resource.setrlimit(kind, (limit, limit))
libc = ctypes.CDLL(None, use_errno=True)
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
libc.prctl.restype = ctypes.c_int
assert libc.prctl(4, 0, 0, 0, 0) == 0 and libc.prctl(3, 0, 0, 0, 0) == 0
path = Path(sys.argv[1])
image = path.read_bytes()
assert sha256(image).hexdigest() == '82e1249e6fb2704791892f6a9bba44fa95fe0a0088d91159d638e84a5720a5f9'
mapped = mmap.mmap(-1, len(image), prot=mmap.PROT_READ | mmap.PROT_WRITE)
mapped.write(image)
address = ctypes.addressof(ctypes.c_char.from_buffer(mapped))
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.mprotect.restype = ctypes.c_int
assert libc.mprotect(address, len(image), mmap.PROT_READ | mmap.PROT_EXEC) == 0
entry = ctypes.CFUNCTYPE(ctypes.c_uint64, *([ctypes.c_void_p, ctypes.c_uint64] * 3))(address)
iv = struct.pack('<8I', 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                 0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19)
source_raw = bytes(range(256)) * 256
source = ctypes.create_string_buffer(b'\x71' + source_raw + b'\x19')
source_pointer = ctypes.addressof(source) + 1
tail, work_raw = bytes([0x93]) * 32, bytes([0x48]) * 1024
work = ctypes.create_string_buffer(work_raw, len(work_raw))
states = [ctypes.create_string_buffer(iv + tail, 64) for _ in range(2)]
assert not [name for name in sys.modules if name.startswith(('hepta.', 'generate_hia_'))]
started = time.monotonic_ns()
calls = 0
for state in states:
    for _ in range(1024):
        assert entry(source_pointer, 65536, state, 64, work, len(work_raw)) == 0
        calls += 1
elapsed = time.monotonic_ns() - started
assert source.raw == b'\x71' + source_raw + b'\x19\0'
assert work.raw == work_raw and all(state.raw[32:] == tail for state in states)
assert len({state.raw for state in states}) == 1
assert path.read_bytes() == image
print(json.dumps({'schema':'heptabao.restore-scalar-component-benchmark.v2',
    'scope':'Compression component only; excludes policy, file reads, framing and observer startup.',
    'kernel_sha256':sha256(image).hexdigest(), 'native_calls':calls,
    'bytes_hashed':2 * 64 * 1024 * 1024, 'elapsed_ns':elapsed,
    'mebibytes_per_second':128 * 1000000000 / elapsed,
    'input_pointer_alignment_offset':1, 'all_tails_inputs_workspaces_unchanged':True,
    'identical_independent_chain_states':True,
    'state_sha256':sha256(states[0].raw[:32]).hexdigest(),
    'full_method_deadline_qualified':False, 'resource_limits_unchanged':True},sort_keys=True))

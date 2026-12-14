"""Execute the standalone HIA ELF, including independent Rust observations.

Set HEPTABAO_HIA_COMPILER and HEPTABAO_HIA_COLD_REPORT to an admitted compiler
and its complete, source-matched cold replay report. HEPTABAO_RUSTC selects the
original Rust oracle compiler. These are build/test dependencies only: every
application observation below execs the resulting ELF with an empty PATH.
"""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import random
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import unittest

from hia.tests.rust_oracle import RustOracle
from hia.tests.server_policy_time_oracle import ServerPolicyTimeOracle
from hia.tests.test_lease import EMPTY, MAX, record, request
from hia.tests.test_server_policy_time import (
    MAX as TIME_MAX, NS, SPAN, U64, request as time_request,
)
from hia.tools.build_cli import INPUT_LIMIT, REQUEST_MAGIC, RESPONSE_MAGIC, SOURCES, build_cli
from hia.tools.native import NativeModule


SECCOMP_EXEC = r'''
# Disposable test setup. After installing the additional restriction, replace
# this Python process with the actual ELF. The target inherits no interpreter.
import ctypes
import os
import resource
import sys

class Instruction(ctypes.Structure):
    _fields_ = [('code', ctypes.c_ushort), ('jt', ctypes.c_ubyte),
                ('jf', ctypes.c_ubyte), ('k', ctypes.c_uint)]

class Program(ctypes.Structure):
    _fields_ = [('length', ctypes.c_ushort), ('filter', ctypes.POINTER(Instruction))]

libc = ctypes.CDLL(None, use_errno=True)
prctl = libc.prctl
prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
prctl.restype = ctypes.c_int
execve = libc.execve
execve.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_char_p), ctypes.POINTER(ctypes.c_char_p)]
execve.restype = ctypes.c_int
syscall = libc.syscall
syscall.restype = ctypes.c_long
path = os.fsencode(sys.argv[1])
arguments = (ctypes.c_char_p * 2)(path, None)
environment = (ctypes.c_char_p * 1)(None)

# seccomp_data.arch must be AUDIT_ARCH_X86_64. Then admit only the fixed
# transport's read/write/mmap/exit plus the one execve needed to start it.
# Every other syscall number, including x32 numbers, kills this child.
rows = [(0x20, 0, 0, 4), (0x15, 1, 0, 0xC000003E),
        (0x06, 0, 0, 0x80000000), (0x20, 0, 0, 0)]
for number in (0, 1, 9, 59, 60):
    rows.extend([(0x15, 0, 1, number), (0x06, 0, 0, 0x7FFF0000)])
rows.append((0x06, 0, 0, 0x80000000))
instructions = (Instruction * len(rows))(*(Instruction(*row) for row in rows))
program = Program(len(rows), instructions)
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
if prctl(38, 1, None, 0, 0):
    raise OSError(ctypes.get_errno(), 'PR_SET_NO_NEW_PRIVS unavailable')
if prctl(22, 2, ctypes.byref(program), 0, 0):
    raise OSError(ctypes.get_errno(), 'Required seccomp allowlist unavailable')
execve(path, arguments, environment)
syscall(60, 111)  # execve failure is never reported as application success.
'''


def packet(operation, a=b"", b=b"", *, reserved=0):
    return REQUEST_MAGIC + struct.pack("<IIII", operation, len(a), len(b), reserved) + a + b


def policy_time_cases():
    """Fixed interface cases; all expected business results come from real Rust."""
    cases = [time_request(1, left=value) for value in
             ((0, 0), (TIME_MAX, NS-1), (TIME_MAX+1, 0), (0, NS))]
    cases += [time_request(2, left=value, argument=span) for value, span in
              (((100, NS-1), 1), ((TIME_MAX, NS-1), 0), ((TIME_MAX, NS-1), 1),
               ((0, 0), SPAN), ((0, 0), SPAN+1), ((TIME_MAX+1, 0), SPAN+1))]
    cases += [time_request(3, left=left, right=right) for left, right in
              (((101, 0), (100, 1)), ((100, 1), (101, 0)),
               ((SPAN//NS, SPAN%NS), (0, 0)), ((SPAN//NS, SPAN%NS+1), (0, 0)),
               ((TIME_MAX+1, 0), (TIME_MAX+1, NS)))]
    for operation in (4, 5):
        cases += [time_request(operation, left=value) for value in
                  ((100, 0), (100, 1), (100, 499999999), (100, 500000000),
                   (TIME_MAX, 499999999), (TIME_MAX, 500000000), (0, NS))]
    cases += [time_request(6, left=left, right=right) for left, right in
              (((100, 1), (101, 0)), ((100, 0), (101, 0)),
               ((101, NS-1), (100, 499999999)), ((101, NS-1), (100, 500000000)),
               ((0, 0), (TIME_MAX, 0)), ((0, 0), (TIME_MAX, 500000000)))]
    for operation in (7, 9, 10):
        cases += [time_request(operation, argument=span) for span in
                  (0, 1, NS-1, NS, NS+1, SPAN, SPAN+1, U64)]
    cases += [time_request(8, argument=seconds) for seconds in (0, 1, SPAN//NS, SPAN//NS+1, U64)]
    cases += [time_request(11, now=(seconds, 0), argument=floor) for seconds, floor in
              ((0, U64), (U64, 0), (100, 101), (101, 100))]
    cases += [time_request(11, kind=1, now=value, argument=floor) for value, floor in
              (((100, 123), 100), ((100, 123), 101), ((TIME_MAX, NS-1), TIME_MAX),
               ((TIME_MAX, 0), TIME_MAX+1), ((TIME_MAX+1, 0), 0))]
    for operation in (12, 13):
        cases += [time_request(operation, flags=1, kind=1, now=now, left=(101, 500000000))
                  for now in ((101, 499999999), (101, 500000000), (101, 500000001))]
        cases += [time_request(operation, now=(U64, 0)),
                  time_request(operation, flags=1, now=(U64, 0), left=(-1, 0)),
                  time_request(operation, flags=1, kind=1, left=(-(1 << 63), 0)),
                  time_request(operation, flags=1, left=(0, NS)),
                  time_request(operation, flags=1, kind=1, now=(TIME_MAX+1, 0), left=(0, NS))]
    cases += [time_request(12, flags=1, kind=1, now=(100, 0), left=(100, 0), offset=offset)
              for offset in (-86340, 86340, -86400, 1, 86400)]
    cases += [time_request(13, flags=2, now=(U64, 0)),
              time_request(13, flags=3, now=(U64, 0), left=(-1, 0)),
              time_request(13, flags=3, left=(0, NS)),
              time_request(14), time_request(14, flags=1, left=(-1, 0)),
              time_request(14, flags=4, now=(101, 500000001)),
              time_request(14, flags=4, now=(TIME_MAX+1, 0))]
    cases += [time_request(14, flags=5, now=now, left=(101, 500000000))
              for now in ((101, 499999999), (101, 500000000), (101, 500000001))]
    cases += [time_request(15, flags=3, kind=1, now=now, left=(100, 10), right=(101, 20))
              for now in ((100, 9), (100, 10), (101, 20), (101, 21))]
    cases += [time_request(15, flags=3, now=(100, 0), left=(100, 10), right=(101, 20)),
              time_request(15, flags=1, kind=1, now=(TIME_MAX, NS-1), left=(100, 10)),
              time_request(15, flags=7, kind=1, now=(101, 20), left=(100, 10), right=(101, 20)),
              time_request(15, now=(U64, 0)),
              time_request(15, flags=1, kind=1, left=(TIME_MAX+1, 0))]
    cases += [time_request(15, flags=4, kind=kind, now=now, argument=101)
              for kind, now in ((0, (100, 0)), (0, (101, 0)), (1, (100, NS-1)), (1, (101, 0)))]
    cases += [time_request(16, flags=1, kind=1, now=now, left=(101, 20), argument=100)
              for now in ((99, NS-1), (100, 0), (101, 20), (101, 21))]
    cases += [time_request(16, flags=1, now=(100, 0), left=(101, 20), argument=100, extra=U64),
              time_request(16, flags=1, kind=1, now=(101, 20), left=(101, 20), argument=U64),
              time_request(16, flags=1, kind=1, left=(TIME_MAX+1, 0)),
              time_request(16, kind=1, now=(100, NS-1), argument=100, extra=101)]
    cases += [time_request(16, now=(now, 0), argument=100, extra=101) for now in (99, 100, 101)]
    return cases


class StandaloneCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="heptabao-cli-tests-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.work = Path(cls.temporary.name)
        cls.executable = build_cli(cls.work / "base")
        cls.report = json.loads((cls.executable.parent / "build.json").read_text())
        cls.oracle = RustOracle()
        cls.addClassCleanup(cls.oracle.close)
        cls.time_oracle = ServerPolicyTimeOracle()
        cls.addClassCleanup(cls.time_oracle.close)

    def execute(self, data, *, executable=None, arguments=(), **options):
        return subprocess.run([str(executable or self.executable), *arguments], input=data,
                              capture_output=True, env={"PATH": ""}, timeout=5, **options)

    def execute_restricted(self, data, *, executable=None):
        return subprocess.run([sys.executable, "-I", "-S", "-B", "-c", SECCOMP_EXEC,
                               str(executable or self.executable)], input=data,
                              capture_output=True, env={"PATH": ""}, timeout=5)

    def observe(self, operation, a=b"", b=b"", *, executable=None):
        completed = self.execute(packet(operation, a, b), executable=executable)
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertEqual(b"", completed.stderr)
        self.assertGreaterEqual(len(completed.stdout), 16)
        magic, status, size = struct.unpack_from("<8sII", completed.stdout)
        self.assertEqual(RESPONSE_MAGIC, magic)
        self.assertEqual(16 + size, len(completed.stdout))
        return status, completed.stdout[16:]

    def test_static_elf_and_compiler_receipt_bind_actual_image(self):
        raw = self.executable.read_bytes()
        self.assertEqual(b"\x7fELF\x02\x01\x01" + bytes(9), raw[:16])
        header = struct.unpack_from("<HHIQQQIHHHHHH", raw, 16)
        self.assertEqual((2, 62, 1, 0x4000B0, 64, 0, 0, 64, 56, 2, 0, 0, 0), header)
        load = struct.unpack_from("<IIQQQQQQ", raw, 64)
        stack = struct.unpack_from("<IIQQQQQQ", raw, 120)
        self.assertEqual((1, 5, 0, 0x400000, 0x400000, len(raw), len(raw), 4096), load)
        self.assertEqual((0x6474E551, 6, 0, 0, 0, 0, 0, 16), stack)
        self.assertEqual(sha256(raw).hexdigest(), self.report["executable"]["sha256"])
        receipt = self.report["native_compile_receipt"]
        self.assertEqual("returned", receipt["status"])
        self.assertEqual(0, receipt["abi_status"])
        self.assertEqual(len(raw), receipt["core_u32"])
        self.assertEqual(sha256(raw).hexdigest(), receipt["produced_sha256"])
        self.assertEqual([], receipt["forbidden_compiler_modules_loaded"])
        self.assertEqual(self.report["compiler_sha256"], receipt["image_sha256"])
        self.assertEqual(self.report["linked_assembly_sha256"], receipt["source_sha256"])
        self.assertEqual([str(path) for path in SOURCES],
                         [row["path"] for row in self.report["application_sources"]])
        self.assertEqual("server_policy_time_apply", self.report["commands"]["8"])
        self.assertEqual((80, 0, 32, "32 zero bytes", False),
                         tuple(self.report["policy_time_command"][key] for key in
                               ("request_bytes", "b_bytes", "result_bytes", "error_result", "clock_sampling")))

    def test_copied_binary_needs_no_neighbor_files_or_runtime(self):
        isolated = self.work / "isolated"
        isolated.mkdir()
        binary = isolated / "renamed-kernel"
        shutil.copyfile(self.executable, binary)
        binary.chmod(0o500)
        completed = subprocess.run([str(binary)], input=packet(1, b"independent"),
            capture_output=True, timeout=5, cwd=isolated,
            env={"PATH": "", "PYTHONPATH": "/does-not-exist",
                 "LD_LIBRARY_PATH": "/does-not-exist", "LD_PRELOAD": "/does-not-exist"})
        self.assertEqual(0, completed.returncode)
        self.assertEqual(b"", completed.stderr)
        self.assertEqual(RESPONSE_MAGIC + bytes(8), completed.stdout)
        self.assertEqual([binary], list(isolated.iterdir()))

    def test_domain_commands_match_actual_rust(self):
        rng = random.Random(0xC11D0A1)
        values = [b"", b"a", b"_a", b"a_", b"-a", b"a-", b"a b", b"a.b", b"a/b",
                  b"x" * 64, b"x" * 65, b"/", b"/a", b"//a", b"/a/", b"/./a", b"/../a",
                  b"/a//b", b"/a/../b", b"/a\\b", b"\x00", "\u00e9".encode(),
                  b"/" + b"a" * 1023, b"/" + b"a" * 1024]
        alphabet = b"abcXYZ012-_/. \\"
        values += [bytes(rng.choice(alphabet) for _ in range(rng.randrange(100))) for _ in range(96)]
        cases = [(operation, name, value) for operation, name in ((1, "id"), (2, "path"))
                 for value in values]
        expected = self.oracle.batch([(name, value) for _, name, value in cases])
        for (operation, name, value), result in zip(cases, expected):
            with self.subTest(command=name, value=value[:80], length=len(value)):
                self.assertEqual((int(result[0]), b""), self.observe(operation, value))

        paths = [b"/", b"/a", b"/a/b", b"/ab", b"/a-b", b"/a_b", b"", b"a", b"/a/", b"/../b"]
        pairs = [(a, b) for a in paths for b in paths]
        expected = self.oracle.batch([(name, a, b) for name in ("prefix", "relative") for a, b in pairs])
        position = 0
        for operation in (3, 4):
            for a, b in pairs:
                with self.subTest(operation=operation, path=a, prefix=b):
                    self.assertEqual((int(expected[position][0]), b""), self.observe(operation, a, b))
                position += 1

    def test_lease_boundaries_match_actual_rust(self):
        states = [EMPTY, record(), record(renewable=False), record(state=1), record(state=2),
                  record(generation=MAX), record(issued=MAX - 4, expires=MAX)]
        commands = [request(op, now, ttl, max_ttl, renewable=True)
                    for op in range(1, 6)
                    for now, ttl, max_ttl in ((0, 0, 0), (4, 1, 20), (5, 10, 20), (14, 2, 20),
                                             (15, 10, 20), (MAX, 1, MAX), (1, MAX, MAX))]
        cases = [(command, before) for command in commands for before in states]
        expected = self.oracle.batch([("lease", command, before) for command, before in cases])
        for (command, before), result in zip(cases, expected):
            with self.subTest(command=command.hex(), before=before.hex()):
                self.assertEqual((int(result[0]), bytes.fromhex(result[1])), self.observe(5, command, before))

    def test_lease_lifecycle_carries_returned_state_between_processes(self):
        before = EMPTY
        commands = [request(1, 5, 10, renewable=True), request(2, 10), request(3, 10, 20),
                    request(4, 14, 100, 20), request(2, 24), request(4, 25, 5, 20),
                    request(2, 10), request(5), request(2, 10)]
        for command in commands:
            expected = self.oracle.batch([("lease", command, before)])[0]
            status, after = self.observe(5, command, before)
            self.assertEqual((int(expected[0]), bytes.fromhex(expected[1])), (status, after))
            before = after

    def test_invalid_lease_wire_returns_original_record(self):
        cases = []
        valid = request(1, 5, 10, renewable=True)
        for offset, value in ((0, 0), (0, 6), (1, 2), (2, 1), (7, 1)):
            changed = bytearray(valid)
            changed[offset] = value
            cases.append((bytes(changed), record()))
        for offset, value in ((0, 2), (1, 3), (2, 2), (3, 1), (7, 1), (24, 0)):
            changed = bytearray(record())
            changed[offset] = value
            cases.append((valid, bytes(changed)))
        changed = bytearray(EMPTY)
        changed[31] = 1
        cases.append((valid, bytes(changed)))
        for command, before in cases:
            with self.subTest(command=command.hex(), before=before.hex()):
                self.assertEqual((7, before), self.observe(5, command, before))

    def test_token_commands_match_original_rust_records_and_trajectories(self):
        from hia.tests.test_token import request as token_request, record as token_record
        states = [bytes(40), token_record(), token_record(renewable=False),
                  token_record(revoked_at=0), token_record(revoked_at=MAX),
                  token_record(generation=MAX), token_record(issued=MAX-2, expires=MAX)]
        rng = random.Random(0xC11A06)
        cases = [(token_request(rng.randint(1, 4), rng.choice([0, 1, 10, 20, MAX]),
                                rng.choice([0, 1, 7, MAX]), bool(rng.randrange(2))),
                  rng.choice(states)) for _ in range(256)]
        expected = self.oracle.batch([('token', command, before) for command, before in cases])
        for (command, before), result in zip(cases, expected):
            self.assertEqual((int(result[0]), bytes.fromhex(result[1])), self.observe(6, command, before))
        state = bytes(40)
        for command in [token_request(1, 5, 10, True), token_request(2, 15), token_request(2, 6),
                        token_request(3, 6, 20), token_request(4, 0), token_request(2, 6)]:
            expected = self.oracle.batch([('token', command, state)])[0]
            status, state = self.observe(6, command, state)
            self.assertEqual((int(expected[0]), bytes.fromhex(expected[1])), (status, state))

    def test_retention_commands_match_original_rust_receipts_and_failures(self):
        from hia.tests.test_retention import request as retention_request, record as retention_record
        digest = bytes(range(32))
        states = [bytes(80), retention_record(1, 0, 7, 10), retention_record(1, MAX, 7, 10),
                  retention_record(2, 1, 7, 10, (7, 10, digest)),
                  retention_record(3, 1, 7, 10, (7, 10, digest)),
                  retention_record(4, 1, 7, 10, (7, 10, digest)),
                  retention_record(1, 0, None, 10), retention_record(2, 1)]
        cases = [(retention_request(op, MAX, MAX, value), before)
                 for op in range(1, 5) for value in (bytes(32), digest, b'Z'*32) for before in states]
        expected = self.oracle.batch([('retention', command, before) for command, before in cases])
        for (command, before), result in zip(cases, expected):
            self.assertEqual((int(result[0]), bytes.fromhex(result[1])), self.observe(7, command, before))
        state = bytes(80)
        for command in [retention_request(1), retention_request(2, digest=digest),
                        retention_request(3, digest=b'Z'*32), retention_request(1, 9, 20),
                        retention_request(2, digest=digest), retention_request(3, digest=digest)]:
            expected = self.oracle.batch([('retention', command, state)])[0]
            status, state = self.observe(7, command, state)
            self.assertEqual((int(expected[0]), bytes.fromhex(expected[1])), (status, state))

    def test_policy_time_all_operations_match_original_rust_and_shared_kernel(self):
        cases = policy_time_cases()
        self.assertEqual(128, len(cases))
        self.assertEqual(set(range(1, 17)), {value[8] for value in cases})
        self.assertFalse(self.time_oracle.identity['original_business_methods_modified'])
        self.assertFalse(self.time_oracle.identity['clock_sampling_included'])
        expected = self.time_oracle.batch([[value, bytes(32)] for value in cases])
        self.assertEqual({0, 1, 2, 3, 4, 5}, {status for status, _ in expected})
        with NativeModule(SOURCES[5], exports=('server_policy_time_apply',), maximum_bytes=256) as native:
            shared = native.call_many([{'function': 'server_policy_time_apply',
                                       'arguments': [value, bytes(32)]} for value in cases])
        self.assertEqual(len(cases), len(shared))
        for value, wanted, actual in zip(cases, expected, shared):
            with self.subTest(operation=value[8], request=value.hex()):
                self.assertEqual(('returned', 0), (actual['status'], actual['abi_status']))
                self.assertEqual(value, actual['arguments'][0])
                self.assertEqual(wanted, (actual['result'], actual['arguments'][1]))
                self.assertEqual(32, len(wanted[1]))
                if wanted[0]:
                    self.assertEqual(bytes(32), wanted[1])
                self.assertEqual(wanted, self.observe(8, value))

    def test_policy_time_bad_inner_wire_returns_core_status_and_zero_result(self):
        base = time_request(1, left=(100, 123))
        cases = [bytes(80), time_request(0), time_request(17), time_request(1, flags=1),
                 time_request(1, kind=1), time_request(1, argument=1), time_request(1, offset=60),
                 time_request(12, flags=2), time_request(14, kind=1), time_request(15, flags=2)]
        for offset in (0, 7, 11, 72, 79):
            changed = bytearray(base)
            changed[offset] ^= 1
            cases.append(bytes(changed))
        expected = self.time_oracle.batch([[value, bytes(32)] for value in cases])
        for value, wanted in zip(cases, expected):
            with self.subTest(request=value.hex()):
                self.assertEqual((256, bytes(32)), wanted)
                self.assertEqual(wanted, self.observe(8, value))

    def test_policy_time_backing_capacity_and_full_mutation_extents(self):
        valid = time_request(1, left=(100, 123))
        cases = [valid, time_request(2, left=(TIME_MAX, NS-1), argument=1),
                 time_request(7, argument=SPAN+1), bytes(80)]
        expected = self.time_oracle.batch([[value, bytes(32)] for value in cases])
        with NativeModule(SOURCES, exports=('command',), maximum_bytes=256) as native:
            for output_size, workspace_size in ((0, 32), (47, 32), (48, 32), (79, 32), (80, 0), (80, 31)):
                args = [packet(8, valid), b'X' * output_size, b'Z' * workspace_size]
                result = native.call('command', args)
                self.assertEqual((0, 0xFFFFFFFE, args),
                                 (result['abi_status'], result['result'], result['arguments']))
            malformed = [packet(8, valid[:-1]), packet(8, valid+b'x'), packet(8, valid, b'x'),
                         packet(8, valid, reserved=1), packet(9, valid)]
            for value in malformed:
                args = [value, b'X' * 128, b'Z' * 96]
                result = native.call('command', args)
                self.assertEqual((0, 0xFFFFFFFF, args),
                                 (result['abi_status'], result['result'], result['arguments']))
            for output_size, workspace_size in ((80, 32), (128, 96)):
                for value, (status, payload) in zip(cases, expected):
                    output = bytes((index*37+91) % 256 for index in range(output_size))
                    workspace = bytes((index*19+53) % 256 for index in range(workspace_size))
                    args = [packet(8, value), output, workspace]
                    result = native.call('command', args)
                    self.assertEqual(('returned', 0, 48),
                                     (result['status'], result['abi_status'], result['result']))
                    self.assertEqual(args[0], result['arguments'][0])
                    self.assertEqual(RESPONSE_MAGIC + struct.pack('<II', status, 32) + payload +
                                     bytes(32) + output[80:], result['arguments'][1])
                    self.assertEqual(payload + workspace[32:], result['arguments'][2])
                    reference = native.reference('command', args, max_steps=1000000)
                    self.assertEqual((result['result'], result['arguments']),
                                     (reference['result'], reference['arguments']))
                    self.assertEqual(0, reference['observation']['resources']['live_owners'])
                    self.assertEqual(0, reference['observation']['resources']['live_local_loans'])

    def test_envelope_rejection_emits_no_partial_response(self):
        valid = packet(5, request(1, 5, 10), EMPTY)
        invalid = [valid[:end] for end in range(len(valid))]
        time_packet = packet(8, time_request(1))
        invalid += [time_packet[:end] for end in range(len(time_packet))]
        invalid += [b"X" + valid[1:], valid + b"\x00", valid + valid,
                    packet(1, b"a", reserved=1), packet(0), packet(6), packet(0xFFFFFFFF),
                    packet(1, b"a", b"unexpected"), packet(2, b"/", b"unexpected"),
                    packet(5, bytes(31), bytes(32)), packet(5, bytes(32), bytes(31)),
                    packet(5, bytes(33), bytes(32)), packet(5, bytes(32), bytes(33)),
                    packet(8), packet(8, bytes(79)), packet(8, bytes(81)),
                    packet(8, bytes(80), b'x'), packet(9, bytes(80)),
                    REQUEST_MAGIC + struct.pack("<IIII", 1, 0xFFFFFFFF, 0xFFFFFFFF, 0),
                    REQUEST_MAGIC + struct.pack("<IIII", 3, 0, 0xFFFFFFE8, 0)]
        for data in invalid:
            with self.subTest(length=len(data), header=data[:24].hex()):
                completed = self.execute(data)
                self.assertEqual(2, completed.returncode)
                self.assertEqual(b"", completed.stdout)
                self.assertEqual(b"", completed.stderr)

    def test_input_limit_is_transport_capacity(self):
        exact = packet(1, b"a" * (INPUT_LIMIT - 24))
        self.assertEqual(INPUT_LIMIT, len(exact))
        completed = self.execute(exact)
        self.assertEqual((0, RESPONSE_MAGIC + struct.pack("<II", 2, 0), b""),
                         (completed.returncode, completed.stdout, completed.stderr))
        oversized = self.execute(exact + b"a")
        self.assertEqual((3, b"", b""), (oversized.returncode, oversized.stdout, oversized.stderr))

    def test_unexpected_argument_is_rejected_before_read(self):
        completed = self.execute(packet(1, b"a"), arguments=("--help",))
        self.assertEqual((64, b"", b""), (completed.returncode, completed.stdout, completed.stderr))

    def test_output_failure_has_io_exit_status(self):
        with open("/dev/full", "wb", buffering=0) as sink:
            completed = subprocess.run([str(self.executable)], input=packet(1, b"a"),
                stdout=sink, stderr=subprocess.PIPE, env={"PATH": ""}, timeout=5)
        self.assertEqual(4, completed.returncode)
        self.assertEqual(b"", completed.stderr)

    def test_hia_capacity_checks_preserve_buffers(self):
        with NativeModule(SOURCES, exports=("command",), maximum_bytes=128) as native:
            for output_size, workspace_size in ((0, 32), (47, 32), (48, 0), (48, 31)):
                output, workspace = bytes([0xA5]) * output_size, bytes([0x5A]) * workspace_size
                result = native.call("command", [packet(1, b"a"), output, workspace])
                self.assertEqual(0, result["abi_status"])
                self.assertEqual(0xFFFFFFFE, result["result"])
                self.assertEqual([packet(1, b"a"), output, workspace], result["arguments"])

    def test_application_source_changes_actual_executable_behavior(self):
        changed = self.work / "domain-changed.hepta"
        raw = SOURCES[1].read_text()
        before = 'id_limit:usize = const() {"value":64}'
        self.assertEqual(1, raw.count(before))
        changed.write_text(raw.replace(before, 'id_limit:usize = const() {"value":63}', 1))
        image = build_cli(self.work / "changed", sources=(SOURCES[0], changed, *SOURCES[2:]))
        self.assertNotEqual(self.executable.read_bytes(), image.read_bytes())
        self.assertEqual((0, b""), self.observe(1, b"a" * 64))
        self.assertEqual((2, b""), self.observe(1, b"a" * 64, executable=image))
        self.assertEqual((0, b""), self.observe(1, b"a" * 63, executable=image))

    def test_unadmitted_compiler_and_incomplete_report_publish_nothing(self):
        compiler = Path(os.environ["HEPTABAO_HIA_COMPILER"])
        cold = Path(os.environ["HEPTABAO_HIA_COLD_REPORT"])
        damaged = self.work / "damaged-compiler"
        raw = bytearray(compiler.read_bytes())
        raw[0] ^= 1
        damaged.write_bytes(raw)
        output = self.work / "bad-compiler-build"
        with self.assertRaises(ValueError):
            build_cli(output, compiler=damaged, cold_report=cold)
        self.assertFalse(output.exists())
        incomplete = self.work / "incomplete-cold.json"
        report = json.loads(cold.read_text())
        report["status"] = "INCOMPLETE"
        incomplete.write_text(json.dumps(report))
        output = self.work / "bad-report-build"
        with self.assertRaises(ValueError):
            build_cli(output, compiler=compiler, cold_report=incomplete)
        self.assertFalse(output.exists())

    def test_stale_lease_adapter_fails_before_publication(self):
        changed = self.work / "command-stale.hepta"
        raw = SOURCES[0].read_text()
        changed.write_text(raw.replace("compare.ge(request_len_1,record_size_3)",
                                      "compare.eq(request_len_1,record_size_3)", 1))
        output = self.work / "stale-build"
        with self.assertRaisesRegex(ValueError, "admission no longer matches"):
            build_cli(output, sources=(changed, *SOURCES[1:]))
        self.assertFalse(output.exists())

    def test_lifecycle_envelope_lengths_and_backing_capacity_are_atomic(self):
        for op, a, b in ((6, 32, 40), (7, 64, 80)):
            for alen, blen in ((a-1, b), (a+1, b), (a, b-1), (a, b+1)):
                result = self.execute(packet(op, bytes(alen), bytes(blen)))
                self.assertEqual((2, b'', b''), (result.returncode, result.stdout, result.stderr))
        with NativeModule(SOURCES, exports=('command',), maximum_bytes=256) as native:
            for op, alen, blen in ((6, 32, 40), (7, 64, 80)):
                for outlen, worklen in ((16+blen-1, blen), (16+blen, blen-1)):
                    args = [packet(op, bytes(alen), bytes(blen)), b'X'*outlen, b'Z'*worklen]
                    result = native.call('command', args)
                    self.assertEqual((0, 0xFFFFFFFE, args),
                                     (result['abi_status'], result['result'], result['arguments']))

    def test_lifecycle_adapters_are_source_bound_before_publication(self):
        for name in ('token', 'retention'):
            raw = SOURCES[0].read_text()
            start = raw.index(f'fn command_{name}_transition(')
            changed = self.work / f'command-stale-{name}.hepta'
            changed.write_text(raw[:start] + raw[start:].replace(
                'compare.ge(request_length,request_size)',
                'compare.eq(request_length,request_size)', 1))
            output = self.work / f'stale-{name}-build'
            with self.assertRaisesRegex(ValueError, 'admission no longer matches'):
                build_cli(output, sources=(changed, *SOURCES[1:]))
            self.assertFalse(output.exists())

    def test_policy_time_adapters_are_source_bound_before_publication(self):
        cases = [('wire', 'compare.ge(v0,v1)', 'compare.eq(v0,v1)'),
                 ('apply', '{"function":"command_server_policy_time_wire"}',
                  '{"function":"server_policy_time_wire"}'),
                 ('apply', '{"value":253402300799}', '{"value":253402300798}')]
        for index, (name, before, after) in enumerate(cases):
            raw = SOURCES[0].read_text()
            start = raw.index('fn command_server_policy_time_' + name + '(')
            changed = self.work / f'command-time-stale-{index}.hepta'
            self.assertIn(before, raw[start:])
            changed.write_text(raw[:start] + raw[start:].replace(before, after, 1))
            output = self.work / f'stale-time-{index}-build'
            with self.assertRaisesRegex(ValueError, 'admission no longer matches'):
                build_cli(output, sources=(changed, *SOURCES[1:]))
            self.assertFalse(output.exists())

    def test_existing_output_is_not_replaced(self):
        before = {path.name: path.read_bytes() for path in self.executable.parent.iterdir()}
        with self.assertRaises(FileExistsError):
            build_cli(self.executable.parent)
        self.assertEqual(before, {path.name: path.read_bytes() for path in self.executable.parent.iterdir()})

    def test_required_seccomp_allowlist_executes_every_command(self):
        cases = [packet(1, b"allowed"), packet(2, b"/a/b"), packet(3, b"/a/b", b"/a"),
                 packet(4, b"/a/b", b"/a"), packet(5, request(1, 5, 10), EMPTY),
                 packet(5, request(4, MAX, MAX, MAX), record()),
                 packet(6, struct.pack("<BB6xQQQ", 1, 1, 7, 10, 0), bytes(40)),
                 packet(7, struct.pack("<B7xQQQ32s", 1, 42, 7, 0, bytes(32)), bytes(80)),
                 packet(8, time_request(2, left=(100, NS-1), argument=1)),
                 packet(8, time_request(12, flags=1, left=(101, 0))),
                 packet(1, b"a", reserved=1), b"a" * (INPUT_LIMIT + 1)]
        for data in cases:
            with self.subTest(header=data[:24].hex(), length=len(data)):
                ordinary, restricted = self.execute(data), self.execute_restricted(data)
                self.assertIn(ordinary.returncode, (0, 2, 3))
                self.assertEqual((ordinary.returncode, ordinary.stdout, ordinary.stderr),
                                 (restricted.returncode, restricted.stdout, restricted.stderr))

    def test_required_seccomp_allowlist_rejects_an_extra_native_syscall(self):
        # A test-only ELF entry performs harmless getpid(), then jumps to the
        # original command entry. Without the added allowlist it must behave
        # identically. With the allowlist it must die before any output.
        raw = bytearray(self.executable.read_bytes())
        base = 0x400000
        original_entry = struct.unpack_from("<Q", raw, 24)[0] - base
        probe_entry = len(raw)
        raw += b"\xB8\x27\x00\x00\x00\x0F\x05\xE9" + struct.pack("<i", original_entry - probe_entry - 12)
        struct.pack_into("<Q", raw, 24, base + probe_entry)
        struct.pack_into("<Q", raw, 96, len(raw))
        struct.pack_into("<Q", raw, 104, len(raw))
        probe = self.work / "getpid-negative-control"
        probe.write_bytes(raw)
        probe.chmod(0o500)
        data = packet(1, b"allowed")
        ordinary = self.execute(data, executable=probe)
        self.assertEqual((0, RESPONSE_MAGIC + bytes(8), b""),
                         (ordinary.returncode, ordinary.stdout, ordinary.stderr))
        denied = self.execute_restricted(data, executable=probe)
        self.assertEqual((-signal.SIGSYS, b"", b""), (denied.returncode, denied.stdout, denied.stderr))

    def test_bootstrap_refuses_publication_without_complete_cold_evidence(self):
        from hia.tools.bootstrap_cli import _publish_completed, bootstrap_cli
        from hia.tools.toolchain import load_toolchain
        output = self.work / "incomplete-bootstrap"
        evidence = output / "cold.cold" / "qualification.evidence"
        evidence.mkdir(parents=True)
        (evidence / "B3.image.bin").write_bytes(Path(os.environ["HEPTABAO_HIA_COMPILER"]).read_bytes())
        report = json.loads(Path(os.environ["HEPTABAO_HIA_COLD_REPORT"]).read_text())
        report["status"] = "FAIL"
        (output / "cold.json").write_text(json.dumps(report))
        with self.assertRaisesRegex(ValueError, "completed matching native cold qualification"):
            _publish_completed(output, load_toolchain())
        self.assertFalse((output / "compiler.bin").exists())
        self.assertFalse((output / "bootstrap.json").exists())
        with self.assertRaises(FileExistsError):
            bootstrap_cli(output)

    def test_bootstrap_reuses_complete_evidence_without_relabelling(self):
        from hia.tools.bootstrap_cli import bootstrap_cli
        compiler = Path(os.environ["HEPTABAO_HIA_COMPILER"])
        cold = Path(os.environ["HEPTABAO_HIA_COLD_REPORT"])
        output = self.work / "verified-reuse"
        receipt = bootstrap_cli(output, reuse_compiler=compiler, reuse_cold_report=cold)
        self.assertEqual("PINNED_COLD_COMPILER_QUALIFIED", receipt["status"])
        self.assertEqual("reused-complete-cold", receipt["qualification_mode"])
        self.assertIs(True, receipt["preexisting_image_used"])
        self.assertIs(False, receipt["fallback_used"])
        self.assertIs(False, receipt["qualified_image_is_hosted_seed"])
        self.assertGreater(receipt["nested_checks_total"], 0)
        self.assertEqual(receipt["nested_checks_total"], receipt["nested_checks_passed"])
        self.assertEqual(compiler.read_bytes(), (output / "compiler.bin").read_bytes())
        self.assertEqual(cold.read_bytes(), (output / "cold.json").read_bytes())
        self.assertEqual(sha256(compiler.read_bytes()).hexdigest(), receipt["compiler_sha256"])
        retained = output / "nested-qualification.json"
        self.assertEqual(str(retained), receipt["nested_report"])
        self.assertEqual(receipt["nested_report_sha256"], sha256(retained.read_bytes()).hexdigest())
        self.assertEqual(receipt, json.loads((output / "bootstrap.json").read_text()))
        self.assertFalse((output / "cold.cold").exists(), "Reuse must not pretend to have run a new replay")
        second = self.work / "verified-reuse-independent"
        again = bootstrap_cli(second, reuse_compiler=output / "compiler.bin",
                              reuse_cold_report=output / "cold.json")
        self.assertEqual(str(retained), again["nested_report_origin"])
        self.assertEqual(cold.read_bytes(), (second / "cold.json").read_bytes())
        self.assertEqual(retained.read_bytes(), (second / "nested-qualification.json").read_bytes())

    def diagnose_application_process_syscalls(self):
        """Optional ptrace diagnostic; explicitly invoked, never a skipped gate.

        Required syscall confinement is exercised above by a real inherited
        seccomp filter and its native negative control. This independent trace
        retains its assertions and reports host ptrace denial as an error.
        """
        if shutil.which("strace") is None:
            raise RuntimeError("The optional syscall diagnostic requires strace")
        trace = self.work / "syscalls.txt"
        completed = subprocess.run([shutil.which("strace"), "-qq", "-o", str(trace),
            "--", str(self.executable)], input=packet(5, request(1, 5, 10), EMPTY),
            capture_output=True, env={"PATH": ""}, timeout=5)
        if completed.returncode and b"PTRACE_TRACEME: Operation not permitted" in completed.stderr:
            raise RuntimeError("This environment denies the optional ptrace diagnostic")
        self.assertEqual(0, completed.returncode, completed.stderr)
        calls = [line.split("(", 1)[0] for line in trace.read_text().splitlines() if "(" in line]
        self.assertEqual("execve", calls[0])
        self.assertEqual(1, calls.count("execve"))
        self.assertTrue(set(calls) <= {"execve", "mmap", "read", "write", "exit"}, calls)
        self.assertTrue({"mmap", "read", "write", "exit"} <= set(calls), calls)
        self.assertEqual(48, len(completed.stdout))


if __name__ == "__main__":
    unittest.main()

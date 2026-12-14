"""Original auth.rs TTL/revision admission, with exact error-side mutation.

Six native HIA exports, all returning u32 status:
  checked_expiry(now:u64, ttl:u64, output:mutbuf[8])
  unlimited_zero(value:u64, output:mutbuf[16])
  require_auth_revision(present:u8, expected:u64, current:u64)
  require_absent_auth_revision(present:u8, expected:u64)
  next_auth_revision(current:u64, output:mutbuf[8])
  normalize_ttl(pair:mutbuf[16], default:u64, maximum:u64)
All names have the server_auth_admission_ prefix. Numbers in buffers are LE
u64. The 16-byte option output is (present, value); the 16-byte mutable TTL
pair is (ttl, max_ttl). Option inputs require present 0/1 and value 0 when
absent. Exact buffer widths and canonical Options are the new ABI admission;
all scalar values remain real full-width u64, including zero and u64::MAX.

Status 0 succeeds. Original errors: 1 expiry overflow (HTTP400), 2 stale
revision (409), 3 nonzero creation revision (409), 4 exhausted revision (507),
5 invalid token TTL limits (400). New profile error256 is InvalidWire.
Output remains unchanged on errors except original normalize_ttl error5:
the real Rust method replaces zero ttl/max_ttl with the supplied defaults
BEFORE it tests limits, so those mutations must remain visible on failure.
Wire errors always preserve all bytes. No blanket rollback is introduced.

These six helpers are complete. JSON/body field parsing, mount revision CAS
transactions, token lifecycle/authorization, clock capture and persistence
are separate surfaces. No provider or production integration is claimed.
"""
from hashlib import sha256
import random
import struct
import unittest

from hia.tests.server_auth_admission_rust_oracle import (
    ORIGINAL, ROOT, SPANS, ServerAuthAdmissionRustOracle,
)
from hia.tools.native import NativeModule

SOURCE = ROOT/'hia/src/server_auth_admission.hepta'
EXPORTS = tuple('server_auth_admission_' + name for name in (
    'checked_expiry', 'unlimited_zero', 'require_auth_revision',
    'require_absent_auth_revision', 'next_auth_revision', 'normalize_ttl',
))
MUTABLE = {'checked_expiry': 2, 'unlimited_zero': 1,
           'next_auth_revision': 1, 'normalize_ttl': 0}
MAX_U64 = (1 << 64) - 1
MAX_TTL = 32 * 24 * 3600
CORPUS_CASES = {'expiry': 2048, 'revision': 4096, 'normalize': 4096, 'wire': 1024}


def output(size=8):
    return bytearray(b'\xa5' * size)


def pair(ttl, maximum):
    return bytearray(struct.pack('<QQ', ttl, maximum))


class ServerAuthAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCE, exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)
        cls.rust = ServerAuthAdmissionRustOracle()
        cls.addClassCleanup(cls.rust.close)

    def invoke(self, name, args, status=0, wanted=None):
        before = [bytes(value) if isinstance(value, bytearray) else value for value in args]
        result = self.native.call('server_auth_admission_' + name, args)
        self.assertEqual((result['status'], result['abi_status']), ('returned', 0))
        self.assertEqual(result['result'], status)
        self.assertEqual(before, args, 'bridge must leave caller buffers unchanged')
        index = MUTABLE.get(name)
        for at, (previous, after) in enumerate(zip(before, result['arguments'])):
            if at != index:
                self.assertEqual(after, previous)
        if index is not None:
            if status and not (name == 'normalize_ttl' and status == 5):
                self.assertEqual(result['arguments'][index], before[index])
            if wanted is not None:
                self.assertEqual(result['arguments'][index], wanted)
        return result

    def differential(self, cases):
        for start in range(0, len(cases), 512):
            batch = cases[start:start + 512]
            expected = self.rust.batch(batch)
            actual = self.native.call_many([
                {'function': 'server_auth_admission_' + name, 'arguments': args}
                for name, args in batch])
            self.assertEqual(len(expected), len(batch))
            self.assertEqual(len(actual), len(batch))
            for offset, ((name, args), want, got) in enumerate(zip(batch, expected, actual)):
                with self.subTest(case=start + offset, operation=name):
                    self.assertEqual((got['status'], got['abi_status']), ('returned', 0))
                    self.assertEqual(got['result'], want[0])
                    index = MUTABLE.get(name)
                    for at, (before, after) in enumerate(zip(args, got['arguments'])):
                        if at == index:
                            self.assertEqual(after, want[1])
                            if want[0] and not (name == 'normalize_ttl' and want[0] == 5):
                                self.assertEqual(after, before)
                        else:
                            self.assertEqual(after, before)

    def test_actual_original_helpers_errors_and_constant_source_binding(self):
        source = ORIGINAL.read_bytes()
        self.assertEqual(self.rust.identity['source_sha256'], sha256(source).hexdigest())
        for name, (begin, end) in SPANS.items():
            excerpt = source[source.index(begin):source.index(end)]
            self.assertEqual(self.rust.identity['excerpt_sha256'][name], sha256(excerpt).hexdigest())
        declaration = next(line for line in source.splitlines(keepends=True)
                           if line.startswith(b'const MAX_TTL: '))
        self.assertEqual(self.rust.identity['excerpt_sha256']['MAX_TTL'], sha256(declaration).hexdigest())
        self.assertFalse(self.rust.identity['original_business_functions_modified'])
        self.assertFalse(self.rust.identity['json_field_parsing_included'])
        self.assertFalse(self.rust.identity['service_integration_included'])

    def test_expiry_exact_u64_boundaries_and_no_saturation(self):
        for now, ttl, expected in ((0, 0, 0), (0, MAX_U64, MAX_U64), (MAX_U64, 0, MAX_U64),
                                   (MAX_U64 - 1, 1, MAX_U64), (100, 24, 124)):
            self.invoke('checked_expiry', [now, ttl, output()], wanted=struct.pack('<Q', expected))
        for now, ttl in ((MAX_U64, 1), (MAX_U64 - 1, 2), (MAX_U64, MAX_U64)):
            self.invoke('checked_expiry', [now, ttl, output()], 1)

    def test_unlimited_zero_preserves_some_maximum(self):
        for value in (0, 1, 2, MAX_TTL, MAX_U64):
            self.invoke('unlimited_zero', [value, output(16)],
                        wanted=struct.pack('<QQ', int(value != 0), value))

    def test_revision_optional_zero_and_original_error_classes(self):
        for current in (0, 1, 2, MAX_U64):
            self.invoke('require_auth_revision', [0, 0, current])
            self.invoke('require_auth_revision', [1, current, current])
            self.invoke('require_auth_revision', [1, current ^ 1, current], 2)
        self.invoke('require_absent_auth_revision', [0, 0])
        self.invoke('require_absent_auth_revision', [1, 0])
        for value in (1, 2, MAX_U64):
            self.invoke('require_absent_auth_revision', [1, value], 3)

    def test_revision_zero_advances_to_two_and_overflow_is_not_saturation(self):
        for current, expected in ((0, 2), (1, 2), (2, 3), (MAX_U64 - 1, MAX_U64)):
            self.invoke('next_auth_revision', [current, output()], wanted=struct.pack('<Q', expected))
        self.invoke('next_auth_revision', [MAX_U64, output()], 4)

    def test_normalization_defaults_and_ignored_supplied_limits(self):
        cases = [((0, 0, 0, 0), (0, 0)), ((0, 0, 1, MAX_TTL), (1, MAX_TTL)),
                 ((0, 17, 17, MAX_U64), (17, 17)), ((17, 0, MAX_U64, 17), (17, 17)),
                 ((1, 2, MAX_U64, MAX_U64), (1, 2)), ((MAX_TTL, MAX_TTL, 0, 0), (MAX_TTL, MAX_TTL))]
        for (ttl, maximum, default, limit), wanted in cases:
            self.invoke('normalize_ttl', [pair(ttl, maximum), default, limit], wanted=pair(*wanted))

    def test_normalization_original_mutation_survives_business_error(self):
        cases = [((0, 0, 9, 8), (9, 8)), ((0, 8, 9, MAX_TTL), (9, 8)),
                 ((9, 0, 0, 8), (9, 8)), ((0, 0, 1, MAX_TTL + 1), (1, MAX_TTL + 1)),
                 ((0, 0, MAX_U64, MAX_U64), (MAX_U64, MAX_U64)),
                 ((1, MAX_U64, 0, 0), (1, MAX_U64)), ((1, 0, 0, 0), (1, 0))]
        for (ttl, maximum, default, limit), wanted in cases:
            self.invoke('normalize_ttl', [pair(ttl, maximum), default, limit], 5, pair(*wanted))

    def test_exact_buffer_width_precedes_original_business_error(self):
        for size in (0, 1, 7, 9, 15, 16, 17, 32):
            if size != 8:
                self.invoke('checked_expiry', [MAX_U64, 1, output(size)], 256)
                self.invoke('next_auth_revision', [MAX_U64, output(size)], 256)
            if size != 16:
                self.invoke('unlimited_zero', [MAX_U64, output(size)], 256)
                self.invoke('normalize_ttl', [output(size), MAX_U64, MAX_U64], 256)

    def test_option_unused_value_and_all_invalid_tags(self):
        for present in range(2, 256):
            self.invoke('require_auth_revision', [present, 0, 0], 256)
            self.invoke('require_absent_auth_revision', [present, 0], 256)
        for expected in (1, MAX_U64):
            self.invoke('require_auth_revision', [0, expected, expected], 256)
            self.invoke('require_absent_auth_revision', [0, expected], 256)

    def test_native_and_core_vm_agree_on_mutation_and_overflow(self):
        cases = [('checked_expiry', [MAX_U64, 0, output()]),
                 ('checked_expiry', [MAX_U64, 1, output()]),
                 ('unlimited_zero', [0, output(16)]),
                 ('require_auth_revision', [1, 0, 0]),
                 ('require_absent_auth_revision', [1, 1]),
                 ('next_auth_revision', [0, output()]),
                 ('normalize_ttl', [pair(0, 0), 9, 8])]
        for name, args in cases:
            actual = self.native.call('server_auth_admission_' + name, args)
            reference = self.native.reference('server_auth_admission_' + name, args)
            self.assertEqual(actual['result'], reference['result'])
            self.assertEqual(actual['arguments'], reference['arguments'])

    def test_seeded_expiry_actual_rust(self):
        rng = random.Random(0xA07AD101)
        cases = []
        for index in range(CORPUS_CASES['expiry']):
            now = rng.getrandbits(64)
            remaining = MAX_U64 - now
            ttl = rng.choice((0, 1, remaining, min(remaining + 1, MAX_U64), rng.getrandbits(64)))
            cases.append(('checked_expiry', [now, ttl, output()]))
        self.differential(cases)

    def test_seeded_revision_and_option_actual_rust(self):
        rng = random.Random(0xA07AD102)
        cases = []
        for index in range(CORPUS_CASES['revision']):
            current = rng.choice((0, 1, 2, MAX_U64 - 1, MAX_U64, rng.getrandbits(64)))
            present = rng.choice((0, 1, 1, 1, 2, 255))
            expected = rng.choice((0, current, current ^ 1, rng.getrandbits(64)))
            name = ('require_auth_revision', 'require_absent_auth_revision', 'next_auth_revision', 'unlimited_zero')[index % 4]
            args = {'require_auth_revision': [present, expected, current],
                    'require_absent_auth_revision': [present, expected],
                    'next_auth_revision': [current, output()],
                    'unlimited_zero': [current, output(16)]}[name]
            cases.append((name, args))
        self.differential(cases)

    def test_seeded_normalization_actual_rust_post_error_state(self):
        rng = random.Random(0xA07AD103)
        cases = []
        for index in range(CORPUS_CASES['normalize']):
            values = [rng.choice((0, 0, 1, MAX_TTL - 1, MAX_TTL, MAX_TTL + 1,
                                  MAX_U64, rng.randrange(MAX_TTL + 2))) for _ in range(4)]
            if index % 4 == 0:
                values[1] = rng.randrange(1, MAX_TTL + 1)
                values[0] = rng.randrange(1, values[1] + 1)
            elif index % 4 == 1:
                values[0] = values[1] = 0
            cases.append(('normalize_ttl', [pair(values[0], values[1]), values[2], values[3]]))
        self.differential(cases)

    def test_seeded_profile_admission_actual_rust(self):
        rng = random.Random(0xA07AD104)
        cases = []
        for index in range(CORPUS_CASES['wire']):
            value = rng.getrandbits(64)
            size = rng.randrange(33)
            selected = index % 4
            if selected == 0:
                case = ('checked_expiry', [MAX_U64, value, output(size)])
            elif selected == 1:
                case = ('next_auth_revision', [MAX_U64, output(size)])
            elif selected == 2:
                case = ('unlimited_zero', [value, output(size)])
            else:
                case = ('normalize_ttl', [bytearray(rng.randbytes(size)), value, MAX_U64])
            cases.append(case)
        self.differential(cases)


if __name__ == '__main__':
    unittest.main()

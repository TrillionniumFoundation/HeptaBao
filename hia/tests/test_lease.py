"""Native execution of the HIA single-record lease lifecycle.

The production implementation under test is ``hia/src/lease.hepta``. Python
only packs the wire, invokes native code and checks the returned bytes. The
assertions below preserve the Rust lease crate's existing regression cases,
error precedence, and deliberately different legacy/bounded expiration rules.

Wire ABI (little endian, both buffers exactly 32 bytes):

* request: op:u8, issue_renewable:u8, reserved:6, now_or_issue:u64,
  ttl:u64, max_ttl:u64; op 1/2/3/4/5 = issue/validate/renew/renew_bounded/revoke.
* record: present:u8, state:u8, renewable:u8, reserved:5, issued_at:u64,
  expires_at:u64, generation:u64; state 0/1/2 = Active/Revoked/Expired.

An absent record is all zero. A present record has a nonzero generation. All
reserved bytes are zero, Boolean bytes are 0/1, and other encodings fail with
InvalidWire without mutation. The record contains lifecycle fields only:
identifier lookup, owner/scope metadata and prefix revocation remain outside
this kernel. This test does not claim those store operations are migrated.

Core status: 0 success, 1 InvalidTtl, 2 DuplicateLease, 3 MissingLease,
4 Revoked, 5 Expired, 6 NotRenewable, 7 InvalidWire. Core status is separate
from the native ABI status, which must always be zero in these executions.
"""

from __future__ import annotations

from itertools import product
from pathlib import Path
import struct
import unittest

from hia.tools.native import NativeModule


SOURCE = Path(__file__).resolve().parents[1] / "src" / "lease.hepta"
MAX = (1 << 64) - 1
EMPTY = bytes(32)
ISSUE, VALIDATE, RENEW, RENEW_BOUNDED, REVOKE = range(1, 6)
OK, INVALID_TTL, DUPLICATE, MISSING, REVOKED, EXPIRED, NOT_RENEWABLE, INVALID_WIRE = range(8)
ACTIVE_STATE, REVOKED_STATE, EXPIRED_STATE = range(3)


def request(op: int, now: int = 0, ttl: int = 0, max_ttl: int = 0,
            renewable: bool = False) -> bytes:
    return struct.pack("<BB6xQQQ", op, int(renewable), now, ttl, max_ttl)


def record(issued: int = 5, expires: int = 15, generation: int = 1,
           state: int = ACTIVE_STATE, renewable: bool = True) -> bytes:
    return struct.pack("<BBB5xQQQ", 1, state, int(renewable), issued, expires, generation)


class LeaseNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCE, exports=("transition",), maximum_bytes=64)
        cls.addClassCleanup(cls.native.close)

    def invoke(self, command: bytes, state: bytes) -> tuple[int, bytes]:
        observation = self.native.call("transition", [command, bytearray(state)])
        self.assertEqual(0, observation["abi_status"])
        self.assertEqual(command, observation["arguments"][0], "request must remain read-only")
        after = observation["arguments"][1]
        self.assertEqual(len(state), len(after), "record extent must not change")
        return observation["result"], after

    def assert_step(self, command: bytes, before: bytes, status: int,
                    after: bytes | None = None) -> bytes:
        expected = before if after is None else after
        actual_status, actual_record = self.invoke(command, before)
        self.assertEqual(status, actual_status)
        self.assertEqual(expected, actual_record)
        return actual_record

    def test_issue_and_legacy_lifecycle_from_rust_regression(self):
        current = self.assert_step(request(ISSUE, 5, 10, renewable=True), EMPTY, OK, record())
        current = self.assert_step(request(VALIDATE, 10), current, OK)
        current = self.assert_step(request(RENEW, 10, 20), current, OK,
                                   record(expires=30, generation=2))
        current = self.assert_step(request(REVOKE), current, OK,
                                   record(expires=30, generation=3, state=REVOKED_STATE))
        self.assert_step(request(VALIDATE, 11), current, REVOKED)

    def test_bounded_absolute_lifetime_from_rust_regression(self):
        current = self.assert_step(request(ISSUE, 5, 10, renewable=True), EMPTY, OK, record())
        current = self.assert_step(request(RENEW_BOUNDED, 10, 5, 20), current, OK,
                                   record(expires=15, generation=2))
        current = self.assert_step(request(RENEW_BOUNDED, 14, 50, 20), current, OK,
                                   record(expires=25, generation=3))
        current = self.assert_step(request(RENEW_BOUNDED, 24, 50, 20), current, OK,
                                   record(expires=25, generation=4))
        current = self.assert_step(request(RENEW_BOUNDED, 25, 50, 20), current, EXPIRED,
                                   record(expires=25, generation=5, state=EXPIRED_STATE))
        self.assert_step(request(RENEW_BOUNDED, 24, 50, 20), current, EXPIRED)
        self.assert_step(request(VALIDATE, 6), current, EXPIRED)

    def test_bounded_invalid_input_is_atomic_from_rust_regression(self):
        before = record()
        for ttl, max_ttl in ((0, 20), (1, 0), (1, MAX), (MAX, 20)):
            with self.subTest(ttl=ttl, max_ttl=max_ttl):
                self.assert_step(request(RENEW_BOUNDED, 6, ttl, max_ttl), before, INVALID_TTL)
                self.assert_step(request(VALIDATE, 6), before, OK)

    def test_reduced_policy_deadline_expires_otherwise_live_record(self):
        before = record(expires=105)
        expired = record(expires=105, generation=2, state=EXPIRED_STATE)
        self.assert_step(request(RENEW_BOUNDED, 25, 10, 20), before, EXPIRED, expired)
        self.assert_step(request(VALIDATE, 6), expired, EXPIRED)

    def test_missing_and_duplicate_error_precedence(self):
        for op in (VALIDATE, RENEW, RENEW_BOUNDED, REVOKE):
            with self.subTest(op=op):
                self.assert_step(request(op, 6, 1, 20), EMPTY, MISSING)
        for op in (ISSUE, RENEW, RENEW_BOUNDED):
            with self.subTest(op=op):
                self.assert_step(request(op, 6, 0, 20), EMPTY, INVALID_TTL)
                self.assert_step(request(op, 6, 0, 20), record(), INVALID_TTL)
        self.assert_step(request(RENEW_BOUNDED, 6, 1, 0), EMPTY, INVALID_TTL)
        self.assert_step(request(ISSUE, MAX, 1, renewable=True), record(), DUPLICATE)
        self.assert_step(request(ISSUE, MAX, 1, renewable=True), EMPTY, INVALID_TTL)

    def test_validate_expiry_is_sticky_and_counts_only_first_transition(self):
        before = record()
        self.assert_step(request(VALIDATE, 14), before, OK)
        for now in (15, 16, MAX):
            with self.subTest(now=now):
                expired = record(generation=2, state=EXPIRED_STATE)
                self.assert_step(request(VALIDATE, now), before, EXPIRED, expired)
                for later in (0, 14, 15, MAX):
                    self.assert_step(request(VALIDATE, later), expired, EXPIRED)
        revoked = record(state=REVOKED_STATE)
        self.assert_step(request(VALIDATE, MAX), revoked, REVOKED)

    def test_legacy_and_bounded_expiration_generations_are_distinct(self):
        before = record(generation=9)
        self.assert_step(request(RENEW, 15, 10), before, EXPIRED,
                         record(generation=9, state=EXPIRED_STATE))
        self.assert_step(request(RENEW_BOUNDED, 15, 10, 20), before, EXPIRED,
                         record(generation=10, state=EXPIRED_STATE))
        for op in (RENEW, RENEW_BOUNDED):
            with self.subTest(op=op):
                already_expired = record(generation=9, state=EXPIRED_STATE)
                self.assert_step(request(op, 6, 10, 20), already_expired, EXPIRED)

    def test_nonrenewable_rejected_after_expiry_and_before_overflow(self):
        before = record(renewable=False)
        for op in (RENEW, RENEW_BOUNDED):
            with self.subTest(op=op):
                self.assert_step(request(op, 6, MAX, MAX), before, NOT_RENEWABLE)
                next_gen = 2 if op == RENEW_BOUNDED else 1
                self.assert_step(request(op, 15, 10, 20), before, EXPIRED,
                                 record(generation=next_gen, state=EXPIRED_STATE, renewable=False))
                self.assert_step(request(op, 6, 0, 20), before, INVALID_TTL)
        self.assert_step(request(RENEW_BOUNDED, 6, 1, 0), before, INVALID_TTL)

    def test_revoked_and_expired_errors_precede_nonzero_overflowing_ttls(self):
        for state, expected in ((REVOKED_STATE, REVOKED), (EXPIRED_STATE, EXPIRED)):
            before = record(state=state, renewable=False)
            for op in (RENEW, RENEW_BOUNDED):
                with self.subTest(state=state, op=op):
                    self.assert_step(request(op, MAX, MAX, MAX), before, expected)
                    self.assert_step(request(op, MAX, 0, MAX), before, INVALID_TTL)

    def test_revoke_does_not_infer_expiry_and_repeats_do_not_mutate(self):
        before = record()
        after = record(state=REVOKED_STATE, generation=2)
        self.assert_step(request(REVOKE, MAX), before, OK, after)
        self.assert_step(request(REVOKE, 0), after, REVOKED)
        expired = record(state=EXPIRED_STATE, generation=2)
        self.assert_step(request(REVOKE, 0), expired, EXPIRED)

    def test_generation_saturates_at_full_unsigned_range(self):
        before = record(generation=MAX)
        self.assert_step(request(VALIDATE, 15), before, EXPIRED,
                         record(generation=MAX, state=EXPIRED_STATE))
        self.assert_step(request(REVOKE), before, OK,
                         record(generation=MAX, state=REVOKED_STATE))
        for op in (RENEW, RENEW_BOUNDED):
            with self.subTest(op=op):
                self.assert_step(request(op, 6, 10, 20), before, OK,
                                 record(expires=16, generation=MAX))
        near = record(generation=MAX - 1)
        self.assert_step(request(RENEW, 6, 10), near, OK,
                         record(expires=16, generation=MAX))

    def test_unsigned_issue_boundaries_and_checked_addition(self):
        edges = (0, 1, 2, (1 << 32) - 1, (1 << 63) - 1, 1 << 63, MAX - 1, MAX)
        for issued, ttl, renewable in product(edges, edges, (False, True)):
            with self.subTest(issued=issued, ttl=ttl, renewable=renewable):
                if ttl == 0 or issued + ttl > MAX:
                    self.assert_step(request(ISSUE, issued, ttl, renewable=renewable), EMPTY,
                                     INVALID_TTL)
                else:
                    self.assert_step(request(ISSUE, issued, ttl, renewable=renewable), EMPTY, OK,
                                     record(issued, issued + ttl, renewable=renewable))

    def test_unsigned_renewal_boundaries_and_atomic_overflow(self):
        edges = (0, 1, 2, (1 << 32) - 1, (1 << 63) - 1, 1 << 63, MAX - 1, MAX)
        before = record(issued=0, expires=MAX)
        for now, ttl in product(edges, edges):
            with self.subTest(now=now, ttl=ttl):
                if ttl == 0:
                    self.assert_step(request(RENEW, now, ttl), before, INVALID_TTL)
                elif now == MAX:
                    self.assert_step(request(RENEW, now, ttl), before, EXPIRED,
                                     record(issued=0, expires=MAX, state=EXPIRED_STATE))
                elif now + ttl > MAX:
                    self.assert_step(request(RENEW, now, ttl), before, INVALID_TTL)
                else:
                    self.assert_step(request(RENEW, now, ttl), before, OK,
                                     record(issued=0, expires=now + ttl, generation=2))

    def test_bounded_requested_overflow_is_rejected_before_clamping(self):
        # A mathematically small policy cap does not legitimize an overflowing
        # requested deadline: the Rust checked_add rejects it before min().
        before = record(issued=5, expires=MAX)
        self.assert_step(request(RENEW_BOUNDED, 6, MAX, 20), before, INVALID_TTL)
        self.assert_step(request(RENEW_BOUNDED, 6, 1, MAX), before, INVALID_TTL)
        self.assert_step(request(RENEW_BOUNDED, MAX - 1, 1, MAX - 5), before, OK,
                         record(issued=5, expires=MAX, generation=2))
        self.assert_step(request(RENEW_BOUNDED, MAX - 1, 2, MAX - 5), before, INVALID_TTL)

    def test_preserves_existing_earlier_now_behavior(self):
        # Tick is an integer wrapper. The original methods do not reject a
        # supplied time before issued_at, so the migration does not silently
        # invent that admission policy.
        before = record(issued=10, expires=20)
        self.assert_step(request(RENEW, 0, 1), before, OK,
                         record(issued=10, expires=1, generation=2))
        self.assert_step(request(RENEW_BOUNDED, 0, 1, 20), before, OK,
                         record(issued=10, expires=1, generation=2))

    def test_wire_lengths_are_checked_before_any_load_or_mutation(self):
        valid = request(VALIDATE, 6)
        for size in (*range(32), 33, 64):
            with self.subTest(buffer="request", size=size):
                value = valid[:size] if size < 32 else valid + bytes(size - 32)
                self.assert_step(value, record(), INVALID_WIRE)
            with self.subTest(buffer="record", size=size):
                value = record()[:size] if size < 32 else record() + bytes(size - 32)
                self.assert_step(valid, value, INVALID_WIRE)

    def test_wire_noncanonical_headers_fail_atomically(self):
        valid = request(VALIDATE, 6)
        for offset, value in ((0, 0), (0, 6), (0, 255), (1, 2), (1, 255),
                              *((i, 1) for i in range(2, 8))):
            malformed = bytearray(valid)
            malformed[offset] = value
            with self.subTest(buffer="request", offset=offset, value=value):
                self.assert_step(bytes(malformed), record(), INVALID_WIRE)
        for offset, value in ((0, 2), (0, 255), (1, 3), (1, 255), (2, 2), (2, 255),
                              *((i, 1) for i in range(3, 8))):
            malformed = bytearray(record())
            malformed[offset] = value
            with self.subTest(buffer="record", offset=offset, value=value):
                self.assert_step(valid, bytes(malformed), INVALID_WIRE)
        self.assert_step(valid, record(generation=0), INVALID_WIRE)

    def test_empty_record_must_not_carry_stale_fields(self):
        for index in range(1, 32):
            malformed = bytearray(EMPTY)
            malformed[index] = 1
            with self.subTest(index=index):
                self.assert_step(request(ISSUE, 5, 10), bytes(malformed), INVALID_WIRE)

    def test_irrelevant_request_fields_do_not_change_legacy_semantics(self):
        before = record()
        self.assert_step(request(VALIDATE, 6, MAX, MAX, True), before, OK)
        self.assert_step(request(REVOKE, MAX, MAX, MAX, True), before, OK,
                         record(state=REVOKED_STATE, generation=2))
        self.assert_step(request(RENEW, 6, 1, MAX, True), before, OK,
                         record(expires=7, generation=2))


if __name__ == "__main__":
    unittest.main()

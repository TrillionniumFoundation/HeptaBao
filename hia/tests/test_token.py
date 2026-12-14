"""Real native token lifecycle transitions with byte-for-byte state checks.

This kernel migrates the per-record behavior of the Rust TokenStore's issue,
validate, renew and revoke methods. Token-id lookup, entity/policy metadata,
the collection-wide revoke_entity operation, and secret/redacted lifetimes are
outside this kernel. No complete store or server replacement is claimed.

Wire ABI, little endian:

* request (32 bytes): operation:u8, issue_renewable:u8, reserved:6,
  now_or_issued:u64, ttl:u64, reserved:8.
  Operations 1/2/3/4 mean issue/validate/renew/revoke.
* record (40 bytes): present:u8, revoked:u8, renewable:u8, reserved:5,
  issued_at:u64, expires_at:u64, generation:u64, revoked_at:u64.

An absent record is entirely zero. Present records have nonzero generation.
The Boolean bytes are 0/1 and reserved bytes are zero. A non-revoked record has
zero revoked_at; a revoked record may have any tick, including zero. Wire
failure is atomic and precedes lifecycle processing.

Statuses: 0 OK, 1 InvalidTtl, 2 DuplicateToken, 3 MissingToken, 4 Revoked,
5 Expired, 6 NotRenewable, 7 InvalidWire. ABI status is a separate field.

Unlike LeaseStore, TokenStore has no persistent Expired state. Neither a
failed validation nor an expired renewal changes bytes or generation.
"""
from __future__ import annotations

from itertools import product
from pathlib import Path
import random
import struct
import unittest

from hia.tools.native import NativeModule


SOURCE = Path(__file__).resolve().parents[1] / "src" / "token.hepta"
MAX = (1 << 64) - 1
EMPTY = bytes(40)
ISSUE, VALIDATE, RENEW, REVOKE = range(1, 5)
OK, INVALID_TTL, DUPLICATE, MISSING, REVOKED, EXPIRED, NOT_RENEWABLE, INVALID_WIRE = range(8)


def request(op: int, now: int = 0, ttl: int = 0, renewable: bool = False) -> bytes:
    return struct.pack("<BB6xQQQ", op, int(renewable), now, ttl, 0)


def record(issued: int = 10, expires: int = 20, generation: int = 1,
           renewable: bool = True, revoked_at: int | None = None) -> bytes:
    return struct.pack("<BBB5xQQQQ", 1, int(revoked_at is not None), int(renewable),
                       issued, expires, generation, 0 if revoked_at is None else revoked_at)


def reference_transition(command: bytes, before: bytes) -> tuple[int, bytes]:
    """Independent test specification; never used by the native implementation."""
    if len(command) != 32 or len(before) != 40:
        return INVALID_WIRE, before
    op, issue_renewable, now, ttl, tail = struct.unpack("<BB6xQQQ", command)
    present, revoked, renewable, issued, expires, generation, revoked_at = struct.unpack("<BBB5xQQQQ", before)
    if (op not in (ISSUE, VALIDATE, RENEW, REVOKE) or issue_renewable > 1
            or any(command[2:8]) or tail != 0
            or present > 1 or revoked > 1 or renewable > 1 or any(before[3:8])
            or (not present and any(before)) or (present and generation == 0)
            or (not revoked and revoked_at != 0)):
        return INVALID_WIRE, before
    if op in (ISSUE, RENEW) and ttl == 0:
        return INVALID_TTL, before
    if op == ISSUE:
        if present:
            return DUPLICATE, before
        if now + ttl > MAX:
            return INVALID_TTL, before
        return OK, record(now, now + ttl, renewable=bool(issue_renewable))
    if not present:
        return MISSING, before
    if revoked:
        return REVOKED, before
    if op == REVOKE:
        return OK, record(issued, expires, min(generation + 1, MAX), bool(renewable), now)
    if now >= expires:
        return EXPIRED, before
    if op == VALIDATE:
        return OK, before
    if not renewable:
        return NOT_RENEWABLE, before
    if now + ttl > MAX:
        return INVALID_TTL, before
    return OK, record(issued, now + ttl, min(generation + 1, MAX), bool(renewable))


class TokenNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCE, exports=("token_transition",), maximum_bytes=64)
        cls.addClassCleanup(cls.native.close)

    def invoke(self, command: bytes, before: bytes) -> tuple[int, bytes]:
        owned = bytearray(before)
        result = self.native.call("token_transition", [command, owned])
        self.assertEqual(result["abi_status"], 0)
        self.assertEqual(result["arguments"][0], command)
        self.assertEqual(owned, before, "native invocation receives an owned snapshot")
        self.assertEqual(len(result["arguments"][1]), len(before))
        return result["result"], result["arguments"][1]

    def assert_step(self, command: bytes, before: bytes, expected_status: int,
                    expected_record: bytes | None = None) -> bytes:
        status, after = self.invoke(command, before)
        self.assertEqual(status, expected_status)
        self.assertEqual(after, before if expected_record is None else expected_record)
        return after

    def test_actual_token_crate_lifecycle_regression(self):
        state = self.assert_step(request(ISSUE, 10, 10, renewable=True), EMPTY, OK, record())
        state = self.assert_step(request(RENEW, 15, 20), state, OK, record(expires=35, generation=2))
        state = self.assert_step(request(REVOKE, 16), state, OK,
                                 record(expires=35, generation=3, revoked_at=16))
        self.assert_step(request(VALIDATE, 17), state, REVOKED)

    def test_validate_is_read_only_and_expiration_is_not_sticky(self):
        before = record()
        for now, status in ((0, OK), (10, OK), (19, OK), (20, EXPIRED), (21, EXPIRED), (MAX, EXPIRED)):
            state = self.assert_step(request(VALIDATE, now), before, status)
            self.assert_step(request(VALIDATE, 19), state, OK)
        state = self.assert_step(request(VALIDATE, MAX), before, EXPIRED)
        self.assert_step(request(RENEW, 15, 20), state, OK, record(expires=35, generation=2))

    def test_expired_renewal_does_not_persist_expiry_or_increment_generation(self):
        before = record(generation=42)
        for now in (20, 21, MAX):
            state = self.assert_step(request(RENEW, now, 1), before, EXPIRED)
            self.assert_step(request(VALIDATE, 19), state, OK)
            self.assert_step(request(RENEW, 19, 2), state, OK, record(expires=21, generation=43))

    def test_missing_and_duplicate_error_priority(self):
        for op in (VALIDATE, RENEW, REVOKE):
            self.assert_step(request(op, MAX, MAX), EMPTY, MISSING)
        for op in (ISSUE, RENEW):
            for before in (EMPTY, record(), record(revoked_at=0), record(renewable=False)):
                self.assert_step(request(op, MAX, 0), before, INVALID_TTL)
        self.assert_step(request(ISSUE, MAX, 1), EMPTY, INVALID_TTL)
        self.assert_step(request(ISSUE, MAX, 1), record(), DUPLICATE)
        self.assert_step(request(ISSUE, MAX, MAX), record(revoked_at=0), DUPLICATE)

    def test_revocation_precedes_expiry_nonrenewability_and_nonzero_overflow(self):
        for revoked_at in (0, 1, MAX):
            before = record(renewable=False, revoked_at=revoked_at)
            for op in (VALIDATE, RENEW, REVOKE):
                self.assert_step(request(op, MAX, MAX), before, REVOKED)
            self.assert_step(request(RENEW, MAX, 0), before, INVALID_TTL)

    def test_expiry_precedes_nonrenewability_and_nonzero_overflow(self):
        before = record(renewable=False)
        self.assert_step(request(RENEW, 20, MAX), before, EXPIRED)
        self.assert_step(request(RENEW, 19, MAX), before, NOT_RENEWABLE)
        self.assert_step(request(RENEW, 19, 1), before, NOT_RENEWABLE)
        self.assert_step(request(RENEW, 20, 0), before, INVALID_TTL)

    def test_revoke_records_exact_tick_even_for_expired_or_earlier_time(self):
        before = record(generation=7)
        for now in (0, 1, 9, 10, 19, 20, 21, MAX):
            after = record(generation=8, revoked_at=now)
            self.assert_step(request(REVOKE, now), before, OK, after)
            self.assert_step(request(REVOKE, 17), after, REVOKED)
            self.assert_step(request(VALIDATE, 0), after, REVOKED)

    def test_generation_saturates_and_failure_never_changes_it(self):
        for generation in (MAX - 1, MAX):
            before = record(generation=generation)
            self.assert_step(request(RENEW, 15, 20), before, OK, record(expires=35, generation=MAX))
            self.assert_step(request(REVOKE, 0), before, OK, record(generation=MAX, revoked_at=0))
            self.assert_step(request(VALIDATE, 20), before, EXPIRED)
            self.assert_step(request(RENEW, 20, 20), before, EXPIRED)

    def test_unsigned_issue_boundaries_checked_addition_and_full_byte_storage(self):
        edges = (0, 1, 2, (1 << 32) - 1, (1 << 63) - 1, 1 << 63, MAX - 1, MAX)
        for issued, ttl, renewable in product(edges, edges, (False, True)):
            command = request(ISSUE, issued, ttl, renewable)
            with self.subTest(issued=issued, ttl=ttl, renewable=renewable):
                if ttl == 0 or issued + ttl > MAX:
                    self.assert_step(command, EMPTY, INVALID_TTL)
                else:
                    self.assert_step(command, EMPTY, OK, record(issued, issued + ttl, renewable=renewable))

    def test_unsigned_renewal_overflow_is_atomic(self):
        edges = (0, 1, 2, (1 << 32) - 1, (1 << 63) - 1, 1 << 63, MAX - 1, MAX)
        before = record(issued=0, expires=MAX)
        for now, ttl in product(edges, edges):
            with self.subTest(now=now, ttl=ttl):
                if ttl == 0:
                    self.assert_step(request(RENEW, now, ttl), before, INVALID_TTL)
                elif now >= MAX:
                    self.assert_step(request(RENEW, now, ttl), before, EXPIRED)
                elif now + ttl > MAX:
                    self.assert_step(request(RENEW, now, ttl), before, INVALID_TTL)
                else:
                    self.assert_step(request(RENEW, now, ttl), before, OK,
                                     record(issued=0, expires=now + ttl, generation=2))

    def test_earlier_now_behavior_is_preserved_without_invented_admission(self):
        before = record(issued=10, expires=20)
        after = record(issued=10, expires=1, generation=2)
        self.assert_step(request(RENEW, 0, 1), before, OK, after)
        self.assert_step(request(VALIDATE, 0), after, OK)
        self.assert_step(request(VALIDATE, 1), after, EXPIRED)
        self.assert_step(request(REVOKE, 0), after, OK,
                         record(issued=10, expires=1, generation=3, revoked_at=0))

    def test_wire_extents_fail_before_loading_or_mutating(self):
        good_command = request(VALIDATE, 15)
        for size in (*range(32), 33, 40, 64):
            command = good_command[:size] if size < 32 else good_command + bytes(size - 32)
            self.assert_step(command, record(), INVALID_WIRE)
        good_record = record()
        for size in (*range(40), 41, 48, 64):
            before = good_record[:size] if size < 40 else good_record + bytes(size - 40)
            self.assert_step(good_command, before, INVALID_WIRE)

    def test_wire_opcodes_flags_reserved_bytes_and_absence_are_strict(self):
        for operation in set(range(256)) - {ISSUE, VALIDATE, RENEW, REVOKE}:
            self.assert_step(request(operation, 15, 1), record(), INVALID_WIRE)
        for flag in range(2, 256):
            command = bytearray(request(VALIDATE, 15))
            command[1] = flag
            self.assert_step(bytes(command), record(), INVALID_WIRE)
            for offset in (0, 1, 2):
                before = bytearray(record())
                before[offset] = flag
                self.assert_step(request(VALIDATE, 15), bytes(before), INVALID_WIRE)
        for offset, value in product((*range(2, 8), *range(24, 32)), (1, 128, 255)):
            command = bytearray(request(VALIDATE, 15))
            command[offset] = value
            self.assert_step(bytes(command), record(), INVALID_WIRE)
        for offset, value in product(range(3, 8), (1, 128, 255)):
            before = bytearray(record())
            before[offset] = value
            self.assert_step(request(VALIDATE, 15), bytes(before), INVALID_WIRE)
        for offset in range(1, 40):
            before = bytearray(EMPTY)
            before[offset] = 1
            self.assert_step(request(ISSUE, 10, 10), bytes(before), INVALID_WIRE)
        self.assert_step(request(VALIDATE, 15), record(generation=0), INVALID_WIRE)
        self.assert_step(request(RENEW, 15, 0), record(generation=0), INVALID_WIRE)

    def test_optional_revocation_timestamp_has_canonical_absence_and_zero_value(self):
        for value in (1, 256, 1 << 32, 1 << 63, MAX):
            before = bytearray(record())
            struct.pack_into("<Q", before, 32, value)
            self.assert_step(request(VALIDATE, 15), bytes(before), INVALID_WIRE)
        self.assert_step(request(VALIDATE, 15), record(revoked_at=0), REVOKED)
        self.assert_step(request(VALIDATE, 15), record(revoked_at=MAX), REVOKED)

    def test_seeded_complete_record_transitions_match_independent_model(self):
        rng = random.Random(0xBA070C3)
        ticks = (0, 1, 9, 10, 19, 20, 21, 1 << 32, 1 << 63, MAX - 1, MAX)
        for _ in range(1200):
            if rng.randrange(8) == 0:
                before = EMPTY
            else:
                before = record(
                    issued=rng.choice(ticks), expires=rng.choice(ticks),
                    generation=rng.choice((1, 2, MAX - 1, MAX, rng.randrange(1, MAX))),
                    renewable=bool(rng.randrange(2)),
                    revoked_at=None if rng.randrange(3) else rng.choice(ticks),
                )
            command = request(rng.randrange(1, 5), rng.choice(ticks), rng.choice(ticks), bool(rng.randrange(2)))
            self.assertEqual(self.invoke(command, before), reference_transition(command, before),
                             (command.hex(), before.hex()))

    def test_seeded_stateful_traces_preserve_entire_records(self):
        rng = random.Random(0xBA070ACE)
        for _ in range(32):
            native_state, model_state = EMPTY, EMPTY
            for step in range(24):
                operation = ISSUE if step == 0 else rng.choice((VALIDATE, RENEW, RENEW, REVOKE, ISSUE))
                command = request(operation, rng.choice((0, 1, 10, 15, 20, MAX - 1, MAX)),
                                  rng.choice((0, 1, 10, 20, MAX)), bool(rng.randrange(2)))
                native_status, native_state = self.invoke(command, native_state)
                model_status, model_state = reference_transition(command, model_state)
                self.assertEqual((native_status, native_state), (model_status, model_state))

    def test_machine_backend_matches_independent_core_vm_on_mutating_and_error_paths(self):
        cases = (
            (request(ISSUE, 10, 10, True), EMPTY),
            (request(ISSUE, MAX, 1), EMPTY),
            (request(ISSUE, MAX, 1), record()),
            (request(VALIDATE, 20), record()),
            (request(VALIDATE, 19), record()),
            (request(RENEW, 15, 20), record()),
            (request(RENEW, 15, MAX), record()),
            (request(RENEW, 20, 10), record()),
            (request(RENEW, MAX, 0), record(revoked_at=0)),
            (request(REVOKE, MAX), record(generation=MAX)),
            (request(REVOKE, 0), record(revoked_at=MAX)),
            (request(VALIDATE, 1), bytes(39)),
        )
        for command, before in cases:
            native = self.invoke(command, before)
            vm = self.native.reference("token_transition", [command, bytearray(before)])
            self.assertEqual(vm["status"], "returned")
            self.assertEqual(native, (vm["result"], vm["arguments"][1]))


if __name__ == "__main__":
    unittest.main()

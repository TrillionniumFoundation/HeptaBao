"""Actual native integrity framing, fixed outputs, admission and owned memory."""
from hashlib import sha256
import json
import re
import unittest
from unittest.mock import patch

from hia.tests.server_integrity_rust_oracle import original_spans
from hia.tests.server_integrity_support import (
    ROOT, SOURCES, EXPORTS, ENTRIES, MAX_INPUT, BOUND, WIRE, OUTPUT_SMALL,
    sentinel, native_case,
)
from hia.tools.native import NativeModule
# Preserve the original source attribution when the active compiler pin advances.
# The exact source bytes and transformation remain verified below.
UPSTREAM_SOURCE_COMMIT = "dafd797f12c3175241d5977166a243db51b2cea7"

SHA_VECTORS = (
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
)
# RFC 4231 cases 1, 2 and 6, including the >64-byte key-reduction path.
HMAC_VECTORS = (
    (b"\x0b"*20, b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
    (b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
    (b"\xaa"*131, b"Test Using Larger Than Block-Size Key - Hash Key First",
     "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
)


class ServerIntegrityNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)

    def successful(self, case, expected):
        name, arguments = native_case(case)
        result = self.native.call(name, arguments)
        self.assertEqual((result["status"], result["abi_status"]), ("returned", 0))
        if case[0] == "verify":
            self.assertEqual(result["result"], int(expected))
            self.assertEqual(result["arguments"], arguments)
        else:
            self.assertEqual(result["result"], len(expected))
            self.assertEqual(result["arguments"][:-1], arguments[:-1])
            self.assertEqual(result["arguments"][-1], expected + arguments[-1][len(expected):])
        return result

    def refused(self, operation, arguments, status):
        result = self.native.call(ENTRIES[operation], arguments)
        self.assertEqual((result["status"], result["abi_status"], result["result"]), ("returned", 0, status))
        self.assertEqual(result["arguments"], arguments)

    def test_exact_pinned_sha_source_name_mapping_and_actual_owner_helper_spans(self):
        metadata = json.loads((ROOT/"hia/tests/server_integrity_provenance.json").read_bytes())
        self.assertEqual(metadata["upstream_commit"], UPSTREAM_SOURCE_COMMIT)
        upstream = (self.native.toolchain/metadata["upstream_source"]).read_text()
        self.assertEqual(sha256(upstream.encode()).hexdigest(), metadata["upstream_sha256"])
        mapping = metadata["name_mapping"]
        self.assertEqual(mapping, {f"f{i}":f"server_integrity_sha256_{i}" for i in range(5)})
        expected = upstream
        for old, new in mapping.items():
            expected, definitions = re.subn(r"(?m)^fn " + old + r"\(", "fn " + new + "(", expected)
            expected, calls = re.subn('"function":"'+old+'"', '"function":"'+new+'"', expected)
            self.assertEqual(metadata["remapping_occurrences"][old], {"definition":definitions, "calls":calls})
            self.assertEqual(definitions, 1)
        expected = expected.replace("hia-asm.v1 hepta.hia.program.v8 sha256\n",
                                    "hia-asm.v1 hepta.hia.program.v8 heptabao_server_integrity_sha256\n", 1)
        self.assertEqual(expected.encode(), SOURCES[0].read_bytes())
        self.assertEqual(sha256(expected.encode()).hexdigest(), metadata["local_sha256"])
        for row in metadata["function_sources"]:
            original = re.search(r"(?ms)^fn " + row["source_function"] + r"\(.*?\nend\n", upstream).group()
            local = re.search(r"(?ms)^fn " + row["local_function"] + r"\(.*?\nend\n", expected).group()
            self.assertEqual(sha256(original.encode()).hexdigest(), row["source_sha256"])
            self.assertEqual(sha256(local.encode()).hexdigest(), row["local_sha256"])
        self.assertEqual(sha256(SOURCES[1].read_bytes()).hexdigest(), metadata["business_source_sha256"])
        self.assertEqual(original_spans()[1], metadata["original_business_spans"])
        self.assertEqual(set(metadata["public_owner_helpers"]), set(EXPORTS))
        self.assertEqual(set(self.native.signatures), set(EXPORTS))
        self.assertEqual(len(self.native.program.as_dict()["functions"]), 19)
        self.assertFalse(metadata["constant_time_equivalence_claimed"])
        self.assertFalse(metadata["provider_key_custody_or_server_dispatch_migrated"])
        self.assertEqual(self.native.timeout, 5.0)

    def test_pinned_sha_primitive_actual_native_fips_vectors(self):
        # This is a test-only explicit export of the private copied primitive.
        # The business exports above never expose the intermediate SHA workspace.
        with NativeModule((SOURCES[0],), exports=("server_integrity_sha256_0",)) as raw:
            for payload, wanted in SHA_VECTORS:
                arguments = [payload, sentinel(49), sentinel(1105)]
                result = raw.call("server_integrity_sha256_0", arguments)
                self.assertEqual((result["status"], result["abi_status"], result["result"]), ("returned", 0, 32))
                self.assertEqual(result["arguments"][0], payload)
                self.assertEqual(result["arguments"][1], bytes.fromhex(wanted) + sentinel(17))
                self.assertEqual(result["arguments"][2][1088:], sentinel(17))

    def test_transit_hmac_rfc_vectors_include_long_key_reduction(self):
        for key, payload, expected in HMAC_VECTORS:
            tag = bytes.fromhex(expected)
            self.successful(("tag", key, payload), tag)
            self.successful(("verify", key, payload, tag), True)

    def test_verify_all_tag_bytes_and_all_short_lengths_compare_false(self):
        key, payload, expected = HMAC_VECTORS[0]
        correct = bytes.fromhex(expected)
        cases = [("verify", key, payload, correct[:length]) for length in range(32)]
        cases += [("verify", key, payload, correct + bytes(length)) for length in (1,2,31,32,33,96)]
        for position in range(32):
            changed = bytearray(correct)
            changed[position] ^= 1
            cases.append(("verify", key, payload, bytes(changed)))
        for case in cases:
            self.successful(case, False)

    def test_snapshot_exact_lowercase_hex_spaces_filenames_and_final_newline(self):
        expected = (b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  meta.json\n"
                    b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f  state.bin\n")
        self.successful(("sums", b"", bytes(range(32))), expected)
        self.assertEqual(len(expected), 152)

    def test_durable_recovery_binding_and_u64_little_endian_observed_original(self):
        self.successful(("recovery", bytes(range(32)), 0, 1), b"c857b119f538825c434b95a76edd3941")
        self.successful(("digest", b"domain", b"abc"), bytes.fromhex(
            "96a282aa2ab9d631601a6a3cdbb921152008d05a1a795e5c30d39d67e22b48ad"))

    def test_every_short_output_length_is_atomic(self):
        cases = (("digest", [b"domain", b"bytes"], 32),
                 ("recovery", [bytes(32), 0, (1<<64)-1], 32),
                 ("sums", [b"metadata", bytes(32)], 152),
                 ("tag", [b"key", b"bytes"], 32))
        for operation, arguments, required in cases:
            for size in range(required):
                self.refused(operation, arguments+[sentinel(size)], OUTPUT_SMALL)

    def test_fixed_width_original_typed_arguments_precede_output_capacity(self):
        for length in (0,1,15,16,31,33,64):
            self.refused("recovery", [bytes(length), 0, 0, b""], WIRE)
            self.refused("sums", [b"metadata", bytes(length), b""], WIRE)
        self.refused("sums", [bytes(MAX_INPUT+1), bytes(31), b""], WIRE)

    def test_bounded_profiles_precede_output_capacity_without_publication(self):
        large = bytes(MAX_INPUT+1)
        self.refused("digest", [large, b"", b""], BOUND)
        self.refused("digest", [b"", large, sentinel(32)], BOUND)
        self.refused("digest", [b"d", bytes(MAX_INPUT), sentinel(32)], BOUND)
        self.refused("sums", [large, bytes(32), b""], BOUND)
        self.refused("tag", [large, b"", b""], BOUND)
        self.refused("tag", [b"", large, sentinel(32)], BOUND)
        self.refused("verify", [large, b"", bytes(32)], BOUND)
        self.refused("verify", [b"", large, bytes(32)], BOUND)
        self.refused("verify", [b"", b"", large], BOUND)

    def test_bytearray_callers_remain_owned_and_unchanged(self):
        key, payload, expected = HMAC_VECTORS[1]
        arguments = [bytearray(key), bytearray(payload), bytearray(sentinel(49))]
        before = [bytes(value) for value in arguments]
        result = self.native.call(ENTRIES["tag"], arguments)
        self.assertEqual([bytes(value) for value in arguments], before)
        self.assertEqual(result["arguments"][-1], bytes.fromhex(expected)+sentinel(17))

    def test_complete_core_native_outputs_and_zeroed_private_buffers_before_actual_drop(self):
        from hepta.hia_program_runtime import _Machine, _underlying
        original_drop = _Machine.drop
        cases = [(("digest", b"d\x00", b"\xffbytes"), 3),
                 (("recovery", bytes(range(32)), (1<<64)-1, 256), 6),
                 (("sums", b"{}", bytes(reversed(range(32)))), 3),
                 (("tag", b"key", b"message"), 6),
                 (("tag", b"\x80"*65, b""), 7),
                 (("verify", b"key", b"message", bytes(32)), 6)]
        for case, allocations in cases:
            name, arguments = native_case(case)
            captured = []
            def observing_drop(machine, owner):
                captured.append(bytes(_underlying(owner).data))
                return original_drop(machine, owner)
            actual = self.native.call(name, arguments)
            with patch.object(_Machine, "drop", observing_drop):
                reference = self.native.reference(name, arguments, max_steps=2000000)
            self.assertEqual(actual["result"], reference["result"])
            self.assertEqual(actual["arguments"], reference["arguments"])
            self.assertEqual(len(captured), allocations)
            self.assertTrue(all(not any(raw) for raw in captured), "private buffer survived until actual drop without zeroing")
            resources = reference["observation"]["resources"]
            self.assertEqual((resources["allocations"],resources["frees"]), (allocations,allocations))
            self.assertEqual((resources["live_owners"],resources["live_bytes"],resources["live_local_loans"]), (0,0,0))

    def test_core_admission_errors_allocate_nothing_and_preserve_outputs(self):
        for name, arguments, expected in (
                (ENTRIES["sums"], [b"metadata", b"", sentinel(152)], WIRE),
                (ENTRIES["tag"], [b"key", b"input", sentinel(31)], OUTPUT_SMALL)):
            actual = self.native.call(name, arguments)
            reference = self.native.reference(name, arguments)
            self.assertEqual((actual["result"],reference["result"]), (expected,expected))
            self.assertEqual(actual["arguments"], arguments)
            self.assertEqual(reference["arguments"], arguments)
            resources = reference["observation"]["resources"]
            self.assertEqual((resources["allocations"],resources["frees"],resources["live_bytes"]), (0,0,0))


if __name__ == "__main__":
    unittest.main()

"""Original byte-framing and Transit HMAC helpers versus real native HIA."""
from hashlib import sha256
import json
import random
import unittest

from hia.tests.server_integrity_rust_oracle import ServerIntegrityRustOracle, original_spans
from hia.tests.server_integrity_support import ROOT, SOURCES, EXPORTS, MAX_INPUT, native_case
from hia.tests.test_server_integrity import HMAC_VECTORS
from hia.tools.native import NativeModule

CORPUS_CASES = {"digest":2048, "recovery":1024, "sums":1024, "tag":2048, "verify":2048}
LENGTHS = (0,1,2,7,15,31,32,33,54,55,56,57,63,64,65,95,96,97,119,120,127,128,129,255,256,257,511,512,513,1023,1024,1025)


class ServerIntegrityRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)
        cls.rust = ServerIntegrityRustOracle()
        cls.addClassCleanup(cls.rust.close)

    def compare(self, cases, *, chunk_size=64):
        for start in range(0,len(cases),chunk_size):
            chunk = cases[start:start+chunk_size]
            expected = self.rust.batch(chunk)
            authored = [native_case(case) for case in chunk]
            actual = self.native.call_many([{"function":name,"arguments":args} for name,args in authored])
            self.assertEqual(len(actual),len(chunk))
            for offset,(case,wanted,result,(_,arguments)) in enumerate(zip(chunk,expected,actual,authored)):
                label = (case[0], start+offset, [len(v) if type(v) is bytes else v for v in case[1:]])
                self.assertEqual((result["status"],result["abi_status"]), ("returned",0), label)
                if case[0] == "verify":
                    self.assertIs(type(wanted), bool)
                    self.assertEqual(result["result"],int(wanted),label)
                    self.assertEqual(result["arguments"],arguments,label)
                else:
                    self.assertIs(type(wanted), bytes)
                    self.assertEqual(result["result"],len(wanted),label)
                    self.assertEqual(result["arguments"][:-1],arguments[:-1],label)
                    self.assertEqual(result["arguments"][-1],wanted+arguments[-1][len(wanted):],label)

    def test_oracle_binds_unchanged_helpers_real_dependency_bytes_and_compiler(self):
        identity = self.rust.identity
        self.assertTrue(identity["business_helpers_unchanged"])
        self.assertTrue(identity["complete_original_transit_algorithm_matches_compiled"])
        self.assertEqual(identity["transit_algorithm"],"sha2-256")
        self.assertTrue(identity["rustc"].startswith("rustc 1.95.0 "))
        self.assertEqual(identity["original_spans"],original_spans()[1])
        recorded = json.loads((ROOT/"hia/tests/server_integrity_provenance.json").read_bytes())
        self.assertEqual(identity["original_spans"],recorded["original_business_spans"])
        crates = identity["dependencies"]["crates"]
        self.assertEqual(len(crates),13)
        self.assertEqual((crates["sha2"]["version"],crates["hmac"]["version"],crates["sha3"]["version"]),
                         ("0.10.9","0.12.1","0.10.9"))
        for name,item in crates.items():
            self.assertEqual(item["archive_sha256"],item["cargo_lock_checksum"],name)
            self.assertIn("src/lib.rs",item["source_files"],name)
            self.assertEqual(len(item["artifact_sha256"]),64,name)
        self.assertEqual(sha256(SOURCES[1].read_bytes()).hexdigest(),recorded["business_source_sha256"])
        self.assertFalse(identity["constant_time_equivalence_claimed"])
        self.assertFalse(identity["provider_key_custody_or_server_dispatch_migrated"])

    def test_actual_transit_helpers_agree_with_rfc_vectors(self):
        cases = [("tag",key,payload) for key,payload,_ in HMAC_VECTORS]
        actual = self.rust.batch(cases)
        self.assertEqual(actual,[bytes.fromhex(expected) for _,_,expected in HMAC_VECTORS])
        self.compare(cases+[("verify",key,payload,bytes.fromhex(expected)) for key,payload,expected in HMAC_VECTORS])

    def test_durable_length_prefixed_domains_and_all_original_call_site_domains(self):
        rng = random.Random(0xD163257)
        # These are actual digest32 domains at the original production call sites.
        domains = [b"", b"heptabao.durable-service.binding.v1", b"heptabao.durable-service.value.v1",
                   b"heptabao.durable-service.delete.v1", b"heptabao.durable-service.checkpoint-ledger.v1",
                   b"heptabao.durable-service.snapshot-frame.v2", b"heptabao.durable-service.journal-frame.v2",
                   b"heptabao.durable-service.ledger-frame.v2", b"heptabao.durable-service.backup.v1",
                   b"heptabao.durable-service.recovery.v2"]
        cases = []
        for index in range(CORPUS_CASES["digest"]):
            domain = domains[index%len(domains)] if index%3 else rng.randbytes(rng.randrange(129))
            payload = rng.randbytes(LENGTHS[index%len(LENGTHS)] if index%2 else rng.randrange(513))
            cases.append(("digest",domain,payload))
        self.compare(cases)
        ambiguous = [("digest",b"a",b"bc"),("digest",b"ab",b"c"),("digest",b"a\0",b"bc"),
                     ("digest",b"",b"abc"),("digest",b"abc",b"")]
        self.compare(ambiguous)
        self.assertEqual(len(set(self.rust.batch(ambiguous))),len(ambiguous))

    def test_recovery_reference_full_bindings_and_little_endian_u64_values(self):
        rng = random.Random(0xB1AD1A6)
        boundaries = (0,1,255,256,65535,65536,1<<32,(1<<32)+1,1<<63,(1<<64)-1)
        cases = []
        for index in range(CORPUS_CASES["recovery"]):
            generation = boundaries[index%len(boundaries)] if index%3 else rng.getrandbits(64)
            sequence = boundaries[(index//len(boundaries))%len(boundaries)] if index%2 else rng.getrandbits(64)
            cases.append(("recovery",rng.randbytes(32),generation,sequence))
        self.compare(cases)

    def test_snapshot_original_exact_format_and_all_state_digest_byte_values(self):
        rng = random.Random(0x5A95A07)
        cases = []
        for index in range(CORPUS_CASES["sums"]):
            size = LENGTHS[index%len(LENGTHS)] if index%2 else rng.randrange(513)
            state = bytes((index+i*17)&255 for i in range(32)) if index<256 else rng.randbytes(32)
            cases.append(("sums",rng.randbytes(size),state))
        self.compare(cases)

    def test_transit_actual_key_reduction_and_sha_padding_boundary_corpus(self):
        rng = random.Random(0x4AACC256)
        cases = []
        for index in range(CORPUS_CASES["tag"]):
            keylen = LENGTHS[index%len(LENGTHS)] if index%3 else rng.randrange(258)
            size = LENGTHS[(index//len(LENGTHS))%len(LENGTHS)] if index%2 else rng.randrange(513)
            cases.append(("tag",rng.randbytes(keylen),rng.randbytes(size)))
        self.compare(cases)

    def test_original_verify_acceptance_wrong_content_and_tag_lengths(self):
        rng = random.Random(0xAACCE97)
        for start in range(0,CORPUS_CASES["verify"],64):
            originals = [("tag",rng.randbytes(LENGTHS[(start+i)%len(LENGTHS)]),rng.randbytes(rng.randrange(257))) for i in range(64)]
            tags = self.rust.batch(originals)
            cases = []
            for offset,(original,tag) in enumerate(zip(originals,tags)):
                _,key,payload = original
                mode = (start+offset)%5
                if mode == 1:
                    changed = bytearray(tag);changed[(start+offset)%32] ^= 1;tag = bytes(changed)
                elif mode == 2: tag = tag[:(start+offset)%32]
                elif mode == 3: tag += bytes(1+(start+offset)%33)
                elif mode == 4: payload += b"\0"
                cases.append(("verify",key,payload,tag))
            self.compare(cases)

    def test_full_bounded_payloads_and_maximum_key_match_original_under_five_seconds(self):
        payload = bytes(range(256))*(MAX_INPUT//256)
        key = bytes(reversed(range(256)))*(MAX_INPUT//256)
        tags = self.rust.batch([("tag",key,payload)])
        cases = [("digest",b"",payload),("digest",payload,b""),
                 ("digest",payload[:MAX_INPUT//2],payload[MAX_INPUT//2:]),
                 ("sums",payload,bytes(range(32))),("tag",key,payload),
                 ("verify",key,payload,tags[0]),("verify",b"",b"",bytes(MAX_INPUT))]
        self.assertEqual(self.native.timeout,5.0)
        self.compare(cases,chunk_size=1)


if __name__ == "__main__":
    unittest.main()

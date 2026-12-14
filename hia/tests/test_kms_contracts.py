"""Bounded KMS contracts checked against unchanged original Rust methods.

Store: HBKMSC01 + LEu32 count/capacity + capacity fixed 96-byte rows; capacity
1..512. Rows are strictly ordered by real identifier bytes. Each row is
id_len/state/capability_mask, five zero bytes, LEu64 version/generation/deadline,
and 64 identifier bytes with zero padding. Version and generation are nonzero;
capabilities use bits 0..4 and are nonempty. Only PendingDestruction has a
deadline, including zero. Every unused row and reserved byte must be zero.

Request: HBKMRQ01, op/id_len/capability/mask, four zero bytes, LEu64 version,
deadline, now, identifier[64], eight zero bytes. Ops 1..7 are register, view,
require_operation, disable, enable, schedule_destruction and destroy. Unused
fields must be zero. Output must be exactly 96 bytes; successful require leaves
it unchanged. Original errors are enum ordinal+1; wire=256, full store=257 and
domain identifier errors=4096|original_code. GenerationOverflow keeps original
state/deadline mutation while preserving generation and output. Other failures
preserve store/output. Snapshot admission and capacity are new bounded profile
rules, independent of the original unbounded BTreeMap.

Other exports compare actual KeyVersion, WrappingContext, WrappedValue length
admission and KmsOutcome retry decisions. No provider calls, payload wrapping,
foreign SecretValue materialization or zeroization equivalence are claimed.
"""
from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import random
import struct
import unittest

from hia.tests.kms_contracts_rust_oracle import ADAPTER, ORIGINALS, KmsContractsRustOracle
from hia.tools.native import NativeModule

ROOT = Path(__file__).resolve().parents[2]
SOURCES = (ROOT/"hia/src/kms_contracts.hepta",ROOT/"hia/src/domain.hepta")
EXPORTS = ("kms_catalog_init","kms_catalog_validate","kms_catalog_apply","kms_key_version",
           "kms_wrapped_length_validate","kms_context_validate","kms_retry_disposition")
MAX = (1 << 64)-1
MAX_WRAPPED = 2*1024*1024
WIRE, FULL = 256, 257
OUTPUT = bytes([0xA5])*96


def record(name=b"key", *, state=0, capabilities=1, version=1, generation=1, deadline=0):
    """Serialize a snapshot row; this helper performs no KMS transition."""
    if isinstance(name,str): name=name.encode()
    if len(name)>64: raise ValueError("fixed identifier extent")
    return struct.pack("<BBB5xQQQ64s",len(name),state,capabilities,version,generation,deadline,name)


def store(capacity=4, rows=(), *, ordered=True):
    rows=list(rows)
    if ordered: rows.sort(key=lambda row: row[32:32+row[0]])
    if not 1<=capacity<=512 or len(rows)>capacity or any(len(row)!=96 for row in rows):
        raise ValueError("fixed snapshot extent")
    return b"HBKMSC01"+struct.pack("<II",len(rows),capacity)+b"".join(rows)+bytes(96*(capacity-len(rows)))


def request(operation, name=b"key", *, capability=0, capabilities=None, version=None, deadline=0, now=0):
    if isinstance(name,str): name=name.encode()
    if len(name)>64: raise ValueError("fixed identifier extent")
    if version is None: version=1 if operation in (1,3) else 0
    if capabilities is None: capabilities=1 if operation==1 else 0
    return struct.pack("<8sBBBB4xQQQ64s8x",b"HBKMRQ01",operation,len(name),capability,capabilities,
                       version,deadline,now,name)


def changed(raw, offset, data):
    result=bytearray(raw)
    result[offset:offset+len(data)]=data
    return bytes(result)


def word_changed(raw, offset, value):
    return changed(raw,offset,struct.pack("<Q",value))


class KmsContractsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=NativeModule(SOURCES,exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)
        cls.oracle=KmsContractsRustOracle()
        cls.addClassCleanup(cls.oracle.close)

    def compare(self, cases):
        """One independently compiled Rust observation per actual HIA call."""
        names={"apply":"kms_catalog_apply","init":"kms_catalog_init","validate":"kms_catalog_validate",
               "version":"kms_key_version","wrapped":"kms_wrapped_length_validate",
               "context":"kms_context_validate","retry":"kms_retry_disposition"}
        observed=[]
        for offset in range(0,len(cases),128):
            chunk=cases[offset:offset+128]
            expected=self.oracle.batch(chunk)
            actual=self.native.call_many([{"function":names[case[0]],"arguments":list(case[1:])} for case in chunk])
            for index,(case,wanted,result) in enumerate(zip(chunk,expected,actual)):
                self.assertEqual(0,result["abi_status"])
                got=(result["result"],)
                if case[0]=="apply": got+=tuple(result["arguments"][1:])
                elif case[0]=="init": got+=(result["arguments"][0],)
                with self.subTest(case=offset+index,operation=case[0]):
                    self.assertEqual(wanted,got)
                observed.append(got)
        return observed

    def apply_cases(self, cases):
        return self.compare([("apply",command,before,out) for command,before,out in cases])

    def test_full_unchanged_crate_identity_real_domain_and_original_unit_tests(self):
        identity=self.oracle.identity
        expected=[{"path":name,"bytes":(ROOT/name).stat().st_size,
                   "sha256":sha256((ROOT/name).read_bytes()).hexdigest(),"copied_in_full":True} for name in ORIGINALS]
        self.assertEqual(expected,identity["original_sources"])
        self.assertEqual((ROOT/ORIGINALS[0]).read_bytes(),self.oracle.kms_original.read_bytes())
        self.assertEqual((ROOT/ORIGINALS[0]).read_bytes()+ADAPTER.encode(),
                         (self.oracle.work/"kms_with_adapter.rs").read_bytes())
        self.assertEqual((ROOT/ORIGINALS[1]).read_bytes(),(self.oracle.work/"domain/lib.rs").read_bytes())
        self.assertEqual((ROOT/ORIGINALS[2]).read_bytes(),(self.oracle.work/"domain/json.rs").read_bytes())
        self.assertEqual(sha256(self.oracle.domain_library.read_bytes()).hexdigest(),identity["domain_rlib_sha256"])
        self.assertEqual(sha256(self.oracle.executable.read_bytes()).hexdigest(),identity["executable_sha256"])
        self.assertTrue(identity["complete_domain_rlib"])
        self.assertTrue(identity["original_secret_value_used"])
        self.assertTrue(identity["original_private_key_record_used"])
        self.assertFalse(identity["original_business_functions_modified"])
        self.assertFalse(identity["wrapped_value_lifecycle_equivalence_claimed"])
        self.assertEqual("serde_core",identity["serde_extern_alias"]["real_crate"])
        self.assertIn("4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out",self.oracle.run_original_tests())

    def test_every_capacity_initializes_complete_zero_tail_and_validates(self):
        cases=[("init",bytes([0x5A])*(16+96*capacity)) for capacity in range(1,513)]
        results=self.compare(cases)
        self.assertEqual([(0,store(capacity)) for capacity in range(1,513)],results)
        self.assertEqual([(0,)]*512,self.compare([("validate",result[1]) for result in results]))

    def test_initialization_rejects_invalid_extents_without_writing(self):
        sizes=[0,1,8,15,16,17,95,96,111,113,207,209,49167,49169,49264]
        cases=[("init",bytes([0x5A])*size) for size in sizes]
        self.assertEqual([(WIRE,case[1]) for case in cases],self.compare(cases))

    def test_all_catalog_methods_in_real_state_trace(self):
        before=store(3)
        steps=[request(2),request(1,capabilities=3,version=2),request(2),
               request(3,version=2,capability=0),request(3,version=2,capability=4),
               request(4),request(3,version=2),request(4),request(5),
               request(6,deadline=20,now=10),request(5),request(7,now=19),request(7,now=20),
               request(2),request(3,version=2),request(1,capabilities=0),request(1)]
        statuses=[]
        for command in steps:
            result=self.apply_cases([(command,before,OUTPUT)])[0]
            statuses.append(result[0])
            before=result[1]
            self.assertEqual(0,self.native.call("kms_catalog_validate",[before])["result"])
        self.assertEqual([6,0,0,0,11,0,8,12,0,0,12,14,0,0,10,4,5],statuses)
        self.assertEqual(store(3,[record(state=3,capabilities=3,version=2,generation=5)]),before)

    def test_register_and_require_every_capability_mask_and_state(self):
        cases=[]
        for mask in range(32):
            cases.append((request(1,capabilities=mask,version=MAX),store(1),OUTPUT))
        for mask in range(1,32):
            for state in range(4):
                before=store(2,[record(state=state,capabilities=mask,version=17,deadline=31 if state==2 else 0)])
                for capability in range(5):
                    for version in (17,18):
                        cases.append((request(3,capability=capability,version=version),before,OUTPUT))
        actual=self.apply_cases(cases)
        self.assertEqual(4,actual[0][0])
        self.assertTrue(all(row[2]==OUTPUT for row in actual[32:]))

    def test_missing_empty_caps_version_state_and_deadline_error_priority(self):
        full=store(1,[record(state=1,capabilities=1,version=2)])
        pending=store(1,[record(state=2,capabilities=1,version=2,deadline=20)])
        cases=[(request(1,capabilities=0),full,4), (request(1),full,5),
               (request(1,b"other",capabilities=0),full,4),(request(1,b"other"),full,FULL),
               (request(3,version=1,capability=4),full,7),(request(3,version=2,capability=4),full,8),
               (request(3,version=1,capability=4),pending,7),(request(3,version=2,capability=4),pending,9),
               (request(6,b"absent",deadline=10,now=10),full,13),
               (request(6,b"absent",deadline=11,now=10),full,6),
               (request(6,deadline=0,now=0),pending,13),
               (request(6,deadline=21,now=20),pending,12),
               (request(7,now=19),pending,14)]
        for operation in (2,3,4,5,7):
            cases.append((request(operation,b"absent"),full,6))
        results=self.apply_cases([(command,before,OUTPUT) for command,before,_ in cases])
        self.assertEqual([(code,before,OUTPUT) for _,before,code in cases],results)

    def test_generation_overflow_preserves_original_state_write_and_output(self):
        cases=[(request(4),record(generation=MAX),record(state=1,generation=MAX)),
               (request(5),record(state=1,generation=MAX),record(generation=MAX)),
               (request(6,deadline=MAX,now=MAX-1),record(generation=MAX),
                    record(state=2,generation=MAX,deadline=MAX)),
               (request(6,deadline=1,now=0),record(state=1,generation=MAX),
                    record(state=2,generation=MAX,deadline=1)),
               (request(7,now=MAX),record(state=2,generation=MAX,deadline=MAX),
                    record(state=3,generation=MAX)),
               (request(7,now=0),record(state=2,generation=MAX,deadline=0),
                    record(state=3,generation=MAX))]
        results=self.apply_cases([(command,store(2,[before]),OUTPUT) for command,before,_ in cases])
        self.assertEqual([(17,store(2,[after]),OUTPUT) for _,_,after in cases],results)
        for (command,_,_),(_,after,_) in zip(cases,results):
            repeated=self.apply_cases([(command,after,OUTPUT)])[0]
            self.assertEqual((12,after,OUTPUT),repeated)

    def test_u64_boundaries_reach_max_generation_and_due_deadline_exactly(self):
        cases=[]
        for state,operation in ((0,4),(1,5),(0,6),(1,6),(2,7)):
            row=record(state=state,version=MAX,generation=MAX-1,deadline=MAX if state==2 else 0)
            command=request(operation,deadline=MAX if operation==6 else 0,now=MAX-1 if operation==6 else MAX if operation==7 else 0)
            cases.append((command,store(1,[row]),OUTPUT))
        results=self.apply_cases(cases)
        self.assertTrue(all(code==0 for code,_,_ in results))
        self.assertTrue(all(struct.unpack_from("<Q",output,16)[0]==MAX for _,_,output in results))
        deadline_cases=[(request(6,deadline=MAX,now=MAX),store(1,[record()]),OUTPUT),
                        (request(7,now=MAX-1),store(1,[record(state=2,deadline=MAX)]),OUTPUT),
                        (request(7,now=0),store(1,[record(state=2,deadline=0)]),OUTPUT)]
        self.assertEqual([13,14,0],[row[0] for row in self.apply_cases(deadline_cases)])

    def test_sorted_actual_identifier_bytes_and_insertions_preserve_other_records(self):
        names=[b"z"*64,b"aa",b"a",b"a0",b"a-1",b"b",b"ab",b"a_1"]
        before=store(len(names))
        for index,name in enumerate(names):
            result=self.apply_cases([(request(1,name,version=index+1,capabilities=index%31+1),before,OUTPUT)])[0]
            self.assertEqual(0,result[0]); before=result[1]
        expected=store(len(names),[record(name,version=index+1,capabilities=index%31+1) for index,name in enumerate(names)])
        self.assertEqual(expected,before)
        results=self.apply_cases([(request(2,name),before,OUTPUT) for name in names])
        self.assertEqual([record(name,version=index+1,capabilities=index%31+1) for index,name in enumerate(names)],
                         [result[2] for result in results])

    def test_full_512_record_capacity_and_first_middle_last_boundaries(self):
        rows=[record(f"k{2*i:04d}",version=i+1,generation=i+1,capabilities=i%31+1) for i in range(512)]
        full=store(512,rows)
        self.assertEqual([(0,)],self.compare([("validate",full)]))
        cases=[]
        for name in (b"a",b"k0511",b"z"):
            before=store(512,rows[:511])
            cases.append((request(1,name,version=MAX,capabilities=31),before,OUTPUT))
        for index in (0,255,511):
            name=f"k{2*index:04d}".encode()
            cases.extend([(request(2,name),full,OUTPUT),(request(4,name),full,OUTPUT),
                          (request(1,name,capabilities=0),full,OUTPUT),(request(1,name),full,OUTPUT)])
        cases.extend([(request(1,b"zz",capabilities=0),full,OUTPUT),(request(1,b"zz"),full,OUTPUT)])
        results=self.apply_cases(cases)
        self.assertEqual([0]*3+[0,0,4,5]*3+[4,FULL],[row[0] for row in results])
        for code,after,_ in results:
            self.assertEqual(512,struct.unpack_from("<I",after,8)[0])
            self.assertEqual(0,self.native.call("kms_catalog_validate",[after])["result"])

    def test_complete_store_admission_rejects_malformed_header_rows_order_and_tail(self):
        before=store(3,[record(b"a"),record(b"b",state=2,deadline=9)])
        cases=[before[:size] for size in range(len(before))]+[before+b"\0"]
        cases.extend([changed(before,0,b"X"),changed(before,8,struct.pack("<I",4)),
                      changed(before,12,struct.pack("<I",2)),changed(before,208,b"\1")])
        for row in (16,112):
            for offset,value in ((0,0),(0,65),(1,4),(2,0),(2,32),(3,1),(4,1),(5,1),(6,1),(7,1),(33,1),(95,1)):
                cases.append(changed(before,row+offset,bytes([value])))
            cases.extend([word_changed(before,row+8,0),word_changed(before,row+16,0),
                          changed(before,row+32,b"A"),changed(before,row+32,b"-"),
                          changed(before,row+32,b"\xff")])
        cases.extend([word_changed(before,16+24,1),
                      store(2,[record(b"b"),record(b"a")],ordered=False),
                      store(2,[record(b"a"),record(b"a")],ordered=False)])
        self.assertEqual([(WIRE,)]*len(cases),self.compare([("validate",raw) for raw in cases]))
        results=self.apply_cases([(request(2,b"a"),raw,OUTPUT) for raw in cases])
        self.assertEqual([(WIRE,raw,OUTPUT) for raw in cases],results)
        allowed=store(1,[record(state=2,deadline=0)])
        self.assertEqual([(0,)],self.compare([("validate",allowed)]))

    def test_request_admission_checks_reserved_unused_fields_and_entire_extent(self):
        before=store(2,[record()])
        base=request(1)
        bad=[base[:length] for length in range(len(base))]+[base+b"\0"]
        for offset,value in ((0,1),(8,0),(8,8),(8,255),(9,65),(10,5),(11,32),
                             (12,1),(13,1),(14,1),(15,1),(104,1),(111,1),(103,1)):
            bad.append(changed(base,offset,bytes([value])))
        for operation in range(1,8):
            valid=request(operation)
            for offset,used in ((10,{3}),(11,{1}),(16,{1,3}),(24,{6}),(32,{6,7})):
                if operation not in used: bad.append(changed(valid,offset,b"\1"))
        results=self.apply_cases([(command,before,OUTPUT) for command in bad])
        self.assertEqual([(WIRE,before,OUTPUT)]*len(bad),results)

    def test_domain_and_version_construction_error_priority_is_explicit(self):
        before=store(1,[record()])
        invalid_ids=[(b"",4097),(b"A",4099),(b"a b",4099),(b"-a",4100),(b"a_",4100),
                     ("é".encode(),4099),(b"a\0b",4099),(b"-A",4100)]
        cases=[]; expected=[]
        for identifier,code in invalid_ids:
            for operation in (1,2,3):
                cases.append((request(operation,identifier,version=0),before,OUTPUT)); expected.append((code,before,OUTPUT))
        for operation in (1,3):
            cases.append((request(operation,version=0),before,OUTPUT)); expected.append((1,before,OUTPUT))
        self.assertEqual(expected,self.apply_cases(cases))
        malformed=changed(before,len(before)-1,b"\1")
        priorities=[(request(1,b"",version=0),malformed,OUTPUT),(request(1,version=0),malformed,OUTPUT),
                    (request(1,capabilities=0),malformed,OUTPUT)]
        self.assertEqual([4097,1,WIRE],[row[0] for row in self.apply_cases(priorities)])

    def test_output_extent_is_exact_and_checked_before_all_other_inputs(self):
        before=store(1,[record()])
        cases=[(b"",before,bytes([0xA5])*size) for size in (0,1,95,97,192)]
        cases += [(request(4),before,bytes([0xA5])*size) for size in (0,95,97)]
        self.assertEqual([(WIRE,old,out) for _,old,out in cases],self.apply_cases(cases))

    def test_seeded_independent_original_method_differential(self):
        rng=random.Random(0x4B4D5343)
        cases=[]
        versions=[1,2,7,MAX-1,MAX]
        generations=[1,2,7,MAX-1,MAX]
        instants=[0,1,2,10,MAX-1,MAX]
        names=[f"key{i}".encode() for i in range(12)]
        for _ in range(4096):
            capacity=rng.randrange(1,9)
            selected=rng.sample(names,rng.randrange(capacity+1))
            rows=[]
            for name in selected:
                state=rng.randrange(4)
                rows.append(record(name,state=state,capabilities=rng.randrange(1,32),
                    version=rng.choice(versions),generation=rng.choice(generations),
                    deadline=rng.choice(instants) if state==2 else 0))
            operation=rng.randrange(1,8)
            identifier=rng.choice(selected) if selected and rng.randrange(4) else rng.choice(names)
            command=request(operation,identifier,
                capability=rng.randrange(5) if operation==3 else 0,
                capabilities=rng.randrange(32) if operation==1 else 0,
                version=rng.choice(versions) if operation in (1,3) else 0,
                deadline=rng.choice(instants) if operation==6 else 0,
                now=rng.choice(instants) if operation in (6,7) else 0)
            cases.append((command,store(capacity,rows),bytes([rng.randrange(256)])*96))
        self.apply_cases(cases)

    def test_key_version_and_wrapped_length_original_validation_boundaries(self):
        rng=random.Random(0x56455253)
        values=[0,1,2,MAX-1,MAX]+[rng.randrange(1<<64) for _ in range(1024)]
        self.compare([("version",value) for value in values])
        lengths=[0,1,2,1024,MAX_WRAPPED-1,MAX_WRAPPED,MAX_WRAPPED+1]
        self.assertEqual([(3,),(0,),(0,),(0,),(0,),(0,),(3,)],self.compare([("wrapped",n) for n in lengths]))
        # These scalar refusals are not Rust Vec-allocation differential cases.
        for length in (MAX_WRAPPED+2,1<<32,1<<63,MAX):
            self.assertEqual(3,self.native.call("kms_wrapped_length_validate",[length])["result"])

    def test_context_real_identifier_error_order_and_every_digest_byte(self):
        ids=[b"namespace",b"a",b"a"*64,b"",b"a"*65,b"A",b"-a",b"a_",b"a b",b"a\0b","é".encode()]
        digest=bytes([7])*32
        cases=[("context",namespace,purpose,digest) for namespace in ids for purpose in ids]
        cases.append(("context",b"namespace",b"purpose",bytes(32)))
        for offset in range(32):
            for value in (1,128,255):
                cases.append(("context",b"namespace",b"purpose",changed(bytes(32),offset,bytes([value]))))
        results=self.compare(cases)
        self.assertEqual((2,),results[121])
        self.assertTrue(all(row==(0,) for row in results[122:]))
        bad_extents=[("context",b"",b"",bytes(size)) for size in (0,1,31,33,64)]
        self.assertEqual([(WIRE,)]*len(bad_extents),self.compare(bad_extents))

    def test_retry_disposition_all_defined_error_variants_and_wire_byte_boundaries(self):
        cases=[("retry",kind,error) for kind in range(3) for error in range(256)]
        cases += [("retry",kind,error) for kind in range(3,256) for error in (0,1,15,17,18,255)]
        results=self.compare(cases)
        self.assertEqual((2,),results[0])
        self.assertEqual((0,),results[256+15])
        self.assertEqual((1,),results[512])

    def test_core_vm_matches_native_including_mutation_before_error_and_no_resources(self):
        cases=[("kms_catalog_apply",[request(1),store(2),OUTPUT]),
               ("kms_catalog_apply",[request(3),store(2,[record()]),OUTPUT]),
               ("kms_catalog_apply",[request(4),store(2,[record(generation=MAX)]),OUTPUT]),
               ("kms_catalog_apply",[request(7,now=9),store(2,[record(state=2,deadline=10)]),OUTPUT]),
               ("kms_catalog_apply",[request(1,b"other"),store(1,[record()]),OUTPUT]),
               ("kms_catalog_apply",[b"",store(1),OUTPUT]),
               ("kms_catalog_init",[bytes([0x5A])*112]),
               ("kms_catalog_validate",[store(2,[record(state=2,deadline=0)])]),
               ("kms_context_validate",[b"namespace",b"purpose",bytes([1])*32]),
               ("kms_key_version",[0]),("kms_wrapped_length_validate",[MAX]),
               ("kms_retry_disposition",[1,15])]
        for name,args in cases:
            with self.subTest(function=name):
                native=self.native.call(name,args)
                reference=self.native.reference(name,args,max_steps=3000000)
                self.assertEqual((native["result"],native["arguments"]),
                                 (reference["result"],reference["arguments"]))
                resources=reference["observation"]["resources"]
                self.assertEqual((0,0,0,0,0),tuple(resources[key] for key in
                    ("allocations","frees","live_owners","live_bytes","live_local_loans")))


if __name__=="__main__":
    unittest.main()

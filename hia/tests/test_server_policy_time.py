"""Primary-server precise time arithmetic and already-owned validity predicates.

Original sources: auth_token_precision.rs Timestamp/DurationNanos/AuthorityTime,
auth_policy_expiration.rs Deadline::live, Rule::live, Policy::live and
expired_at_compile. These are the same values used before ACL rule selection.
Service and batch time-window predicates are also the actual AuthorityTime
methods, not new grants. Precise service/batch upper bounds are inclusive;
historical coarse token upper bounds remain exclusive. Policy expiration is
inclusive at equality and has no valid-from field in the original model.

One fixed 80-byte request: <8sBBBBIQQIiQIiQQQ> magic HBPTM001, operation, flags,
authority kind, zero, observed nanos, observed seconds, left seconds/nanos/
offset, right seconds/nanos/offset, argument, extra, zero. Kind 0 coarse and
kind 1 precise remain distinct. Signed policy seconds use two's-complement u64
bits; signed offsets are i32. All unused fields/flags must be zero.

Operations: 1 Timestamp::checked, 2 checked_add(span nanos), 3 elapsed(left,
right), 4 ceil_seconds, 5 round_seconds, 6 lookup_remaining_seconds(left,right),
7 DurationNanos::checked, 8 from_seconds, 9 public_seconds, 10 ceil_seconds,
11 AuthorityTime::with_seconds_floor, 12 Rule::live, 13 Policy::live,
14 expired_at_compile, 15 service_live, 16 batch_live.

For 12/13/14 left is a Deadline; flag1 expiry present, flag2 expired_default
(13 only), flag4 optional compile observation present (14 only). Operation14
uses an explicit Option<Timestamp>, kind0, and permits fractional observations;
absence does not fabricate a current clock. For15 flags 1 precise lease,
2 precise expiry, 4 legacy expiry; left is precise issued_at, right precise
expiry, argument legacy expiry. For16 flag1 precise lease, left precise expiry,
argument original whole-second issued, extra legacy expiry. Other precision
record fields and validity of the owned lease record remain upstream.

Output32 <IIQIIQ>: kind, authority tag, primary, nanos, zero, zero. Kinds1bool,
2timestamp,3duration nanos,4unsigned seconds,5signed seconds encoded as u64,
6authority. Only32 bytes change on success; all errors preserve output.
Codes1/2/3 map Timestamp/Duration/Clock errors;4 invalid Deadline;5 original
missing-precise-authority error (HTTP503);256 bad new wire;260 short output.
Wire and output extent admission precede typed construction and original
business operations. No fallback, saturation, wall clock or precision upgrade.

Not included: policy JSON/HCL/RFC3339 parsing/rendering, write strict-future
admission, identity/templates, real clock capture/Instant advancement, principal
admission, lease-record validation, token authentication, persistence or server
integration. No race or timing demonstrations are part of this suite.
"""
from hashlib import sha256
import random
import struct
import unittest

from hia.tests.server_policy_time_oracle import ROOT,ServerPolicyTimeOracle
from hia.tools.native import NativeModule

SOURCE=ROOT/'hia/src/server_policy_time.hepta'
MAX=253402300799
NS=1000000000
SPAN=(1<<63)-1
U64=(1<<64)-1
CORPUS_CASES={'arithmetic':8192,'authority_policy':4096,'lease_predicates':4096,'wire_mutations':1024}


def request(op,*,flags=0,kind=0,now=(0,0),left=(0,0),right=(0,0),offset=0,right_offset=0,argument=0,extra=0):
    return struct.pack('<8sBBBBIQQIiQIiQQQ',b'HBPTM001',op,flags,kind,0,now[1],now[0],left[0]&U64,left[1],offset,
                       right[0]&U64,right[1],right_offset,argument,extra,0)


def response(kind,primary=0,nanos=0,tag=0,capacity=64):
    if capacity<32:raise ValueError('output too small')
    return struct.pack('<IIQIIQ',kind,tag,primary&U64,nanos,0,0)+bytes([0xA5])*(capacity-32)


class ServerPolicyTimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=NativeModule(SOURCE,exports=('server_policy_time_apply',),timeout=10)
        cls.addClassCleanup(cls.native.close)
        cls.rust=ServerPolicyTimeOracle()
        cls.addClassCleanup(cls.rust.close)

    def invoke(self,q,status=0,wanted=None,capacity=64):
        before=bytes([0xA5])*capacity
        owned=bytearray(before)
        got=self.native.call('server_policy_time_apply',[q,owned])
        self.assertEqual(('returned',0),(got['status'],got['abi_status']))
        self.assertEqual(status,got['result'],q.hex())
        self.assertEqual(q,got['arguments'][0])
        self.assertEqual(before,owned)
        if status:self.assertEqual(before,got['arguments'][1],'all errors preserve all output bytes')
        else:self.assertEqual(before[32:],got['arguments'][1][32:])
        if wanted is not None:self.assertEqual(wanted,got['arguments'][1])
        return got

    def differential(self,packets):
        for start in range(0,len(packets),512):
            cases=packets[start:start+512]
            expected=self.rust.batch(cases)
            actual=self.native.call_many([{'function':'server_policy_time_apply','arguments':args} for args in cases])
            for index,(args,want,got) in enumerate(zip(cases,expected,actual)):
                with self.subTest(case=start+index):
                    self.assertEqual(('returned',0),(got['status'],got['abi_status']))
                    self.assertEqual(want[0],got['result'],args[0].hex())
                    self.assertEqual(args[0],got['arguments'][0])
                    self.assertEqual(want[1],got['arguments'][1])
                    if want[0]:self.assertEqual(args[1],got['arguments'][1])

    def test_original_source_identity_and_absent_clock_sampling(self):
        identity=self.rust.identity
        for key,name in (('precision_source_sha256','auth_token_precision.rs'),('expiration_source_sha256','auth_policy_expiration.rs')):
            self.assertEqual(sha256((ROOT/'crates/heptabao-server/src'/name).read_bytes()).hexdigest(),identity[key])
        self.assertFalse(identity['original_business_methods_modified'])
        self.assertFalse(identity['clock_sampling_included'])
        self.assertFalse(identity['policy_parser_included'])
        self.assertFalse(identity['lease_record_validation_included'])

    def test_timestamp_exact_boundaries(self):
        for seconds,nanos in ((0,0),(0,NS-1),(MAX,0),(MAX,NS-1)):
            self.invoke(request(1,left=(seconds,nanos)),wanted=response(2,seconds,nanos))
        for seconds,nanos in ((MAX+1,0),(U64,0),(0,NS),(0,(1<<32)-1)):
            self.invoke(request(1,left=(seconds,nanos)),1)

    def test_checked_add_carry_and_timestamp_limit(self):
        self.invoke(request(2,left=(100,NS-1),argument=1),wanted=response(2,101,0))
        self.invoke(request(2,left=(MAX,NS-1),argument=0),wanted=response(2,MAX,NS-1))
        self.invoke(request(2,left=(MAX,NS-1),argument=1),1)
        self.invoke(request(2,left=(0,0),argument=SPAN),wanted=response(2,SPAN//NS,SPAN%NS))
        self.invoke(request(2,left=(0,0),argument=SPAN+1),2)
        self.invoke(request(2,left=(MAX+1,0),argument=SPAN+1),1)
        self.invoke(request(2,left=(MAX,NS-1),argument=SPAN+1),2)

    def test_elapsed_clock_direction_borrow_and_duration_overflow(self):
        self.invoke(request(3,left=(101,0),right=(100,1)),wanted=response(3,NS-1))
        self.invoke(request(3,left=(100,1),right=(101,0)),3)
        self.invoke(request(3,left=(SPAN//NS,SPAN%NS),right=(0,0)),wanted=response(3,SPAN))
        self.invoke(request(3,left=(SPAN//NS,SPAN%NS+1),right=(0,0)),2)
        self.invoke(request(3,left=(MAX,NS-1),right=(0,0)),2)
        self.invoke(request(3,left=(0,0),right=(MAX,NS-1)),3)
        self.invoke(request(3,left=(MAX+1,0),right=(MAX+1,NS)),1)

    def test_timestamp_ceil_round_and_lookup_truncate_toward_zero(self):
        for nanos in (0,1,499999999,500000000,NS-1):
            self.invoke(request(4,left=(100,nanos)),wanted=response(4,100+int(nanos!=0)))
            self.invoke(request(5,left=(100,nanos)),wanted=response(2,100+int(nanos>=500000000)))
        self.invoke(request(4,left=(MAX,1)),1)
        self.invoke(request(5,left=(MAX,499999999)),wanted=response(2,MAX))
        self.invoke(request(5,left=(MAX,500000000)),1)
        for end,now,wanted in (((100,1),(101,0),0),((100,0),(101,0),-1),
                              ((101,NS-1),(100,499999999),1),((101,NS-1),(100,500000000),0),
                              ((99,NS-1),(100,500000000),-1),((0,0),(MAX,0),-MAX)):
            self.invoke(request(6,left=end,right=now),wanted=response(5,wanted))
        self.invoke(request(6,left=(0,0),right=(MAX,500000000)),1)

    def test_duration_construction_multiplication_and_public_projections(self):
        for span in (0,1,NS-1,NS,NS+1,SPAN):
            self.invoke(request(7,argument=span),wanted=response(3,span))
            self.invoke(request(9,argument=span),wanted=response(4,span//NS))
            self.invoke(request(10,argument=span),wanted=response(4,(span+NS-1)//NS))
        for op in (7,9,10):
            self.invoke(request(op,argument=SPAN+1),2)
            self.invoke(request(op,argument=U64),2)
        self.invoke(request(8,argument=SPAN//NS),wanted=response(3,SPAN//NS*NS))
        self.invoke(request(8,argument=SPAN//NS+1),2)
        self.invoke(request(8,argument=U64),2)

    def test_authority_floor_never_upgrades_coarse_or_loses_fraction(self):
        for before,floor,result in ((0,U64,U64),(U64,0,U64),(100,101,101),(101,100,101)):
            self.invoke(request(11,now=(before,0),argument=floor),wanted=response(6,result,tag=0))
        for before,floor,result in (((100,123),100,(100,123)),((100,123),101,(101,0)),((MAX,NS-1),MAX,(MAX,NS-1))):
            self.invoke(request(11,kind=1,now=before,argument=floor),wanted=response(6,*result,tag=1))
        self.invoke(request(11,kind=1,now=(MAX,0),argument=MAX+1),1)
        self.invoke(request(11,kind=1,now=(MAX+1,0)),1)
        self.invoke(request(11,kind=0,now=(1,1)),256)
        self.invoke(request(11,kind=2),256)

    def test_original_policy_and_rule_expiration_equality(self):
        for op in (12,13):
            for now,wanted in (((101,499999999),1),((101,500000000),1),((101,500000001),0),((102,0),0)):
                self.invoke(request(op,flags=1,kind=1,now=now,left=(101,500000000)),wanted=response(1,wanted))
            self.invoke(request(op,flags=1,now=(101,0),left=(101,500000000)),5)
            self.invoke(request(op,flags=1,now=(U64,0),left=(-1,0)),5)
            self.invoke(request(op,flags=1,kind=1,now=(0,0),left=(-1,0)),wanted=response(1,0))
            self.invoke(request(op,flags=1,kind=1,now=(MAX,NS-1),left=((1<<63)-1,NS-1)),wanted=response(1,1))

    def test_policy_expired_default_and_absent_deadline_short_circuits(self):
        for op in (12,13):
            self.invoke(request(op,now=(U64,0)),wanted=response(1,1))
        self.invoke(request(13,flags=2,now=(U64,0)),wanted=response(1,0))
        self.invoke(request(13,flags=3,now=(U64,0),left=(-1,0)),wanted=response(1,0))
        self.invoke(request(13,flags=3,kind=1,now=(0,0),left=((1<<63)-1,0)),wanted=response(1,0))
        self.invoke(request(12,flags=1,now=(0,0),left=(-1,0)),5)

    def test_deadline_signed_epoch_and_offset_validation(self):
        for offset in (-86340,-3600,-60,0,60,3600,86340):
            self.invoke(request(12,flags=1,kind=1,now=(100,0),left=(100,0),offset=offset),wanted=response(1,1))
        for offset in (1,59,86400,-86400,-(1<<31),(1<<31)-1):
            self.invoke(request(12,flags=1,now=(100,0),left=(100,0),offset=offset),4)
        self.invoke(request(12,flags=1,kind=1,left=(-(1<<63),0)),wanted=response(1,0))
        self.invoke(request(12,flags=1,left=(0,NS)),4)
        self.invoke(request(13,flags=3,left=(0,NS)),4)

    def test_compile_observation_is_optional_and_fractional_without_fallback(self):
        self.invoke(request(14),wanted=response(1,0))
        self.invoke(request(14,flags=1,left=(-1,0)),wanted=response(1,0))
        self.invoke(request(14,flags=4,now=(101,500000001)),wanted=response(1,0))
        for now,wanted in (((101,499999999),0),((101,500000000),0),((101,500000001),1)):
            self.invoke(request(14,flags=5,now=now,left=(101,500000000)),wanted=response(1,wanted))
        self.invoke(request(14,flags=5,now=(0,0),left=(-1,0)),wanted=response(1,1))
        self.invoke(request(14,flags=5,kind=1,left=(0,0)),256)
        self.invoke(request(14,flags=4,now=(MAX+1,0)),1)

    def test_service_precise_interval_and_historical_exclusive_expiry(self):
        for now,wanted in (((100,9),0),((100,10),1),((101,20),1),((101,21),0)):
            self.invoke(request(15,flags=3,kind=1,now=now,left=(100,10),right=(101,20)),wanted=response(1,wanted))
        self.invoke(request(15,flags=3,now=(100,0),left=(100,10),right=(101,20)),wanted=response(1,0))
        self.invoke(request(15,flags=1,kind=1,now=(MAX,NS-1),left=(100,10)),wanted=response(1,1))
        self.invoke(request(15,flags=7,kind=1,now=(101,20),left=(100,10),right=(101,20),argument=0),wanted=response(1,1))
        self.invoke(request(15,flags=7,kind=1,now=(101,21),left=(100,10),right=(101,20),argument=U64),wanted=response(1,0))
        self.invoke(request(15,now=(U64,0)),wanted=response(1,1))
        for kind,now,wanted in ((0,(100,0),1),(0,(101,0),0),(1,(100,NS-1),1),(1,(101,0),0)):
            self.invoke(request(15,flags=4,kind=kind,now=now,argument=101),wanted=response(1,wanted))

    def test_batch_whole_creation_anchor_and_precise_expiry(self):
        for now,wanted in (((99,NS-1),0),((100,0),1),((101,20),1),((101,21),0)):
            self.invoke(request(16,flags=1,kind=1,now=now,left=(101,20),argument=100,extra=0),wanted=response(1,wanted))
        self.invoke(request(16,flags=1,now=(100,0),left=(101,20),argument=100,extra=U64),wanted=response(1,0))
        self.invoke(request(16,flags=1,kind=1,now=(101,20),left=(101,20),argument=U64),wanted=response(1,0))
        for now,wanted in ((99,0),(100,1),(101,0)):
            self.invoke(request(16,now=(now,0),argument=100,extra=101),wanted=response(1,wanted))
        self.invoke(request(16,kind=1,now=(100,NS-1),argument=100,extra=101),wanted=response(1,1))

    def test_error_precedence_and_atomic_output_extents(self):
        valid=request(1,left=(100,123))
        for capacity in (0,1,31):self.invoke(valid,260,capacity=capacity)
        for capacity in (32,33,64,128):self.invoke(valid,wanted=response(2,100,123,capacity=capacity),capacity=capacity)
        self.invoke(request(2,left=(MAX+1,0),argument=U64),1)
        self.invoke(request(12,flags=1,kind=1,now=(MAX+1,0),left=(0,NS)),1)
        self.invoke(request(12,flags=1,left=(0,NS)),4)
        self.invoke(request(12,flags=1,left=(-1,0)),5)
        self.invoke(valid[:-1],256,capacity=0)
        self.invoke(request(1,left=(MAX+1,0)),260,capacity=0)

    def test_reserved_unused_fields_and_tag_admission(self):
        base=request(1)
        invalid=[base[:-1],base+b'x',request(0),request(17),request(1,flags=1),request(1,kind=1),
                 request(1,argument=1),request(1,right=(1,0)),request(1,extra=1),request(1,offset=60),
                 request(12,flags=2),request(12,left=(1,0)),request(14,now=(1,0)),request(15,flags=2),
                 request(15,left=(1,0)),request(15,flags=1,right=(1,0)),request(16,right=(1,0))]
        for at in (0,7,11,72,79):
            altered=bytearray(base);altered[at]^=1;invalid.append(bytes(altered))
        for packet in invalid:self.invoke(packet,256)
        self.differential([[packet,bytes([0xA5])*64] for packet in invalid])

    @staticmethod
    def random_stamp(rng):
        return rng.choice([0,1,99,100,101,SPAN//NS,MAX-1,MAX,MAX+1,U64,rng.randrange(MAX+1)]),rng.choice([0,1,499999999,500000000,854775807,NS-1,NS,(1<<32)-1])

    def test_original_rust_arithmetic_differential(self):
        rng=random.Random(0x711001);cases=[]
        for _ in range(CORPUS_CASES['arithmetic']):
            op=rng.randrange(1,11)
            left=self.random_stamp(rng) if op<=6 else (0,0)
            right=self.random_stamp(rng) if op in (3,6) else (0,0)
            arg=rng.choice([0,1,NS-1,NS,SPAN//NS,SPAN//NS+1,SPAN-1,SPAN,SPAN+1,U64,rng.randrange(SPAN+1)]) if op==2 or op>=7 else 0
            cases.append([request(op,left=left,right=right,argument=arg),bytes([0xA5])*64])
        self.differential(cases)

    def test_original_rust_authority_and_policy_differential(self):
        rng=random.Random(0x711002);cases=[]
        for _ in range(CORPUS_CASES['authority_policy']):
            op=rng.randrange(11,15);kind=rng.randrange(2)
            now=self.random_stamp(rng) if kind else (rng.choice([0,100,MAX,U64]),0)
            if op==11:
                q=request(op,kind=kind,now=now,argument=rng.choice([0,100,MAX,MAX+1,U64]))
            else:
                flags=rng.choice([0,1] if op==12 else ([0,1,2,3] if op==13 else [0,1,4,5]))
                left=(rng.choice([-(1<<63),-1,0,99,100,MAX,(1<<63)-1]),rng.choice([0,1,NS-1,NS])) if flags&1 else (0,0)
                offset=rng.choice([-86400,-3600,-60,0,1,60,3600,86400]) if flags&1 else 0
                if op==14:kind=0;now=self.random_stamp(rng) if flags&4 else (0,0)
                q=request(op,flags=flags,kind=kind,now=now,left=left,offset=offset)
            cases.append([q,bytes([0xA5])*64])
        self.differential(cases)

    def test_original_rust_service_and_batch_predicates_differential(self):
        rng=random.Random(0x711003);cases=[]
        for _ in range(CORPUS_CASES['lease_predicates']):
            op=rng.choice([15,16]);kind=rng.randrange(2)
            now=self.random_stamp(rng) if kind else (rng.choice([0,99,100,101,MAX,U64]),0)
            if op==15:
                flags=rng.choice([0,1,3,4,5,7]);left=self.random_stamp(rng) if flags&1 else (0,0)
                right=self.random_stamp(rng) if flags&2 else (0,0)
                arg=rng.choice([0,100,101,MAX,U64]) if flags&4 else 0;extra=0
            else:
                flags=rng.randrange(2);left=self.random_stamp(rng) if flags else (0,0);right=(0,0)
                arg=rng.choice([0,100,MAX,U64]);extra=rng.choice([0,99,100,101,MAX,U64])
            cases.append([request(op,flags=flags,kind=kind,now=now,left=left,right=right,argument=arg,extra=extra),bytes([0xA5])*64])
        self.differential(cases)

    def test_original_rust_packet_and_output_mutations_differential(self):
        rng=random.Random(0x711004);cases=[]
        seeds=[request(2,left=(100,1),argument=NS),request(13,flags=1,kind=1,now=(100,1),left=(101,1)),
               request(14,flags=5,now=(100,NS-1),left=(101,1)),request(15,flags=3,kind=1,now=(100,1),left=(100,0),right=(101,0))]
        for i in range(CORPUS_CASES['wire_mutations']):
            q=bytearray(rng.choice(seeds))
            if i%3==0:q[rng.randrange(len(q))]^=1<<rng.randrange(8)
            elif i%3==1:del q[rng.randrange(len(q)):]
            else:q.extend(bytes([rng.randrange(256)]))
            cases.append([bytes(q),bytes([0xA5])*rng.choice([0,31,32,64])])
        self.differential(cases)

    def test_independent_core_vm_complete_output_agreement(self):
        packets=[request(2,left=(100,NS-1),argument=1),request(3,left=(SPAN//NS,SPAN%NS),right=(0,0)),
                 request(3,left=(0,0),right=(MAX,0)),request(6,left=(100,1),right=(101,0)),
                 request(10,argument=SPAN),request(11,kind=1,now=(100,123),argument=101),
                 request(12,flags=1,kind=1,now=(101,500000000),left=(101,500000000)),
                 request(12,flags=1,now=(100,0),left=(-1,0)),request(13,flags=3,left=(-1,0)),
                 request(14,flags=5,now=(101,500000001),left=(101,500000000)),
                 request(15,flags=3,kind=1,now=(100,10),left=(100,10),right=(101,20)),
                 request(16,flags=1,kind=1,now=(101,20),left=(101,20),argument=100)]
        for q in packets:
            args=[q,bytes([0xA5])*64]
            actual=self.native.call('server_policy_time_apply',args)
            reference=self.native.reference('server_policy_time_apply',args,max_steps=1000000)
            self.assertEqual((actual['status'],actual['result'],actual['arguments']),
                             (reference['status'],reference['result'],reference['arguments']))
        self.differential([[q,bytes([0xA5])*64] for q in packets])


if __name__=='__main__':unittest.main()

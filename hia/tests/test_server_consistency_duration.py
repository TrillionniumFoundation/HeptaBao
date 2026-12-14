"""Independent tests of the complete original listener duration parser.

server_consistency_duration_parse(raw:readbuf,out:mutbuf,work:mutbuf)->u32
accepts buffers up to 1 MiB, out>=8 and work>=48. Success0 writes LEu64
nanoseconds to the first eight output bytes and preserves its tail. Original
invalid-duration1 and over-listener-budget2 leave all output unchanged. All
three original outcomes clear the ENTIRE work buffer, including its tail.

New byte-admission errors are checked in this order: short output260, short
workspace256, extent>1MiB258, invalid UTF-8257. These preserve both mutable
buffers. Original length<=128 is a byte count and original budget is 60 seconds;
neither is a new profile rejection. The original Rust module is compiled in
full and unchanged. No Python duration parser or floating oracle is supplied.

NativeModule's admitted byte bridge also caps each extent at 1MiB. Consequently
exact maximum extents are executed natively, while extent+1 kernel branches
are checked through the independent Core VM with ordinary external buffers.
Those observations are explicitly not native ABI executions. Core keeps its
existing 1,000,000-step/16MiB-heap/256-depth limits. No transport, listener,
retry authorization or production integration is claimed.
"""
from hashlib import sha256
import json
from pathlib import Path
import random
import re
import struct
import time
import unittest

from hia.tests.server_consistency_duration_rust_oracle import (
    MAIN, ORIGINAL, ROOT, ServerConsistencyDurationRustOracle,
)
from hia.tools.native import NativeModule

SOURCES=tuple(ROOT/'hia/src'/name for name in (
    'server_acl.hepta','server_duration_binary64.hepta',
    'server_consistency_duration.hepta'))
ENTRY='server_consistency_duration_parse'
PROVENANCE=ROOT/'hia/tests/server_consistency_duration_provenance.json'
ORACLE_SOURCE=ROOT/'hia/tests/server_consistency_duration_rust_oracle.py'
BINDING_FILES=(*SOURCES,ORIGINAL,PROVENANCE,ORACLE_SOURCE,ROOT/'hia/src/server_duration.hepta')
FROZEN_SHA256='753cb3956179116989421fbf99ac7a70c307d6720f50f95fec4eb62af08e3ea1'
LIMIT=1048576
MAX_U64=(1<<64)-1
MAX_NANOS=60000000000
UNIT_NAMES=(b'ns',b'us','µs'.encode(),'μs'.encode(),b'ms',b's',b'm',b'h')
CORPUS_CASES={'grammar':4096,'bytes':2048}


def patterned(size,offset=0):
    block=bytes((index+offset)%256 for index in range(256))
    return (block*((size+255)//256))[:size]


def request(raw,output_size=24,workspace_size=64):
    return [raw,patterned(output_size,37),patterned(workspace_size,91)]


def hia_function(source,name):
    match=re.search(rb'^fn '+re.escape(name.encode())+rb'\([^\n]*\n.*?^end\n',source,re.M|re.S)
    if match is None:
        raise AssertionError('Missing exact HIA function '+name)
    return match.group()


def core_over_extent(program,args):
    """Observe only the kernel's own >1MiB admission, outside the byte bridge."""
    from hepta.hia_program_runtime import _Machine,_Owner,_View
    assert len(args)==3 and all(type(arg) in (bytes,bytearray) for arg in args)
    assert max(map(len,args))==LIMIT+1
    machine=_Machine(program,1000000,16*1024*1024,None,256)
    roots=[_Owner(-index-1,bytearray(arg)) for index,arg in enumerate(args)]
    views=[_View(owner,index!=0) for index,owner in enumerate(roots)]
    result=machine.invoke(machine.functions[ENTRY],views)
    if machine.owners or machine.chains or machine.loans_started!=machine.loans_ended:
        raise AssertionError('Core admission leaked an owned resource or local loan')
    if any(not root.active or not view.active for root,view in zip(roots,views)):
        raise AssertionError('Core admission consumed an external buffer')
    observation=machine.report(ENTRY,'returned',result,external_roots=tuple(roots))
    return {'status':'returned','abi_status':0,'result':result[0],
            'arguments':[bytes(root.data) for root in roots],'observation':observation}


class ServerConsistencyDurationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source_before={str(path.relative_to(ROOT)):sha256(path.read_bytes()).hexdigest()
                           for path in BINDING_FILES}
        cls.native=NativeModule(SOURCES,exports=[ENTRY])
        cls.addClassCleanup(cls.native.close)
        cls.rust=ServerConsistencyDurationRustOracle()
        cls.addClassCleanup(cls.rust.close)
        cls.differential_case_count=0
        cls.native_batches=[]
        cls.core_observations=[]
        cls.core_over_extent_observations=[]
        cls.native_transport_rejections=0
        cls.source_after=None

    @classmethod
    def tearDownClass(cls):
        cls.source_after={str(path.relative_to(ROOT)):sha256(path.read_bytes()).hexdigest()
                          for path in BINDING_FILES}
        if cls.source_before!=cls.source_after:
            raise AssertionError('Frozen business/oracle source changed during verification')

    def compare(self,cases):
        results=[]
        start=0
        # Keep each normal batch below both request and response transport caps.
        # A maximum-size case remains its own invocation under the same 5s gate.
        while start<len(cases):
            end=start
            byte_count=0
            while end<len(cases) and end-start<256:
                size=sum(map(len,cases[end]))
                if end>start and byte_count+size>2*LIMIT:
                    break
                byte_count+=size
                end+=1
            batch=cases[start:end]
            wanted=self.rust.batch(batch)
            began=time.monotonic()
            actual=self.native.call_many([{'function':ENTRY,'arguments':args} for args in batch])
            elapsed=time.monotonic()-began
            type(self).native_batches.append({'cases':len(batch),'bytes':byte_count,
                                              'seconds':elapsed,'timeout_seconds':self.native.timeout})
            self.assertEqual(len(actual),len(batch))
            for index,(args,expected,got) in enumerate(zip(batch,wanted,actual)):
                with self.subTest(case=start+index,raw=bytes(args[0][:80]),extents=list(map(len,args))):
                    self.assertEqual((got['status'],got['abi_status']),('returned',0))
                    self.assertEqual((got['result'],got['arguments'][1],got['arguments'][2]),expected)
                    self.assertEqual(got['arguments'][0],args[0])
                    if expected[0]==0:
                        self.assertLessEqual(struct.unpack_from('<Q',got['arguments'][1])[0],MAX_NANOS)
                        self.assertEqual(got['arguments'][1][8:],args[1][8:])
                    else:
                        self.assertEqual(got['arguments'][1],args[1])
                    if expected[0] in (0,1,2):
                        self.assertEqual(got['arguments'][2],bytes(len(args[2])))
                    else:
                        self.assertIn(expected[0],(256,257,258,260))
                        self.assertEqual(got['arguments'][2],args[2])
                    results.append(expected)
                    type(self).differential_case_count+=1
            start=end
        return results

    def check(self,raw,code=0,nanos=None,output_size=24,workspace_size=64):
        result=self.compare([request(raw,output_size,workspace_size)])[0]
        self.assertEqual(result[0],code)
        if nanos is not None:
            self.assertEqual(code,0)
            self.assertEqual(struct.unpack_from('<Q',result[1])[0],nanos)
        return result

    def resources(self,observation):
        resource=observation['resources']
        self.assertEqual((0,0,0,0,0),tuple(resource[key] for key in
            ('allocations','frees','live_owners','live_bytes','live_local_loans')))
        self.assertEqual(resource['loans_started'],resource['loans_ended'])

    def test_complete_original_module_and_exact_helper_source_binding(self):
        original=ORIGINAL.read_bytes()
        work=Path(self.rust.temporary.name)
        self.assertEqual((work/'original.rs').read_bytes(),original)
        self.assertEqual((work/'main.rs').read_bytes(),MAIN.encode())
        identity=self.rust.identity
        self.assertEqual(identity['source'],str(ORIGINAL.relative_to(ROOT)))
        self.assertEqual(identity['source_sha256'],sha256(original).hexdigest())
        self.assertEqual(identity['adapter_sha256'],sha256(MAIN.encode()).hexdigest())
        self.assertEqual(identity['compiler_sha256'],sha256(self.rust.rustc.read_bytes()).hexdigest())
        self.assertEqual(identity['executable_sha256'],sha256(self.rust.executable.read_bytes()).hexdigest())
        self.assertTrue(identity['complete_original_module_unchanged'])
        self.assertFalse(identity['original_business_functions_modified'])
        self.assertFalse(identity['listener_integration_claimed'])
        self.assertIn(b'const MAX_NANOS: u64 = 60_000_000_000;',original)
        self.assertIn(b'const INVALID: &str = "invalid consistency_max_index_wait duration";',original)
        self.assertIn(b'"consistency_max_index_wait exceeds the bounded listener budget"',original)
        self.assertEqual(self.native.timeout,5)
        self.assertEqual(self.native.maximum_bytes,LIMIT)
        self.assertEqual(self.native.signatures[ENTRY]['params'],['readbuf','mutbuf','mutbuf'])
        self.assertEqual(self.native.signatures[ENTRY]['returns'],['u32'])
        self.assertEqual(set(self.native.signatures),{ENTRY})
        provenance=json.loads(PROVENANCE.read_text())
        old=(ROOT/provenance['source']).read_bytes()
        new=SOURCES[-1].read_bytes()
        self.assertEqual(sha256(old).hexdigest(),provenance['source_sha256'])
        self.assertEqual(sha256(new).hexdigest(),FROZEN_SHA256)
        self.assertEqual(provenance['generated_sha256'],FROZEN_SHA256)
        self.assertEqual(set(provenance['mapping']),{'server_duration_'+name for name in
                                                    ('put','get','fraction','unit')})
        self.assertEqual(len(provenance['functions']),4)
        for row in provenance['functions']:
            before=hia_function(old,row['original_function'])
            after=hia_function(new,row['copied_function'])
            self.assertEqual(sha256(before).hexdigest(),row['original_function_sha256'])
            self.assertEqual(sha256(after).hexdigest(),row['copied_function_sha256'])
            renamed=before
            for previous,current in provenance['mapping'].items():
                renamed=renamed.replace(b'fn '+previous.encode()+b'(',b'fn '+current.encode()+b'(')
                renamed=renamed.replace(b'"function":"'+previous.encode()+b'"',
                                        b'"function":"'+current.encode()+b'"')
            self.assertEqual(renamed,after)
        names=re.findall(rb'^fn ([^(]+)\(',new,re.M)
        self.assertEqual(set(names),{('server_consistency_duration_'+name).encode() for name in
                                    ('put','get','fraction','unit','evaluate','parse')})

    def test_zero_signs_bare_numbers_and_no_whitespace_normalization(self):
        for raw in (b'0',b'+0',b'0s',b'00s',b'+00s',b'0.0ns',b'0.h',b'0m0h0s'):
            self.check(raw,nanos=0)
        for raw in (b'',b'+',b'-',b'-0',b'-0s',b'00',b'+00',b'1',b'+1',b'.0',b'0.',
                    b' 0',b'0 ',b'\t0',b'0\n',b'\x000',b'++0',b'+-0',b'1e-3s',b'1_0s',b'0x1s'):
            self.check(raw,1)

    def test_all_units_arbitrary_segment_order_and_optional_whole_fraction(self):
        for raw,nanos in ((b'1ns',1),(b'1us',1000),('1µs'.encode(),1000),('1μs'.encode(),1000),
                          (b'1ms',1000000),(b'1s',1000000000),(b'1m',MAX_NANOS),
                          (b'.5s',500000000),(b'1.s',1000000000),(b'+.5s',500000000),
                          (b'.000001h',3600000),(b'0.000000001s',1),(b'1s2s',3000000000),
                          (b'1ms2us3ns',1002003),(b'3ns2us1ms',1002003),(b'1s.5s',1500000000),
                          (b'0m.5s0h',500000000),(b'0.999ns',0),(b'1ns1.ns',2)):
            self.check(raw,nanos=nanos)
        for raw in (b'1h',b'1m1ns',b'61s',b'60000000001ns'):
            self.check(raw,2)
        for raw in (b'.s',b'1..s',b'1..2s',b'1s.',b'.',b'ns',b'1S',b'1MS',b'1H',b'1d',b'1w',
                    b'1s-1s',b'1s+1s',b'1seconds',b'1 ms',b'1/2s'):
            self.check(raw,1)

    def test_whole_u64_overflow_unknown_unit_and_budget_error_priority(self):
        cases={
            b'18446744073709551616':2,b'18446744073709551616unknown':2,
            b'18446744073709551615':1,b'18446744073709551615unknown':1,
            b'18446744073709551615ns':2,b'1844674407370955161x6':1,
            b'61s0x':2,b'60s0x':1,b'61s+1s':1,b'61s1x':2,
            b'1h0q':2,b'0h0q':1,b'60s1nsx':1,b'60s1ns1x':2,
            b'1s18446744073709551616garbage':2,b'0s0':1,b'1s.':1,
            b'999999999999999999999999x':2,b'.999999999999999999999999x':1,
            b'60s0.0000000001s':0,b'60s.000000001s':2,
        }
        for raw,code in cases.items():
            self.check(raw,code)
        self.check(b'9'*128,2)
        self.check(b'9'*129,1)
        self.check(b'61s'+b'0'*126,1)
        self.check(b'18446744073709551616\xff',257)
        self.check(b'60s\xff',257)

    def test_exact_sixty_second_and_checked_u64_segment_boundaries(self):
        pairs=((b'59999999999ns',MAX_NANOS-1),(b'60000000000ns',MAX_NANOS),
               (b'59999999us999ns',MAX_NANOS-1),(b'60000000us',MAX_NANOS),
               (b'60000ms',MAX_NANOS),(b'60s',MAX_NANOS),(b'1m',MAX_NANOS),
               (b'59s999ms999us999ns',MAX_NANOS-1),(b'59.999999999s',MAX_NANOS-1),
               (b'59s1000ms',MAX_NANOS),(b'30s30s',MAX_NANOS))
        for raw,nanos in pairs:
            self.check(raw,nanos=nanos)
        for raw in (b'60.000000001s',b'60000000000ns1ns',b'59s1000ms1ns',
                    b'18446744073709551615ns',b'18446744073709551616ns',
                    b'18446744073709551us',b'18446744073709552us',
                    b'18446744073709ms',b'18446744073710ms',
                    b'18446744073.709551615s',b'18446744073.709551616s',
                    b'5124095h',b'5124096h'):
            self.check(raw,2)

    def test_ieee_rounding_is_observable_at_nanosecond_and_listener_boundaries(self):
        # These first values deliberately distinguish original binary64 rounding
        # from an exact decimal truncation substituted for the Rust expression.
        for raw,nanos in ((b'0.999999999999999999999999s',1000000000),
                          (b'59.999999999999999999999999s',MAX_NANOS),
                          (b'0.999999999999999999999999m',MAX_NANOS-1)):
            self.check(raw,nanos=nanos)
        self.check(b'0.999999999999999999999999m1ns',nanos=MAX_NANOS)
        self.check(b'0.999999999999999999999999m2ns',2)
        fractions=(b'',b'0',b'1',b'29',b'999999999',b'999999999999999999999999',
                   b'9007199254740991',b'9007199254740992',b'9007199254740993',
                   b'9223372036854775807',b'9223372036854775808',b'9223372036854775809',
                   b'92233720368547758080',b'92233720368547758089999999999',
                   b'000000000000000000001',b'0'*120+b'1')
        cases=[]
        for unit in UNIT_NAMES:
            for fraction in fractions:
                raw=b'0.'+fraction+unit
                if len(raw)<=128:
                    cases.append(request(raw))
                short=b'.000001'+fraction+unit
                if len(short)<=128:
                    cases.append(request(short))
        self.compare(cases)
        self.compare([request(raw) for raw in (b'.016666666666666666h',b'.016666666666666667h',
            b'.016666666666666668h',b'.0000000000002777777777777778h',
            b'.000000000016666666666666667m',b'0.'+b'0'*123+b'1s')])

    def test_original_128_byte_boundary_includes_plus_and_utf8_unit_bytes(self):
        valid=[b'0'*125+b'ns',b'0'*126+b'ns',b'0'*124+b'.1s',
               b'+'+b'0'*125+b'ns',b'0'*125+'µs'.encode(),b'0'*125+'μs'.encode(),
               b'0.'+b'0'*124+b's',b'0.'+b'0'*125+b's',b'0s'*64]
        for raw in valid:
            self.assertIn(len(raw),(127,128))
            self.check(raw,nanos=100000000 if raw.endswith(b'.1s') else 0)
        for raw in (b'0'*127+b'ns',b'+'+b'0'*126+b'ns',b'0'*126+'µs'.encode(),
                    b'0.'+b'0'*126+b's',b'+'+b'0s'*64):
            self.assertEqual(len(raw),129)
            self.check(raw,1)
        # UTF-8 admission is before the original length error, even at byte129.
        self.check(b'0'*128+b'\xff',257)

    def test_unicode_units_ascii_digit_rules_and_no_character_normalization(self):
        invalid=('1Μs','1μS','1µS','1μ','1µ','１s','١s','1ｓ','1\u00a0s','1\u200bs',
                 '1\ufeffs','1\U0001f600s','1\U0010ffffs','1µs\u0301','1μs\u0301',
                 '＋0','−0','1\u0660s')
        for raw in invalid:
            self.check(raw.encode(),1)
        self.compare([request(b'1'+bytes([byte])) for byte in range(256)])
        self.compare([request(bytes([byte])) for byte in range(256)])

    def test_invalid_utf8_admission_preserves_output_and_complete_workspace(self):
        invalid=(b'\x80',b'\xff',b'\xc0\x80',b'\xc1\xbf',b'\xc2',b'\xdf',
                 b'\xe0\x80\x80',b'\xed\xa0\x80',b'\xed\xbf\xbf',b'\xe2\x82',
                 b'\xf0\x80\x80\x80',b'\xf4\x90\x80\x80',b'\xf5\x80\x80\x80',
                 b'\xf0\x9f\x98',b'\xe2A\x80',b'\xf0\x9fA\x80')
        for raw in invalid:
            self.check(raw,257,workspace_size=97)
            self.check(b'1s'+raw,257)
        for raw in (b'\xc2\x80',b'\xdf\xbf',b'\xe0\xa0\x80',b'\xed\x9f\xbf',
                    b'\xee\x80\x80',b'\xef\xbf\xbf',b'\xf0\x90\x80\x80',b'\xf4\x8f\xbf\xbf'):
            self.check(b'1'+raw,1)

    def test_minimum_capacity_priority_and_all_mutable_bytes_on_errors(self):
        for size in range(8):
            self.check(b'\xff',260,output_size=size,workspace_size=0)
        for size in (0,1,7,8,31,47):
            self.check(b'\xff',256,output_size=8,workspace_size=size)
        for out_size in (8,9,15,24,97):
            for work_size in (48,49,63,97):
                for raw,code in ((b'1ns',0),(b'+0',0),(b'1bad',1),(b'61s',2),(b'\xff',257)):
                    self.check(raw,code,output_size=out_size,workspace_size=work_size)

    def test_host_bytearrays_are_snapshots_and_admitted_workspace_is_fully_cleared(self):
        for raw,code in ((b'29us',0),(b'.s',1),(b'60s1ns',2),(b'\xff',257)):
            args=[bytearray(value) for value in request(raw,257,1025)]
            before=[bytes(value) for value in args]
            got=self.compare([args])[0]
            self.assertEqual(got[0],code)
            self.assertEqual([bytes(value) for value in args],before)
            self.assertEqual(got[2],bytes(1025) if code<256 else before[2])

    def test_full_native_buffer_profile_and_original_length_error_under_five_seconds(self):
        for raw,code in ((b'.5s',0),(b'.s',1),(b'60s1ns',2),(b'\xff',257)):
            self.check(raw,code,output_size=LIMIT,workspace_size=LIMIT)
        for raw,code in ((b'0'*LIMIT,1),(b'9'*LIMIT,1),
                         (b'0'*(LIMIT-1)+b'\xff',257)):
            self.check(raw,code,output_size=8,workspace_size=48)
        self.check(b'0'*LIMIT,1,output_size=LIMIT,workspace_size=LIMIT)

    def test_transport_extent_rejection_and_core_kernel_profile_are_distinct(self):
        cases=[request(b'0'*(LIMIT+1)),request(b'\xff'*(LIMIT+1)),
               request(b'1ns',LIMIT+1,48),request(b'1ns',8,LIMIT+1),
               request(b'\xff'*(LIMIT+1),7,0),request(b'\xff'*(LIMIT+1),8,47)]
        expected=self.rust.batch(cases)
        self.assertEqual([row[0] for row in expected],[258,258,258,258,260,256])
        for args,wanted in zip(cases,expected):
            before=[bytes(arg) for arg in args]
            with self.assertRaisesRegex(ValueError,'bounded bytes'):
                self.native.call(ENTRY,args)
            type(self).native_transport_rejections+=1
            self.assertEqual(args,before)
            got=core_over_extent(self.native.program,args)
            self.assertEqual((got['status'],got['abi_status']),('returned',0))
            self.assertEqual((got['result'],got['arguments'][1],got['arguments'][2]),wanted)
            self.assertEqual(got['arguments'],args)
            self.resources(got['observation'])
            type(self).core_over_extent_observations.append({'extents':list(map(len,args)),
                'code':got['result'],'native_execution':False,'observation':got['observation']})

    def test_seeded_4096_full_original_grammar_and_rounding_cases(self):
        rng=random.Random(0x434f4e5349535445)
        cases=[]
        small=(b'0',b'1',b'29',b'9007199254740993',b'9223372036854775807',
               b'9223372036854775808',b'9223372036854775809',b'999999999999999999999999')
        whole_edges=(0,1,59,60,61,1000,60000,60000000,60000000000,MAX_U64,MAX_U64+1)
        for index in range(CORPUS_CASES['grammar']):
            if index%4==0:
                # Fraction-only reachable binary64 paths, usually within budget.
                fraction=rng.choice(small) if index%8==0 else bytes(
                    rng.randrange(48,58) for _ in range(rng.randrange(0,100)))
                raw=b'.'+b'0'*rng.randrange(0,8)+fraction+rng.choice(UNIT_NAMES)
            elif index%4==1:
                # Normal mixed segments, not a corpus made only of rejected input.
                raw=b''.join(str(rng.randrange(0,25)).encode()+rng.choice(UNIT_NAMES[:6])
                             for _ in range(rng.randrange(1,6)))
            elif index%4==2:
                raw=str(rng.choice(whole_edges)).encode()+rng.choice((b'',b'.',b'.'+rng.choice(small)))
                raw+=rng.choice(UNIT_NAMES+(b'',b'x',b'd'))
            else:
                raw=b''.join(str(rng.randrange(0,3)).encode()+b'.'+rng.choice(small)+rng.choice(UNIT_NAMES)
                             for _ in range(rng.randrange(1,4)))
            if index%7==0:
                raw=b'+'+raw
            if index%13==0:
                raw+=rng.choice((b'1',b'.',b'x',b'0s',b'1ns',b'\n'))
            if index%23==0:
                at=rng.randrange(len(raw)+1)
                raw=raw[:at]+rng.choice((b'-',b'+',b' ',b'\x00','é'.encode(),b'\xff'))+raw[at:]
            cases.append(request(raw,rng.choice((8,9,24,64)),rng.choice((48,49,64,97))))
        observations=self.compare(cases)
        # Require actual successes and both original errors, not merely parity.
        distribution={code:sum(row[0]==code for row in observations) for code in (0,1,2,257)}
        self.assertGreater(distribution[0],1000)
        self.assertGreater(distribution[1],100)
        self.assertGreater(distribution[2],100)
        self.assertGreater(distribution[257],10)

    def test_seeded_2048_bounded_bytes_unicode_lengths_and_admission_cases(self):
        rng=random.Random(0x4259544544555241)
        alphabet='0123456789.+-nushmxyz \t\n\x00µμé\u200b\U0001f600'
        cases=[]
        for index in range(CORPUS_CASES['bytes']):
            if index%3==0:
                raw=bytes(rng.randrange(256) for _ in range(rng.randrange(0,132)))
            elif index%3==1:
                raw=''.join(rng.choice(alphabet) for _ in range(rng.randrange(0,132))).encode()
            else:
                unit=rng.choice(UNIT_NAMES)
                raw=b'0'*rng.choice((0,1,18,19,20,121,122,123,124,125,126,127,128,129))+unit
            out_size=rng.choice((0,7,8,9,16,32)) if index%19==0 else rng.choice((8,24,73))
            work_size=rng.choice((0,47,48,49)) if index%17==0 else rng.choice((48,64,97))
            cases.append(request(raw,out_size,work_size))
        self.compare(cases)

    def test_original_rust_native_and_core_resources_match(self):
        cases=[request(raw,24,97) for raw in (b'',b'0',b'+0',b'.29us',b'.s',b'60s1ns',
            b'18446744073709551616x',b'59.999999999999999999999999s',
            b'.0000019223372036854775809h',b'0.'+b'0'*124+b'1s',
            '1µs'.encode(),'1μs'.encode(),b'\xff')]
        cases.extend((request(b'\xff',7,0),request(b'\xff',8,47),request(b'1ns',8,48)))
        expected=self.compare(cases)
        for args,wanted in zip(cases,expected):
            got=self.native.reference(ENTRY,args,max_steps=1000000)
            self.assertEqual((got['status'],got['abi_status']),('returned',0))
            self.assertEqual((got['result'],got['arguments'][1],got['arguments'][2]),wanted)
            self.assertEqual(got['arguments'][0],args[0])
            self.resources(got['observation'])
            type(self).core_observations.append({'raw_hex':bytes(args[0]).hex(),
                'extents':list(map(len,args)),'code':got['result'],'observation':got['observation']})


if __name__=='__main__':
    unittest.main()

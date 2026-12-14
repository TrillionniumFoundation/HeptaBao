"""Complete bounded parse_duration, exact original errors, and IEEE bit probes.

server_duration_parse(raw:readbuf, output:mutbuf, workspace:mutbuf)->u32
accepts raw<=65,536 UTF-8 bytes, output24..1MiB and workspace64..1MiB. It writes
HBDUR001 + LEu32 status + LEu32 payload_length + payload. Success0 has LEi64
nanoseconds; original errors1..6 have the actual UTF-8 message: overflow,
days syntax, days range, invalid duration, missing unit, unknown unit.
Output tail stays unchanged. Original errors publish text and are observable.

New errors256 workspace minimum,257 UTF-8,258 profile,260 output capacity
preserve all output. Preflight order: output minimum, workspace minimum,
bounded lengths, UTF-8. Those early failures preserve workspace too. After
admission every return clears the ENTIRE workspace, including output-capacity
failure discovered after parsing. No HIA allocation; maximum response<524416.

The pin has no floating type/opcode. New software binary64 uses exact IEEE
significands, 106-bit products, guard/round/sticky bits, subnormals, infinity,
and nearest-ties-even after every original floating operation. Its arithmetic
scope is nonnegative bits reachable from the original parser; it makes no
general signed or NaN-payload arithmetic claim. There is no decimal-duration
approximation. Actual Rust operators and the unchanged original fraction
block supply differential results, including intermediate IEEE bit patterns.

server_duration_fraction_probe(raw:readbuf,unit:u64,output:mutbuf)->u32 is a
checked diagnostic export. raw<=65536 ASCII digits (empty allowed), unit one
of the six actual factors, output>=48. Six LEu64 words on success: significant,
scale bits, ratio bits, product bits, nanos, significant-as-binary64 bits.
Tail is preserved. Errors260/258/256 preserve all output, in that order.

The original complete duration and Go quoting modules are compiled. All
business errors retain their original bytes; no Python parser/quoting oracle.
Transport, token field selection and server integration remain outside scope.
"""
from hashlib import sha256
import random
import re
import struct
import unittest

from hia.tests.server_duration_rust_oracle import (
    ALIAS, DURATION_OBSERVER, FRACTION_BEGIN, FRACTION_END, FRACTION_PREAMBLE,
    FRACTION_POSTAMBLE, MAIN, ORIGINALS, ROOT, ServerDurationRustOracle,
)
from hia.tools.native import NativeModule

SOURCES=tuple(ROOT/'hia/src'/name for name in (
    'server_acl.hepta','server_duration_binary64.hepta','server_duration_quote.hepta','server_duration.hepta'))
BINARY_OPERATIONS=('from_u64','multiply','divide','to_u64')
EXPORTS=('server_duration_parse','server_duration_fraction_probe','server_duration_quote_non_print')+tuple(
    'server_duration_binary64_'+name for name in BINARY_OPERATIONS)
UNITS=(1,1000,1000000,1000000000,60000000000,3600000000000)
UNIT_NAMES=(b'ns',b'us','µs'.encode(),'μs'.encode(),b'ms',b's',b'm',b'h')
MAX_I64=(1<<63)-1
MIN_I64=-(1<<63)
MAX_U64=(1<<64)-1
INFINITY=0x7ff0000000000000
MAX_INPUT=65536
MAX_RESPONSE=524416
CORPUS_CASES={'parse':4096,'fraction':2048,'binary64':4096}
GO_PRINT_SHA256='19417674e24ce75b23d42dfe46ffbc5f7929c5c8ae7dded2147de683f614fb8e'


def output(size=512):
    return b'\xa5'*size


def workspace(size=64):
    return b'\x5a'*size


def request(raw,output_size=512,workspace_size=64):
    return [raw,output(output_size),workspace(workspace_size)]


def frame(data):
    if data[:8]!=b'HBDUR001':
        raise ValueError('missing duration response envelope')
    status,length=struct.unpack_from('<II',data,8)
    return status,data[16:16+length]


def function(name):
    if name in BINARY_OPERATIONS:
        return 'server_duration_binary64_'+name
    if name=='non_print':
        return 'server_duration_quote_non_print'
    return 'server_duration_'+name


class ServerDurationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=NativeModule(SOURCES,exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)
        cls.rust=ServerDurationRustOracle()
        cls.addClassCleanup(cls.rust.close)

    def compare(self,cases):
        result=[]
        for start in range(0,len(cases),256):
            batch=cases[start:start+256]
            wanted=self.rust.batch(batch)
            actual=self.native.call_many([{'function':function(name),'arguments':args} for name,args in batch])
            self.assertEqual(len(actual),len(batch))
            for index,((name,args),expected,got) in enumerate(zip(batch,wanted,actual)):
                with self.subTest(case=start+index,operation=name,raw=args[0][:64] if isinstance(args[0],bytes) else args[0]):
                    self.assertEqual((got['status'],got['abi_status']),('returned',0))
                    if name in BINARY_OPERATIONS or name=='non_print':
                        self.assertEqual(got['result'],int.from_bytes(expected[1],'little'))
                        self.assertEqual(got['arguments'],args)
                    elif name=='fraction_probe':
                        self.assertEqual((got['result'],got['arguments'][-1]),expected[:2])
                        self.assertEqual(got['arguments'][:-1],args[:-1])
                        if expected[0]:
                            self.assertEqual(got['arguments'][-1],args[-1])
                        else:
                            self.assertEqual(got['arguments'][-1][48:],args[-1][48:])
                    else:
                        self.assertEqual(name,'parse')
                        self.assertEqual((got['result'],got['arguments'][1],got['arguments'][2]),expected)
                        self.assertEqual(got['arguments'][0],args[0])
                        if expected[0]>=256:
                            self.assertEqual(got['arguments'][1],args[1])
                        else:
                            status,payload=frame(got['arguments'][1])
                            self.assertEqual(status,expected[0])
                            self.assertEqual(got['arguments'][1][16+len(payload):],args[1][16+len(payload):])
                            self.assertEqual(got['arguments'][2],bytes(len(args[2])))
                    result.append(expected)
        return result

    def check(self,raw,status=0,value=None,message=None):
        actual=self.compare([('parse',request(raw))])[0]
        self.assertEqual(actual[0],status)
        parsed,payload=frame(actual[1])
        self.assertEqual(parsed,status)
        if status==0:
            self.assertEqual(payload,struct.pack('<q',value))
        elif message is not None:
            self.assertEqual(payload,message)
        return payload

    def test_complete_original_module_and_exact_fraction_block_binding(self):
        identity=self.rust.identity
        source={name:ORIGINALS[name].read_bytes() for name in ('duration','go_print','policies')}
        self.assertEqual(identity['source_sha256'],{name:sha256(data).hexdigest() for name,data in source.items()})
        self.assertEqual(sha256(source['go_print']).hexdigest(),GO_PRINT_SHA256)
        alias=next(line for line in source['policies'].splitlines(keepends=True) if line.rstrip()==ALIAS)
        duration=source['duration']
        block=duration[duration.index(FRACTION_BEGIN):duration.index(FRACTION_END)]
        self.assertEqual(identity['fraction_block_sha256'],sha256(block).hexdigest())
        staged={'token_duration.rs':duration+DURATION_OBSERVER,'go_print.rs':source['go_print'],
                'token_policies.rs':alias,'fraction.rs':FRACTION_PREAMBLE+block+FRACTION_POSTAMBLE,'main.rs':MAIN.encode()}
        self.assertEqual(identity['compiled_source_sha256'],{name:sha256(data).hexdigest() for name,data in staged.items()})
        for name,data in staged.items():
            self.assertEqual((self.rust.work/name).read_bytes(),data)
        for key in ('complete_duration_module_prefix_unchanged','complete_go_print_module_unchanged',
                    'fraction_arithmetic_block_unchanged','all_original_error_strings_observed'):
            self.assertTrue(identity[key])
        self.assertFalse(identity['original_business_functions_modified'])
        self.assertFalse(identity['service_integration_included'])
        self.assertEqual(self.native.timeout,5)

    def test_empty_signed_seconds_and_full_nanosecond_boundary(self):
        for raw,value in ((b'',0),(b'0',0),(b'+0',0),(b'-0',0),(b'000',0),(b'08',8000000000),
                          (b'1',1000000000),(b'-1',-1000000000),(b'+12',12000000000),
                          (b'9223372036',9223372036000000000),(b'-9223372036',-9223372036000000000),
                          (b'9223372036854775807ns',MAX_I64),(b'-9223372036854775808ns',MIN_I64)):
            self.check(raw,value=value)
        for raw in (b'9223372037',b'-9223372037',b'9223372036854775807',b'-9223372036854775808'):
            self.check(raw,1,message=b'multiplication of durations resulted in overflow, one operand may be too large')

    def test_days_branch_signed_parser_priorities_and_original_diagnostic(self):
        for raw,value in ((b'1d',86400000000000),(b'-1d',-86400000000000),(b'+2d',172800000000000),
                          (b'08d',691200000000000),(b'0d',0),(b'106751d',9223286400000000000),
                          (b'-106751d',-9223286400000000000)):
            self.check(raw,value=value)
        self.check(b'd',2,message=b'strconv.ParseInt: parsing "": invalid syntax')
        self.check(b'1.5d',2,message=b'strconv.ParseInt: parsing "1.5": invalid syntax')
        self.check(b'9223372036854775808d',3,message=b'strconv.ParseInt: parsing "9223372036854775808": value out of range')
        self.check(b'9223372036854775808xd',3)
        self.check(b'922337203685477580x8d',2)
        for raw in (b'106752d',b'-106752d',b'9223372036854775807d',b'-9223372036854775808d'):
            self.check(raw,1)

    def test_all_original_units_fraction_forms_order_and_repetition(self):
        for raw,value in ((b'1ns',1),(b'1us',1000),('1µs'.encode(),1000),('1μs'.encode(),1000),
                          (b'1ms',1000000),(b'1s',1000000000),(b'1m',60000000000),(b'1h',3600000000000),
                          (b'.5s',500000000),(b'1.s',1000000000),(b'+.5h',1800000000000),
                          (b'-.5h',-1800000000000),(b'1m1h',3660000000000),(b'1s2s',3000000000),
                          (b'1s.5s',1500000000),(b'1h2m3.5s',3723500000000),(b'-0.5ns',0)):
            self.check(raw,value=value)
        self.check(b'0.999999999999999999999999s',value=1000000000)

    def test_original_error_classes_priority_and_exact_time_messages(self):
        expected={
            b'+':(4,b'time: invalid duration "+"'),
            b'.s':(4,b'time: invalid duration ".s"'),
            b'1.2':(5,b'time: missing unit in duration "1.2"'),
            b'1x':(6,b'time: unknown unit "x" in duration "1x"'),
            b'1s2':(5,b'time: missing unit in duration "1s2"'),
            b'1s.':(4,b'time: invalid duration "1s."'),
            b'1..2s':(5,b'time: missing unit in duration "1..2s"'),
            b'9223372036854775808':(5,b'time: missing unit in duration "9223372036854775808"'),
            b'9223372036854775809':(4,b'time: invalid duration "9223372036854775809"'),
            b'9223372036854775808x':(6,b'time: unknown unit "x" in duration "9223372036854775808x"'),
            b'9223372036854775809x':(4,b'time: invalid duration "9223372036854775809x"'),
        }
        for raw,(status,message) in expected.items():
            self.check(raw,status,message=message)
        self.compare([('parse',request(raw)) for raw in (
            b'1s-1s',b'1s+1s',b'1H',b'1MS',b'1D',b'0x1s',b'1_0s',b'1e3s',b'1e-3s',b'1 s')])

    def test_segment_and_total_boundaries_with_original_fraction_rounding(self):
        for raw,value in ((b'9223372036.854775807s',MAX_I64),(b'-9223372036.854775808s',MIN_I64),
                          (b'9223372036854775806ns1ns',MAX_I64),(b'-9223372036854775807ns1ns',MIN_I64)):
            self.check(raw,value=value)
        for raw in (b'9223372036854775808ns',b'-9223372036854775809ns',b'9223372036854775807ns1ns',
                    b'9223372036.854775808s',b'-9223372036.854775809s',b'9223372036854775808h'):
            self.check(raw,4)
        self.compare([('parse',request(raw)) for raw in (
            b'9223372036.854775807999999999s',b'-9223372036.854775807999999999s',
            b'9223372036.854775807000000001s',b'9223372036.999999999999999999s')])

    def test_two_original_quote_flavors_include_del_and_actual_utf8_bytes(self):
        samples=[b'\x00\x07\x08\x0c\n\r\t\x0b\x1f\x7f"\\',
                 'éµμ\u00a0\u200b\u2028\ufeff\U0001f600\U0010ffff'.encode()]
        for raw in samples:
            time_quote=self.rust.batch([('quote_time',[raw])])[0][1]
            go_quote=self.rust.batch([('quote_go',[raw])])[0][1]
            self.check(raw+b'd',2,message=b'strconv.ParseInt: parsing '+go_quote+b': invalid syntax')
            self.check(b'1'+raw,6,message=b'time: unknown unit '+time_quote+b' in duration '+
                       self.rust.batch([('quote_time',[b'1'+raw])])[0][1])
        self.assertIn(b'\x7f',self.rust.batch([('quote_time',[b'\x7f'])])[0][1])
        self.assertIn(b'\\x7f',self.rust.batch([('quote_go',[b'\x7f'])])[0][1])

    def test_all_original_go_unicode_table_edges_and_diagnostic_bytes(self):
        source=ORIGINALS['go_print'].read_bytes()
        ranges=[tuple(int(value,16) for value in pair) for pair in
                re.findall(rb'^    \(0x([0-9a-f]+), 0x([0-9a-f]+)\),$',source,re.M)]
        self.assertEqual(len(ranges),742)
        points={point for low,high in ranges for point in (low-1,low,high,high+1)
                if 0<=point<=0x10ffff and not 0xd800<=point<=0xdfff}
        self.compare([('non_print',[point]) for point in sorted(points)])
        # Concatenation preserves the original per-scalar classifier while
        # testing byte-exact quote emission with ordinary bounded inputs.
        scalars=[chr(point) for point in sorted(points)]
        for start in range(0,len(scalars),80):
            raw=(''.join(scalars[start:start+80])+'x').encode()
            self.compare([('parse',request(raw+b'd',8192))])

    def test_original_fraction_intermediate_bits_cutoff_and_scale_infinity(self):
        fractions=(b'',b'0',b'1',b'5',b'29',b'99999999999999999999999',
                   b'9223372036854775807',b'9223372036854775808',b'9223372036854775809',
                   b'92233720368547758080',b'9007199254740993',b'000000000000000000001',
                   b'0'*306+b'1',b'0'*307+b'1',b'0'*308+b'1',b'0'*309+b'1')
        self.compare([('fraction_probe',[raw,unit,output(64)]) for raw in fractions for unit in UNITS])
        observed=self.compare([('fraction_probe',[b'0'*309+b'1',1000000000,output(48)])])[0]
        values=struct.unpack('<6Q',observed[1])
        self.assertEqual(values[1],INFINITY)
        self.assertEqual(values[2:5],(0,0,0))

    def test_fraction_probe_admission_is_atomic(self):
        cases=[]
        for size in (0,1,7,23,47):
            cases.append(('fraction_probe',[b'x'*(MAX_INPUT+1),0,output(size)]))
        cases.extend([('fraction_probe',[b'0'*(MAX_INPUT+1),0,output(64)]),
                      ('fraction_probe',[b'1x',1,output(64)]),
                      ('fraction_probe',[b'\xff',1,output(64)])])
        cases.extend(('fraction_probe',[b'1',unit,output(64)]) for unit in (0,2,999,MAX_U64))
        self.assertEqual([row[0] for row in self.compare(cases)],[260]*5+[258]+[256]*6)

    def test_binary64_round_to_even_subnormal_infinity_and_saturating_cast(self):
        cases=[]
        for value in (0,1,2,(1<<53)-1,1<<53,(1<<53)+1,(1<<53)+3,MAX_I64,1<<63,MAX_U64):
            cases.append(('from_u64',[value]))
        edges=(0,1,2,3,(1<<52)-1,1<<52,(1<<52)+1,0x3fe0000000000000,
               0x3ff0000000000000,0x3ff0000000000001,0x4024000000000000,
               0x43e0000000000000,0x43efffffffffffff,0x43f0000000000000,INFINITY-1,INFINITY)
        for name in ('multiply','divide'):
            for a in edges:
                for b in edges:
                    if name=='multiply' and ((a==0 and b==INFINITY) or (a==INFINITY and b==0)):
                        continue
                    if name=='divide' and ((a==0 and b==0) or (a==INFINITY and b==INFINITY)):
                        continue
                    cases.append((name,[a,b]))
        cases.extend(('to_u64',[value]) for value in edges+(0x8000000000000000,0xbff0000000000000,
                     0x7ff8000000000001,0xfff0000000000000,0xfff8000000000001))
        self.compare(cases)

    def test_admission_priority_and_clear_workspace_on_post_parse_capacity_error(self):
        cases=[]
        for size in (0,1,7,15,23):
            cases.append(('parse',[b'\xff'*(MAX_INPUT+1),output(size),workspace(0)]))
        for size in (0,1,31,63):
            cases.append(('parse',[b'\xff'*(MAX_INPUT+1),output(),workspace(size)]))
        cases.append(('parse',request(b'\xff'*(MAX_INPUT+1))))
        cases.extend(('parse',request(raw)) for raw in
            (b'\xff',b'\xc0\x80',b'\xed\xa0\x80',b'\xf4\x90\x80\x80',b'\xe2\x82'))
        self.assertEqual([row[0] for row in self.compare(cases)],[260]*5+[256]*4+[258]+[257]*5)
        raw=b'1unknown'
        complete=self.compare([('parse',request(raw))])[0]
        required=16+len(frame(complete[1])[1])
        for size in (24,required-1,required,required+1):
            args=request(raw,size,97)
            observed=self.compare([('parse',args)])[0]
            self.assertEqual(observed[2],bytes(97))
            self.assertEqual(observed[0],260 if size<required else 6)
            if size<required:
                self.assertEqual(observed[1],args[1])

    def test_full_65536_byte_profiles_and_actual_response_budget_under_five_seconds(self):
        large_cases=[b'0'*MAX_INPUT,b'0'*(MAX_INPUT-1)+b'd',
            b'0.'+b'0'*(MAX_INPUT-3)+b's', b'.1s'*(MAX_INPUT//3-1)+b'0.1s',
            b'1'+b'\x01'*(MAX_INPUT-1), b'\x01'*(MAX_INPUT-1)+b'd',
            b'\x01'*MAX_INPUT]
        for raw in large_cases:
            self.assertLessEqual(len(raw),MAX_INPUT)
            observed=self.compare([('parse',request(raw,MAX_RESPONSE,128))])[0]
            self.assertLess(observed[0],256)
            self.assertLessEqual(16+len(frame(observed[1])[1]),MAX_RESPONSE)
        self.assertEqual(self.compare([('parse',request(b'0'*(MAX_INPUT+1)))])[0][0],258)
        # Full buffer capacities, with actual preservation of a nonuniform tail.
        before=bytes(range(256))*4096
        for raw in (b'-1.5s',b'1unknown'):
            self.compare([('parse',[raw,before,workspace(1048576)])])

    def test_seeded_4096_complete_original_duration_cases(self):
        rng=random.Random(0x4455524154494f4e)
        edges=(0,1,9,10,106751,106752,9223372036,9223372037,MAX_I64,1<<63,MAX_U64)
        cases=[]
        for index in range(CORPUS_CASES['parse']):
            if index%4==0:
                raw=rng.choice((b'',b'+',b'-'))+str(rng.choice(edges)).encode()+rng.choice((b'',b'd'))
            else:
                segments=[]
                for _ in range(rng.randrange(1,5)):
                    whole=str(rng.choice(edges) if index%7==0 else rng.randrange(0,10000)).encode()
                    if index%3:
                        fraction=b''.join(bytes([rng.randrange(48,58)]) for _ in range(rng.randrange(0,40)))
                        whole+=b'.'+fraction
                    segments.append(whole+rng.choice(UNIT_NAMES))
                raw=rng.choice((b'',b'+',b'-'))+b''.join(segments)
            if index%5==0:
                raw+=rng.choice((b'.',b'd',b'1',b'_',b'\n','é'.encode(),b'x'))
            if index%13==0:
                at=rng.randrange(len(raw)+1)
                raw=raw[:at]+rng.choice((b'-',b'+',b' ',b'\x00',b'"',b'\\'))+raw[at:]
            cases.append(('parse',request(raw,2048,rng.choice((64,65,96)))))
        self.compare(cases)

    def test_seeded_2048_original_fraction_intermediate_bit_records(self):
        rng=random.Random(0x4652414354494f4e)
        cases=[]
        for index in range(CORPUS_CASES['fraction']):
            raw=b''.join(bytes([rng.randrange(48,58)]) for _ in range(rng.randrange(0,80)))
            if index%4==0:
                raw=b'0'*rng.choice((0,1,18,19,22,100,306,307,308,309,400))+raw
            cases.append(('fraction_probe',[raw,rng.choice(UNITS),output(rng.randrange(48,80))]))
        self.compare(cases)

    def test_seeded_4096_actual_rust_binary64_operations(self):
        rng=random.Random(0x49454545373534)
        cases=[]
        for index in range(CORPUS_CASES['binary64']):
            name=BINARY_OPERATIONS[index%4]
            args=[rng.getrandbits(64)] if name in ('from_u64','to_u64') else [
                rng.randrange(1,INFINITY),rng.randrange(1,INFINITY)]
            cases.append((name,args))
        self.compare(cases)

    def test_core_vm_native_original_buffers_and_zero_owned_resources(self):
        cases=[('parse',request(raw)) for raw in
            (b'',b'-.5s',b'-9223372036854775808ns',b'106752d',b'\x7fd',b'9223372036854775808d',
             b'1.2',b'1unknown','é'.encode(),b'.s')]
        cases.extend([('parse',request(b'1unknown',24)),('parse',[b'\xff',output(),workspace(64)]),
                      ('fraction_probe',[b'99999999999999999999999',1000000000,output(64)]),
                      ('fraction_probe',[b'0'*309+b'1',1,output(64)])])
        expected=self.compare(cases)
        for (name,args),wanted in zip(cases,expected):
            with self.subTest(function=name,raw=args[0][:60]):
                reference=self.native.reference(function(name),args,max_steps=1000000)
                self.assertEqual((reference['status'],reference['abi_status']),('returned',0))
                if name=='parse':
                    self.assertEqual((reference['result'],reference['arguments'][1],reference['arguments'][2]),wanted)
                else:
                    self.assertEqual((reference['result'],reference['arguments'][-1]),wanted[:2])
                resources=reference['observation']['resources']
                self.assertEqual((0,0,0,0,0),tuple(resources[key] for key in
                    ('allocations','frees','live_owners','live_bytes','live_local_loans')))
                self.assertEqual(resources['loans_started'],resources['loans_ended'])


if __name__=='__main__':
    unittest.main()

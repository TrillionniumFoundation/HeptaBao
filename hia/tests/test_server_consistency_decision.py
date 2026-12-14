"""Original consistency Settings, raft index and complete Headers::decide.

All five native exports return status0 on success and write only the documented
result prefix. All read-only inputs and each output tail remain unchanged.
Settings original errors are 1 invalid fallback, 2 invalid listener duration,
3 over listener budget. New typed-admission256, invalid input string UTF-8257
and output-capacity260 errors preserve every external byte.

settings_default(out) and settings_checked(request,wait,fallback,out) produce
32-byte HBCS0001: fallback u32 at8 (0 Fail/1 Forward), missing_forward u32 at12,
complete Duration seconds u64 at16, nanoseconds u32 at24 and zero u32 at28.
Request16 HBCQ0001 has wait/fallback presence and missing_forward bytes8/9/10;
bytes11..15 are zero. Absent optional strings require empty byte buffers.
Typed strings are validated before the original method. Inside that method,
fallback validation still precedes wait parsing and its minimum25ms clamp.
The frozen complete listener-duration kernel is called with owned 8/48-byte
buffers, preserving its actual binary64 fractional rounding and60s budget.

raft_index(value,out) and response_index(encoded,cluster,out) produce24-byte
HBIX0001, presence u32 at8, zero u32 at12 and full u64 index at16. None and
Some(u64::MAX) remain distinct. Canonical index text retains the exact prefix
and decimal formatting test of original IndexValue::raft_index. The response
operation calls the frozen actual base64/IndexValue visitor kernels. It does
not inherit RawHeaders'12KiB check: the original ResponseIndex method has none.

decide(headers,observation,settings,out) directly consumes the frozen32-byte
HBCR0001 header plus its declared cluster/value byte ranges. It also consumes
the HBCS0001 result above. Their remaining result-buffer tails are outside
the typed logical records and are ignored, matching the producers' preserved
output-tail contract; no header or settings metadata is hidden in a tail.
Both records are completely typed-admitted before the decision.

Observation is exactly64+cluster_length bytes. HBCO0001 has presence, standby,
committed presence, applied presence u32 at8/12/16/20, committed/applied u64
at24/32, cluster length u32 at40 and elapsed u32 at44; bytes48..63 are zero.
Absent observation/Option fields have zero encodings. Its actual UTF-8
cluster follows. The decision output16 HBCD0001 has u32 enum at8:
0 Continue,1 Forward,2 Await,3 Reject; bytes12..15 are zero.

Each foreign extent is bounded to1MiB. String and record contents retain full
bytes, u64 counters and all valid Duration seconds/nanoseconds. Headers flag
combinations are typed rather than restricted to combinations produced by
RawHeaders. decide never reads Settings.wait for a decision, just as Rust.
This group excludes the admit loop, Instant sampling, sleep, locking, forwarding
transport and response publication. No production listener integration is
claimed. All private owners are cleared before drop on normal success/error.
"""
from hashlib import sha256
import base64
import itertools
import json
import struct
import time
import unittest
from unittest.mock import patch

from hia.tools.native import NativeModule
from hia.tests.server_consistency_decision_rust_oracle import (
    ROOT,ORIGINAL,DURATION,SPANS,ServerConsistencyDecisionRustOracle,
)
from hia.tests.test_server_consistency_headers import state as raw_headers_state

SOURCE=ROOT/'hia/src/server_consistency_decision.hepta'
SOURCES=tuple(ROOT/'hia/src'/name for name in (
    'server_acl.hepta','server_duration_binary64.hepta','server_consistency_duration.hepta',
    'server_consistency_headers.hepta','server_consistency_decision.hepta'))
OPERATIONS=('settings_default','settings_checked','raft_index','response_index','decide')
EXPORTS=tuple('server_consistency_decision_'+name for name in OPERATIONS)
HEADER_EXPORTS=tuple('server_consistency_headers_'+name for name in ('default','push','finish'))
LIMIT=1048576
U64_MAX=(1<<64)-1
PREFIX=b'heptabao-raft-v1:'
UNCHANGED=object()


def raw(value):
    return value.encode() if isinstance(value,str) else bytes(value)


def output(size):
    return bytes([0xa5])*size


def settings(*,fallback=0,missing=False,nanos=25000000,seconds=None,padding=0):
    if seconds is None:seconds,nanos=divmod(nanos,1000000000)
    return struct.pack('<8sIIQII',b'HBCS0001',fallback,int(missing),seconds,nanos,0)+output(padding)


def checked(wait=None,fallback=None,*,missing=False,capacity=64):
    q=b'HBCQ0001'+bytes([wait is not None,fallback is not None,missing])+bytes(5)
    return ('settings_checked',[q,b'' if wait is None else raw(wait),
        b'' if fallback is None else raw(fallback),output(capacity)])


def headers(index=('c',PREFIX+b'5'),*,policy=False,waiting=False,fallback=0,padding=0):
    cluster,value=(b'',b'') if index is None else tuple(raw(v) for v in index)
    return (struct.pack('<8s6I',b'HBCR0001',int(index is not None),int(policy),int(waiting),
            fallback,len(cluster),len(value))+cluster+value+output(padding))


def observation(*,present=True,cluster='c',standby=True,committed=5,applied=5,elapsed=False):
    if not present:cluster=b'';standby=False;committed=None;applied=None
    cluster=raw(cluster)
    return (struct.pack('<8s4I2Q2I',b'HBCO0001',int(present),int(standby),
            int(committed is not None),int(applied is not None),committed or 0,applied or 0,
            len(cluster),int(elapsed))+bytes(16)+cluster)


def decision(h=None,o=None,s=None,capacity=48):
    return ('decide',[headers() if h is None else h,observation() if o is None else o,
                      settings() if s is None else s,output(capacity)])


def response(value=None,*,encoded=None,cluster='c',capacity=40):
    encoded=base64.b64encode(raw(value)) if value is not None else raw(encoded)
    return ('response_index',[encoded,raw(cluster),output(capacity)])


def observed_settings(record):
    magic,fallback,missing,seconds,nanos,reserved=struct.unpack_from('<8sIIQII',record)
    assert magic==b'HBCS0001' and reserved==0
    return (seconds,nanos,fallback,bool(missing))


def observed_index(record):
    magic,present,reserved,value=struct.unpack_from('<8sIIQ',record)
    assert magic==b'HBIX0001' and reserved==0 and present in (0,1)
    return value if present else None


class ServerConsistencyDecisionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binding_files=(*SOURCES,ORIGINAL,DURATION,ROOT/'hia/tests/server_consistency_decision_rust_oracle.py')
        cls.source_before={str(p.relative_to(ROOT)):sha256(p.read_bytes()).hexdigest() for p in cls.binding_files}
        cls.native=NativeModule(SOURCES,exports=EXPORTS+HEADER_EXPORTS)
        cls.addClassCleanup(cls.native.close)
        cls.rust=ServerConsistencyDecisionRustOracle()
        cls.addClassCleanup(cls.rust.close)
        cls.native_durations=[]
        cls.comparisons=0
        cls.core_cases=0
        cls.zeroed_owner_drops=0

    @classmethod
    def tearDownClass(cls):
        after={str(p.relative_to(ROOT)):sha256(p.read_bytes()).hexdigest() for p in cls.binding_files}
        if after!=cls.source_before:raise AssertionError('Frozen source changed during verification')

    def invoke(self,case,*,status=0,index=UNCHANGED,decision_code=None,setting=None):
        operation,args=case;before=[bytes(v) for v in args]
        expected=self.rust.batch([case])[0]
        began=time.monotonic()
        got=self.native.call('server_consistency_decision_'+operation,args)
        self.native_durations.append(time.monotonic()-began)
        self.assertEqual(got['abi_status'],0)
        self.assertEqual((got['result'],got['arguments']),expected)
        self.assertEqual(got['result'],status)
        self.assertEqual([bytes(v) for v in args],before)
        self.assertEqual(got['arguments'][:-1],before[:-1])
        if status:self.assertEqual(got['arguments'],before)
        else:
            size=32 if operation.startswith('settings_') else 16 if operation=='decide' else 24
            self.assertEqual(got['arguments'][-1][size:],before[-1][size:])
            if index is not UNCHANGED:self.assertEqual(observed_index(got['arguments'][-1]),index)
            if decision_code is not None:
                self.assertEqual(got['arguments'][-1][:16],struct.pack('<8sII',b'HBCD0001',decision_code,0))
            if setting is not None:self.assertEqual(observed_settings(got['arguments'][-1]),setting)
        type(self).comparisons+=1
        return got['arguments']

    def test_complete_original_sources_and_exact_frozen_kernel_reuse(self):
        identity=self.rust.identity
        self.assertFalse(identity['original_business_functions_modified'])
        self.assertTrue(identity['original_duration_module_complete'])
        self.assertTrue(identity['actual_base64_serde_json_serde_zeroize'])
        self.assertFalse(identity['transport_wait_loop_included'])
        self.assertEqual(identity['source_sha256']['http_consistency'],sha256(ORIGINAL.read_bytes()).hexdigest())
        self.assertEqual(identity['source_sha256']['http_consistency_duration'],sha256(DURATION.read_bytes()).hexdigest())
        self.assertEqual((self.rust.executable.parent/'http_consistency_duration.rs').read_bytes(),DURATION.read_bytes())
        source=ORIGINAL.read_bytes()
        for name,(start,end) in SPANS.items():
            self.assertEqual(identity['excerpt_sha256'][name],sha256(source[source.index(start):source.index(end)]).hexdigest())
        self.assertEqual(sha256(SOURCES[2].read_bytes()).hexdigest(),'753cb3956179116989421fbf99ac7a70c307d6720f50f95fec4eb62af08e3ea1')
        self.assertEqual(sha256(SOURCES[3].read_bytes()).hexdigest(),'d683b57175e50c094d18e21630a7c1d5b44c52aae89c4a87e35b72252a32992f')
        for name in ('server_consistency_duration_parse','server_consistency_headers_base64',
                     'server_consistency_headers_parse_index'):
            self.assertIn(('{"function":"'+name+'"}').encode(),SOURCE.read_bytes())
        self.assertEqual(self.native.timeout,5.0)
        self.assertEqual(self.native.maximum_bytes,LIMIT)

    def test_settings_default_optional_presence_and_complete_output(self):
        for capacity in (32,64,LIMIT):
            self.invoke(('settings_default',[output(capacity)]),setting=(0,25000000,0,False))
        for capacity in (0,1,31):self.invoke(('settings_default',[output(capacity)]),status=260)
        for fallback,chosen in ((None,0),('',0),('fail',0),('forward-active-node',1)):
            for missing in (False,True):
                self.invoke(checked(fallback=fallback,missing=missing),setting=(0,25000000,chosen,missing))
        self.invoke(checked(''),status=2)

    def test_settings_fallback_precedes_wait_and_capacity_errors(self):
        for fallback in ('FAIL','Fail',' fail','fail ','await-state','forward-active-node ','é','\0'):
            for wait in ('',b'9'*129,'61s','18446744073709551616unknown'):
                self.invoke(checked(wait,fallback,capacity=0),status=1)
        self.invoke(checked('',None,capacity=0),status=2)
        self.invoke(checked('61s','fail',capacity=0),status=3)
        self.invoke(checked('25ms','fail',capacity=31),status=260)

    def test_settings_minimum_and_actual_listener_binary64_results(self):
        for text,nanos in [('0',25000000),('+0',25000000),('1ns',25000000),('24ms',25000000),
                           ('25ms',25000000),('.025s',25000000),('25000001ns',25000001),
                           ('+0.5s',500000000),('1m',60000000000),
                           ('0.999999999999999999999999s',1000000000),
                           ('0.999999999999999999999999m',59999999999),
                           ('0'*126+'ns',25000000)]:
            sec,sub=divmod(nanos,1000000000)
            self.invoke(checked(text,'forward-active-node',missing=True),setting=(sec,sub,1,True))
        for text,code in [('9'*128,3),('9'*129,2),('61s0x',3),('60s0x',2),('61s+1s',2),
                          ('18446744073709551616unknown',3),('18446744073709551615unknown',2)]:
            self.invoke(checked(text),status=code)

    def test_settings_typed_admission_and_failed_output_are_atomic(self):
        for at,value in ((0,0),(8,2),(9,2),(10,2),(11,1),(15,1)):
            operation,args=checked('1s','fail',capacity=0);q=bytearray(args[0]);q[at]=value;args[0]=bytes(q)
            self.invoke((operation,args),status=256)
        for request in (b'',bytes(15),bytes(17)):
            self.invoke(('settings_checked',[request,b'',b'',output(64)]),status=256)
        for slot in (1,2):
            operation,args=checked();args[slot]=b'x';self.invoke((operation,args),status=256)
        self.invoke(checked(b'\xff','bad',capacity=0),status=257)
        self.invoke(checked('1s',b'\xff',capacity=0),status=257)
        self.invoke(checked(b'0'*LIMIT,'fail'),status=2)

    def test_raft_index_full_u64_canonical_text_and_none(self):
        for value in (0,1,9,10,2**32-1,2**32,2**63-1,2**63,U64_MAX):
            self.invoke(('raft_index',[PREFIX+str(value).encode(),output(48)]),index=value)
        for tail in (b'',b'+0',b'-0',b'-1',b'00',b'01',b'00000000000000000001',b'1 ',
                     b' 1',b'1\n',b'1.0',b'1e0',b'1_0',b'18446744073709551616',b'9'*40,
                     b'\0',b'1\0','１'.encode()):
            self.invoke(('raft_index',[PREFIX+tail,output(32)]),index=None)
        for value in (b'',b'1',b'Heptabao-raft-v1:1',b'heptabao-raft-v2:1',b'heptabao-raft-v1/1'):
            self.invoke(('raft_index',[value,output(24)]),index=None)
        self.invoke(('raft_index',[b'\xff',output(0)]),status=257)
        self.invoke(('raft_index',[PREFIX+b'5',output(23)]),status=260)
        self.invoke(('raft_index',[b'x'*LIMIT,output(LIMIT)]),index=None)

    def test_response_index_real_cluster_bytes_and_complete_original_parser(self):
        cluster='é\0中'
        value=json.dumps({'cluster':cluster,'value':(PREFIX+str(U64_MAX).encode()).decode()},
                         ensure_ascii=False,separators=(',',':'))
        self.invoke(response(value,cluster=cluster),index=U64_MAX)
        for other in ('é\0中x','e\u0301\0中','É\0中',''):
            self.invoke(response(value,cluster=other),index=None)
        raw_value=b'{"CLUSTER":"first","cluster":null,"VALUE":"heptabao-raft-v1:7","other":"\xff"}'
        self.invoke(response(raw_value,cluster='first'),index=7)
        for value in (b'null',b'{}',b'1.0',b'18446744073709551616',b'[]',b'false',
                      b'{"cluster":"c","value":1}',b'{"cluster":"\\uD800","value":"heptabao-raft-v1:1"}'):
            self.invoke(response(value),index=None)
        for encoded in (b'',b'====',b'e30',b'e30=\n',b'_AAA',b'AA=A'):
            self.invoke(response(encoded=encoded),index=None)
        self.invoke(response(encoded=b'\xff'),status=257)
        self.invoke(response(b'{}',cluster=b'\xff'),status=257)
        self.invoke(response(b'{}',capacity=23),status=260)

    def test_response_index_does_not_inherit_raw_header_size_limit(self):
        value=PREFIX+b'18446744073709551615'
        for decoded_size in (12288,786432):
            overhead=len(b'{"cluster":"","value":""}')+len(value)
            cluster=b'x'*(decoded_size-overhead)
            payload=b'{"cluster":"'+cluster+b'","value":"'+value+b'"}'
            encoded=base64.b64encode(payload)
            self.assertGreater(len(encoded),12288)
            if decoded_size==786432:self.assertEqual(len(encoded),LIMIT)
            self.invoke(response(encoded=encoded,cluster=cluster,capacity=24),index=U64_MAX)

    def test_decide_absent_or_active_observation_precedes_all_header_paths(self):
        for index,policy,waiting,fallback,missing in itertools.product(
                [None,('c',b''),('c',b'unknown'),('c',PREFIX+b'5')],(False,True),(False,True),range(3),(False,True)):
            h=headers(index,policy=policy,waiting=waiting,fallback=fallback)
            for o in (observation(present=False,elapsed=True),observation(standby=False,applied=0,committed=None)):
                self.invoke(decision(h,o,settings(fallback=1,missing=missing)),decision_code=0)

    def test_decide_missing_cluster_or_empty_value_and_policy_presence(self):
        for index in (None,('other',PREFIX+b'5'),('c',b'')):
            for policy,missing,waiting,fallback in itertools.product((False,True),(False,True),(False,True),range(3)):
                h=headers(index,policy=policy,waiting=waiting,fallback=fallback)
                self.invoke(decision(h,observation(elapsed=False),settings(fallback=1,missing=missing)),
                            decision_code=1 if missing and not policy else 0)

    def test_decide_seen_requires_both_option_counters_including_zero_and_max(self):
        for required in (0,1,2**63,U64_MAX):
            h=headers(('c',PREFIX+str(required).encode()),waiting=True,fallback=2)
            self.invoke(decision(h,observation(committed=required,applied=required)),decision_code=0)
            for committed,applied in ((None,required),(required,None),(None,None)):
                self.invoke(decision(h,observation(committed=committed,applied=applied)),decision_code=2)
            if required:
                for committed,applied in ((required-1,required),(required,required-1)):
                    self.invoke(decision(h,observation(committed=committed,applied=applied)),decision_code=2)

    def test_decide_unknown_values_preserve_comparison_error_order(self):
        for value in (b'opaque',PREFIX+b'+1',PREFIX+b'01',PREFIX+b'18446744073709551616'):
            for fallback,configured in itertools.product(range(3),(0,1)):
                self.invoke(decision(headers(('c',value),waiting=False,fallback=fallback),
                    observation(applied=0,committed=0),settings(fallback=configured)),decision_code=0)
                self.invoke(decision(headers(('c',value),waiting=True,fallback=fallback),
                    observation(applied=0,committed=0,elapsed=False),settings(fallback=configured)),decision_code=2)

    def test_decide_elapsed_explicit_and_configured_fallback_order(self):
        for waiting,elapsed,fallback,configured in itertools.product((False,True),(False,True),range(3),(0,1)):
            h=headers(waiting=waiting,fallback=fallback)
            if waiting and not elapsed:expected=2
            elif fallback:expected=1 if fallback==2 else 3
            else:expected=1 if waiting and configured else 3
            self.invoke(decision(h,observation(applied=0,committed=0,elapsed=elapsed),settings(fallback=configured)),
                        decision_code=expected)
        for seconds,nanos in ((0,0),(U64_MAX,999999999)):
            self.invoke(decision(headers(waiting=True),observation(applied=None,elapsed=True),
                settings(fallback=1,seconds=seconds,nanos=nanos)),decision_code=1)

    def test_decide_all_typed_records_are_admitted_before_output(self):
        cases=[]
        for slot,offset,value in [(0,8,2),(0,12,2),(0,16,2),(0,20,3),(0,24,LIMIT),(0,28,LIMIT),
                                  (1,8,2),(1,12,2),(1,16,2),(1,20,2),(1,40,LIMIT),(1,44,2),(1,48,1),
                                  (2,8,2),(2,12,2),(2,24,1000000000),(2,28,1)]:
            operation,args=decision(capacity=0);changed=bytearray(args[slot]);struct.pack_into('<I',changed,offset,value)
            args[slot]=bytes(changed);cases.append((operation,args))
        for slot in range(3):
            operation,args=decision(capacity=0);args[slot]=b'';cases.append((operation,args))
        operation,args=decision(headers((b'\xff',PREFIX+b'5')));cases.append((operation,args))
        operation,args=decision(o=observation(cluster=b'\xff'));cases.append((operation,args))
        operation,args=decision(o=observation(committed=None));changed=bytearray(args[1]);changed[24]=1;args[1]=bytes(changed);cases.append((operation,args))
        operation,args=decision(headers(None));changed=bytearray(args[0]);struct.pack_into('<I',changed,24,1);changed+=b'x';args[0]=bytes(changed);cases.append((operation,args))
        for case in cases:self.invoke(case,status=256)
        self.invoke(decision(capacity=15),status=260)

    def test_decide_maximum_actual_cluster_and_output_prefix_tails(self):
        cluster=b'x'*(LIMIT-64)
        h=headers((cluster,PREFIX+b'5'))
        self.assertLessEqual(len(h),LIMIT)
        o=observation(cluster=cluster,committed=5,applied=5)
        self.assertEqual(len(o),LIMIT)
        self.invoke(decision(h,o,settings(padding=LIMIT-32),capacity=LIMIT),decision_code=0)
        self.invoke(decision(headers(padding=61),observation(),settings(padding=37)),decision_code=0)

    def test_composed_raw_headers_settings_and_decision_use_native_result_bytes(self):
        configured=self.invoke(checked('1ns','forward-active-node',capacity=64))[-1]
        encoded=base64.b64encode(b'{"cluster":"c","value":"heptabao-raft-v1:5"}')
        for second in (None,b'fail',b'forward-active-node'):
            state=self.native.call('server_consistency_headers_default',[output(256)])['arguments'][0]
            for name,value in [(b'x-vault-inconsistent',b'await-state'),(b'x-vault-index',encoded)]:
                got=self.native.call('server_consistency_headers_push',[name,value,state])
                self.assertEqual(got['result'],1);state=got['arguments'][2]
            if second is not None:
                got=self.native.call('server_consistency_headers_push',[b'x-vault-inconsistent',second,state])
                self.assertEqual(got['result'],1);state=got['arguments'][2]
            finished=self.native.call('server_consistency_headers_finish',[state,output(128)])
            self.assertEqual(finished['result'],32+1+len(PREFIX)+1)
            h=finished['arguments'][1]
            self.invoke(decision(h,observation(applied=4,elapsed=False),configured),decision_code=2)
            self.invoke(decision(h,observation(applied=4,elapsed=True),configured),decision_code=3 if second==b'fail' else 1)
            self.invoke(decision(h,observation(applied=5,elapsed=True),configured),decision_code=0)

    def test_core_resources_full_observations_and_zero_before_original_drop(self):
        from hepta.hia_program_runtime import _Machine,_underlying
        cases=[(('settings_default',[output(48)]),0),(checked(),0),(checked('1.5s'),2),
               (checked('61s'),2),(checked('', 'bad'),0),(checked('1s',capacity=0),2),
               (('raft_index',[PREFIX+b'5',output(24)]),0),
               (response(b'{"cluster":"c","value":"heptabao-raft-v1:5","x":[1]}'),3),
               (response(encoded=b'AA=A'),3),(response(b'{}',cluster='other'),3),
               (decision(o=observation(present=False)),1),(decision(),1),
               (decision(headers(('c',b'unknown'),waiting=True)),1),(decision(b''),0)]
        original_drop=_Machine.drop
        for (operation,args),owners in cases:
            dropped=[]
            def checked_drop(machine,owner):
                physical=_underlying(owner)
                self.assertFalse(any(physical.data),'Private owner was not cleared before original drop')
                dropped.append(len(physical.data))
                return original_drop(machine,owner)
            with patch.object(_Machine,'drop',checked_drop):
                reference=self.native.reference('server_consistency_decision_'+operation,args,max_steps=1000000)
            expected=self.rust.batch([(operation,args)])[0]
            actual=self.native.call('server_consistency_decision_'+operation,args)
            self.assertEqual((reference['result'],reference['arguments']),expected)
            self.assertEqual((actual['result'],actual['arguments']),expected)
            resources=reference['observation']['resources']
            self.assertEqual(len(dropped),owners)
            self.assertEqual(resources['owners_created'],owners)
            self.assertEqual(resources['owners_dropped'],owners)
            self.assertEqual(resources['allocations'],resources['frees'])
            self.assertEqual(resources['loans_started'],resources['loans_ended'])
            self.assertEqual((resources['live_owners'],resources['live_local_loans'],resources['live_bytes']),(0,0,0))
            type(self).core_cases+=1;type(self).zeroed_owner_drops+=len(dropped)


if __name__=='__main__':unittest.main()


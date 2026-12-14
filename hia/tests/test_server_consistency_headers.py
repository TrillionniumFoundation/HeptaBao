"""Complete RawHeaders default/push/finish and original IndexValue visitor.

The source boundary is http_consistency.rs: RawHeaders::push/finish, codec,
IndexValue's unchanged custom Deserialize visitor, and the original ParseError
shape from http.rs. It includes real serde_json 1.0.151 arbitrary_precision and
base64 0.22.1 configured to require padding while allowing unused trailing bits.
Python only constructs byte fixtures and compares observations; all native
state admission, string/base64/JSON decoding and policy decisions run in HIA.

Exports:
  server_consistency_headers_default(mutbuf state) -> u32
  server_consistency_headers_push(readbuf name, readbuf value, mutbuf state)
  server_consistency_headers_finish(readbuf state, mutbuf output)

State is 32..1048576 bytes. Header <8s6I> contains HBCH0001, index presence,
policy count, index length, first/second policy length and used length.
Exact UTF-8 index/policy strings follow in that order; the full unused tail is
zero. Index length is the original 12288-byte bound, policy count is 0..2.
Every state is admitted in full before a mutation or finish. Names and values
are not trimmed or lowercased: those transformations belong to the outer HTTP
reader. Arbitrary strings, case, NUL and Unicode retain original Rust identity.
The explicit 1 MiB snapshot/argument bound contains the complete original
16 KiB HTTP-header input domain; original standalone policy strings otherwise
have no capacity bound.

default returns zero, recognized push one, unknown push zero. finish returns
the used output size. Output <8s6I> is HBCR0001, index presence, policy presence,
await state, fallback (0 absent/1 fail/2 forward), cluster length, value length,
then the actual decoded strings. The output tail is untouched.

All errors are 0x80000000|code. Original errors 1..8 are duplicate index,
oversize index, excess policies, invalid encoded index, fail with two values,
forward with two values, invalid await second value and unknown policy.
New profile errors are 256 for malformed snapshot/argument extent, 257 for
invalid name/value UTF-8 and 260 for capacity. Failure preserves all external
bytes. Original index parsing precedes every policy and output-capacity error;
duplicate/count checks precede capacity and duplicate index precedes its size.

The JSON parser distinguishes strict root keys/known String fields from the
actual serde::de::IgnoredAny path. Ignored strings and nested unknown keys use
serde's lexical escape checks without UTF-8 or surrogate-pair validation.
Ignored containers use an input-bounded iterative stack, matching the actual
serde_json ignore_value implementation instead of imposing a new depth limit.
Known null leaves an earlier string unchanged; duplicate keys are processed in
source order. Actual arbitrary_precision root-number visitor behavior is
retained, including accepted decimals/exponents and out-of-native-range ints.

finish is a functional projection of the consuming Rust method. No foreign
buffer Drop/Zeroizing ownership equivalence, HTTP framing/body I/O, middleware
decision, listener integration or production transport is claimed. All three
private decoding buffers are cleared, loans ended and owners dropped on every
ordinary finish return. Native timeout stays five seconds.
"""
from hashlib import sha256
import base64
import json
import struct
import time
import unittest

from hia.tools.native import NativeModule
from hia.tests.server_consistency_headers_rust_oracle import (
    ROOT, ORIGINAL, HTTP, SPANS, ServerConsistencyHeadersRustOracle,
)

SOURCE=ROOT/'hia/src/server_consistency_headers.hepta'
SOURCES=[ROOT/'hia/src/server_acl.hepta',SOURCE]
EXPORTS=tuple('server_consistency_headers_'+name for name in ('default','push','finish'))
LIMIT=1048576
MAX_INDEX=12288
ERROR=0x80000000


def as_bytes(value):
    return value.encode() if isinstance(value,str) else bytes(value)


def state(index=None,policies=(),capacity=None):
    index_value=b'' if index is None else as_bytes(index)
    policies=[as_bytes(value) for value in policies]
    if len(policies)>2:raise ValueError('At most two policy fixture slots')
    lengths=[len(index_value),*(len(value) for value in policies),*(0 for _ in range(2-len(policies)))]
    used=32+sum(lengths)
    capacity=max(used,256) if capacity is None else capacity
    if capacity<used:raise ValueError('State fixture capacity is too small')
    return (struct.pack('<8s6I',b'HBCH0001',int(index is not None),len(policies),*lengths,used)
            +index_value+b''.join(policies)+bytes(capacity-used))


def finish_case(raw=None,policies=(),*,index=None,capacity=16384,state_capacity=None):
    if raw is not None:index=base64.b64encode(as_bytes(raw))
    return ('finish',[state(index,policies,state_capacity),bytes([0xa5])*capacity])


def decoded(after):
    magic,present,policy,await_state,fallback,cluster_n,value_n=struct.unpack_from('<8s6I',after[1])
    assert magic==b'HBCR0001'
    return (bool(present),bool(policy),bool(await_state),fallback,
            after[1][32:32+cluster_n],after[1][32+cluster_n:32+cluster_n+value_n])


class ServerConsistencyHeadersTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=NativeModule(SOURCES,exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)
        cls.rust=ServerConsistencyHeadersRustOracle()
        cls.addClassCleanup(cls.rust.close)
        cls.native_durations=[]

    def invoke(self,case,*,status=None,value=None):
        operation,args=case
        before=[bytes(v) for v in args]
        expected=self.rust.batch([case])[0]
        started=time.monotonic()
        got=self.native.call('server_consistency_headers_'+operation,args)
        self.native_durations.append(time.monotonic()-started)
        self.assertEqual(got['abi_status'],0)
        self.assertEqual((got['result'],got['arguments']),expected)
        self.assertEqual([bytes(v) for v in args],before)
        if status is not None:self.assertEqual(got['result'],status)
        if got['result']&ERROR:self.assertEqual(got['arguments'],before)
        elif operation=='finish':
            self.assertEqual(got['arguments'][0],before[0])
            self.assertEqual(got['arguments'][1][got['result']:],before[1][got['result']:])
            if value is not None:self.assertEqual(decoded(got['arguments']),value)
        elif operation=='push':self.assertEqual(got['arguments'][:2],before[:2])
        return got['arguments']

    def test_actual_original_closure_and_locked_crate_identity(self):
        identity=self.rust.identity
        self.assertFalse(identity['original_business_functions_modified'])
        self.assertTrue(identity['original_index_visitor_derive_drop_unchanged'])
        self.assertTrue(identity['original_http_error_support_unchanged'])
        self.assertTrue(identity['actual_base64_serde_json_serde_zeroize'])
        self.assertFalse(identity['http_framing_body_io_included'])
        self.assertFalse(identity['foreign_state_drop_equivalence_claimed'])
        self.assertEqual(identity['source_sha256']['http_consistency'],sha256(ORIGINAL.read_bytes()).hexdigest())
        self.assertEqual(identity['source_sha256']['http'],sha256(HTTP.read_bytes()).hexdigest())
        original=ORIGINAL.read_bytes()
        for name,(start,end) in SPANS.items():
            excerpt=original[original.index(start):original.index(end)]
            self.assertEqual(identity['excerpt_sha256'][name],sha256(excerpt).hexdigest())
        self.assertEqual(self.native.timeout,5.0)

    def test_default_resets_entire_capacity_and_invalid_extent_is_atomic(self):
        for capacity in (32,33,256,LIMIT):
            after=self.invoke(('default',[bytes([0xa5])*capacity]),status=0)
            self.assertEqual(after[0],state(capacity=capacity))
        for capacity in (0,1,31):
            self.invoke(('default',[bytes([0xa5])*capacity]),status=ERROR|260)

    def test_push_exact_names_full_utf8_values_and_unknown_name(self):
        for name in (b'other',b'X-Vault-Index',b'x-vault-index ',b'',b'x-vault-index\0'):
            self.invoke(('push',[name,'é中'.encode(),state()]),status=0)
        after=self.invoke(('push',[b'x-vault-inconsistent','前\0后'.encode(),state()]),status=1)
        self.assertEqual(after[2],state(policies=['前\0后']))
        self.invoke(('finish',[after[2],bytes(64)]),status=ERROR|8)
        for name,value in ((b'\xff',b'ok'),(b'x-vault-index',b'\xc0\x80')):
            self.invoke(('push',[name,value,state()]),status=ERROR|257)

    def test_index_arriving_after_two_policy_values_preserves_full_strings(self):
        current=state(policies=['await-state','forward-active-node'])
        index=base64.b64encode('{"cluster":"集群","value":"value\\u0000tail"}'.encode())
        after=self.invoke(('push',[b'x-vault-index',index,current]),status=1)
        self.assertEqual(after[2],state(index,['await-state','forward-active-node']))
        self.invoke(('finish',[after[2],bytes([0xa5])*128]),
                    value=(True,True,True,2,'集群'.encode(),b'value\0tail'))

    def test_push_original_error_order_and_capacity_atomicity(self):
        self.invoke(('push',[b'x-vault-index',b'x'*(MAX_INDEX+1),state(index=b'')]),status=ERROR|1)
        self.invoke(('push',[b'x-vault-index',b'x'*(MAX_INDEX+1),state(capacity=32)]),status=ERROR|2)
        self.invoke(('push',[b'x-vault-inconsistent',b'x'*1024,state(policies=['fail',''])]),status=ERROR|3)
        self.invoke(('push',[b'x-vault-index',b'AAAA',state(capacity=32)]),status=ERROR|260)
        self.invoke(('push',[b'x-vault-inconsistent',b'fail',state(capacity=35)]),status=ERROR|260)
        self.invoke(('push',[b'unknown',b'x'*1024,state(capacity=32)]),status=0)
        self.invoke(('push',[b'x-vault-index',b'',state(capacity=32)]),status=1)

    def test_full_snapshot_admission_precedes_original_decisions(self):
        variants=[]
        for offset,value in ((0,0),(8,2),(12,3),(16,1),(20,1),(24,1),(28,31)):
            raw=bytearray(state());raw[offset]=value;variants.append(bytes(raw))
        raw=bytearray(state());raw[-1]=1;variants.append(bytes(raw))
        variants.extend([b'',bytes(31),state(index=b'\xff'),state(policies=[b'\xff'])])
        for raw in variants:
            with self.subTest(raw=raw[:32]):
                self.invoke(('finish',[raw,bytes(64)]),status=ERROR|256)
                self.invoke(('push',[b'x-vault-index',b'\xff',raw]),status=ERROR|256)

    def test_all_policy_patterns_and_error_priorities(self):
        singles=['fail','forward-active-node','await-state','','FAIL',' fail','unknown','中']
        self.invoke(finish_case(),value=(False,False,False,0,b'',b''))
        for first in singles:
            self.invoke(finish_case(policies=[first]))
            for second in singles:self.invoke(finish_case(policies=[first,second]))
        for policies,status in ((['fail','await-state'],5),(['forward-active-node','fail'],6),
                                (['await-state','await-state'],7),(['unknown','fail'],8)):
            self.invoke(finish_case(index=b'not-base64',policies=policies,capacity=0),status=ERROR|4)
            self.invoke(finish_case(policies=policies,capacity=0),status=ERROR|status)
        self.invoke(finish_case(policies=['await-state','fail'],capacity=31),status=ERROR|260)

    def test_empty_index_null_and_empty_object_are_distinct(self):
        self.invoke(finish_case(index=b''),value=(False,False,False,0,b'',b''))
        for raw in (b'null',b'{}',b' \r\n\t null \t',b'{"cluster":null,"value":null}'):
            self.invoke(finish_case(raw),value=(True,False,False,0,b'',b''))
        for raw in (b'',b' ',b'true',b'false',b'[]',b'""',b'0',b'-0',b'42'):
            self.invoke(finish_case(raw),status=32 if raw==b'' else ERROR|4)

    def test_actual_arbitrary_precision_root_visitor_boundary(self):
        accepted=['0.0','-0.0','1e0','1E+999999','1e-99999','18446744073709551616',
                  '-9223372036854775809','9'*512]
        rejected=['0','-0','9223372036854775808','18446744073709551615','-9223372036854775808',
                  '+1','01','-01','1.','1e','1e+','--1','NaN','Infinity','1 2','0.0x']
        for raw in accepted:self.invoke(finish_case(raw),value=(True,False,False,0,b'',b''))
        for raw in rejected:self.invoke(finish_case(raw),status=ERROR|4)

    def test_standard_base64_padding_and_nonzero_unused_trailing_bits(self):
        alphabet=b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
        for raw in (b'null',b'{}',b'{}\n'):
            encoded=base64.b64encode(raw)
            self.invoke(finish_case(index=encoded),status=32)
            padding=len(encoded)-len(encoded.rstrip(b'='))
            if padding:
                at=len(encoded)-padding-1;value=alphabet.index(encoded[at]);count=16 if padding==2 else 4
                for low in range(count):
                    changed=bytearray(encoded);changed[at]=alphabet[(value//count)*count+low]
                    self.invoke(finish_case(index=changed),status=32)
        for raw in (b'bnVsbA',b'bnVsbA=',b'bnVsbA===',b'bnV=sbA=',b'bnVsbA==\n',
                    b' bnVsbA==',b'____',b'====',b'=AAA',b'A===',b'AA=A',b'AA==AAAA','é'.encode()):
            self.invoke(finish_case(index=raw),status=ERROR|4)

    def test_duplicate_casefold_escaped_keys_and_null_preserve_previous_value(self):
        raw=(b'{"CLUSTER":"first","cluster":null,"clu\\u0073ter":"second",'
             b'"VALUE":"old","value":null,"VaLuE":"new","Cluster":null}')
        self.invoke(finish_case(raw),value=(True,False,False,0,b'second',b'new'))
        for raw in (b'{"cluster":1,"cluster":"later"}',b'{"value":false,"value":null}',
                    b'{"cluster":[]}',b'{"value":{}}'):
            self.invoke(finish_case(raw),status=ERROR|4)
        self.invoke(finish_case(b'{"cluster\\u0000":"ignored","clust\xc3\xa9r":"ignored","value":"x"}'),
                    value=(True,False,False,0,b'',b'x'))

    def test_strict_strings_escape_utf8_surrogate_and_decoded_metadata(self):
        raw=b'{"cluster":"\\\"\\\\\\/\\b\\f\\n\\r\\t\\u0000","value":"\\uD834\\uDD1e\\u4e2d"}'
        self.invoke(finish_case(raw),value=(True,False,False,0,b'"\\/\b\f\n\r\t\0','𝄞中'.encode()))
        for raw in (b'{"cluster":"\xff"}',b'{"\xff":"ignored"}',b'{"cluster":"\\uD800"}',
                    b'{"value":"\\uDC00"}',b'{"cluster":"\\uD800\\u0041"}',
                    b'{"cluster":"\\uD800x"}',b'{"value":"\\q"}',b'{"value":"x\n"}',
                    b'{"value":"\\u12g4"}',b'{"value":"\\u123"}'):
            self.invoke(finish_case(raw),status=ERROR|4)

    def test_ignored_any_uses_real_lexical_not_strict_string_semantics(self):
        for raw in (b'{"ignored":"\xff","cluster":"ok"}',b'{"ignored":"\\uD800","value":"ok"}',
                    b'{"ignored":{"\xff":"\\uDC00"},"value":"ok"}',
                    b'{"ignored":[{"x":[null,true,false,-1.2e+3]}],"value":"ok"}'):
            self.invoke(finish_case(raw))
        for raw in (b'{"ignored":"\\q"}',b'{"ignored":"x\n"}',b'{"ignored":"\\uGGGG"}',
                    b'{"ignored":[1,]}',b'{"ignored":{"a":1,}}',b'{"ignored":[01]}',
                    b'{"ignored":{1:2}}',b'{"ignored":[}]}',b'{"ignored":true false}'):
            self.invoke(finish_case(raw),status=ERROR|4)

    def test_original_index_limit_full_decoding_and_iterative_depth(self):
        overhead=len(b'{"cluster":""}')
        raw=b'{"cluster":"'+b'x'*(9216-overhead)+b'"}'
        encoded=base64.b64encode(raw)
        self.assertEqual(len(encoded),MAX_INDEX)
        args=self.invoke(('push',[b'x-vault-index',encoded,state(capacity=32+MAX_INDEX)]),status=1)
        self.invoke(('finish',[args[2],bytes([0xa5])*(32+9216-overhead)]),
                    value=(True,False,False,0,b'x'*(9216-overhead),b''))
        for depth in (127,128,129,1000,4600):
            raw=b'{"ignored":'+b'['*depth+b'0'+b']'*depth+b',"value":"ok"}'
            if len(base64.b64encode(raw))>MAX_INDEX:
                raw=b'{"x":'+b'['*depth+b'0'+b']'*depth+b'}'
            self.assertLessEqual(len(base64.b64encode(raw)),MAX_INDEX)
            self.invoke(finish_case(raw))
        self.invoke(finish_case(b'{"x":'+b'['*1000+b'0'+b']'*999+b'}'),status=ERROR|4)

    def test_exact_output_capacity_and_full_snapshot_bound(self):
        raw='{"cluster":"é","value":"中"}'
        self.invoke(finish_case(raw,capacity=37),status=37)
        self.invoke(finish_case(raw,capacity=36),status=ERROR|260)
        self.invoke(finish_case(raw,capacity=0),status=ERROR|260)
        self.invoke(finish_case(b'{"value":"ok"}',state_capacity=LIMIT,capacity=LIMIT),status=34)
        full_policy=b'x'*(LIMIT-32)
        self.invoke(('push',[b'x-vault-inconsistent',full_policy,state(capacity=LIMIT)]),status=1)
        self.invoke(finish_case(policies=[full_policy],state_capacity=LIMIT,capacity=0),status=ERROR|8)

    def test_core_resources_and_complete_observations_on_every_return_family(self):
        cases=[('default',[bytes([0xa5])*64]),
               ('push',[b'x-vault-index',b'bnVsbA==',state()]),
               finish_case(b'{"cluster":"ok","value":"\\u4e2d","unknown":[1,null]}',capacity=64),
               finish_case(b'{"cluster":"\\uD800"}',capacity=64),
               finish_case(index=b'bnVsbA==',policies=['fail','x'],capacity=64),
               finish_case(b'{"value":"too long"}',capacity=32),
               ('finish',[bytes(32),bytes(64)])]
        for operation,args in cases:
            reference=self.native.reference('server_consistency_headers_'+operation,args,max_steps=1000000)
            expected=self.rust.batch([(operation,args)])[0]
            native=self.native.call('server_consistency_headers_'+operation,args)
            self.assertEqual((reference['result'],reference['arguments']),expected)
            self.assertEqual((native['result'],native['arguments']),expected)
            resources=reference['observation']['resources']
            self.assertEqual(resources['live_owners'],0)
            self.assertEqual(resources['live_local_loans'],0)
            self.assertEqual(resources['live_bytes'],0)
            self.assertEqual(resources['allocations'],resources['frees'])
            self.assertEqual(resources['loans_started'],resources['loans_ended'])
            self.assertEqual(resources['allocations'],3 if operation=='finish' and args[0]!=bytes(32) else 0)


if __name__=='__main__':unittest.main()

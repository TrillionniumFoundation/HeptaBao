"""Bounded, original primary policy decisions composed in actual HIA native code.

Selected complete methods: AuthState::policy_allows_observed (auth.rs) and
AuthState::wrapping_policy_allows (auth_acl_wrapping.rs). Both retain token
BTreeSet order followed by Identity BTreeSet order, namespace/name lookup,
Policy::live -> Rule::live -> Policy::render -> ACL selection, and first errors.
Missing default is the real 16-rule default compiled by the original Rust
parse_policy/JSON/HCL/control-stanza closure, then source-bound as native bytes.
Explicit default, including expired_default, always suppresses that fallback.

HPEV0001 snapshot: <8sII> policy count, total rules. Sorted unique namespace/
policy-name rows: <IHHIB3xqIi> total row bytes, namespace/name lengths, rule
count, flags, deadline. Flags 1 security present, 2 slash, 4 wildcard, 8 expiry,
16 expired_default. Namespace and name bytes precede rule records. Each rule:
<IIIB3xQQqIi> total bytes, path length, nine-bit capability set, expiry present,
minimum/maximum wrapping TTL, deadline; followed by the complete UTF-8 path.
Absent deadlines and absent security options require canonical zero fields.
These are the complete fields read by the selected methods, not a serialized
Policy, Principal, Identity, or service snapshot. Parameter maps, policy source,
write CAS/version metadata and control-group owners are not read by these two
methods and are outside this projection.

HPER0001 request: <8sBBBBHHHHHHQIIQ>, operation 1 capability or 2 wrapping,
authority kind 0 coarse/1 precise, wrapper presence, zero, namespace/path/
capability lengths, token/identity counts, zero, observed seconds/nanos, zero,
wrapping TTL. Text fields follow, then each sorted set as u16-length UTF-8 IDs.
Operation1 has no wrapper; operation2 has an empty capability. No clock is
sampled, rounded or upgraded. Unknown policy names are omitted exactly as in
Rust. No normalization changes the actual IDs or namespace bytes.

Limits: each snapshot/request <=1 MiB; 128 policies; 1,024 total rules;
namespace <=1,024 bytes; IDs <=128 bytes; each assignment set <=128 IDs;
rule path <=65,535 bytes (so original template path errors and literal fast
path remain observable); request path <=2,048 and capability <=128 bytes.
HTV1 Identity projection <=16,384 bytes/128 entries. Rules may contain any
typed UTF-8 String; template syntax is evaluated only after their time checks.
Capability sets use the original nine names; persisted wrapping/deadline type
invariants are admitted across the entire snapshot, even unused policies.

Success writes exactly 16 bytes <8sII> HPEO0001, operation, original bool;
remaining output is unchanged. All errors preserve the complete output.
Codes 1 invalid precise Timestamp, 4 invalid policy time, 5 missing precise
authority, 6 original unavailable default; rendering errors retain the existing
template high-bit code (8 denial, 9 forbidden wildcard, 10 forbidden slash).
256 new-wire/profile error, 257 UTF-8, 260 output outside 16..1 MiB. Admission
order is snapshot, request (including typed time), Identity map, output extent,
then the exact original business loop. Inputs remain read-only; all private
owners/loans are cleared and dropped on success and business errors.

Reusable HIA kernels perform time validity, template parsing/rendering,
specificity/path matching/capability union and wrapping selection/union. Small
exact-size two-row tables carry the current Decision into the existing ACL and
constraint kernels; no Python routing or policy decisions occur. Identity map
admission is once per request; the original verified renderer is then called
with owned exact-size path bytes and the already admitted map.

Excluded: Principal/token authentication, live Identity acquisition, namespace
admission, control-group authorization, JSON/HCL policy API writes, persistence,
HTTP transport, providers and production server integration. A successful bool
here is only this policy-stage result. Native calls retain the five-second
bound. This finite profile is not an unlimited AuthState replacement.
"""
from hashlib import sha256
import itertools
from pathlib import Path
import struct
import time
import unittest

from hia.tools.native import NativeModule
from hia.tests.server_policy_evaluation_rust_oracle import ROOT,ServerPolicyEvaluationRustOracle

SOURCES=[ROOT/'hia/src'/f'{name}.hepta' for name in (
    'server_acl','server_policy_constraints','server_policy_time','server_policy_template','server_policy_evaluation')]
EXPORTS=tuple('server_policy_evaluation_'+name for name in ('apply','snapshot_validate','request_validate','default'))
CAPABILITIES=('create','read','update','delete','list','scan','patch','sudo','deny')
MAX_TIMESTAMP=253402300799
DEFAULT_SOURCE_SHA256='a65b605da13b98c856898e896b131cc641183d5140f0b3635d46cb6bb5efa2ce'


def encoded(value):
    return value.encode() if isinstance(value,str) else bytes(value)


def rule(path,capabilities=('read',),*,expiration=None,minimum=0,maximum=0):
    path=encoded(path)
    mask=sum(1<<CAPABILITIES.index(cap) for cap in set(capabilities)) if not isinstance(capabilities,int) else capabilities
    seconds,nanos,offset=expiration if expiration is not None else (0,0,0)
    return struct.pack('<IIIB3xQQqIi',48+len(path),len(path),mask,expiration is not None,
                       minimum,maximum,seconds,nanos,offset)+path


def policy(name,rules=(),*,namespace='root',options=None,expiration=None,expired_default=False):
    namespace,name=encoded(namespace),encoded(name)
    flags=(0 if options is None else 1|int(options[0])*2|int(options[1])*4)
    flags|=int(expiration is not None)*8|int(expired_default)*16
    seconds,nanos,offset=expiration if expiration is not None else (0,0,0)
    data=b''.join(rules)
    return namespace,name,struct.pack('<IHHIB3xqIi',32+len(namespace)+len(name)+len(data),
        len(namespace),len(name),len(rules),flags,seconds,nanos,offset)+namespace+name+data,len(rules)


def snapshot(policies=(),*,sort=True):
    policies=list(policies)
    if sort:policies.sort(key=lambda item:(item[0],item[1]))
    return struct.pack('<8sII',b'HPEV0001',len(policies),sum(item[3] for item in policies))+b''.join(item[2] for item in policies)


def request(operation=1,*,namespace='root',path='secret/item',capability='read',policies=('p',),
            identity=(),kind=0,now=(0,0),ttl=None,sort=True):
    ns,path,cap=map(encoded,(namespace,path,'' if operation==2 else capability))
    token=list(map(encoded,policies));identity=list(map(encoded,identity))
    if sort:token=sorted(set(token));identity=sorted(set(identity))
    return struct.pack('<8sBBBBHHHHHHQIIQ',b'HPER0001',operation,kind,ttl is not None,0,
        len(ns),len(path),len(cap),len(token),len(identity),0,now[0],now[1],0,0 if ttl is None else ttl
        )+ns+path+cap+b''.join(struct.pack('<H',len(name))+name for name in token+identity)


def values(entries=()):
    entries=entries.items() if isinstance(entries,dict) else entries
    entries=sorted((encoded(key),encoded(value)) for key,value in entries)
    return struct.pack('<4sIQ',b'HTV1',len(entries),0)+b''.join(struct.pack('<II',len(k),len(v))+k+v for k,v in entries)


def output(operation,allowed,capacity=32):
    return struct.pack('<8sII',b'HPEO0001',operation,int(allowed))+bytes([0xa5])*(capacity-16)


class ServerPolicyEvaluationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=NativeModule(SOURCES,exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)
        cls.rust=ServerPolicyEvaluationRustOracle()
        cls.addClassCleanup(cls.rust.close)
        cls.native_durations=[]

    def invoke(self,state,q,bindings=None,*,status=0,allowed=None,capacity=32):
        bindings=values() if bindings is None else bindings
        before=bytes([0xa5])*capacity
        args=[state,q,bindings,bytearray(before)]
        reference=self.rust.batch([args])[0]
        started=time.monotonic()
        result=self.native.call('server_policy_evaluation_apply',args)
        self.native_durations.append(time.monotonic()-started)
        self.assertEqual(result['abi_status'],0)
        self.assertEqual((result['result'],result['arguments'][3]),reference)
        self.assertEqual(result['arguments'][:3],[state,q,bindings])
        self.assertEqual(bytes(args[3]),before)
        self.assertEqual(result['result'],status)
        if status:self.assertEqual(result['arguments'][3],before)
        elif allowed is not None:self.assertEqual(result['arguments'][3],output(q[8],allowed,capacity))
        return result

    def test_real_default_compiler_exact_native_bytes_and_source_binding(self):
        original=ROOT/'crates/heptabao-server/src/auth_default_policy.rs'
        self.assertEqual(sha256(original.read_bytes()).hexdigest(),DEFAULT_SOURCE_SHA256)
        wire=self.rust.default_wire()
        result=self.native.call('server_policy_evaluation_default',[bytearray([0xa5])*(len(wire)+19)])
        self.assertEqual(result['result'],len(wire))
        self.assertEqual(result['arguments'][0],wire+b'\xa5'*19)
        self.assertEqual(self.native.call('server_policy_evaluation_snapshot_validate',[wire])['result'],0)
        self.assertTrue(self.rust.identity['real_default_parser_included'])
        self.assertFalse(self.rust.identity['original_business_methods_modified'])
        self.assertFalse(self.rust.identity['principal_admission_included'])
        small=self.native.call('server_policy_evaluation_default',[bytearray([0xa5])*(len(wire)-1)])
        self.assertEqual((small['result'],small['arguments'][0]),(260,b'\xa5'*(len(wire)-1)))

    def test_empty_state_unknown_names_and_empty_sets(self):
        for op in (1,2):
            for names in ((),('missing',)):
                self.invoke(snapshot(),request(op,policies=names),allowed=op==2)

    def test_namespace_lookup_and_actual_name_bytes(self):
        state=snapshot([policy('P',[rule('secret/item')]),policy('p',[rule('other')]),
                        policy('p',[rule('secret/item')],namespace='root/team'),
                        policy('策略',[rule('secret/item')],namespace='组织')])
        for namespace,name,wanted in [('root','P',True),('root','p',False),('root/team','p',True),
                                     ('组织','策略',True),('root/Team','p',False),('组织','策略x',False)]:
            self.invoke(state,request(namespace=namespace,policies=(name,)),allowed=wanted)

    def test_specificity_union_deny_and_unknown_capability(self):
        state=snapshot([policy('a',[rule('secret/*',('deny',)),rule('secret/item',('read',))]),
                        policy('b',[rule('secret/item',('update',))]),
                        policy('c',[rule('secret/item',('deny',))])])
        for cap in ('read','update'):
            self.invoke(state,request(capability=cap,policies=('a','b')),allowed=True)
            self.invoke(state,request(capability=cap,policies=('a','b'),identity=('c',)),allowed=False)
        for cap in ('sudo','deny','unknown',''):
            self.invoke(state,request(capability=cap,policies=('a','b')),allowed=False)

    def test_identity_policy_order_and_duplicate_membership(self):
        state=snapshot([policy('a',[rule('{{identity.entity.name}}')],options=(False,False)),
                        policy('b',[rule('{{identity.entity.id}}')],options=(False,False))])
        bindings=values({'identity.entity.name':'a/b','identity.entity.id':'*'})
        self.invoke(state,request(policies=('b',),identity=('a',)),bindings,status=0x80000009)
        self.invoke(state,request(policies=('a',),identity=('b',)),bindings,status=0x8000000a)
        state=snapshot([policy('p',[rule('secret/item',minimum=10,maximum=30)])])
        self.invoke(state,request(policies=('p',),identity=('p',)),allowed=True)
        self.invoke(state,request(2,policies=('p',),identity=('p',),ttl=20),allowed=True)

    def test_policy_before_rule_clock_and_rendering(self):
        binding=values({'identity.entity.id':'*'})
        timed=rule('{{identity.entity.id}}',expiration=(20,0,0))
        for op in (1,2):
            state=snapshot([policy('p',[timed],expiration=(10,0,0))])
            self.invoke(state,request(op,kind=0,now=(9,0)),binding,status=5)
            self.invoke(state,request(op,kind=1,now=(11,0)),binding,allowed=op==2)
            self.invoke(state,request(op,kind=1,now=(10,0)),binding,status=0x80000009)
            state=snapshot([policy('p',[timed],expired_default=True)])
            self.invoke(state,request(op),binding,allowed=op==2)

    def test_rule_expiry_inclusive_nanoseconds_and_nonmatching_error(self):
        state=snapshot([policy('p',[rule('secret/item'),rule('unrelated/{{identity.entity.id}}',expiration=(10,7,60))])])
        bindings=values({'identity.entity.id':'*'})
        for now,status in [((10,6),0x80000009),((10,7),0x80000009),((10,8),0)]:
            self.invoke(state,request(kind=1,now=now),bindings,status=status,allowed=status==0)
        self.invoke(state,request(),bindings,status=5)

    def test_template_missing_empty_and_policy_options(self):
        for options in (None,(False,False),(True,False),(False,True),(True,True)):
            state=snapshot([policy('p',[rule('secret/*'),rule('secret/{{identity.entity.id}}',('deny',))],options=options)])
            self.invoke(state,request(),allowed=True)
            self.invoke(state,request(),values({'identity.entity.id':''}),allowed=True)
            empty_path=snapshot([policy('p',[rule('secret/*'),rule('{{identity.entity.id}}',('deny',))],options=options)])
            self.invoke(empty_path,request(),values({'identity.entity.id':''}),
                        status=0x80000008 if options is None else 0,allowed=options is not None)
            self.invoke(state,request(),values({'identity.entity.id':'item'}),allowed=False)
            for value,status in [('a/b',0 if options is None or options[0] else 0x8000000a),
                                 ('+',0 if options is not None and options[1] else 0x80000009)]:
                self.invoke(state,request(),values({'identity.entity.id':value}),status=status)

    def test_complete_template_parse_precedes_missing_value(self):
        state=snapshot([policy('p',[rule('x/{{identity.entity.id}}/{{unknown}}')])])
        self.invoke(state,request(),status=0x80000008)
        state=snapshot([policy('p',[rule('x/{{identity.entity.id}}/{{unknown}}',expiration=(1,0,0))])])
        self.invoke(state,request(kind=1,now=(2,0)),allowed=False)

    def test_real_missing_default_fallback_and_explicit_shadow(self):
        for name,path,cap in [('default','auth/token/lookup-self','read'),('default','cubbyhole/a/b','delete'),
                              ('default','identity/oidc/provider/p/authorize','update')]:
            self.invoke(snapshot(),request(path=path,capability=cap,policies=(name,)),allowed=True)
        self.invoke(snapshot(),request(path='identity/entity/id/E',policies=('default',)),
                    values({'identity.entity.id':'E'}),allowed=True)
        self.invoke(snapshot(),request(path='identity/entity/id/E',policies=('default',)),allowed=False)
        self.invoke(snapshot(),request(path='auth/token/lookup-self',policies=('default',)),
                    values({'identity.entity.id':'*'}),status=0x80000009)
        explicit=snapshot([policy('default',[rule('auth/token/lookup-self')],expired_default=True)])
        self.invoke(explicit,request(path='auth/token/lookup-self',policies=('default',)),allowed=False)
        other_namespace=snapshot([policy('default',namespace='other')])
        self.invoke(other_namespace,request(path='auth/token/lookup-self',policies=('default',)),allowed=True)

    def test_wrapping_bounds_merge_nonzero_minima_and_priority(self):
        state=snapshot([policy('a',[rule('secret/*',minimum=90),rule('secret/item',minimum=10,maximum=30)]),
                        policy('b',[rule('secret/item',minimum=40,maximum=50)])])
        for ttl,allowed in [(None,False),(0,False),(9,False),(10,True),(20,True),(30,True),(31,False)]:
            self.invoke(state,request(2,policies=('a','b'),ttl=ttl),allowed=allowed)
        conflict=snapshot([policy('a',[rule('secret/item',minimum=40)]),policy('b',[rule('secret/item',maximum=30)])])
        for ttl in (None,20,30,40,50):self.invoke(conflict,request(2,policies=('a','b'),ttl=ttl),allowed=False)

    def test_wrapping_none_explicit_zero_and_no_match(self):
        state=snapshot([policy('p',[rule('secret/item',maximum=30)])])
        self.invoke(state,request(2),allowed=False)
        self.invoke(state,request(2,ttl=0),allowed=True)
        self.invoke(state,request(2,path='other'),allowed=True)
        self.invoke(snapshot(),request(2,path='auth/token/lookup-self',policies=('default',)),allowed=True)

    def test_full_snapshot_and_request_admission_and_atomic_capacity(self):
        state=snapshot([policy('p',[rule('secret/item')])]);q=request()
        for capacity in (0,1,15):self.invoke(state,q,status=260,capacity=capacity)
        for capacity in (16,17,4096):self.invoke(state,q,allowed=True,capacity=capacity)
        malformed=snapshot([policy('p',[rule('secret/item')]),policy('unused',[rule(b'\xff')])])
        self.invoke(malformed,q,status=257)
        invalid_bounds=snapshot([policy('p',[rule('secret/item')]),policy('unused',[rule('other',minimum=31,maximum=30)])])
        self.invoke(invalid_bounds,q,status=256)
        self.invoke(state,request(policies=('b','a'),sort=False),status=256)
        self.invoke(state,request(policies=('p','p'),sort=False),status=256)
        self.invoke(state,request(kind=1,now=(MAX_TIMESTAMP+1,0)),status=1)
        self.invoke(state,request(kind=1,now=(0,1000000000)),status=1)
        self.invoke(state,request(now=((1<<64)-1,0)),allowed=True)

    def test_literal_fast_path_and_65535_profile_boundary(self):
        for path in ('', '/x','literal{{single','literal{', 'a'*2049,'a'*65535):
            state=snapshot([policy('p',[rule(path)])])
            status=0x80000008 if '{{' in path else 0
            self.invoke(state,request(),status=status,allowed=False if status==0 else None)
        self.invoke(snapshot([policy('p',[rule('a'*65536)])]),request(),status=256)

    def test_declared_collection_capacities(self):
        state=snapshot([policy(f'p{i:03}',[rule('secret/item') for _ in range(8)]) for i in range(128)])
        q=request(policies=[f'p{i:03}' for i in range(128)],identity=[f'p{i:03}' for i in range(128)])
        started=time.monotonic();self.invoke(state,q,allowed=True)
        self.assertLess(time.monotonic()-started,5)
        self.invoke(snapshot([policy(f'p{i:03}') for i in range(129)]),request(),status=256)
        self.invoke(snapshot([policy('p',[rule('x') for _ in range(1025)])]),request(),status=256)
        self.invoke(snapshot(),request(policies=[f'p{i:03}' for i in range(129)]),status=256)
        self.invoke(snapshot(),request(),values([(f'k{i:03}','') for i in range(129)]),status=256)
        self.invoke(snapshot(),request(),values({'k':'v'*16360}),status=256)

    def test_joint_snapshot_identity_and_collection_limits_with_five_second_bound(self):
        selector='identity.entity.metadata.zz'
        pattern='{{'+selector+'}}'
        records=[policy(f'p{i:03}',[rule(pattern*31) for _ in range(8)]) for i in range(128)]
        remaining=1048576-len(snapshot(records))
        common,extra=divmod(remaining,1024)
        records=[policy(f'p{i:03}',[rule('a'*(common+int(i*8+j<extra))+pattern*31)
                                  for j in range(8)]) for i in range(128)]
        state=snapshot(records)
        keys=['identity.entity.metadata.'+''.join(pair) for pair in
              itertools.islice(itertools.product('abcdefghijklmnopqrstuvwxy',repeat=2),127)]
        bindings={key:'v'*93 for key in keys};bindings[selector]='x'
        bindings[keys[0]]+='v'*(16384-len(values(bindings)))
        q=request(path='a'*(common+int(extra>0))+'x'*31,
                  policies=[f'p{i:03}' for i in range(128)],identity=[f'p{i:03}' for i in range(128)])
        self.assertEqual(len(state),1048576)
        self.assertEqual(len(values(bindings)),16384)
        self.assertEqual(self.native.timeout,5.0)
        self.invoke(state,q,values(bindings),allowed=True,capacity=16)

    def test_core_vm_private_owners_released_on_success_and_error(self):
        cases=[(snapshot([policy('p',[rule('secret/item')])]),request(),values()),
               (snapshot([policy('p',[rule('{{identity.entity.id}}')])]),request(),values({'identity.entity.id':'*'})),
               (snapshot([policy('p',[rule('secret/item',expiration=(5,0,0))])]),request(),values()),
               (snapshot([policy('p',[rule('secret/item',minimum=10,maximum=30)])]),request(2,ttl=20),values()),
               (snapshot(),request(2,path='sys/wrapping/unwrap',policies=('default',)),values())]
        for state,q,v in cases:
            with self.subTest(q=q[-12:]):
                args=[state,q,v,bytearray([0xa5])*16]
                reference=self.native.reference('server_policy_evaluation_apply',args,max_steps=1000000)
                resources=reference['observation']['resources']
                self.assertEqual(resources['live_owners'],0)
                self.assertEqual(resources['live_local_loans'],0)
                self.assertEqual(resources['live_bytes'],0)
                self.assertEqual(resources['allocations'],resources['frees'])
                self.assertEqual(resources['loans_started'],resources['loans_ended'])
                native=self.native.call('server_policy_evaluation_apply',args)
                self.assertEqual((reference['result'],reference['arguments']),
                                 (native['result'],native['arguments']))


if __name__=='__main__':unittest.main()

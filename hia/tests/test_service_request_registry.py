"""Actual HIA RequestRegistry state, idempotency binding and error mutations.

HRK1 key: magic[4], principal_len:u8, namespace_len:u8, request_len:u8,
reserved-zero:u8, then the three original Id byte strings in that order.
HRB1 binding: magic[4], operation:u8 (Read0, Write1, Delete2, List3),
optional:u8, reserved-zero:u16, version-or-CAS:u64, path_len:u32, value_len:u32,
then canonical path and original binary value. None has optional=0/scalar=0;
Some(0) is distinct. Read has no value; Write owns a nonempty SecretValue;
Delete/List have no option/scalar/value. All four variants are implemented.

HRG1 state: magic[4], body_capacity:u32 @4, business_capacity:u64 @8,
used:u32 @16, pending:u32 @20, unresolved:u32 @24, resolved:u32 @28.
Rows: kind:u32 (pending0, unresolved1, resolved2), key_len:u32, binding_len:u32,
HRK1 key, HRB1 binding. Resolved rows have zero binding length. Rows are sorted
by kind and then (principal,namespace,request) byte-string tuple, not serialized
length-prefix order. Same-map duplicates fail admission; cross-map overlap is
representable so original Invariant error-side mutations can be exercised.
Unused state tail must be zero. State may be 32..1048576 bytes and at most 512
rows; these storage bounds are independent of the business usize/u64 capacity.
Retained length is unresolved+resolved, excluding pending, exactly as original.

Exports: service_request_registry_new(capacity:u64,state:mutbuf),
counts(state:readbuf,out:mutbuf), begin(key:readbuf,binding:readbuf,state:mutbuf),
abort/mark_resolved/mark_unresolved/resolve_unresolved(key:readbuf,state:mutbuf).
Counts output is exactly 40 bytes: five u64 LE words capacity,pending,unresolved,
resolved,total. Mutable calls return 0 success, 1 DuplicateRequest,
2 RequestBindingMismatch, 3 RequestRegistrySaturated, 4 RequestRegistryInvariant,
5 InvalidRequestRegistryCapacity. Profile errors: 256 InvalidWire, 257 Capacity.
Domain errors: 4096 | original DomainError index+1. Invalid input and profile
capacity errors are atomic. Invariant errors preserve the original mutations:
mark_resolved removes pending before duplicate-resolved failure; mark_unresolved
removes pending and replaces an old unresolved binding before failure;
resolve_unresolved removes unresolved before duplicate-resolved failure.

Removed current-state bytes and temporary HIA-owned binding copies are zeroed.
This does not claim erasure of caller copies, old snapshots, persistent storage,
production ServiceCore integration or the primary server's request ledger.
"""
from pathlib import Path
import struct
import unittest
from hia.tools.native import NativeModule

ROOT=Path(__file__).resolve().parents[2]
SOURCES=[ROOT/'hia/src/domain.hepta',ROOT/'hia/src/service_request_registry.hepta']
PREFIX='service_request_registry_'
EXPORTS=tuple(PREFIX+n for n in ('new','counts','begin','abort','mark_resolved','mark_unresolved','resolve_unresolved'))
MAX_U64=(1<<64)-1
MAX_STATE=1048576

def raw(v): return v.encode() if isinstance(v,str) else bytes(v)

def key_wire(principal='principal',namespace='root',request='request'):
    values=list(map(raw,(principal,namespace,request)))
    return b'HRK1'+bytes([*(len(v) for v in values),0])+b''.join(values)

def binding_wire(path='/',operation=0,optional=None,value=b''):
    path,value=raw(path),raw(value)
    return struct.pack('<4sBBHQII',b'HRB1',operation,int(optional is not None),0,
                       0 if optional is None else optional,len(path),len(value))+path+value

def store_wire(rows=(),capacity=256,storage=4096,*,canonical=True):
    values=[(tag,tuple(raw(x) for x in key),None if binding is None else bytes(binding))
            for tag,key,binding in rows]
    if canonical: values.sort(key=lambda x:(x[0],x[1]))
    body=b''
    for tag,key,binding in values:
        packet=key_wire(*key);binding=b'' if binding is None else binding
        body+=struct.pack('<III',tag,len(packet),len(binding))+packet+binding
    if len(body)>storage: raise ValueError('Registry rows exceed storage')
    counts=[sum(tag==i for tag,_,_ in values) for i in range(3)]
    return struct.pack('<4sIQIIII',b'HRG1',storage,capacity,len(body),*counts)+body+bytes(storage-len(body))

def unpack_key(packet):
    pos,result=8,[]
    for length in packet[4:7]:
        result.append(packet[pos:pos+length]);pos+=length
    return tuple(result)

def unpack_rows(state):
    used=struct.unpack_from('<I',state,16)[0];p,result=32,[]
    while p<32+used:
        tag,kl,bl=struct.unpack_from('<III',state,p);p+=12
        key=unpack_key(state[p:p+kl]);p+=kl
        binding=state[p:p+bl];p+=bl
        result.append((tag,key,binding if bl else None))
    return result

class ServiceRequestRegistryNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=NativeModule(SOURCES,exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)

    def call(self,name,args,expected=0,mutable=None,atomic=True):
        v=self.native.call(PREFIX+name,args)
        self.assertEqual(v['abi_status'],0,(name,v))
        self.assertEqual(v['result'],expected,name)
        for i,arg in enumerate(args):
            if i!=mutable: self.assertEqual(v['arguments'][i],arg,name)
        if mutable is not None and expected and atomic:
            self.assertEqual(v['arguments'][mutable],args[mutable],name)
        return v['arguments'][mutable] if mutable is not None else v

    def begin(self,key,binding,state,expected=0):
        return self.call('begin',[key,binding,bytearray(state)],expected,2)

    def step(self,name,key,state,expected=0,atomic=True):
        after=self.call(name,[key,bytearray(state)],expected,1,atomic)
        if not expected or not atomic:
            used=struct.unpack_from('<I',after,16)[0]
            self.assertEqual(after[32+used:],bytes(len(after)-32-used))
        return after

    def counts(self,state,expected=None):
        out=self.call('counts',[state,bytearray(b'\xa5'*40)],mutable=1)
        values=struct.unpack('<5Q',out)
        if expected is not None: self.assertEqual(values,expected)
        return values

    def test_constructor_and_counts_preserve_full_usize_capacity(self):
        for capacity in (1,256,1<<32,1<<63,MAX_U64):
            for storage in (0,1,256):
                state=self.call('new',[capacity,bytearray(b'\xa5'*(32+storage))],mutable=1)
                self.assertEqual(state,store_wire(capacity=capacity,storage=storage))
                self.counts(state,(capacity,0,0,0,0))
        for size in (0,1,31,32,256):
            self.call('new',[0,bytearray(b'\xa5'*size)],5,1)
        for size in (0,1,31): self.call('new',[1,bytearray(b'\xa5'*size)],256,1)
        for size in (0,8,39,41):
            self.call('counts',[store_wire(),bytearray(b'\xa5'*size)],256,1)

    def test_retained_capacity_excludes_pending_and_checks_original_precedence(self):
        state=store_wire(capacity=1)
        keys=[key_wire(request=f'r{i}') for i in range(3)]
        binding=binding_wire('/secret',1,0,b'payload')
        for key in keys: state=self.begin(key,binding,state)
        self.counts(state,(1,3,0,0,3))
        state=self.step('mark_resolved',keys[0],state)
        self.counts(state,(1,2,0,1,3))
        self.begin(keys[0],binding_wire('/different',3),state,1)
        self.begin(keys[1],binding,state,1)
        self.begin(keys[1],binding_wire('/different',3),state,2)
        self.begin(key_wire(request='fresh'),binding,state,3)
        state=self.step('mark_unresolved',keys[1],state)
        state=self.step('mark_resolved',keys[2],state)
        self.counts(state,(1,0,1,2,3))
        self.begin(key_wire(request='new'),binding,state,3)

    def test_all_operation_variants_bind_exact_bytes_and_option_tags(self):
        key=key_wire()
        bindings=[binding_wire('/a',0,None),binding_wire('/a',0,0),binding_wire('/a',0,MAX_U64),
                  binding_wire('/a',1,None,b'\0\xff'),binding_wire('/a',1,0,b'\0\xff'),
                  binding_wire('/a',1,MAX_U64,b'\0\xff'),binding_wire('/a',1,None,b'\0\xfe'),
                  binding_wire('/b',2),binding_wire('/a',2),binding_wire('/a',3)]
        for i,binding in enumerate(bindings):
            state=self.begin(key,binding,store_wire())
            self.begin(key,binding,state,1)
            self.begin(key,bindings[(i+1)%len(bindings)],state,2)
            unresolved=self.step('mark_unresolved',key,state)
            self.begin(key,binding,unresolved,1)
            self.begin(key,bindings[(i+1)%len(bindings)],unresolved,2)

    def test_key_tuple_fields_and_btreemap_order_are_preserved(self):
        keys=[('z','n','r'),('aa','n','r'),('a','z','r'),('a','aa','r'),('a','a','z'),('a','a','aa')]
        state=store_wire();rows=[];binding=binding_wire('/x',2)
        for key in keys:
            state=self.begin(key_wire(*key),binding,state);rows.append((0,key,binding))
            self.assertEqual(state,store_wire(rows))
        self.begin(key_wire('a','a','new'),binding,state)

    def test_abort_removes_only_pending_and_zeroes_released_state(self):
        bindings=[binding_wire('/x',1,None,bytes([i])*64) for i in range(1,5)]
        keys=[('p','n',f'r{i}') for i in range(4)]
        rows=[(0,k,b) for k,b in zip(keys,bindings)]+[(2,keys[0],None)]
        state=store_wire(rows)
        for i in (1,0,3,2):
            state=self.step('abort',key_wire(*keys[i]),state)
            rows=[r for r in rows if not(r[0]==0 and r[1]==keys[i])]
            self.assertEqual(state,store_wire(rows))
        self.step('abort',key_wire(*keys[0]),state,4)

    def test_pending_binding_precedes_unresolved_and_resolved_precedes_both(self):
        key=('p','n','r');packet=key_wire(*key)
        first=binding_wire('/one',1,0,b'first');second=binding_wire('/two',1,MAX_U64,b'second')
        state=store_wire([(0,key,first),(1,key,second)],capacity=1)
        self.begin(packet,first,state,1);self.begin(packet,second,state,2)
        resolved=store_wire([(0,key,first),(1,key,second),(2,key,None)],capacity=1)
        for binding in (first,second,binding_wire('/other',3)):
            self.begin(packet,binding,resolved,1)

    def test_mark_unresolved_preserves_replacement_on_invariant_failure(self):
        key=('p','n','r');packet=key_wire(*key)
        first=binding_wire('/one',1,MAX_U64,bytes(range(256)))
        old=binding_wire('/old',0,0)
        state=store_wire([(0,key,first),(1,key,old),(2,key,None)])
        after=self.step('mark_unresolved',packet,state,4,atomic=False)
        self.assertEqual(after,store_wire([(1,key,first),(2,key,None)]))
        self.step('mark_unresolved',packet,after,4)
        single=store_wire([(0,key,first)])
        after=self.step('mark_unresolved',packet,single)
        self.assertEqual(after,store_wire([(1,key,first)]))
        after=self.step('resolve_unresolved',packet,after)
        self.assertEqual(after,store_wire([(2,key,None)]))

    def test_resolved_collisions_preserve_removal_before_invariant_failure(self):
        key=('p','n','r');packet=key_wire(*key);binding=binding_wire('/x',1,None,b'private')
        rows=[(0,key,binding),(1,key,binding),(2,key,None)]
        state=store_wire(rows)
        after=self.step('mark_resolved',packet,state,4,atomic=False)
        self.assertEqual(after,store_wire(rows[1:]))
        after=self.step('resolve_unresolved',packet,state,4,atomic=False)
        self.assertEqual(after,store_wire([rows[0],rows[2]]))
        for method in ('abort','mark_resolved','mark_unresolved','resolve_unresolved'):
            self.step(method,key_wire(request='absent'),state,4)

    def test_storage_bounds_are_separate_from_business_retention_capacity(self):
        binding=binding_wire('/x',2)
        values=[(0,('p','n',f'r{i:03d}'),binding) for i in range(512)]
        state=store_wire(values,capacity=1,storage=65536)
        self.counts(state,(1,512,0,0,512))
        self.begin(key_wire(request='fresh'),binding,state,257)
        self.begin(key_wire('p','n','r000'),binding,state,1)
        self.begin(key_wire('p','n','r000'),binding_wire('/x',3),state,2)
        state=self.step('abort',key_wire('p','n','r255'),state)
        state=self.begin(key_wire(request='fresh'),binding,state)
        self.counts(state,(1,512,0,0,512))
        resolved=store_wire([(2,('p','n','r'),None)],capacity=1,storage=23)
        self.begin(key_wire(request='fresh'),binding,resolved,3)
        self.begin(key_wire(),binding,store_wire(capacity=MAX_U64,storage=0),257)

    def test_maximum_storage_full_width_cas_and_complete_binding_bytes(self):
        key=('a'*64,'b'*64,'c'*64);packet=key_wire(*key)
        path='/'+'x'*1023
        value=bytes(range(256))*4090
        value=(value+bytes(1047284))[:1047284]
        binding=binding_wire(path,1,MAX_U64,value)
        state=store_wire(capacity=MAX_U64,storage=MAX_STATE-32)
        self.assertEqual(self.native.timeout,5.0)
        state=self.begin(packet,binding,state)
        self.assertEqual(len(state),MAX_STATE)
        self.assertEqual(struct.unpack_from('<I',state,16)[0],MAX_STATE-32)
        self.assertEqual(state,store_wire([(0,key,binding)],capacity=MAX_U64,storage=MAX_STATE-32))
        self.begin(packet,binding,state,1)
        changed=binding[:-1]+bytes([binding[-1]^1])
        self.begin(packet,changed,state,2)
        state=self.step('mark_unresolved',packet,state)
        self.assertEqual(state,store_wire([(1,key,binding)],capacity=MAX_U64,storage=MAX_STATE-32))
        state=self.step('resolve_unresolved',packet,state)
        self.assertEqual(state,store_wire([(2,key,None)],capacity=MAX_U64,storage=MAX_STATE-32))

    def test_key_and_binding_construction_errors_preserve_state(self):
        state=store_wire();key=key_wire();binding=binding_wire('/x',1,None,b'value')
        for identifier,status in ((b'',4097),(b'a'*65,4098),(b'Upper',4099),(b'-id',4100)):
            for field in range(3):
                values=[b'p',b'n',b'r'];values[field]=identifier
                packet=key_wire(*values)
                self.begin(packet,binding,state,status)
                for method in ('abort','mark_resolved','mark_unresolved','resolve_unresolved'):
                    self.step(method,packet,state,status)
        bad_keys=[key[:i] for i in range(len(key))]+[key+b'\0',b'HRK2'+key[4:],key[:7]+b'\1'+key[8:]]
        for packet in bad_keys: self.begin(packet,binding,state,256)
        for path,status in ((b'',4101),(b'relative',4103),(b'/..',4104),(b'/\xff',4105),(b'/'+b'x'*1024,4102)):
            self.begin(key,binding_wire(path,2),state,status)
        self.begin(key,binding_wire('/x',1,None,b''),state,4106)
        bad_bindings=[binding[:i] for i in range(len(binding))]+[binding+b'\0',b'HRB2'+binding[4:]]
        for offset,byte in ((4,4),(5,2),(6,1),(7,1),(8,1)):
            value=bytearray(binding);value[offset]=byte;bad_bindings.append(bytes(value))
        bad_bindings += [binding_wire('/x',0,None,b'x'),binding_wire('/x',2,0),binding_wire('/x',3,None,b'x')]
        for packet in bad_bindings: self.begin(key,packet,state,256)

    def test_entire_state_is_validated_before_any_existing_match(self):
        key=('p','n','r');packet=key_wire(*key);binding=binding_wire('/x',1,None,b'value')
        state=store_wire([(0,key,binding)],storage=128)
        bad=[state[:i] for i in range(len(state))]+[state+b'\0',b'HRG2'+state[4:],state[:-1]+b'\1']
        for offset,fmt,values in ((4,'I',(0,127,0xffffffff)),(8,'Q',(0,)),(16,'I',(0,129,0xffffffff)),
                                  (20,'I',(0,2,513,0xffffffff)),(24,'I',(1,0xffffffff)),(28,'I',(1,0xffffffff))):
            for value in values:
                b=bytearray(state);struct.pack_into('<'+fmt,b,offset,value);bad.append(bytes(b))
        bad += [store_wire([(0,key,binding),(0,key,binding)]),
                store_wire([(2,key,binding)]),store_wire([(1,key,None)]),
                store_wire([(2,key,None),(0,key,binding)],canonical=False),
                store_wire([(0,('z','n','r'),binding),(0,('a','n','r'),binding)],canonical=False)]
        for damaged in bad:
            self.begin(packet,binding,damaged,256)
            for method in ('abort','mark_resolved','mark_unresolved','resolve_unresolved'):
                self.step(method,packet,damaged,256)
            self.call('counts',[damaged,bytearray(b'\xa5'*40)],256,1)

    def test_core_vm_matches_native_and_releases_temporary_binding_owner(self):
        key=('p','n','r');packet=key_wire(*key);binding=binding_wire('/x',1,MAX_U64,b'\0\xffvalue')
        cases=[('mark_unresolved',[packet,store_wire([(0,key,binding)],storage=128)]),
               ('mark_unresolved',[packet,store_wire([(0,key,binding),(1,key,binding_wire('/old',2))],storage=256)]),
               ('mark_resolved',[packet,store_wire([(0,key,binding),(2,key,None)],storage=256)]),
               ('resolve_unresolved',[packet,store_wire([(1,key,binding),(2,key,None)],storage=256)]),
               ('begin',[packet,binding,store_wire(capacity=MAX_U64,storage=256)])]
        for method,args in cases:
            native=self.native.call(PREFIX+method,args)
            reference=self.native.reference(PREFIX+method,args,max_steps=3000000)
            self.assertEqual((native['result'],native['arguments']),(reference['result'],reference['arguments']))
            resources=reference['observation']['resources']
            self.assertEqual((0,0,0),tuple(resources[n] for n in ('live_owners','live_bytes','live_local_loans')))
            self.assertEqual(resources['allocations'],resources['frees'])
            self.assertEqual(resources['allocations'],1 if method=='mark_unresolved' else 0)

if __name__=='__main__': unittest.main()

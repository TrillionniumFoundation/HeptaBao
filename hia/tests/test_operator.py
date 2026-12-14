"""Native OutcomeRecord and bounded ReconciliationStore (original operator-api).

Record is 136 bytes: request length:u8@0, reference length:u8@1, phase:u8@2
(BeforeEntry=0, Entered=1), commit:u8@3 (NotCommitted=0, Committed=1, Unknown=2),
resolution:u8@4 (None=0, ConfirmedCommitted=1, ConfirmedNotCommitted=2,
Compensated=3), zero@5..7, request[64]@8, reference[64]@72. IDs follow the
original domain grammar and unused bytes are zero. Reference length 0 is
None. All public phase/commit/resolution combinations remain representable.

create(kind:u32,request:readbuf,reference:readbuf,out:mutbuf) returns 0 or 4.
Kinds 0/1/2 call before_entry/committed/unknown_after_entry. Only 2 requires a
reference; others require empty bytes. action(record) returns 0 RetryAllowed,
1 DoNotRetry, 2 AuthoritativeReadback, 3 Reconcile or 0x80000004 InvalidWire.

Store: HOS1[4], capacity:u32@4 (0..512 records), count:u32@8, zero:u32@12,
then exactly capacity*136 bytes. Rows are strictly sorted by the complete
recovery_reference.or(request_id); unused rows are zero. Request: 144 bytes,
op:u8@0 (1 record,2 get,3 resolve). Record uses zero@1..7, record@8. Get and
resolve use resolution:u8@1 (get=0, resolve=1..3), key length:u8@2, zero@3..7,
key[64]@8, and zero through byte143 after the key. Output136 is full record
for get, all-zero unit otherwise. Status0 OK,1 DuplicateRequest,2 MissingRecord,
3 AlreadyResolved,4 InvalidWire,5 Capacity. All errors preserve state/output.
Complete request/snapshot/order/tail and extents are checked before mutation.
Original business errors precede capacity. No persistence, workers, primary
server migration, or unbounded store is implied by this native kernel.
"""
from __future__ import annotations
from itertools import product
from pathlib import Path
import struct
import unittest
from hia.tools.native import NativeModule
ROOT = Path(__file__).resolve().parents[2]
SOURCES = [ROOT / 'hia/src' / n for n in ('domain.hepta','operator.hepta')]
EXPORTS = ('operator_outcome_create','operator_outcome_action','operator_store_transition')
RECORD_SIZE, REQUEST_SIZE, MAX_CAPACITY = 136, 144, 512
OK, DUPLICATE, MISSING, RESOLVED, INVALID, CAPACITY = range(6)
SENTINEL = b'\xa5' * RECORD_SIZE
INVALID_ACTION = 0x80000004

def raw(v):
    return v.encode() if isinstance(v,str) else bytes(v)

def record(identifier='request',reference=None,*,phase=1,commit=2,resolution=0):
    identifier=raw(identifier); reference=b'' if reference is None else raw(reference)
    if len(identifier)>64 or len(reference)>64: raise ValueError('Oversized record field')
    out=bytearray(136)
    struct.pack_into('<BBBBB',out,0,len(identifier),len(reference),phase,commit,resolution)
    out[8:8+len(identifier)]=identifier; out[72:72+len(reference)]=reference
    return bytes(out)

def record_key(v):
    return v[72:72+v[1]] if v[1] else v[8:8+v[0]]

def store_wire(records=(),capacity=8,*,canonical=True):
    records=list(records)
    if canonical: records.sort(key=record_key)
    if len(records)>capacity or any(len(v)!=136 for v in records): raise ValueError('Store capacity/row mismatch')
    return b'HOS1'+struct.pack('<III',capacity,len(records),0)+b''.join(records)+bytes((capacity-len(records))*136)

def rows(state):
    return [state[16+i*136:16+(i+1)*136] for i in range(struct.unpack_from('<I',state,8)[0])]

def request(op,identifier=b'',*,resolution=0,candidate=None):
    if op==1:
        value=record() if candidate is None else bytes(candidate)
        if len(value)!=136: raise ValueError('Record extent')
        return bytes([op])+bytes(7)+value
    identifier=raw(identifier)
    if len(identifier)>64: raise ValueError('Key extent')
    out=bytearray(144);out[:3]=bytes([op,resolution,len(identifier)]);out[8:8+len(identifier)]=identifier
    return bytes(out)

def resolved(v,resolution):
    return v[:4]+bytes([resolution])+v[5:]

class OperatorNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=NativeModule(SOURCES,exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)

    def create(self,kind,identifier,reference=b'',*,output=SENTINEL,expected=0):
        identifier,reference=raw(identifier),raw(reference)
        r=self.native.call(EXPORTS[0],[kind,identifier,reference,bytearray(output)])
        self.assertEqual(r['abi_status'],0);self.assertEqual(r['result'],expected)
        self.assertEqual(r['arguments'][:3],[kind,identifier,reference])
        if expected:self.assertEqual(r['arguments'][3],output)
        return r['arguments'][3]

    def step(self,q,state,*,output=SENTINEL,expected=0):
        r=self.native.call(EXPORTS[2],[q,bytearray(state),bytearray(output)])
        self.assertEqual(r['abi_status'],0);self.assertEqual(r['result'],expected)
        self.assertEqual(r['arguments'][0],q)
        after,answer=r['arguments'][1:]
        if expected:
            self.assertEqual(after,state);self.assertEqual(answer,output)
        else:
            end=16+136*len(rows(after));self.assertEqual(after[end:],bytes(len(after)-end))
            if q[0]!=2:self.assertEqual(answer,bytes(136))
        return after,answer

    def test_constructors_and_all_identifier_bytes(self):
        for identifier in ('a','request-1_v2','z'*64):
            self.assertEqual(self.create(0,identifier),record(identifier,phase=0,commit=0))
            self.assertEqual(self.create(1,identifier),record(identifier,phase=1,commit=1))
            for ref in ('a',identifier,'r'*64):self.assertEqual(self.create(2,identifier,ref),record(identifier,ref))
        for i in range(64):
            q=b'a'*i+b'z'+b'a'*(63-i);r=b'1'*i+b'9'+b'1'*(63-i)
            self.assertEqual(self.create(2,q,r),record(q,r))

    def test_all_public_action_states_and_resolutions(self):
        cases=[];expected=[]
        for p,c,r,ref in product(range(2),range(3),range(4),(None,'ref')):
            v=record('request',ref,phase=p,commit=c,resolution=r)
            cases.append({'function':EXPORTS[1],'arguments':[v]})
            expected.append(1 if r else 0 if (p,c)==(0,0) else 2 if (p,c)==(1,2) else 1 if (p,c)==(1,1) else 3)
        actual=self.native.call_many(cases)
        self.assertEqual([r['abi_status'] for r in actual],[0]*len(cases))
        self.assertEqual([r['result'] for r in actual],expected)

    def test_original_distinct_references_and_readback_regressions(self):
        a=self.create(2,'shared_request','recovery_one');b=self.create(2,'shared_request','recovery_two')
        state,_=self.step(request(1,candidate=a),store_wire());state,_=self.step(request(1,candidate=b),state)
        self.step(request(2,'shared_request'),state,expected=MISSING)
        for key,v in [('recovery_one',a),('recovery_two',b)]:
            _,out=self.step(request(2,key),state);self.assertEqual(out,v)
        state,_=self.step(request(3,'recovery_one',resolution=1),state)
        _,out=self.step(request(2,'recovery_one'),state);self.assertEqual(out,resolved(a,1))
        self.assertEqual(self.native.call(EXPORTS[1],[out])['result'],1)
        self.step(request(3,'recovery_one',resolution=2),state,expected=RESOLVED)

    def test_reference_or_request_duplicate_key(self):
        a=record('request_one','same_ref');state,_=self.step(request(1,candidate=a),store_wire())
        for v in [record('request_two','same_ref'),record('same_ref')]:self.step(request(1,candidate=v),state,expected=DUPLICATE)
        b=record('request_one','different');c=record('request_one',phase=0,commit=0)
        for v in (b,c):state,_=self.step(request(1,candidate=v),state)
        self.assertEqual(state,store_wire([a,b,c]))
        for v in (a,b,c):
            _,out=self.step(request(2,record_key(v)),state);self.assertEqual(out,v)

    def test_all_resolution_values_preserve_other_fields(self):
        for p,c,res,ref in product(range(2),range(3),range(1,4),(None,'ref')):
            v=record('request',ref,phase=p,commit=c);key=record_key(v)
            state,_=self.step(request(3,key,resolution=res),store_wire([v]))
            self.assertEqual(state,store_wire([resolved(v,res)]))
            self.step(request(3,key,resolution=res),state,expected=RESOLVED)
            self.assertEqual(self.native.call(EXPORTS[1],[resolved(v,res)])['result'],1)

    def test_already_resolved_records_are_admitted(self):
        for p,c,res in product(range(2),range(3),range(1,4)):
            v=record(phase=p,commit=c,resolution=res);state,_=self.step(request(1,candidate=v),store_wire())
            _,out=self.step(request(2,'request'),state);self.assertEqual(out,v)
            self.step(request(3,'request',resolution=1),state,expected=RESOLVED)

    def test_original_errors_precede_capacity(self):
        v=record('same',resolution=1);full=store_wire([v],capacity=1)
        self.step(request(1,candidate=v),full,expected=DUPLICATE)
        self.step(request(1,candidate=record('other')),full,expected=CAPACITY)
        self.step(request(3,'same',resolution=3),full,expected=RESOLVED)
        for state in (store_wire(capacity=0),full):
            self.step(request(2,'missing'),state,expected=MISSING)
            self.step(request(3,'missing',resolution=2),state,expected=MISSING)
        self.step(request(1,candidate=v),store_wire(capacity=0),expected=CAPACITY)

    def test_full_byte_order_and_prefix_keys(self):
        ids=[b'z'*64,b'a'*64,b'a',b'a0',b'a-1',b'a_1',b'aa',b'0'];state=store_wire(capacity=len(ids));values=[]
        for i,key in enumerate(ids):
            v=record('external',key) if i%2 else record(key);values.append(v)
            state,_=self.step(request(1,candidate=v),state)
            self.assertEqual(state,store_wire(values,capacity=len(ids)))
        for v in values:
            _,out=self.step(request(2,record_key(v)),state);self.assertEqual(out,v)

    def test_maximum_capacity_insertion_lookup_and_resolution(self):
        values=[record(f'key{i:04d}',phase=i%2,commit=i%3,resolution=i%4) for i in range(512)]
        middle=values.pop(257);state,_=self.step(request(1,candidate=middle),store_wire(values,capacity=512))
        self.assertEqual(state,store_wire(values+[middle],capacity=512))
        for v in (values[0],values[-1],middle):
            _,out=self.step(request(2,record_key(v)),state);self.assertEqual(out,v)
        self.step(request(1,candidate=middle),state,expected=DUPLICATE)
        self.step(request(1,candidate=record('new')),state,expected=CAPACITY)
        after,_=self.step(request(3,'key0000',resolution=3),state)
        _,out=self.step(request(2,'key0000'),after)
        self.assertEqual(out,record('key0000',phase=0,commit=0,resolution=3))

    def test_constructor_invalid_fields_and_extents_are_atomic(self):
        for kind in (3,255,1<<31,(1<<32)-1):self.create(kind,'request',expected=INVALID)
        badids=(b'',b'x'*65,b'-a',b'_a',b'a-',b'a_',b'a\x00b',b'a b',b'A',b'\xff','请求'.encode())
        for value in badids:
            for kind in range(3):self.create(kind,value,b'ref' if kind==2 else b'',expected=INVALID)
            self.create(2,'request',value,expected=INVALID)
        for kind in (0,1):self.create(kind,'request','unexpected',expected=INVALID)
        for size in (*range(136),137,256):self.create(2,'request','ref',output=b'\xa5'*size,expected=INVALID)

    def test_invalid_record_never_becomes_an_action(self):
        base=record('request','reference')
        changes=[(0,0),(0,65),(1,65),(2,2),(3,3),(4,4),(5,1),(6,1),(7,1),
                 (8,ord('_')),(14,ord('-')),(15,1),(72,ord('-')),(80,ord('_')),(81,1)]
        for p,b in changes:
            v=bytearray(base);v[p]=b;v=bytes(v)
            self.assertEqual(self.native.call(EXPORTS[1],[v])['result'],INVALID_ACTION,p)
            self.step(request(1,candidate=v),store_wire(),expected=INVALID)
        absent=bytearray(record());absent[72]=1
        self.assertEqual(self.native.call(EXPORTS[1],[bytes(absent)])['result'],INVALID_ACTION)
        for n in (*range(136),137,256):
            self.assertEqual(self.native.call(EXPORTS[1],[(base+bytes(256))[:n]])['result'],INVALID_ACTION)

    def test_entire_snapshot_and_tail_validate_before_mutation(self):
        values=[record('a'),record('z')];base=store_wire(values,capacity=3)
        for p,b in [(0,ord('X')),(4,0),(8,4),(12,1),(16+136+2,2),(16+272,1)]:
            state=bytearray(base);state[p]=b
            for q in [request(2,'a'),request(3,'a',resolution=1),request(1,candidate=record('b'))]:
                self.step(q,bytes(state),expected=INVALID)
        for state in [store_wire(reversed(values),capacity=3,canonical=False),
                      store_wire([record('same'),record('different','same')],capacity=3,canonical=False)]:
            self.step(request(2,'same'),state,expected=INVALID)
        for p,value in product((4,8,12),(513,1<<31,(1<<32)-1)):
            state=bytearray(base);struct.pack_into('<I',state,p,value)
            self.step(request(2,'a'),bytes(state),expected=INVALID)

    def test_request_modes_padding_and_id_checks(self):
        state=store_wire([record('request')]);base=request(1,candidate=record('new'))
        for p in range(1,8):
            q=bytearray(base);q[p]=1;self.step(bytes(q),state,expected=INVALID)
        for op in (0,4,255):self.step(request(op,'request'),state,expected=INVALID)
        for q in [request(2,'request',resolution=1),request(3,'request'),request(3,'request',resolution=4),request(2),request(2,'a_')]:
            self.step(q,state,expected=INVALID)
        base=request(3,'request',resolution=1)
        for p,b in [(2,65),(3,1),(7,1),(8,255),(15,1),(72,1),(143,1)]:
            q=bytearray(base);q[p]=b;self.step(bytes(q),state,expected=INVALID)

    def test_every_external_extent_is_checked_before_access(self):
        state=store_wire([record()],capacity=1);q=request(2,'request')
        for n in (*range(144),145,256):self.step((q+bytes(256))[:n],state,expected=INVALID)
        for n in (*range(136),137,256):self.step(q,state,output=b'\xa5'*n,expected=INVALID)
        for n in (*range(16),len(state)-1,len(state)+1):self.step(q,(state+bytes(32))[:n],expected=INVALID)

if __name__=='__main__':unittest.main()

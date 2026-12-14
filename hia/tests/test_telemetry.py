"""Native TelemetryEvent and bounded MemoryTelemetry with actual name/label bytes.

HBL1 input: magic[4], pair_count u16 LE (0..256), two reserved zeros, then
(key_len u8, value_len u8, key bytes, value bytes). All IDs use domain validation.
Pairs may be unordered and repeated; collecting into the input Rust BTreeMap
means the final value for a repeated key wins. The entire input is admitted
before output. The six-key allowlist is exact, with no extra value restrictions.

HBE1 event: magic[4], name_len u8, label_count u8 (0..6), two reserved zeros,
name[64], six 130-byte label rows (key_len, value_len, key[64], value[64]).
Used labels are compact and strictly sorted by actual key bytes. All padding
and unused rows are zero. The record is exactly 852 bytes.

HBT1 state: magic[4], capacity u16 LE (1..128), count u16 LE, eight reserved
zeros, followed by capacity fixed event records. Used events preserve insertion
order and may repeat. Unused records are zero. Full admission validates every
record before any operation. This bounds the original unbounded Vec explicitly.

telemetry_event_new(name, HBL1, output) creates HBE1; telemetry_event_name and
telemetry_event_labels return actual name/HBL1 bytes. telemetry_record appends;
telemetry_count returns count; telemetry_get returns an indexed actual HBE1;
telemetry_events returns HBS1 (magic[4], count u16 LE, two zeros) + all HBE1s.
telemetry_event_validate and telemetry_validate expose full admission.

Status APIs return 0 success, original ForbiddenLabel=1, InvalidWire=2,
Capacity=3, OutputTooSmall=4, IndexOutOfBounds=5. event_new domain failures are
4096 | original DomainError. Getters/count/events return actual length/count
on success and 0x80000000 | profile error on failure, except telemetry_get,
which returns status 0/2/4/5. All failures preserve mutable bytes; successful
writes preserve output tails. Fixed-record validators reject noncanonical
snapshots with InvalidWire, separate from original typed constructor errors.
"""
from __future__ import annotations
from itertools import permutations
from pathlib import Path
import random
import struct
import unittest
from hia.tools.native import NativeModule

ROOT=Path(__file__).resolve().parents[2]
SOURCES=[ROOT/'hia/src/domain.hepta',ROOT/'hia/src/telemetry.hepta']
EXPORTS=('telemetry_event_new','telemetry_event_validate','telemetry_event_name',
         'telemetry_event_labels','telemetry_validate','telemetry_record',
         'telemetry_count','telemetry_get','telemetry_events')
ALLOWED=(b'backend',b'generation_bucket',b'kind',b'operation',b'outcome',b'state')
EVENT_SIZE,MAX_CAPACITY,ERROR=852,128,1<<31


def raw(value):
    return value.encode() if isinstance(value,str) else bytes(value)


def labels_wire(pairs=()):
    pairs=list(pairs.items()) if isinstance(pairs,dict) else list(pairs)
    out=bytearray(b'HBL1'+struct.pack('<H',len(pairs))+b'\0\0')
    for key,value in pairs:
        key,value=raw(key),raw(value)
        if max(len(key),len(value))>255:raise ValueError('Field exceeds length byte')
        out.extend(bytes((len(key),len(value)))+key+value)
    return bytes(out)


def event_wire(name,labels=()):
    name=raw(name)
    pairs=dict((raw(k),raw(v)) for k,v in (labels.items() if isinstance(labels,dict) else labels))
    if len(name)>64 or len(pairs)>6:raise ValueError('Too large for fixed event')
    out=bytearray(EVENT_SIZE);out[:4]=b'HBE1';out[4]=len(name);out[5]=len(pairs)
    out[8:8+len(name)]=name
    for i,(key,value) in enumerate(sorted(pairs.items())):
        if max(len(key),len(value))>64:raise ValueError('Too large for label fields')
        p=72+i*130;out[p:p+2]=bytes((len(key),len(value)))
        out[p+2:p+2+len(key)]=key;out[p+66:p+66+len(value)]=value
    return bytes(out)


def state_wire(events=(),capacity=8):
    events=list(events)
    if len(events)>capacity or any(len(e)!=EVENT_SIZE for e in events):raise ValueError('Invalid fixed events')
    out=bytearray(16+capacity*EVENT_SIZE);out[:4]=b'HBT1'
    struct.pack_into('<HH',out,4,capacity,len(events))
    for i,event in enumerate(events):out[16+i*EVENT_SIZE:16+(i+1)*EVENT_SIZE]=event
    return bytes(out)


def events_wire(events=()):
    events=list(events)
    return b'HBS1'+struct.pack('<H',len(events))+b'\0\0'+b''.join(events)


def unpack_event(event):
    labels=[]
    for i in range(event[5]):
        p=72+i*130
        labels.append((event[p+2:p+2+event[p]],event[p+66:p+66+event[p+1]]))
    return event[8:8+event[4]],labels


class TelemetryNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=NativeModule(SOURCES,exports=EXPORTS,maximum_bytes=262144)
        cls.addClassCleanup(cls.native.close)

    def call(self,name,args,expected):
        r=self.native.call(name,args)
        self.assertEqual(0,r['abi_status'])
        self.assertEqual(expected,r['result'])
        return r['arguments']

    def construct(self,name,labels=(),expected=0,capacity=EVENT_SIZE+11):
        labels=labels_wire(labels) if not isinstance(labels,(bytes,bytearray)) else bytes(labels)
        before=b'\xA5'*capacity
        after=self.call('telemetry_event_new',[raw(name),labels,bytearray(before)],expected)
        self.assertEqual(raw(name),after[0]);self.assertEqual(labels,after[1])
        if expected:self.assertEqual(before,after[2])
        else:
            self.assertEqual(before[EVENT_SIZE:],after[2][EVENT_SIZE:])
            self.call('telemetry_event_validate',[after[2][:EVENT_SIZE]],0)
        return after[2][:EVENT_SIZE]

    def test_original_example_and_all_accessors(self):
        pairs=[('operation','kv_read'),('outcome','completed')]
        event=self.construct('request_completed',pairs)
        self.assertEqual(event_wire('request_completed',pairs),event)
        out=b'\xA5'*100
        after=self.call('telemetry_event_name',[event,bytearray(out)],17)
        self.assertEqual(b'request_completed'+out[17:],after[1])
        labels=labels_wire(pairs)
        after=self.call('telemetry_event_labels',[event,bytearray(out)],len(labels))
        self.assertEqual(labels+out[len(labels):],after[1])
        state=state_wire()
        after=self.call('telemetry_record',[bytearray(state),event],0)
        self.assertEqual(event,after[1])
        self.assertEqual(state_wire([event]),after[0])
        self.call('telemetry_count',[after[0]],1)
        got=self.call('telemetry_get',[after[0],0,bytearray(b'\xA5'*(EVENT_SIZE+5))],0)
        self.assertEqual(event+b'\xA5'*5,got[2])
        expected=events_wire([event])
        got=self.call('telemetry_events',[after[0],bytearray(b'\xA5'*(len(expected)+5))],len(expected))
        self.assertEqual(expected+b'\xA5'*5,got[1])

    def test_all_allowlist_subsets_and_full_identifier_lengths(self):
        for mask in range(64):
            pairs=[(key,b'v'*64) for i,key in enumerate(ALLOWED) if mask&(1<<i)]
            event=self.construct(b'n'*64,pairs)
            self.assertEqual(event_wire(b'n'*64,pairs),event)

    def test_all_720_label_orders_canonicalize_identically(self):
        pairs=[(key,b'value') for key in ALLOWED]
        expected=event_wire('event',pairs)
        for ordering in permutations(pairs):
            self.assertEqual(expected,self.construct('event',ordering))

    def test_duplicate_keys_use_final_values_and_maximum_pair_count(self):
        pairs=[(ALLOWED[i%6],f'v{i}') for i in range(256)]
        event=self.construct('many',pairs)
        expected=event_wire('many',pairs)
        self.assertEqual(expected,event)
        canonical=labels_wire(sorted(dict((raw(k),raw(v)) for k,v in pairs).items()))
        got=self.call('telemetry_event_labels',[event,bytearray(len(canonical))],len(canonical))
        self.assertEqual(canonical,got[1])
        self.construct('many',pairs+[('state','extra')],expected=2)

    def test_exact_allowlist_and_no_value_allowlist(self):
        forbidden=['token','secret','namespace','request_id','user','generation','bucket',
                   'backendx','xbackend','generation_buckets','kindness','operations','outcomes','states']
        for key in forbidden:self.construct('event',[(key,'value')],expected=1)
        for key in ALLOWED:
            event=self.construct('event',[(key,'token_123')])
            self.assertEqual([(key,b'token_123')],unpack_event(event)[1])
        self.construct('event',[('token','x'),('outcome','completed')],expected=1)

    def test_domain_errors_and_complete_constructor_admission(self):
        for value,code in [(b'',1),(b'a'*65,2),(b'Upper',3),(b'a b',3),(b'-a',4),(b'a_',4)]:
            self.construct(value,expected=4096|code)
            self.construct('event',[(value,'v')],expected=4096|code)
            self.construct('event',[('state',value)],expected=4096|code)
        self.construct('event',[('forbidden','x'),('state','Upper')],expected=4099)
        q=labels_wire([('forbidden','x')])+b'\x05'
        q=bytearray(q);struct.pack_into('<H',q,4,2)
        self.construct('event',bytes(q),expected=2)
        self.construct('event',labels_wire([('forbidden','x')])+b'extra',expected=2)

    def test_label_wire_headers_truncation_reserved_and_trailing_bytes(self):
        good=labels_wire([('operation','read'),('outcome','ok')])
        variants=[good[:i] for i in range(len(good))]+[good+b'\0']
        for at in (0,4,5,6,7):
            bad=bytearray(good);bad[at]^=255;variants.append(bad)
        for q in variants:self.construct('event',bytes(q),expected=2)
        self.assertEqual(event_wire('event'),self.construct('event'))

    def test_canonical_event_admission_rejects_every_truncation_and_noncanonical_bytes(self):
        event=event_wire('event',[(key,'value') for key in ALLOWED])
        checks=[{'function':'telemetry_event_validate','arguments':[event[:i]]} for i in range(EVENT_SIZE)]
        results=self.native.call_many(checks)
        self.assertTrue(all(r['abi_status']==0 and r['result']==2 for r in results))
        variants=[event+b'\0']
        for at,value in [(0,0),(4,0),(4,65),(5,7),(6,1),(7,1),(8+5,1),
                         (72,0),(72,65),(73,0),(73,65),(72+2+7,1),(72+66+5,1)]:
            bad=bytearray(event);bad[at]=value;variants.append(bad)
        bad=bytearray(event);bad[72:202],bad[202:332]=bad[202:332],bad[72:202];variants.append(bad)
        bad=bytearray(event);bad[202:332]=bad[72:202];variants.append(bad)
        variants.append(event_wire('event',[('token','value')]))
        bad=bytearray(event_wire('event'));bad[-1]=1;variants.append(bad)
        for e in variants:self.call('telemetry_event_validate',[bytes(e)],2)

    def test_record_order_repeated_events_and_zero_tail(self):
        events=[event_wire('z',[('state','one')]),event_wire('a'),event_wire('z',[('state','one')]),event_wire('m')]
        state=state_wire(capacity=4)
        for i,event in enumerate(events):
            before=state
            state=self.call('telemetry_record',[bytearray(before),event],0)[0]
            self.assertEqual(state_wire(events[:i+1],capacity=4),state)
            self.call('telemetry_count',[state],i+1)
        for index,event in enumerate(events):
            out=self.call('telemetry_get',[state,index,bytearray(EVENT_SIZE)],0)[2]
            self.assertEqual(event,out)
        expected=events_wire(events)
        self.assertEqual(expected,self.call('telemetry_events',[state,bytearray(len(expected))],len(expected))[1])
        after=self.call('telemetry_record',[bytearray(state),events[0]],3)
        self.assertEqual(state,after[0])

    def test_empty_sink_and_output_index_error_priorities(self):
        state=state_wire()
        self.call('telemetry_count',[state],0)
        expected=events_wire()
        self.assertEqual(expected,self.call('telemetry_events',[state,bytearray(8)],8)[1])
        for index in (0,1,(1<<32)-1):
            output=b'\xA5'*10
            after=self.call('telemetry_get',[state,index,bytearray(output)],5)
            self.assertEqual(output,after[2])
        state=state_wire([event_wire('event')])
        for fn,args,status in [('telemetry_get',[state,0,bytearray(b'\xA5'*851)],4),
                              ('telemetry_events',[state,bytearray(b'\xA5'*859)],ERROR|4),
                              ('telemetry_event_name',[event_wire('event'),bytearray(b'\xA5'*4)],ERROR|4),
                              ('telemetry_event_labels',[event_wire('event'),bytearray(b'\xA5'*7)],ERROR|4)]:
            before=bytes(args[-1]);after=self.call(fn,args,status)
            self.assertEqual(before,after[-1])
        self.construct('event',capacity=851,expected=4)
        self.construct('event',[('token','x')],capacity=0,expected=1)

    def test_full_128_event_capacity_and_global_admission(self):
        event=event_wire(b'e'*64,[(k,b'v'*64) for k in ALLOWED])
        state=state_wire([event]*128,capacity=128)
        self.call('telemetry_count',[state],128)
        after=self.call('telemetry_record',[bytearray(state),event],3)
        self.assertEqual(state,after[0])
        output=bytearray(b'\xA5'*EVENT_SIZE)
        self.assertEqual(event,self.call('telemetry_get',[state,127,output],0)[2])
        bad=bytearray(state);bad[-1]=1
        self.call('telemetry_count',[bytes(bad)],ERROR|2)
        result=self.call('telemetry_get',[bytes(bad),0,bytearray(output)],2)
        self.assertEqual(output,result[2])
        result=self.call('telemetry_record',[bad,event],2)
        self.assertEqual(bad,result[0])

    def test_store_header_padding_unused_slots_and_bad_events_fail_closed(self):
        event=event_wire('event',[('kind','read')]);state=state_wire([event],capacity=2)
        variants=[state[:i] for i in (0,1,4,8,15,16,867,868,len(state)-1)]
        variants += [state+b'\0',state_wire(capacity=0),state_wire(capacity=129)]
        for at in (0,4,6,8,15,16+6,16+8+5,16+EVENT_SIZE,len(state)-1):
            bad=bytearray(state);bad[at]^=255;variants.append(bad)
        for bad in variants:
            self.call('telemetry_validate',[bytes(bad)],2)
            self.call('telemetry_count',[bytes(bad)],ERROR|2)
            output=b'\xA5'*EVENT_SIZE
            self.assertEqual(output,self.call('telemetry_get',[bytes(bad),0,bytearray(output)],2)[2])
            self.assertEqual(bad,self.call('telemetry_record',[bytearray(bad),event],2)[0])
        full=state_wire([event],capacity=1)
        self.assertEqual(full,self.call('telemetry_record',[bytearray(full),event+b'\0'],2)[0])


if __name__=='__main__':unittest.main()

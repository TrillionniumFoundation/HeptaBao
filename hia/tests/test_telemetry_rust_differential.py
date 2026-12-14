"""Native telemetry compared with the complete, unchanged original Rust module.

Wire adapters collect input pairs into an actual BTreeMap, call the original
TelemetryEvent::new/name/labels and MemoryTelemetry::record/events methods,
and serialize real values. Snapshot bounds/admission belong to the new wire
profile, not the original unbounded Vec. Shared rust_oracle.py is untouched.
"""
from __future__ import annotations
from hashlib import sha256
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import tempfile
import unittest
from hia.tests.rust_oracle import RustOracle
from hia.tests.test_telemetry import (ROOT,SOURCES,EXPORTS,ALLOWED,EVENT_SIZE,ERROR,
                                    labels_wire,event_wire,state_wire,events_wire)
from hia.tools.native import NativeModule

ADAPTER=r'''
const WIRE_EVENT:usize=852;
const WIRE_ERROR:u32=1<<31;
fn wire_u16(v:&[u8],p:usize)->Option<usize> {
    Some(u16::from_le_bytes(v.get(p..p+2)?.try_into().ok()?) as usize)
}
fn wire_id(bytes:&[u8])->Result<Id,u32> {
    match std::str::from_utf8(bytes) {
        Ok(text)=>Id::parse(text).map_err(|error|4096|(error as u32+1)),
        Err(_)=> {
            // A raw invalid-UTF8 field cannot be a Rust String. Preserve the
            // domain byte-boundary error priority; valid strings use original Id.
            if bytes.len()>64 { Err(4098) }
            else if bytes.first().is_some_and(|b|matches!(b,b'-'|b'_'))
                 || bytes.last().is_some_and(|b|matches!(b,b'-'|b'_')) { Err(4100) }
            else { Err(4099) }
        }
    }
}
fn wire_padded_id(bytes:&[u8],p:usize,n:usize)->Option<Id> {
    if n>64 || bytes.get(p+n..p+64)?.iter().any(|b|*b!=0) { return None; }
    wire_id(bytes.get(p..p+n)?).ok()
}
fn wire_labels(input:&[u8])->Result<BTreeMap<Id,Id>,u32> {
    if input.get(..4)!=Some(b"HBL1") || input.len()<8 || input[6]!=0 || input[7]!=0 { return Err(2); }
    let count=wire_u16(input,4).ok_or(2u32)?;
    if count>256 { return Err(2); }
    let mut pairs=BTreeMap::new();let mut pos=8;
    for _ in 0..count {
        let lengths=input.get(pos..pos+2).ok_or(2u32)?;
        let kl=lengths[0] as usize;let vl=lengths[1] as usize;
        let end=pos+2+kl+vl;
        if end>input.len() { return Err(2); }
        let key=wire_id(&input[pos+2..pos+2+kl])?;
        let value=wire_id(&input[pos+2+kl..end])?;
        pairs.insert(key,value);pos=end;
    }
    if pos!=input.len() { return Err(2); }
    Ok(pairs)
}
fn wire_encode_event(event:&TelemetryEvent)->Vec<u8> {
    let mut out=vec![0u8;WIRE_EVENT];out[..4].copy_from_slice(b"HBE1");
    let name=event.name().as_str().as_bytes();out[4]=name.len() as u8;
    out[5]=event.labels().len() as u8;out[8..8+name.len()].copy_from_slice(name);
    for (i,(key,value)) in event.labels().iter().enumerate() {
        let p=72+i*130;let key=key.as_str().as_bytes();let value=value.as_str().as_bytes();
        out[p]=key.len() as u8;out[p+1]=value.len() as u8;
        out[p+2..p+2+key.len()].copy_from_slice(key);out[p+66..p+66+value.len()].copy_from_slice(value);
    }
    out
}
fn wire_event(bytes:&[u8])->Option<TelemetryEvent> {
    if bytes.len()!=WIRE_EVENT || &bytes[..4]!=b"HBE1" || bytes[5]>6 || bytes[6]!=0 || bytes[7]!=0 { return None; }
    let name=wire_padded_id(bytes,8,bytes[4] as usize)?;let mut labels=BTreeMap::new();
    for i in 0..bytes[5] as usize {
        let p=72+i*130;let key=wire_padded_id(bytes,p+2,bytes[p] as usize)?;
        let value=wire_padded_id(bytes,p+66,bytes[p+1] as usize)?;labels.insert(key,value);
    }
    let event=TelemetryEvent::new(name,labels).ok()?;
    if wire_encode_event(&event)!=bytes { return None; }
    Some(event)
}
fn wire_encode_labels(event:&TelemetryEvent)->Vec<u8> {
    let mut out=b"HBL1".to_vec();out.extend_from_slice(&(event.labels().len() as u16).to_le_bytes());out.extend_from_slice(&[0,0]);
    for (key,value) in event.labels() {
        let key=key.as_str().as_bytes();let value=value.as_str().as_bytes();
        out.push(key.len() as u8);out.push(value.len() as u8);out.extend_from_slice(key);out.extend_from_slice(value);
    }
    out
}
fn wire_state(bytes:&[u8])->Option<(MemoryTelemetry,usize)> {
    if bytes.get(..4)?!=b"HBT1" { return None; }
    let capacity=wire_u16(bytes,4)?;let count=wire_u16(bytes,6)?;
    if !(1..=128).contains(&capacity) || count>capacity || bytes.len()!=16+capacity*WIRE_EVENT
       || bytes[8..16].iter().any(|b|*b!=0) || bytes[16+count*WIRE_EVENT..].iter().any(|b|*b!=0) { return None; }
    let mut sink=MemoryTelemetry::default();
    for i in 0..count { sink.record(wire_event(&bytes[16+i*WIRE_EVENT..16+(i+1)*WIRE_EVENT])?); }
    Some((sink,capacity))
}
fn wire_encode_state(sink:&MemoryTelemetry,capacity:usize)->Option<Vec<u8>> {
    if sink.events().len()>capacity { return None; }
    let mut out=vec![0u8;16+capacity*WIRE_EVENT];out[..4].copy_from_slice(b"HBT1");
    out[4..6].copy_from_slice(&(capacity as u16).to_le_bytes());out[6..8].copy_from_slice(&(sink.events().len() as u16).to_le_bytes());
    for (i,event) in sink.events().iter().enumerate() {
        out[16+i*WIRE_EVENT..16+(i+1)*WIRE_EVENT].copy_from_slice(&wire_encode_event(event));
    }
    Some(out)
}
fn wire_write(before:&[u8],value:&[u8],status:bool)->(u32,Vec<u8>) {
    if before.len()<value.len() { return (if status {4}else{WIRE_ERROR|4},before.to_vec()); }
    let mut out=before.to_vec();out[..value.len()].copy_from_slice(value);
    (if status {0}else{value.len() as u32},out)
}
pub fn oracle_new(name:&[u8],labels:&[u8],before:&[u8])->(u32,Vec<u8>) {
    let event=(||->Result<TelemetryEvent,u32> {
        let name=wire_id(name)?;let labels=wire_labels(labels)?;
        TelemetryEvent::new(name,labels).map_err(|e|e as u32+1)
    })();
    match event { Ok(event)=>wire_write(before,&wire_encode_event(&event),true),Err(error)=>(error,before.to_vec()) }
}
pub fn oracle_event_validate(event:&[u8])->u32 { if wire_event(event).is_some(){0}else{2} }
pub fn oracle_event_get(event:&[u8],before:&[u8],labels:bool)->(u32,Vec<u8>) {
    let Some(event)=wire_event(event) else{return(WIRE_ERROR|2,before.to_vec());};
    let value=if labels {wire_encode_labels(&event)}else{event.name().as_str().as_bytes().to_vec()};
    wire_write(before,&value,false)
}
pub fn oracle_validate(state:&[u8])->u32 { if wire_state(state).is_some(){0}else{2} }
pub fn oracle_record(before:&[u8],event:&[u8])->(u32,Vec<u8>) {
    let Some(event)=wire_event(event) else{return(2,before.to_vec());};
    let Some((mut sink,capacity))=wire_state(before) else{return(2,before.to_vec());};
    sink.record(event);
    match wire_encode_state(&sink,capacity) {Some(state)=>(0,state),None=>(3,before.to_vec())}
}
pub fn oracle_count(state:&[u8])->u32 {
    match wire_state(state) {Some((sink,_))=>sink.events().len() as u32,None=>WIRE_ERROR|2}
}
pub fn oracle_get(state:&[u8],index:u32,before:&[u8])->(u32,Vec<u8>) {
    let Some((sink,_))=wire_state(state) else{return(2,before.to_vec());};
    let Some(event)=sink.events().get(index as usize) else{return(5,before.to_vec());};
    wire_write(before,&wire_encode_event(event),true)
}
pub fn oracle_events(state:&[u8],before:&[u8])->(u32,Vec<u8>) {
    let Some((sink,_))=wire_state(state) else{return(WIRE_ERROR|2,before.to_vec());};
    let mut out=b"HBS1".to_vec();out.extend_from_slice(&(sink.events().len() as u16).to_le_bytes());out.extend_from_slice(&[0,0]);
    for event in sink.events() {out.extend_from_slice(&wire_encode_event(event));}
    wire_write(before,&out,false)
}
'''

MAIN=r'''
#![forbid(unsafe_code)]
extern crate self as heptabao_domain;
mod domain;mod telemetry;
pub use domain::{CanonicalPath,DomainError,Id,Tick};
use std::io::{self,BufRead,Write};
fn unhex(input:&str)->Vec<u8> {input.as_bytes().chunks_exact(2).map(|v|u8::from_str_radix(std::str::from_utf8(v).expect("hex"),16).expect("byte")).collect()}
fn hex(input:&[u8])->String {use std::fmt::Write;let mut out=String::new();for b in input{write!(&mut out,"{b:02x}").expect("String write");}out}
fn main()->io::Result<()> {
    let mut output=io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {let line=line?;let f:Vec<_>=line.split('\t').collect();
        let (code,out)=match f[0] {
            "telemetry_event_new"=>telemetry::oracle_new(&unhex(f[1]),&unhex(f[2]),&unhex(f[3])),
            "telemetry_event_validate"=>(telemetry::oracle_event_validate(&unhex(f[1])),Vec::new()),
            "telemetry_event_name"=>telemetry::oracle_event_get(&unhex(f[1]),&unhex(f[2]),false),
            "telemetry_event_labels"=>telemetry::oracle_event_get(&unhex(f[1]),&unhex(f[2]),true),
            "telemetry_validate"=>(telemetry::oracle_validate(&unhex(f[1])),Vec::new()),
            "telemetry_record"=>telemetry::oracle_record(&unhex(f[1]),&unhex(f[2])),
            "telemetry_count"=>(telemetry::oracle_count(&unhex(f[1])),Vec::new()),
            "telemetry_get"=>telemetry::oracle_get(&unhex(f[1]),f[2].parse().expect("u32"),&unhex(f[3])),
            "telemetry_events"=>telemetry::oracle_events(&unhex(f[1]),&unhex(f[2])),
            _=>panic!("unsupported oracle function"),
        };writeln!(output,"{code}\t{}",hex(&out))?;
    }output.flush()
}
'''


class TelemetryRustOracle(RustOracle):
    def __init__(self,rustc=None):
        selected=rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        if selected is None:raise RuntimeError('Set HEPTABAO_RUSTC; actual Rust differential execution is required')
        self.rustc=Path(selected).resolve()
        self._temporary=tempfile.TemporaryDirectory(prefix='heptabao-telemetry-rust-')
        work=Path(self._temporary.name)
        try:
            domain=(ROOT/'crates/heptabao-domain/src/lib.rs').read_bytes()
            telemetry=(ROOT/'crates/heptabao-telemetry/src/lib.rs').read_bytes()
            start=domain.index(b'pub const MAX_ID_BYTES')
            end=domain.index(b'#[derive(Clone, Eq, PartialEq)]\npub struct SecretValue')
            excerpt=domain[start:end]
            (work/'domain.rs').write_bytes(b'use std::error::Error;\nuse std::fmt;\n'+excerpt)
            (work/'telemetry.rs').write_bytes(telemetry+ADAPTER.encode())
            (work/'main.rs').write_text(MAIN)
            self.executable=work/'oracle'
            version=subprocess.run([str(self.rustc),'--version'],capture_output=True,text=True,check=True,timeout=10).stdout.strip()
            compiled=subprocess.run([str(self.rustc),'--edition=2024','-C','opt-level=2','-A','dead_code',
                                     str(work/'main.rs'),'-o',str(self.executable)],capture_output=True,text=True,timeout=60)
            if compiled.returncode:raise RuntimeError('Original Rust telemetry oracle compilation failed: '+compiled.stderr)
            self.identity={'rustc':version,'source_sha256':{'domain':sha256(domain).hexdigest(),
                           'telemetry':sha256(telemetry).hexdigest()},'domain_excerpt_sha256':sha256(excerpt).hexdigest(),
                           'executable_sha256':sha256(self.executable.read_bytes()).hexdigest(),'business_functions_modified':False}
        except BaseException:
            self.close();raise

CORPUS_CASES={'telemetry_constructors':2048,'telemetry_event_getters':1024,
              'telemetry_stores':2048,'telemetry_stateful':1024,'telemetry_malformed':1024}
MUTABLE={'telemetry_event_new':2,'telemetry_event_name':1,'telemetry_event_labels':1,
         'telemetry_record':0,'telemetry_get':2,'telemetry_events':1}


class TelemetryRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.oracle=TelemetryRustOracle();cls.addClassCleanup(cls.oracle.close)
        cls.native=NativeModule(SOURCES,exports=EXPORTS,maximum_bytes=262144)
        cls.addClassCleanup(cls.native.close)

    def compare(self,cases):
        observations=[]
        for start in range(0,len(cases),64):
            part=cases[start:start+64]
            expected=self.oracle.batch([(name,*arguments) for name,arguments in part])
            actual=self.native.call_many([{'function':name,'arguments':arguments} for name,arguments in part])
            for i,((name,arguments),result,reference) in enumerate(zip(part,actual,expected),start):
                self.assertEqual(0,result['abi_status'],i)
                self.assertEqual(int(reference[0]),result['result'],(i,name))
                mutable=MUTABLE.get(name)
                for argindex,(before,after) in enumerate(zip(arguments,result['arguments'])):
                    self.assertEqual(bytes.fromhex(reference[1]) if argindex==mutable else before,after,(i,name,argindex))
                observations.append(result)
        return observations

    def test_2048_constructors_match_original_telemetry_event_new(self):
        rng=random.Random(0x7E1E0A1);cases=[]
        for i in range(CORPUS_CASES['telemetry_constructors']):
            name=rng.choice((b'event',b'request_completed',b'n'*64))
            pairs=[(rng.choice(ALLOWED),rng.choice((b'ok',b'kv_read',b'v'*64)))
                   for _ in range(256 if i%127==0 else rng.randrange(15))]
            mode=i%16
            if mode==0:name=rng.choice((b'',b'Upper',b'-a',b'a'*65,b'_\xff',b'\xff'))
            elif mode==1:pairs.append((rng.choice((b'token',b'unknown',b'namespace')),b'value'))
            elif mode==2:pairs.append((b'state',rng.choice((b'',b'Upper',b'a_',b'v'*65,b'\xff'))))
            wire=bytearray(labels_wire(pairs))
            if mode==3:wire=wire[:rng.randrange(len(wire))]
            elif mode==4:wire.extend(b'\0')
            elif mode==5:wire[6]=1
            elif mode==6:struct.pack_into('<H',wire,4,257)
            capacity=rng.choice((0,851,852,853,900)) if i%7==0 else 857
            cases.append(('telemetry_event_new',[name,bytes(wire),bytes([i%256])*capacity]))
        self.compare(cases)

    def test_1024_event_getters_and_canonical_admission_match_original_rust(self):
        rng=random.Random(0x7E1E0A2);cases=[]
        for i in range(CORPUS_CASES['telemetry_event_getters']):
            pairs=[(k,rng.choice((b'value',b'v'*64))) for k in ALLOWED if rng.randrange(2)]
            event=bytearray(event_wire(rng.choice((b'event',b'n'*64)),pairs))
            if i%9==0:event=event[:rng.randrange(EVENT_SIZE)]
            elif i%9==1:event[rng.randrange(EVENT_SIZE)]=rng.randrange(256)
            elif i%9==2:event.extend(b'\0')
            fn=('telemetry_event_validate','telemetry_event_name','telemetry_event_labels')[i%3]
            arguments=[bytes(event)]
            if fn!='telemetry_event_validate':arguments.append(bytes([i%256])*rng.choice((0,7,8,63,64,65,512,1000)))
            cases.append((fn,arguments))
        self.compare(cases)

    def test_2048_memory_snapshots_record_count_and_events_match_original_rust(self):
        rng=random.Random(0x7E1E0A3);cases=[]
        for i in range(CORPUS_CASES['telemetry_stores']):
            count=rng.randrange(13)
            events=[event_wire(f'event{j%4}',[(k,rng.choice((b'a',b'b',b'v'*64))) for k in ALLOWED if rng.randrange(2)])
                    for j in range(count)]
            capacity=128 if i%97==0 else max(1,count+rng.randrange(7))
            state=state_wire(events,capacity=capacity)
            mode=i%5
            if mode==0:
                event=rng.choice(events) if events and rng.randrange(2) else event_wire('new',[('state','ready')])
                case=('telemetry_record',[state,event])
            elif mode==1:case=('telemetry_count',[state])
            elif mode==2:
                index=rng.choice((0,max(0,count-1),count,(1<<32)-1))
                size=rng.choice((0,851,852,860))
                case=('telemetry_get',[state,index,b'\xA5'*size])
            elif mode==3:
                needed=8+count*EVENT_SIZE
                size=rng.choice((0,7,max(0,needed-1),needed,needed+5))
                case=('telemetry_events',[state,b'\xA5'*size])
            else:case=('telemetry_validate',[state])
            cases.append(case)
        self.compare(cases)

    def test_1024_chained_appends_preserve_original_vec_order_and_duplicates(self):
        rng=random.Random(0x7E1E0A4)
        stores=[state_wire(capacity=rng.randint(1,64)) for _ in range(16)]
        recent=[event_wire('initial') for _ in stores]
        for step in range(64):
            cases=[]
            for chain,state in enumerate(stores):
                if step%3:
                    event=event_wire(f'e{step}',[(k,f'v{step%7}') for k in ALLOWED if rng.randrange(2)])
                else:event=recent[chain]
                recent[chain]=event;cases.append(('telemetry_record',[state,event]))
            stores=[result['arguments'][0] for result in self.compare(cases)]

    def test_1024_malformed_snapshots_fail_closed_with_atomic_errors(self):
        rng=random.Random(0x7E1E0A5)
        event=event_wire('event',[('kind','read'),('operation','get')])
        base=state_wire([event,event_wire('second',[('state','done')])],capacity=4)
        cases=[]
        for i in range(CORPUS_CASES['telemetry_malformed']):
            state=bytearray(base);mode=i%8
            if mode==0:state=state[:rng.randrange(len(state))]
            elif mode==1:state[rng.randrange(len(state))]=rng.randrange(256)
            elif mode==2:state.extend(b'\0')
            elif mode==3:struct.pack_into('<H',state,rng.choice((4,6)),rng.choice((0,1,4,128,129,65535)))
            elif mode==4:state[16+EVENT_SIZE+6]=1
            elif mode==5:state[-1]=1
            elif mode==6:state[8+rng.randrange(8)]=1
            else:
                state=bytearray(state_wire([event_wire('event',[('forbidden','value')])]))
            fn=('telemetry_validate','telemetry_count','telemetry_get','telemetry_record','telemetry_events')[i%5]
            if fn=='telemetry_get':arguments=[bytes(state),0,b'\xA5'*852]
            elif fn=='telemetry_record':arguments=[bytes(state),event]
            elif fn=='telemetry_events':arguments=[bytes(state),b'\xA5'*1800]
            else:arguments=[bytes(state)]
            cases.append((fn,arguments))
        self.compare(cases)


if __name__=='__main__':unittest.main()

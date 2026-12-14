"""Identity native values/states compared with the compiled original Rust library.

The whole identity lib.rs is copied byte-for-byte and compiled with a wire adapter
appended in the same module. The adapter admits the bounded canonical snapshot,
uses actual IdentityStore methods, then encodes all original maps/sets. It does
not implement their duplicate, disabled, alias, membership or policy-union logic.
The shared Rust oracle is used only for subprocess transport and is not edited.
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
from hia.tests.test_identity import ROOT, SOURCES, OUTPUT_SIZE, SENTINEL, request, row, state_wire
from hia.tools.native import NativeModule

ADAPTER = r'''
const WIRE_SLOT: usize = 132;
const WIRE_OUTPUT: usize = 8400;
type WireRow = (u8, Id, Option<Id>, u8);
fn wire_u16(v: &[u8], p: usize) -> Option<usize> {
    Some(u16::from_le_bytes(v.get(p..p+2)?.try_into().ok()?) as usize)
}
fn wire_id(v: &[u8], p: usize, n: usize, optional: bool) -> Option<Option<Id>> {
    if n > 64 || v.get(p+n..p+64)?.iter().any(|b| *b != 0) { return None; }
    if n == 0 && optional { return Some(None); }
    Some(Some(Id::parse(std::str::from_utf8(v.get(p..p+n)?).ok()?).ok()?))
}
fn wire_put_id(out: &mut [u8], at: usize, id: &Id) {
    let b = id.as_str().as_bytes(); out[at] = b.len() as u8;
    out[at+1..at+1+b.len()].copy_from_slice(b);
}
fn wire_encode(store: &IdentityStore, capacity: usize) -> Option<Vec<u8>> {
    let mut rows: Vec<WireRow> = Vec::new();
    for (id, entity) in &store.entities {
        rows.push((1,id.clone(),None,entity.disabled as u8));
        for policy in &entity.direct_policies { rows.push((4,id.clone(),Some(policy.clone()),0)); }
        for group in &entity.groups { rows.push((6,id.clone(),Some(group.clone()),0)); }
    }
    for (id, group) in &store.groups {
        rows.push((2,id.clone(),None,0));
        for policy in &group.policies { rows.push((5,id.clone(),Some(policy.clone()),0)); }
        for entity in &group.members { rows.push((7,id.clone(),Some(entity.clone()),0)); }
    }
    for (alias, owner) in &store.aliases { rows.push((3,alias.clone(),Some(owner.clone()),0)); }
    rows.sort();
    if rows.len() > capacity { return None; }
    let mut out=vec![0u8;16+capacity*WIRE_SLOT];out[..4].copy_from_slice(b"HBI1");
    out[4..6].copy_from_slice(&(capacity as u16).to_le_bytes());
    out[6..8].copy_from_slice(&(rows.len() as u16).to_le_bytes());
    for (i,(tag,a,b,flag)) in rows.iter().enumerate() {
        let p=16+i*WIRE_SLOT;out[p]=*tag;out[p+1]=*flag;out[p+2]=a.as_str().len() as u8;
        out[p+4..p+4+a.as_str().len()].copy_from_slice(a.as_str().as_bytes());
        if let Some(b)=b { out[p+3]=b.as_str().len() as u8;
            out[p+68..p+68+b.as_str().len()].copy_from_slice(b.as_str().as_bytes()); }
    }
    Some(out)
}
fn wire_admit(bytes: &[u8]) -> Option<(IdentityStore,usize)> {
    if bytes.get(..4)? != b"HBI1" { return None; }
    let cap=wire_u16(bytes,4)?;let count=wire_u16(bytes,6)?;
    if !(1..=128).contains(&cap) || count>cap || bytes.len()!=16+cap*WIRE_SLOT
       || bytes.get(8..16)?.iter().any(|b| *b!=0)
       || bytes.get(16+count*WIRE_SLOT..)?.iter().any(|b| *b!=0) { return None; }
    let mut rows: Vec<WireRow> = Vec::new();
    for i in 0..count {
        let p=16+i*WIRE_SLOT;let tag=bytes[p];let flag=bytes[p+1];
        if !(1..=7).contains(&tag) || (tag==1 && flag>1) || (tag!=1 && flag!=0) { return None; }
        if (tag<=2 && bytes[p+3]!=0) || (tag>=3 && bytes[p+3]==0) { return None; }
        let a=wire_id(bytes,p+4,bytes[p+2] as usize,false)??;
        let b=wire_id(bytes,p+68,bytes[p+3] as usize,tag<=2)?;
        let r=(tag,a,b,flag);
        if let Some(previous)=rows.last() {
            if (&previous.0,&previous.1,&previous.2)>=(&r.0,&r.1,&r.2) { return None; }
        }
        rows.push(r);
    }
    let mut store=IdentityStore::default();
    for (tag,id,_,flag) in &rows { if *tag==1 {
        store.create_entity(id.clone()).ok()?;store.set_disabled(id,*flag!=0).ok()?;
    }}
    for (tag,id,_,_) in &rows { if *tag==2 {
        let policies=rows.iter().filter(|(t,a,_,_)| *t==5 && a==id)
            .map(|(_,_,b,_)| b.clone().expect("policy row")).collect();
        store.create_group(id.clone(),policies).ok()?;
    }}
    for (tag,a,b,_) in &rows {
        match tag {
            3 => store.add_alias(b.as_ref()?,a.clone()).ok()?,
            4 => store.attach_policy(a,b.clone()?).ok()?,
            6 => store.add_entity_to_group(a,b.as_ref()?).ok()?,
            _ => (),
        }
    }
    if wire_encode(&store,cap)?.as_slice()!=bytes { return None; }
    Some((store,cap))
}
struct WireRequest { op:u8, flag:bool, a:Id, b:Option<Id>, policies:BTreeSet<Id> }
fn wire_request(q: &[u8]) -> Option<WireRequest> {
    if q.len()<136 { return None; }
    let op=q[0];let flag=q[1];let n=wire_u16(q,4)?;
    if !(1..=9).contains(&op) || n>128 || q.len()!=136+n*65 || q[6]!=0 || q[7]!=0
       || (op!=2 && n!=0) || (op==6 && flag>1) || (op!=6 && flag!=0) { return None; }
    let secondary=(3..=5).contains(&op);
    if (secondary && q[3]==0) || (!secondary && q[3]!=0) { return None; }
    let a=wire_id(q,8,q[2] as usize,false)??;
    let b=wire_id(q,72,q[3] as usize,!secondary)?;
    let mut policies=BTreeSet::new();let mut previous:Option<Id>=None;
    for i in 0..n { let p=136+i*65;let id=wire_id(q,p+1,q[p] as usize,false)??;
        if previous.as_ref().is_some_and(|x| x>=&id) { return None; }
        previous=Some(id.clone());policies.insert(id);
    }
    Some(WireRequest{op,flag:flag!=0,a,b,policies})
}
fn wire_entity(output:&mut [u8],entity:&Entity) {
    output[4]=1;output[5]=entity.disabled() as u8;output[12]=entity.id().as_str().len() as u8;
    output[16..16+entity.id().as_str().len()].copy_from_slice(entity.id().as_str().as_bytes());
    output[6..8].copy_from_slice(&(entity.aliases().len() as u16).to_le_bytes());
    output[8..10].copy_from_slice(&(entity.direct_policies.len() as u16).to_le_bytes());
    output[10..12].copy_from_slice(&(entity.groups.len() as u16).to_le_bytes());
    for (i,id) in entity.aliases().iter().chain(&entity.direct_policies).chain(&entity.groups).enumerate() {
        wire_put_id(output,80+i*65,id);
    }
}
pub fn oracle_transition(q:&[u8],before:&[u8],output_before:&[u8])->(u32,Vec<u8>,Vec<u8>) {
    let fail=|code| (code,before.to_vec(),output_before.to_vec());
    let Some(q)=wire_request(q) else { return fail(8); };
    let Some((mut store,capacity))=wire_admit(before) else { return fail(8); };
    if output_before.len()!=WIRE_OUTPUT { return fail(10); }
    let mut output=vec![0;WIRE_OUTPUT];output[..4].copy_from_slice(b"HIO1");
    let result=(|| -> Result<(),IdentityError> {
        match q.op {
            1 => store.create_entity(q.a)?,
            2 => store.create_group(q.a,q.policies)?,
            3 => store.add_alias(&q.a,q.b.expect("alias"))?,
            4 => store.attach_policy(&q.a,q.b.expect("policy"))?,
            5 => store.add_entity_to_group(&q.a,&q.b.expect("group"))?,
            6 => store.set_disabled(&q.a,q.flag)?,
            7 => wire_entity(&mut output,store.resolve_alias(&q.a)?),
            8 => wire_entity(&mut output,store.entity(&q.a)?),
            9 => { let policies=store.effective_policy_ids(&q.a)?;output[4]=2;
                output[8..10].copy_from_slice(&(policies.len() as u16).to_le_bytes());
                for (i,id) in policies.iter().enumerate() { wire_put_id(&mut output,80+i*65,id); }
            },
            _ => unreachable!(),
        }
        Ok(())
    })();
    if let Err(error)=result { return fail(error as u32+1); }
    let Some(after)=wire_encode(&store,capacity) else { return fail(9); };
    (0,after,output)
}
'''

MAIN = r'''
#![forbid(unsafe_code)]
extern crate self as heptabao_domain;
mod domain;
mod identity;
pub use domain::{CanonicalPath,DomainError,Id,Tick};
use std::io::{self,BufRead,Write};
fn unhex(input:&str)->Vec<u8> { input.as_bytes().chunks_exact(2).map(|v|
    u8::from_str_radix(std::str::from_utf8(v).expect("hex ASCII"),16).expect("hex byte")).collect() }
fn hex(input:&[u8])->String { use std::fmt::Write;let mut out=String::new();
    for b in input { write!(&mut out,"{b:02x}").expect("String write"); }out }
fn main()->io::Result<()> {
    let mut output=io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() { let line=line?;let f:Vec<_>=line.split('\t').collect();
        assert_eq!(f[0],"identity");
        let (code,state,out)=identity::oracle_transition(&unhex(f[1]),&unhex(f[2]),&unhex(f[3]));
        writeln!(output,"{code}\t{}\t{}",hex(&state),hex(&out))?;
    }output.flush()
}
'''


class IdentityRustOracle(RustOracle):
    def __init__(self, rustc=None):
        selected = rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        if selected is None:
            raise RuntimeError('Set HEPTABAO_RUSTC; actual Rust differential execution is required')
        self.rustc=Path(selected).resolve()
        self._temporary=tempfile.TemporaryDirectory(prefix='heptabao-identity-rust-')
        work=Path(self._temporary.name)
        try:
            domain=(ROOT/'crates/heptabao-domain/src/lib.rs').read_bytes()
            identity=(ROOT/'crates/heptabao-identity/src/lib.rs').read_bytes()
            start=domain.index(b'pub const MAX_ID_BYTES')
            end=domain.index(b'#[derive(Clone, Eq, PartialEq)]\npub struct SecretValue')
            excerpt=domain[start:end]
            (work/'domain.rs').write_bytes(b'use std::error::Error;\nuse std::fmt;\n'+excerpt)
            (work/'identity.rs').write_bytes(identity+ADAPTER.encode())
            (work/'main.rs').write_text(MAIN)
            self.executable=work/'oracle'
            version=subprocess.run([str(self.rustc),'--version'],capture_output=True,text=True,check=True,timeout=10).stdout.strip()
            compiled=subprocess.run([str(self.rustc),'--edition=2024','-C','opt-level=2','-A','dead_code',
                                     str(work/'main.rs'),'-o',str(self.executable)],capture_output=True,text=True,timeout=60)
            if compiled.returncode:
                raise RuntimeError('Original Rust identity oracle compilation failed: '+compiled.stderr)
            self.identity={'rustc':version,'source_sha256':{'domain':sha256(domain).hexdigest(),
                           'identity':sha256(identity).hexdigest()},'domain_excerpt_sha256':sha256(excerpt).hexdigest(),
                           'executable_sha256':sha256(self.executable.read_bytes()).hexdigest(),
                           'business_functions_modified':False}
        except BaseException:
            self.close()
            raise

CORPUS_CASES={'identity_snapshots':4096,'identity_stateful':2048,'identity_malformed':1024}


class IdentityRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.oracle=IdentityRustOracle()
        cls.addClassCleanup(cls.oracle.close)
        cls.native=NativeModule(SOURCES,exports=('identity_transition',),maximum_bytes=65536)
        cls.addClassCleanup(cls.native.close)

    def compare(self,inputs):
        after=[]
        for start in range(0,len(inputs),64):
            part=inputs[start:start+64]
            reference=self.oracle.batch([('identity',*case) for case in part])
            observed=self.native.call_many([{'function':'identity_transition','arguments':case} for case in part])
            for i,(actual,expected) in enumerate(zip(observed,reference),start):
                self.assertEqual(0,actual['abi_status'],i)
                self.assertEqual(int(expected[0]),actual['result'],i)
                self.assertEqual(inputs[i][0],actual['arguments'][0],i)
                self.assertEqual(bytes.fromhex(expected[1]),actual['arguments'][1],i)
                self.assertEqual(bytes.fromhex(expected[2]),actual['arguments'][2],i)
                after.append(actual['arguments'][1])
        return after

    def test_4096_snapshots_all_operations_match_original_rust(self):
        rng=random.Random(0x1DE0717A)
        inputs=[]
        for case in range(CORPUS_CASES['identity_snapshots']):
            def identifier(prefix,i):
                name=f'{prefix}{i}'.encode()
                return name+b'x'*(64-len(name)) if case%13==0 else name
            entities=[identifier('e',i) for i in range(rng.randrange(6))]
            groups=[identifier('g',i) for i in range(rng.randrange(5))]
            policies=[identifier('p',i) for i in range(7)]
            aliases=[]
            rows=[row(1,e,flag=rng.randrange(2)) for e in entities]
            rows += [row(2,g) for g in groups]
            for eindex,e in enumerate(entities):
                rows += [row(4,e,p) for p in rng.sample(policies,rng.randrange(5))]
                for j in range(rng.randrange(4)):
                    alias=identifier('alias',eindex*4+j)
                    aliases.append(alias);rows.append(row(3,alias,e))
            for g in groups:
                rows += [row(5,g,p) for p in rng.sample(policies,rng.randrange(7))]
                for e in entities:
                    if rng.randrange(3)==0:
                        rows += [row(6,e,g),row(7,g,e)]
            capacity=rng.choice((max(1,len(rows)),rng.randint(max(1,len(rows)),128)))
            s=state_wire(rows,capacity=capacity)
            op=case%9+1
            entity=rng.choice(entities+[identifier('missing',0)])
            group=rng.choice(groups+[identifier('missinggroup',0)])
            if op==1:q=request(op,entity)
            elif op==2:q=request(op,group,policies=rng.choices(policies,k=rng.randrange(10)))
            elif op==3:q=request(op,entity,rng.choice(aliases+[identifier('newalias',0)]))
            elif op==4:q=request(op,entity,rng.choice(policies))
            elif op==5:q=request(op,entity,group)
            elif op==6:q=request(op,entity,disabled=bool(rng.randrange(2)))
            elif op==7:q=request(op,rng.choice(aliases+[identifier('missingalias',0)]))
            else:q=request(op,entity)
            inputs.append([q,s,bytes([case%256])*OUTPUT_SIZE])
        self.compare(inputs)

    def test_2048_chained_transitions_match_original_rust(self):
        rng=random.Random(0x1DE0717B)
        stores=[state_wire(capacity=rng.randint(8,64)) for _ in range(32)]
        for step in range(64):
            inputs=[]
            for chain,s in enumerate(stores):
                if step<5:
                    q=[request(1,'e0'),request(2,'g0',policies=('p0','p1')),
                       request(3,'e0','a0'),request(4,'e0','p1'),request(5,'e0','g0')][step]
                else:
                    op=rng.randrange(1,10);e=f'e{rng.randrange(6)}';g=f'g{rng.randrange(4)}'
                    if op==1:q=request(op,e)
                    elif op==2:q=request(op,g,policies=[f'p{rng.randrange(9)}' for _ in range(rng.randrange(6))])
                    elif op==3:q=request(op,e,f'a{rng.randrange(7)}')
                    elif op==4:q=request(op,e,f'p{rng.randrange(9)}')
                    elif op==5:q=request(op,e,g)
                    elif op==6:q=request(op,e,disabled=bool(rng.randrange(2)))
                    elif op==7:q=request(op,f'a{rng.randrange(7)}')
                    else:q=request(op,e)
                inputs.append([q,s,SENTINEL])
            stores=self.compare(inputs)

    def test_1024_malformed_wires_and_error_atomicity_match_rust(self):
        rng=random.Random(0x1DE0717C)
        valid=state_wire([row(1,'alice'),row(1,'bob',flag=1),row(2,'group'),
                          row(3,'login','alice'),row(4,'alice','direct'),
                          row(5,'group','inherited'),row(6,'alice','group'),row(7,'group','alice')],capacity=16)
        inputs=[]
        for case in range(CORPUS_CASES['identity_malformed']):
            s=bytearray(valid);q=bytearray(request(8,'alice'));out=SENTINEL
            mode=case%12
            if mode==0:s=s[:rng.randrange(len(s))]
            elif mode==1:s[rng.randrange(len(s))]=rng.randrange(256)
            elif mode==2:s.extend(bytes([rng.randrange(256)]))
            elif mode==3:
                struct.pack_into('<H',s,rng.choice((4,6)),rng.choice((0,1,8,16,128,129,65535)))
            elif mode==4:q=q[:rng.randrange(len(q))]
            elif mode==5:q[rng.randrange(len(q))]=rng.randrange(256)
            elif mode==6:q.extend(b'\0')
            elif mode==7:out=b'\xA5'*rng.choice((0,1,8399,8401,8500))
            elif mode==8:
                q=bytearray(request(2,'new',policies=('z','a','a'),canonical=False))
            elif mode==9:
                s=state_wire([row(1,'alice'),row(2,'group'),row(rng.choice((6,7)),'alice','group')])
            elif mode==10:
                q=bytearray(request(rng.randrange(1,10),rng.choice((b'',b'Upper',b'a b',b'\x00',b'\xff'))))
            else:
                s=state_wire([row(1,'alice'),row(1,'bob'),row(3,'same','alice'),row(3,'same','bob')])
            inputs.append([bytes(q),bytes(s),out])
        self.compare(inputs)


if __name__=='__main__':
    unittest.main()

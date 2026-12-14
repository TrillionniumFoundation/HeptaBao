"""Unchanged original Rust PolicyStore versus HIA machine code.

The complete original policy module is copied byte-for-byte and appended with
wire/observation adapters. Constructors and all four store methods execute
original Rust; Python generates inputs, serializes bytes and compares results.
The extra ordering, extent and capacity checks belong to the stated profile.
"""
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
from hia.tests.test_policy import assignments_wire, table_wire
from hia.tests.test_policy_store import (ROOT, SOURCES, EXPORTS, SENTINEL, MAX_CAPACITY,
                                       policy_wire, store_wire, unpack_store, maximal_policies)
from hia.tools.native import NativeModule
CORPUS_CASES = {'transitions': 2048, 'trace_steps': 1024, 'wire_admission': 1024}
ADAPTER = r'''
const ORACLE_CAPS: [Capability; 6] = [Capability::Create, Capability::Read,
    Capability::Update, Capability::Delete, Capability::List, Capability::Sudo];
fn ou32(b: &[u8], p: usize) -> usize { u32::from_le_bytes(b[p..p+4].try_into().unwrap()) as usize }
fn ascii(b: &[u8]) -> String { b.iter().map(|x| if x.is_ascii() { *x as char } else { '\0' }).collect() }
fn oid(b: &[u8]) -> Result<Id, u32> { Id::parse(ascii(b)).map_err(|e| 4096 | (e as u32+1)) }
fn opath(b: &[u8]) -> Result<CanonicalPath, u32> {
    CanonicalPath::parse(ascii(b)).map_err(|e| 4096 | (e as u32+1))
}
fn parse_table(b: &[u8], single: bool) -> Result<Vec<Policy>, u32> {
    if !(8..=1048560).contains(&b.len()) || &b[..4] != b"HBP1" { return Err(5); }
    let count = ou32(b, 4);
    if count > 4096 { return Err(5); }
    if count == 0 && single {
        if b.len() != 8 { return Err(5); }
        return Policy::new(Id::parse("empty_policy").unwrap(), Vec::new())
            .map(|p| vec![p]).map_err(|e| e as u32+1);
    }
    let mut grouped: Vec<(Id, Vec<PolicyRule>)> = Vec::new();
    let mut pos = 8;
    for _ in 0..count {
        let h = b.get(pos..pos+4).ok_or(5u32)?;
        let il = h[0] as usize;
        let mask = h[1];
        let pl = u16::from_le_bytes(h[2..4].try_into().unwrap()) as usize;
        pos += 4;
        let bytes = b.get(pos..pos+il+pl).ok_or(5u32)?;
        if mask > 63 { return Err(5); }
        let id = oid(&bytes[..il])?;
        let path = opath(&bytes[il..])?;
        let caps = ORACLE_CAPS.iter().enumerate().filter_map(|(i, cap)|
            ((mask & (1 << i)) != 0).then_some(*cap)).collect();
        let rule = PolicyRule::new(path, caps).map_err(|e| e as u32+1)?;
        pos += il+pl;
        if let Some((prior, rules)) = grouped.last_mut() {
            if *prior == id { rules.push(rule); continue; }
            if single || *prior > id { return Err(5); }
        }
        grouped.push((id, vec![rule]));
    }
    if pos != b.len() { return Err(5); }
    grouped.into_iter().map(|(id, rules)| Policy::new(id, rules).map_err(|e| e as u32+1)).collect()
}
fn restore(b: &[u8]) -> Result<(PolicyStore, usize), u32> {
    if !(24..=1048576).contains(&b.len()) || &b[..4] != b"HPS1" { return Err(5); }
    let (capacity, used, count) = (ou32(b, 4), ou32(b, 8), ou32(b, 12));
    if !(8..=1048560).contains(&capacity) || b.len() != capacity+16 || used<8 || used>capacity
        || count>512 || b[16+used..].iter().any(|v| *v != 0) { return Err(5); }
    let values = parse_table(&b[16..16+used], false).map_err(|_| 5u32)?;
    if values.len() != count { return Err(5); }
    let mut store = PolicyStore::default();
    for p in values { store.insert(p).map_err(|_| 5u32)?; }
    Ok((store, capacity))
}
fn rows(p: &Policy) -> Vec<u8> {
    let id = p.id().as_str().as_bytes();
    let mut out = Vec::new();
    for r in p.rules() {
        let path = r.path_prefix().as_str().as_bytes();
        let mask = ORACLE_CAPS.iter().enumerate().fold(0u8, |m, (i,c)|
            m | if r.capabilities().contains(c) { 1 << i } else { 0 });
        out.extend_from_slice(&[id.len() as u8, mask]);
        out.extend_from_slice(&(path.len() as u16).to_le_bytes());
        out.extend_from_slice(id);
        out.extend_from_slice(path);
    }
    out
}
fn encode_store(s: &PolicyStore, capacity: usize) -> Result<Vec<u8>, u32> {
    let count: usize = s.policies.values().map(|p| p.rules().len()).sum();
    let mut body = b"HBP1".to_vec();
    body.extend_from_slice(&(count as u32).to_le_bytes());
    for p in s.policies.values() { body.extend_from_slice(&rows(p)); }
    if s.policies.len()>512 || count>4096 || body.len()>capacity { return Err(6); }
    let mut out = b"HPS1".to_vec();
    out.extend_from_slice(&(capacity as u32).to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&(s.policies.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out.resize(capacity+16, 0);
    Ok(out)
}
fn emit(p: &Policy, capacity: usize) -> Result<Vec<u8>, u32> {
    let body = rows(p);
    if capacity < 24+body.len() || capacity>1048576 { return Err(6); }
    let mut out = b"HPO1".to_vec();
    out.extend_from_slice(&((body.len()+8) as u32).to_le_bytes());
    out.extend_from_slice(&[0u8;8]);
    out.extend_from_slice(b"HBP1");
    out.extend_from_slice(&(p.rules().len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out.resize(capacity, 0);
    Ok(out)
}
pub fn oracle_insert(q: &[u8], b: &[u8]) -> (u32, Vec<u8>, Vec<u8>) {
    let reject = |c| (c, b.to_vec(), Vec::new());
    let policy = match parse_table(q, true) { Ok(mut p) => p.remove(0), Err(e) => return reject(e) };
    let (mut store, capacity) = match restore(b) { Ok(s) => s, Err(e) => return reject(e) };
    if let Err(e) = store.insert(policy) { return reject(e as u32+1); }
    match encode_store(&store, capacity) { Ok(s) => (0,s,Vec::new()), Err(e) => reject(e) }
}
pub fn oracle_get(remove: bool, id: &[u8], b: &[u8], old: &[u8]) -> (u32, Vec<u8>, Vec<u8>) {
    let reject = |c| (c,b.to_vec(),old.to_vec());
    let id = match oid(id) { Ok(i)=>i, Err(e)=>return reject(e) };
    let (mut store, capacity) = match restore(b) { Ok(s)=>s, Err(e)=>return reject(e) };
    let r = if remove { store.remove(&id) } else { store.get(&id).cloned() };
    let p = match r { Ok(p)=>p, Err(e)=>return reject(e as u32+1) };
    let out = match emit(&p,old.len()) { Ok(o)=>o, Err(e)=>return reject(e) };
    (0,encode_store(&store,capacity).unwrap(),out)
}
fn assignments(b: &[u8]) -> Result<BTreeSet<Id>,u32> {
    if b.len()<8 || &b[..4] != b"HBA1" || ou32(b,4)>256 { return Err(5); }
    let (mut pos, mut out) = (8usize, BTreeSet::new());
    for _ in 0..ou32(b,4) {
        let length = *b.get(pos).ok_or(5u32)? as usize;
        pos+=1;
        out.insert(oid(b.get(pos..pos+length).ok_or(5u32)?).map_err(|_|5u32)?);
        pos+=length;
    }
    if pos!=b.len() { return Err(5); }
    Ok(out)
}
pub fn oracle_authorize(b:&[u8],ids:&[u8],path:&[u8],cap:usize)->(u32,Vec<u8>,Vec<u8>) {
    let answer=|c|(c,b.to_vec(),Vec::new());
    let (store,_)=match restore(b) { Ok(s)=>s, Err(_)=>return answer(4) };
    let path=match opath(path) { Ok(p)=>p, Err(_)=>return answer(2) };
    let Some(cap)=ORACLE_CAPS.get(cap) else { return answer(3); };
    let ids=match assignments(ids) { Ok(i)=>i, Err(e)=>return answer(e) };
    answer(u32::from(store.authorize(&ids,*cap,&path)))
}
'''
MAIN = r'''
#![forbid(unsafe_code)]
extern crate self as heptabao_domain;
mod domain; mod policy;
pub use domain::{CanonicalPath, DomainError, Id, Tick};
use std::io::{self,BufRead,Write};
fn unhex(s:&str)->Vec<u8> { s.as_bytes().chunks_exact(2).map(|b|
    u8::from_str_radix(std::str::from_utf8(b).unwrap(),16).unwrap()).collect() }
fn hex(b:&[u8])->String { use std::fmt::Write; let mut s=String::new();
    for v in b { write!(&mut s,"{v:02x}").unwrap(); } s }
fn main()->io::Result<()> {
    let stdin=io::stdin(); let mut out=io::BufWriter::new(io::stdout().lock());
    for l in stdin.lock().lines() {
        let l=l?; let f:Vec<&str>=l.split('\t').collect();
        let (s,b,o)=match f[0] {
            "insert"=>policy::oracle_insert(&unhex(f[1]),&unhex(f[2])),
            "get"|"remove"=>policy::oracle_get(f[0]=="remove",&unhex(f[1]),&unhex(f[2]),&unhex(f[3])),
            "authorize"=>policy::oracle_authorize(&unhex(f[1]),&unhex(f[2]),&unhex(f[3]),f[4].parse().unwrap()),
            _=>panic!("unknown operation"),
        }; writeln!(out,"{s}\t{}\t{}",hex(&b),hex(&o))?;
    } out.flush()
}
'''

class PolicyStoreRustOracle(RustOracle):
    def __init__(self, rustc=None):
        selected = rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        if selected is None:
            raise RuntimeError('Set HEPTABAO_RUSTC; real Rust execution is required')
        self.rustc = Path(selected).resolve()
        self._temporary = tempfile.TemporaryDirectory(prefix='heptabao-policy-store-oracle-')
        self.work = Path(self._temporary.name)
        try:
            domain = (ROOT/'crates/heptabao-domain/src/lib.rs').read_bytes()
            policy = (ROOT/'crates/heptabao-policy/src/lib.rs').read_bytes()
            excerpt = domain[domain.index(b'pub const MAX_ID_BYTES'):
                             domain.index(b'#[derive(Clone, Eq, PartialEq)]\npub struct SecretValue')]
            (self.work/'domain.rs').write_bytes(b'use std::error::Error;\nuse std::fmt;\n'+excerpt)
            (self.work/'policy.rs').write_bytes(policy+ADAPTER.encode())
            (self.work/'main.rs').write_text(MAIN)
            self.executable = self.work/'oracle'
            version = subprocess.run([str(self.rustc),'--version'],capture_output=True,text=True,
                                     check=True,timeout=10).stdout.strip()
            result = subprocess.run([str(self.rustc),'--edition=2024','-C','opt-level=2','-A','dead_code',
                                     str(self.work/'main.rs'),'-o',str(self.executable)],
                                    capture_output=True,text=True,timeout=60)
            if result.returncode:
                raise RuntimeError('Original policy compilation failed: '+result.stderr)
            self.identity = {'rustc':version,'source_sha256':{'domain':sha256(domain).hexdigest(),
                             'policy':sha256(policy).hexdigest()},'domain_excerpt_sha256':sha256(excerpt).hexdigest(),
                             'adapter_sha256':sha256(ADAPTER.encode()).hexdigest(),
                             'executable_sha256':sha256(self.executable.read_bytes()).hexdigest(),
                             'business_functions_modified':False}
        except BaseException:
            self.close()
            raise

def native_case(command):
    op,*args = command
    if op=='insert': args[1]=bytearray(args[1])
    if op in ('get','remove'):
        if op=='remove': args[1]=bytearray(args[1])
        args[2]=bytearray(args[2])
    return {'function':'policy_store_'+op,'arguments':args}

def random_operation(rng,state):
    names = [i for i,_ in unpack_store(state)] + [b'fresh',b'absent',b'prefix',b'prefix0']
    op,identifier = rng.choice(('insert','get','remove','authorize')),rng.choice(names)
    if op=='insert':
        paths=(b'/',b'/secret',b'/secret/app',b'/secret/application',b'/x',b'/x/y')
        rules=[(rng.randrange(1,64),rng.choice(paths)) for _ in range(rng.randrange(1,8))]
        return op,policy_wire(identifier,rules),state
    if op in ('get','remove'):
        return op,identifier,state,b'\xa5'*rng.choice((0,24,32,64,256,1024))
    ids=[rng.choice(names) for _ in range(rng.randrange(10))]
    path=rng.choice((b'/',b'/secret',b'/secret/app/config',b'/secret/application',b'/x',b'/x/y/z',b'/missing'))
    return op,state,assignments_wire(ids),path,rng.randrange(6)

class PolicyStoreRustDifferentialTests(unittest.TestCase):
    maxDiff=3000
    @classmethod
    def setUpClass(cls):
        cls.oracle=PolicyStoreRustOracle(); cls.addClassCleanup(cls.oracle.close)
        cls.native=NativeModule(SOURCES,exports=EXPORTS); cls.addClassCleanup(cls.native.close)

    def compare(self,commands):
        results=[]
        for start in range(0,len(commands),32):
            batch=commands[start:start+32]
            expected=self.oracle.batch(batch)
            actual=self.native.call_many([native_case(c) for c in batch],timeout=15)
            for index,(command,ref,got) in enumerate(zip(batch,expected,actual),start):
                op=command[0]; si=0 if op=='authorize' else 1; before=command[si+1]
                context=(index,op,sha256(before).hexdigest())
                self.assertEqual(got['abi_status'],0,context)
                self.assertEqual(got['result'],int(ref[0]),context)
                self.assertEqual(got['arguments'][si],bytes.fromhex(ref[1]),context)
                if op in ('get','remove'): self.assertEqual(got['arguments'][2],bytes.fromhex(ref[2]),context)
                for i,original in enumerate(command[1:]):
                    if i!=si and not(op in ('get','remove') and i==2):
                        self.assertEqual(got['arguments'][i],original,context)
                if op=='authorize' or got['result']:
                    self.assertEqual(got['arguments'][si],before,context)
                    if op in ('get','remove'): self.assertEqual(got['arguments'][2],command[3],context)
                results.append(got)
        return results

    def test_original_module_and_unit_regressions_are_unchanged(self):
        original=(ROOT/'crates/heptabao-policy/src/lib.rs').read_bytes()
        self.assertEqual(self.oracle.identity['source_sha256']['policy'],sha256(original).hexdigest())
        self.assertFalse(self.oracle.identity['business_functions_modified'])
        self.assertEqual((self.oracle.work/'policy.rs').read_bytes()[:len(original)],original)
        binary=self.oracle.work/'original-tests'
        compiled=subprocess.run([str(self.oracle.rustc),'--edition=2024','--test','-A','dead_code',
                                 str(self.oracle.work/'main.rs'),'-o',str(binary)],
                                capture_output=True,text=True,timeout=60)
        self.assertEqual(compiled.returncode,0,compiled.stderr)
        tested=subprocess.run([str(binary)],capture_output=True,text=True,timeout=30)
        self.assertEqual(tested.returncode,0,tested.stdout+tested.stderr)
        self.assertIn('2 passed; 0 failed',tested.stdout)

    def test_2048_store_transitions_and_complete_returned_values(self):
        rng=random.Random(0xBA0B0101); fixtures=[store_wire(capacity=8)]
        paths=(b'/',b'/secret',b'/secret/app',b'/secret/application',b'/x',b'/x/y')
        for _ in range(64):
            values=[(f'policy{i}',[(rng.randrange(1,64),rng.choice(paths))
                                  for _ in range(rng.randrange(1,6))]) for i in range(rng.randrange(16))]
            minimum=len(table_wire([(n,m,p) for n,r in values for m,p in r]))
            fixtures.append(store_wire(values,minimum+rng.choice((0,1,31,1024))))
        full=store_wire([(f'p{i:03d}',[(2,'/')]) for i in range(512)],65536)
        commands=[('insert',policy_wire('new',[(32,'/')]),full),
                  ('insert',policy_wire('p000',[(32,'/')]),full),('get',b'p000',full,SENTINEL),
                  ('remove',b'p255',full,SENTINEL),('authorize',full,assignments_wire(['p511']),b'/secret',1)]
        while len(commands)<CORPUS_CASES['transitions']:
            commands.append(random_operation(rng,rng.choice(fixtures)))
        self.compare(commands)

    def test_1024_live_trace_steps_and_capacity_reuse(self):
        rng=random.Random(0xBA0B0102)
        states=[store_wire(capacity=(8,14,64,256,4096)[i%5]) for i in range(16)]
        prefix=[('insert',policy_wire('reader',[(2,'/secret/app')])),
                ('insert',policy_wire('operator',[(32,'/')])),('get',b'reader'),('remove',b'reader'),
                ('insert',policy_wire('reader',[(4,'/new')])),('get',b'reader')]
        steps=0
        for round_index in range(64):
            commands=[]
            for state in states:
                if round_index<len(prefix):
                    op,value=prefix[round_index]
                    command=(op,value,state) if op=='insert' else (op,value,state,SENTINEL)
                else: command=random_operation(rng,state)
                commands.append(command)
            for i,(command,result) in enumerate(zip(commands,self.compare(commands))):
                states[i]=result['arguments'][0 if command[0]=='authorize' else 1]; steps+=1
        self.assertEqual(steps,CORPUS_CASES['trace_steps'])

    def test_1024_wire_admission_cases_and_constructor_errors(self):
        rng=random.Random(0xBA0B0103)
        state=store_wire([('a',[(32,'/')]),('b',[(2,'/secret')])],512)
        policy=policy_wire('new',[(2,'/secret'),(4,'/other')]);commands=[]
        for i in (b'',b'a'*65,b'Upper',b'-edge',b'edge_',b'x\x00y',b'\xff'):
            commands += [('insert',policy_wire(i,[(1,'/')]),state),('get',i,state,SENTINEL),
                         ('remove',i,state,SENTINEL)]
        for p in (b'',b'relative',b'/..',b'/a/',b'/'+b'x'*1024,b'/\xff'):
            commands.append(('insert',policy_wire('new',[(32,'/'),(2,p)]),state))
        commands += [('insert',policy_wire('new',[]),state),('insert',policy_wire('new',[(0,'/')]),state),
                     ('insert',table_wire([('new',2,'/'),('different',4,'/')]),state)]
        commands += [('insert',policy[:n],state) for n in range(len(policy))]
        commands += [('get',b'a',state[:n],SENTINEL) for n in range(len(state))]
        while len(commands)<CORPUS_CASES['wire_admission']:
            if len(commands)%3==0:
                changed=bytearray(state)
                for _ in range(rng.randrange(1,4)): changed[rng.randrange(len(changed))]=rng.randrange(256)
                op=rng.choice(('insert','get','remove','authorize'))
                if op=='insert': c=(op,policy,bytes(changed))
                elif op in ('get','remove'): c=(op,b'a',bytes(changed),SENTINEL)
                else: c=(op,bytes(changed),assignments_wire(['a']),b'/',1)
            elif len(commands)%3==1:
                changed=bytearray(policy)
                for _ in range(rng.randrange(1,4)): changed[rng.randrange(len(changed))]=rng.randrange(256)
                c=('insert',bytes(changed),state)
            else:
                ids=bytearray(assignments_wire(['a','a','b']));ids[rng.randrange(len(ids))]=rng.randrange(256)
                c=('authorize',state,bytes(ids),rng.choice((b'/',b'/x',b'/..')),rng.choice((0,1,5,6,255)))
            commands.append(c)
        self.assertEqual(len(commands),CORPUS_CASES['wire_admission'])
        self.compare(commands)

    def test_maximum_fields_counts_and_bytes_match_original_rust(self):
        values=maximal_policies();state=store_wire(values,MAX_CAPACITY)
        self.assertEqual(self.native.timeout,5.0)
        self.compare([('get',values[-1][0],state,SENTINEL),('remove',values[255][0],state,SENTINEL),
                      ('insert',policy_wire(values[0][0],[(63,'/')]),state),
                      ('insert',policy_wire('new',[(2,'/')]),state),
                      ('authorize',state,assignments_wire([v[0] for v in values[256:]]),values[-1][1][-1][1],1)])
        rules=[r for _,group in values for r in group];identifier=b'a'*64
        one=store_wire([(identifier,rules)],MAX_CAPACITY)
        after=self.compare([('remove',identifier,one,b'\xa5'*1048576)])[0]['arguments'][1]
        restored=self.compare([('insert',policy_wire(identifier,rules),after)])[0]['arguments'][1]
        self.assertEqual(restored,one)
        path=b'/'+b'x'*1023;state=store_wire([(identifier,[(63,path)])])
        self.compare([('get',identifier,state,SENTINEL),('authorize',state,assignments_wire([identifier]),path,5),
                      ('authorize',state,assignments_wire([identifier]),path[:-1]+b'y',5)])

if __name__=='__main__': unittest.main()

"""Unchanged complete ServiceCore/owned crates with actual pinned dependencies.

The appended adapter accesses private RequestRegistry but does not replace any
business method. Complete domain SecretValue/Drop and all owning crates compile
unchanged with real serde_json and zeroize. Wire profile checks are test-only.
"""
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import tempfile
from hia.tests.rust_oracle import RustOracle
from hia.tests.server_policy_constraints_oracle import verified_dependencies as verify_json_dependencies
from hia.tests.plugin_manifest_rust_oracle import verified_dependencies as verify_zeroize_dependencies
ROOT=Path(__file__).resolve().parents[2]
CRATES=('identity','kv-engine','mount-router','namespace','operator-api','policy','telemetry','token')
ADAPTER=r'''
fn rr_u32(b:&[u8],p:usize)->usize {u32::from_le_bytes(b[p..p+4].try_into().unwrap()) as usize}
fn rr_u64(b:&[u8],p:usize)->u64 {u64::from_le_bytes(b[p..p+8].try_into().unwrap())}
fn rr_ascii(b:&[u8])->String {b.iter().map(|v|if v.is_ascii(){*v as char}else{'\0'}).collect()}
fn rr_id(b:&[u8])->Result<Id,u32> {Id::parse(rr_ascii(b)).map_err(|e|4096|(e as u32+1))}
fn rr_key(b:&[u8])->Result<RequestKey,u32> {
    if b.len()<8 || &b[..4]!=b"HRK1" || b[7]!=0 {return Err(256);}
    let (a,n,r)=(b[4] as usize,b[5] as usize,b[6] as usize);
    if 8+a+n+r!=b.len(){return Err(256);}
    Ok(RequestKey{principal_id:rr_id(&b[8..8+a])?,namespace_id:rr_id(&b[8+a..8+a+n])?,request_id:rr_id(&b[8+a+n..])?})
}
fn rr_binding(b:&[u8])->Result<RequestBinding,u32> {
    if b.len()<24 || &b[..4]!=b"HRB1" || b[4]>3 || b[5]>1 || b[6..8]!=[0,0] {return Err(256);}
    let (pl,vl,scalar)=(rr_u32(b,16),rr_u32(b,20),rr_u64(b,8));
    if 24+pl+vl!=b.len(){return Err(256);}
    let path=CanonicalPath::parse(rr_ascii(&b[24..24+pl])).map_err(|e|4096|(e as u32+1))?;
    if (b[5]==0&&scalar!=0)||(b[4]>=2&&(b[5]!=0||scalar!=0)){return Err(256);}
    let optional=(b[5]==1).then_some(scalar);
    let operation=match b[4]{
        0=>{if vl!=0{return Err(256);}ServiceOperation::KvRead{version:optional}},
        1=>ServiceOperation::KvWrite{value:SecretValue::new(b[24+pl..].to_vec()).map_err(|e|4096|(e as u32+1))?,cas:optional},
        2=>{if vl!=0{return Err(256);}ServiceOperation::KvDelete},
        3=>{if vl!=0{return Err(256);}ServiceOperation::KvList},_=>unreachable!(),};
    Ok(RequestBinding{path,operation})
}
fn rr_restore(b:&[u8])->Result<(RequestRegistry,usize),u32> {
    if !(32..=1048576).contains(&b.len())||&b[..4]!=b"HRG1"{return Err(256);}
    let (storage,capacity,used)=(rr_u32(b,4),rr_u64(b,8) as usize,rr_u32(b,16));
    let (pn,un,rn)=(rr_u32(b,20),rr_u32(b,24),rr_u32(b,28));
    if b.len()!=32+storage||capacity==0||used>storage||pn+un+rn>512||b[32+used..].iter().any(|v|*v!=0){return Err(256);}
    let mut store=RequestRegistry::new(capacity).map_err(|_|256u32)?;
    let mut pos=32;let mut previous:Option<(usize,RequestKey)>=None;
    for _ in 0..pn+un+rn{
        let h=b.get(pos..pos+12).filter(|_|pos+12<=32+used).ok_or(256u32)?;
        let (tag,kl,bl)=(rr_u32(h,0),rr_u32(h,4),rr_u32(h,8));pos+=12;
        if tag>2||kl+bl>32+used-pos{return Err(256);}
        let key=rr_key(&b[pos..pos+kl]).map_err(|_|256u32)?;
        let binding=if tag==2{if bl!=0{return Err(256);}None}else{Some(rr_binding(&b[pos+kl..pos+kl+bl]).map_err(|_|256u32)?)};
        if previous.as_ref().is_some_and(|(pt,pk)|*pt>tag||(*pt==tag&&pk>=&key)){return Err(256);}
        previous=Some((tag,key.clone()));pos+=kl+bl;
        match tag{
            0=>{if store.pending.insert(key,binding.unwrap()).is_some(){return Err(256);}},
            1=>{if store.unresolved.insert(key,binding.unwrap()).is_some(){return Err(256);}},
            2=>{if !store.resolved.insert(key){return Err(256);}},_=>unreachable!(),}
    }
    let c=store.counts();
    if pos!=32+used||(c.pending,c.unresolved,c.resolved)!=(pn,un,rn){return Err(256);}
    Ok((store,storage))
}
fn rr_key_bytes(k:&RequestKey)->Vec<u8>{
    let ids=[k.principal_id.as_str().as_bytes(),k.namespace_id.as_str().as_bytes(),k.request_id.as_str().as_bytes()];
    let mut b=b"HRK1".to_vec();b.extend_from_slice(&[ids[0].len() as u8,ids[1].len() as u8,ids[2].len() as u8,0]);
    for id in ids{b.extend_from_slice(id);}b
}
fn rr_binding_bytes(value:&RequestBinding)->Vec<u8>{
    let (op,optional,bytes):(u8,Option<u64>,&[u8])=match &value.operation{
        ServiceOperation::KvRead{version}=>(0,*version,&[]),
        ServiceOperation::KvWrite{value,cas}=>(1,*cas,value.expose()),
        ServiceOperation::KvDelete=>(2,None,&[]),ServiceOperation::KvList=>(3,None,&[]),};
    let path=value.path.as_str().as_bytes();let mut b=b"HRB1".to_vec();
    b.extend_from_slice(&[op,u8::from(optional.is_some()),0,0]);b.extend_from_slice(&optional.unwrap_or(0).to_le_bytes());
    b.extend_from_slice(&(path.len() as u32).to_le_bytes());b.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    b.extend_from_slice(path);b.extend_from_slice(bytes);b
}
fn rr_append(out:&mut Vec<u8>,tag:u32,key:&RequestKey,binding:Option<&RequestBinding>){
    let key=rr_key_bytes(key);let binding=binding.map(rr_binding_bytes).unwrap_or_default();
    out.extend_from_slice(&tag.to_le_bytes());out.extend_from_slice(&(key.len() as u32).to_le_bytes());
    out.extend_from_slice(&(binding.len() as u32).to_le_bytes());out.extend_from_slice(&key);out.extend_from_slice(&binding);
}
fn rr_store(s:&RequestRegistry,storage:usize)->Result<Vec<u8>,u32>{
    let c=s.counts();let mut body=Vec::new();
    for (key,binding) in &s.pending{rr_append(&mut body,0,key,Some(binding));}
    for (key,binding) in &s.unresolved{rr_append(&mut body,1,key,Some(binding));}
    for key in &s.resolved{rr_append(&mut body,2,key,None);}
    if c.total()>512||body.len()>storage{return Err(257);}
    let mut out=b"HRG1".to_vec();out.extend_from_slice(&(storage as u32).to_le_bytes());
    out.extend_from_slice(&(c.capacity as u64).to_le_bytes());
    for value in [body.len(),c.pending,c.unresolved,c.resolved]{out.extend_from_slice(&(value as u32).to_le_bytes());}
    out.extend_from_slice(&body);out.resize(storage+32,0);Ok(out)
}
fn rr_code(r:Result<(),ServiceError>)->u32{match r{
    Ok(())=>0,Err(ServiceError::DuplicateRequest)=>1,Err(ServiceError::RequestBindingMismatch)=>2,
    Err(ServiceError::RequestRegistrySaturated)=>3,Err(ServiceError::RequestRegistryInvariant)=>4,
    Err(ServiceError::InvalidRequestRegistryCapacity)=>5,Err(_)=>panic!("unexpected registry error"),}}
pub fn rr_new(capacity:u64,before:&[u8])->(u32,Vec<u8>,Vec<u8>){
    let store=match RequestRegistry::new(capacity as usize){Ok(s)=>s,Err(e)=>return(rr_code(Err(e)),before.to_vec(),Vec::new())};
    if !(32..=1048576).contains(&before.len()){return(256,before.to_vec(),Vec::new());}
    (0,rr_store(&store,before.len()-32).unwrap(),Vec::new())
}
pub fn rr_counts(before:&[u8],old:&[u8])->(u32,Vec<u8>,Vec<u8>){
    let reject=|c|(c,before.to_vec(),old.to_vec());
    let (store,_)=match rr_restore(before){Ok(s)=>s,Err(e)=>return reject(e)};
    if old.len()!=40{return reject(256);}
    let c=store.counts();let mut out=Vec::new();
    for n in [c.capacity,c.pending,c.unresolved,c.resolved,c.total()]{out.extend_from_slice(&(n as u64).to_le_bytes());}
    (0,before.to_vec(),out)
}
pub fn rr_begin(key:&[u8],binding:&[u8],before:&[u8])->(u32,Vec<u8>,Vec<u8>){
    let reject=|c|(c,before.to_vec(),Vec::new());
    let key=match rr_key(key){Ok(k)=>k,Err(e)=>return reject(e)};
    let binding=match rr_binding(binding){Ok(b)=>b,Err(e)=>return reject(e)};
    let (mut store,storage)=match rr_restore(before){Ok(s)=>s,Err(e)=>return reject(e)};
    let status=rr_code(store.begin(key,binding));
    match rr_store(&store,storage){Ok(after)=>(status,after,Vec::new()),Err(e)=>reject(e)}
}
pub fn rr_step(op:&str,key:&[u8],before:&[u8])->(u32,Vec<u8>,Vec<u8>){
    let reject=|c|(c,before.to_vec(),Vec::new());
    let key=match rr_key(key){Ok(k)=>k,Err(e)=>return reject(e)};
    let (mut store,storage)=match rr_restore(before){Ok(s)=>s,Err(e)=>return reject(e)};
    let r=match op{"abort"=>store.abort(&key),"mark_resolved"=>store.mark_resolved(&key),
                  "mark_unresolved"=>store.mark_unresolved(&key),"resolve_unresolved"=>store.resolve_unresolved(&key),
                  _=>panic!("unknown operation")};
    let status=rr_code(r);(status,rr_store(&store,storage).unwrap(),Vec::new())
}
'''
MAIN=r'''
#![forbid(unsafe_code)]
mod service;
use std::io::{self,BufRead,Write};
fn unhex(s:&str)->Vec<u8>{s.as_bytes().chunks_exact(2).map(|v|
    u8::from_str_radix(std::str::from_utf8(v).unwrap(),16).unwrap()).collect()}
fn hex(b:&[u8])->String{use std::fmt::Write;let mut s=String::new();for v in b{write!(&mut s,"{v:02x}").unwrap();}s}
fn main()->io::Result<()>{
    assert_eq!(usize::BITS,64);
    let stdin=io::stdin();let mut out=io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines(){let line=line?;let f:Vec<&str>=line.split('\t').collect();
        let (status,after,answer)=match f[0]{
            "new"=>service::rr_new(f[1].parse().unwrap(),&unhex(f[2])),
            "counts"=>service::rr_counts(&unhex(f[1]),&unhex(f[2])),
            "begin"=>service::rr_begin(&unhex(f[1]),&unhex(f[2]),&unhex(f[3])),
            op=>service::rr_step(op,&unhex(f[1]),&unhex(f[2])),
        };writeln!(out,"{status}\t{}\t{}",hex(&after),hex(&answer))?;
    }out.flush()
}
'''

class ServiceRequestRegistryRustOracle(RustOracle):
    def __init__(self,rustc=None,dependencies=None,zeroize_dependencies=None):
        selected=rustc or os.environ.get('HEPTABAO_RUSTC')
        deps=dependencies or os.environ.get('HEPTABAO_CONSTRAINTS_RUST_DEPS')
        zero=zeroize_dependencies or os.environ.get('HEPTABAO_PLUGIN_MANIFEST_DEPS')
        if not selected or not deps or not zero:
            raise RuntimeError('RequestRegistry oracle needs actual Rust, pinned serde_json and zeroize dependencies')
        self.rustc=Path(selected).resolve()
        self.version=self.run([self.rustc,'--version']).strip()
        deps,json_identity=verify_json_dependencies(deps,self.rustc)
        zero,zero_identity=verify_zeroize_dependencies(zero,self.rustc)
        self._temporary=tempfile.TemporaryDirectory(prefix='heptabao-request-registry-oracle-')
        self.work=Path(self._temporary.name)
        try:
            paths=['crates/heptabao-domain/src/lib.rs','crates/heptabao-domain/src/json.rs']
            paths += [f'crates/heptabao-{name}/src/lib.rs' for name in CRATES]
            paths += ['crates/heptabao-service-core/src/lib.rs']
            self.sources={path:(ROOT/path).read_bytes() for path in paths}
            domain=self.work/'domain';domain.mkdir()
            for name in ('lib.rs','json.rs'):
                (domain/name).write_bytes(self.sources['crates/heptabao-domain/src/'+name])
            flags=['-L','dependency='+str(deps),'-L','dependency='+str(zero),'-L','dependency='+str(self.work)]
            domain_lib=self.work/'libheptabao_domain.rlib'
            self.run([self.rustc,'--edition=2024','--crate-name','heptabao_domain','--crate-type=rlib',
                      '-C','opt-level=2','-A','dead_code',domain/'lib.rs',
                      '--extern','serde='+str(deps/'libserde_core.rlib'),
                      '--extern','serde_json='+str(deps/'libserde_json.rlib'),
                      '--extern','zeroize='+str(zero/'libzeroize.rlib'),*flags,'-o',domain_lib])
            self.library_flags=[*flags,'--extern','heptabao_domain='+str(domain_lib)]
            for name in CRATES:
                crate='heptabao_'+name.replace('-','_');source=self.work/(crate+'.rs')
                source.write_bytes(self.sources[f'crates/heptabao-{name}/src/lib.rs'])
                artifact=self.work/('lib'+crate+'.rlib')
                self.run([self.rustc,'--edition=2024','--crate-name',crate,'--crate-type=rlib',
                          '-C','opt-level=2','-A','dead_code',source,*self.library_flags,'-o',artifact])
                self.library_flags += ['--extern',crate+'='+str(artifact)]
            original=self.sources['crates/heptabao-service-core/src/lib.rs']
            (self.work/'service.rs').write_bytes(original+ADAPTER.encode())
            (self.work/'main.rs').write_text(MAIN)
            self.executable=self.work/'oracle'
            self.run([self.rustc,'--edition=2024','-C','opt-level=2','-A','dead_code',
                      self.work/'main.rs',*self.library_flags,'-o',self.executable])
            if any((ROOT/path).read_bytes()!=raw for path,raw in self.sources.items()):
                raise RuntimeError('Original source changed during RequestRegistry oracle compilation')
            self.identity={'schema':'heptabao.service-request-registry-original-rust.v1',
                           'rustc':self.version,'business_functions_modified':False,
                           'full_service_core_source':True,'full_domain_and_secret_value':True,
                           'original_sources':[{'path':p,'bytes':len(b),'sha256':sha256(b).hexdigest(),
                                                'copied_in_full':True} for p,b in self.sources.items()],
                           'json_dependencies':json_identity,'zeroize_dependencies':zero_identity,
                           'adapter_sha256':sha256(ADAPTER.encode()).hexdigest(),
                           'executable_sha256':sha256(self.executable.read_bytes()).hexdigest()}
        except BaseException:
            self.close();raise

    @staticmethod
    def run(command):
        result=subprocess.run(list(map(str,command)),capture_output=True,text=True,timeout=60)
        if result.returncode:
            raise RuntimeError('Original RequestRegistry oracle command failed: '+result.stderr)
        return result.stdout

    def original_tests(self):
        executable=self.work/'original-tests'
        self.run([self.rustc,'--edition=2024','--test','-A','dead_code',self.work/'main.rs',
                  *self.library_flags,'-o',executable])
        return self.run([executable])

"""Run original RawHeaders and IndexValue deserialization with actual crates.

The original structs, Serialize derive, Deserialize visitor, Drop, codec,
RawHeaders::push/finish and complete ParseError support are extracted unchanged.
The added Rust adapter only admits/observes the declared byte snapshot and
maps the original complete error shape. It never parses an index or policy.
The selected serde_json features include actual arbitrary_precision behavior;
unknown fields use original serde::de::IgnoredAny, not a substitute Value.
"""
from __future__ import annotations

from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from hia.tests.server_consistency_headers_dependencies import verified_dependencies, artifact_name
from hia.tests.server_policy_constraints_oracle import verified_dependencies as verify_json_dependencies
from hia.tests.plugin_manifest_rust_oracle import verified_dependencies as verify_zeroize_dependencies

ROOT = Path(__file__).resolve().parents[2]
ORIGINAL = ROOT/'crates/heptabao-server/src/http_consistency.rs'
HTTP = ROOT/'crates/heptabao-server/src/http.rs'
SPANS = {
    'index_type_visitor_drop_codec': (b'#[derive(Default, Serialize)]', b'\nimpl IndexValue {'),
    'fallback': (b'#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]',
                 b'\n#[derive(Clone, Copy)]\npub(crate) struct Settings'),
    'raw_headers_complete': (b'#[derive(Default)]\npub(super) struct RawHeaders',
                             b'\npub(crate) struct Observation'),
}
IMPORTS = b'''use super::*;
use base64::{Engine as _,alphabet,engine::{GeneralPurpose,GeneralPurposeConfig}};
use serde::Serialize;
use serde::de::{self,MapAccess,Visitor};
use std::fmt;
'''

ADAPTER = r'''
const ERROR:u32=0x80000000;
const LIMIT:usize=1048576;
fn word(b:&[u8],at:usize)->usize {u32::from_le_bytes(b[at..at+4].try_into().unwrap()) as usize}
fn put(b:&mut [u8],at:usize,value:usize) {b[at..at+4].copy_from_slice(&(value as u32).to_le_bytes());}
fn decode(b:&[u8])->Result<RawHeaders,u32> {
    if b.len()<32 || b.len()>LIMIT || &b[..8]!=b"HBCH0001" {return Err(256)}
    let present=word(b,8);let count=word(b,12);let lengths=[word(b,16),word(b,20),word(b,24)];
    let used=word(b,28);
    if present>1 || count>2 || lengths[0]>MAX_INDEX || (present==0 && lengths[0]!=0)
       || (count==0 && lengths[1]!=0) || (count<2 && lengths[2]!=0)
       || lengths.iter().any(|n|*n>LIMIT) || used!=32+lengths.iter().sum::<usize>()
       || used>b.len() || b[used..].iter().any(|v|*v!=0) {return Err(256)}
    let mut strings=Vec::new();let mut at=32;
    for length in lengths {
        strings.push(std::str::from_utf8(&b[at..at+length]).map_err(|_|256u32)?.to_owned());at+=length;
    }
    let mut raw=RawHeaders::default();
    if present!=0 {raw.indices.push(Zeroizing::new(strings[0].clone()));}
    for item in strings[1..1+count].iter() {raw.policies.push(Zeroizing::new(item.clone()));}
    Ok(raw)
}
fn required(raw:&RawHeaders)->usize {
    32+raw.indices.iter().chain(raw.policies.iter()).map(|v|v.len()).sum::<usize>()
}
fn encode(raw:&RawHeaders,out:&mut [u8]) {
    out.fill(0);out[..8].copy_from_slice(b"HBCH0001");
    put(out,8,raw.indices.len());put(out,12,raw.policies.len());
    put(out,16,raw.indices.first().map_or(0,|v|v.len()));
    put(out,20,raw.policies.first().map_or(0,|v|v.len()));
    put(out,24,raw.policies.get(1).map_or(0,|v|v.len()));put(out,28,required(raw));
    let mut at=32;
    for value in raw.indices.iter().chain(raw.policies.iter()) {
        out[at..at+value.len()].copy_from_slice(value.as_bytes());at+=value.len();
    }
}
fn error_code(error:ParseError)->u32 {
    assert_eq!((error.status,error.empty_errors,error.health_head,error.outer_bad_request),
               (400,false,None,false));
    match error.message {
        "expected at most one value for \"X-Vault-Index\""=>1,
        "index header exceeds limit"=>2,
        "expected at most two values for \"X-Vault-Inconsistent\""=>3,
        "failed to decode \"X-Vault-Index\""=>4,
        "X-Vault-Inconsistent=fail cannot be used with more than one value"=>5,
        "X-Vault-Inconsistent=forward-active-node cannot be used with more than one value"=>6,
        "unknown second value for \"X-Vault-Inconsistent\": must either be \"fail\" or \"forward-active-node\""=>7,
        "unknown value for \"X-Vault-Inconsistent\" header"=>8,
        other=>panic!("unmapped original consistency error: {other}"),
    }
}
pub fn run(operation:&str,args:&[Vec<u8>])->(u32,Vec<Vec<u8>>) {
    let mut after=args.to_vec();
    if operation=="default" {
        assert_eq!(args.len(),1);
        if !(32..=LIMIT).contains(&args[0].len()) {return(ERROR|260,after)}
        encode(&RawHeaders::default(),&mut after[0]);return(0,after);
    }
    if operation=="push" {
        assert_eq!(args.len(),3);
        if args[0].len()>LIMIT || args[1].len()>LIMIT {return(ERROR|256,after)}
        let mut raw=match decode(&args[2]) {Ok(v)=>v,Err(e)=>return(ERROR|e,after)};
        let name=match std::str::from_utf8(&args[0]) {Ok(v)=>v,Err(_)=>return(ERROR|257,after)};
        let value=match std::str::from_utf8(&args[1]) {Ok(v)=>v,Err(_)=>return(ERROR|257,after)};
        let accepted=match raw.push(name,value) {Ok(v)=>v,Err(e)=>return(ERROR|error_code(e),after)};
        if required(&raw)>args[2].len() {return(ERROR|260,after)}
        encode(&raw,&mut after[2]);return(u32::from(accepted),after);
    }
    assert_eq!(operation,"finish");assert_eq!(args.len(),2);
    let raw=match decode(&args[0]) {Ok(v)=>v,Err(e)=>return(ERROR|e,after)};
    let headers=match raw.finish() {Ok(v)=>v,Err(e)=>return(ERROR|error_code(e),after)};
    let(cluster,value)=headers.index.as_ref().map_or(("",""),|v|(v.cluster.as_str(),v.value.as_str()));
    let used=32+cluster.len()+value.len();
    if after[1].len()<used || after[1].len()>LIMIT {return(ERROR|260,after)}
    after[1][..8].copy_from_slice(b"HBCR0001");
    put(&mut after[1],8,usize::from(headers.index.is_some()));
    put(&mut after[1],12,usize::from(headers.present_policy));put(&mut after[1],16,usize::from(headers.await_state));
    put(&mut after[1],20,match headers.fallback {None=>0,Some(Fallback::Fail)=>1,Some(Fallback::Forward)=>2});
    put(&mut after[1],24,cluster.len());put(&mut after[1],28,value.len());
    after[1][32..32+cluster.len()].copy_from_slice(cluster.as_bytes());
    after[1][32+cluster.len()..used].copy_from_slice(value.as_bytes());(used as u32,after)
}
'''

MAIN = r'''
#![forbid(unsafe_code)]
use std::io::{self,BufRead,Write};
use zeroize::{Zeroizing,Zeroize};
use serde::Deserialize;
mod consistency;
fn unhex(s:&str)->Vec<u8>{assert_eq!(s.len()%2,0);s.as_bytes().chunks_exact(2).map(|v|
    u8::from_str_radix(std::str::from_utf8(v).unwrap(),16).unwrap()).collect()}
fn hex(b:&[u8])->String{use std::fmt::Write;let mut out=String::new();
    for v in b {write!(&mut out,"{v:02x}").unwrap();}out}
fn main()->io::Result<()> {
    let mut out=io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines(){let line=line?;let mut parts=line.split('\t');
        let op=parts.next().unwrap();let args:Vec<_>=parts.map(unhex).collect();
        let(status,after)=consistency::run(op,&args);write!(out,"{status}")?;
        for bytes in &after {write!(out,"\t{}",hex(bytes))?;}writeln!(out)?;}
    out.flush()
}
'''


class ServerConsistencyHeadersRustOracle:
    def __init__(self, rustc=None, dependencies=None, json_dependencies=None, zeroize_dependencies=None):
        selected=rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        deps=dependencies or os.environ.get('HEPTABAO_CONSISTENCY_HEADERS_DEPS')
        common=json_dependencies or os.environ.get('HEPTABAO_CONSTRAINTS_RUST_DEPS')
        zeroize=zeroize_dependencies or os.environ.get('HEPTABAO_PLUGIN_MANIFEST_DEPS')
        if not selected or not deps or not common or not zeroize:
            raise RuntimeError('Set explicit Rust and consistency/JSON/zeroize dependency paths')
        self.rustc=Path(selected).resolve()
        common,common_identity=verify_json_dependencies(common,self.rustc)
        deps,dependency_identity=verified_dependencies(deps,self.rustc,common)
        zeroize,zeroize_identity=verify_zeroize_dependencies(zeroize,self.rustc)
        self.temporary=tempfile.TemporaryDirectory(prefix='heptabao-consistency-rust-')
        work=Path(self.temporary.name)
        try:
            original=ORIGINAL.read_bytes();http=HTTP.read_bytes();parts={}
            for name,(begin,end) in SPANS.items():
                if original.count(begin)!=1 or original.count(end)!=1:
                    raise RuntimeError('Original consistency extraction changed: '+name)
                start,stop=original.index(begin),original.index(end)
                if stop<=start:raise RuntimeError('Original consistency extraction order changed')
                parts[name]=original[start:stop]
            declarations=re.findall(rb'(?m)^const MAX_INDEX: usize = [^\r\n;]+;$',original)
            if len(declarations)!=1:raise RuntimeError('Original MAX_INDEX declaration changed')
            parts['max_index']=declarations[0]
            begin,end=b'struct ParseError {',b'\nfn outer_bad('
            if http.count(begin)!=1 or http.count(end)!=1:raise RuntimeError('Original HTTP error support changed')
            parts['http_error_support']=http[http.index(begin):http.index(end)]
            staged={'consistency.rs':IMPORTS+b'\n\n'.join(parts[name] for name in
                ('max_index','index_type_visitor_drop_codec','fallback','raw_headers_complete'))+ADAPTER.encode(),
                'main.rs':MAIN.encode()+b'\n'+parts['http_error_support']}
            for name,raw in staged.items():(work/name).write_bytes(raw)
            compiler_hash=sha256(self.rustc.read_bytes()).hexdigest()
            self.executable=work/'oracle'
            command=[str(self.rustc),'--edition=2024','-C','opt-level=2','-C','strip=symbols',
                     '-A','dead_code',str(work/'main.rs'),'-o',str(self.executable)]
            for name in ('serde','serde_json','base64'):
                command += ['--extern',name+'='+str(deps/artifact_name(name))]
            command += ['--extern','zeroize='+str(zeroize/'libzeroize.rlib')]
            for folder in (deps,common,zeroize):command += ['-L','dependency='+str(folder)]
            result=subprocess.run(command,capture_output=True,text=True,timeout=60)
            if result.returncode:raise RuntimeError('Original consistency closure compilation failed: '+result.stderr)
            if (ORIGINAL.read_bytes()!=original or HTTP.read_bytes()!=http
                    or any((work/name).read_bytes()!=raw for name,raw in staged.items())
                    or sha256(self.rustc.read_bytes()).hexdigest()!=compiler_hash):
                raise RuntimeError('Original consistency source/compiler changed during build')
            self.identity={'schema':'heptabao.consistency-headers-original-rust-oracle.v1',
                'rustc':dependency_identity['rustc'],'compiler_sha256':compiler_hash,
                'source_sha256':{'http_consistency':sha256(original).hexdigest(),'http':sha256(http).hexdigest()},
                'excerpt_sha256':{name:sha256(raw).hexdigest() for name,raw in parts.items()},
                'compiled_source_sha256':{name:sha256(raw).hexdigest() for name,raw in staged.items()},
                'original_business_functions_modified':False,'original_index_visitor_derive_drop_unchanged':True,
                'original_http_error_support_unchanged':True,'actual_base64_serde_json_serde_zeroize':True,
                'dependencies':dependency_identity,'zeroize_dependencies':zeroize_identity,
                'http_framing_body_io_included':False,'foreign_state_drop_equivalence_claimed':False,
                'executable_sha256':sha256(self.executable.read_bytes()).hexdigest()}
        except BaseException:self.close();raise

    def batch(self,cases):
        wire='\n'.join('\t'.join([name.removeprefix('server_consistency_headers_')]+
            [bytes(v).hex() for v in args]) for name,args in cases)+'\n'
        result=subprocess.run([str(self.executable)],input=wire,capture_output=True,text=True,timeout=30)
        if result.returncode:raise RuntimeError('Original consistency execution failed: '+result.stderr)
        rows=result.stdout.splitlines()
        if len(rows)!=len(cases):raise RuntimeError('Incomplete original consistency observations')
        return [(int(row[0]),[bytes.fromhex(v) for v in row[1:]]) for row in (line.split('\t') for line in rows)]

    def close(self):self.temporary.cleanup()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()

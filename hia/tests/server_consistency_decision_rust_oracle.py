"""Original Settings, raft index and consistency decision methods, unchanged.

The complete original IndexValue/ResponseIndex closure retains actual serde,
base64 and zeroize. Settings retains the complete original listener-duration
module. Adapter code admits typed byte records and serializes their fields; it
does not replace duration parsing, index parsing or the decision algorithm.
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

ROOT=Path(__file__).resolve().parents[2]
ORIGINAL=ROOT/'crates/heptabao-server/src/http_consistency.rs'
DURATION=ROOT/'crates/heptabao-server/src/http_consistency_duration.rs'
SPANS={
    'index_complete':(b'#[derive(Default, Serialize)]',
                      b'#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]'),
    'settings_complete':(b'#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]',
                         b'#[derive(Default)]\npub(super) struct RawHeaders'),
    'headers_type':(b'#[derive(Default)]\npub(crate) struct Headers',b'\nimpl RawHeaders {'),
    'observation_decision_complete':(b'pub(crate) struct Observation {',
                                    b'\n/// The consistency middleware owns'),
}
IMPORTS=b'''use super::*;
use base64::{Engine as _,alphabet,engine::{GeneralPurpose,GeneralPurposeConfig}};
use serde::Serialize;
use serde::de::{self,MapAccess,Visitor};
use std::fmt;
'''

ADAPTER=r'''
const LIMIT:usize=1048576;
fn word(b:&[u8],p:usize)->usize {u32::from_le_bytes(b[p..p+4].try_into().unwrap()) as usize}
fn wide(b:&[u8],p:usize)->u64 {u64::from_le_bytes(b[p..p+8].try_into().unwrap())}
fn put(b:&mut [u8],p:usize,v:usize) {b[p..p+4].copy_from_slice(&(v as u32).to_le_bytes());}
fn text(b:&[u8])->Result<&str,u32> {std::str::from_utf8(b).map_err(|_|257)}
fn settings_decode(b:&[u8])->Result<Settings,u32> {
    if b.len()<32 || b.len()>LIMIT || &b[..8]!=b"HBCS0001" {return Err(256)}
    let fallback=word(b,8);let missing=word(b,12);let nanos=word(b,24);
    if fallback>1 || missing>1 || nanos>=1000000000 || word(b,28)!=0 {return Err(256)}
    Ok(Settings{wait:Duration::new(wide(b,16),nanos as u32),
        fallback:if fallback==0{Fallback::Fail}else{Fallback::Forward},missing_forward:missing!=0})
}
fn settings_encode(v:Settings,b:&mut [u8]) {
    b[..8].copy_from_slice(b"HBCS0001");put(b,8,usize::from(v.fallback==Fallback::Forward));
    put(b,12,usize::from(v.missing_forward));b[16..24].copy_from_slice(&v.wait.as_secs().to_le_bytes());
    put(b,24,v.wait.subsec_nanos() as usize);put(b,28,0);
}
fn headers_decode(b:&[u8])->Result<Headers,u32> {
    if b.len()<32 || b.len()>LIMIT || &b[..8]!=b"HBCR0001" {return Err(256)}
    let present=word(b,8);let policy=word(b,12);let waiting=word(b,16);let fallback=word(b,20);
    let cn=word(b,24);let vn=word(b,28);
    if present>1 || policy>1 || waiting>1 || fallback>2 || cn>LIMIT || vn>LIMIT
       || 32+cn+vn>b.len() || (present==0 && (cn!=0 || vn!=0)) {return Err(256)}
    let cluster=std::str::from_utf8(&b[32..32+cn]).map_err(|_|256u32)?;
    let value=std::str::from_utf8(&b[32+cn..32+cn+vn]).map_err(|_|256u32)?;
    Ok(Headers{index:(present!=0).then(||IndexValue{cluster:cluster.to_owned(),value:value.to_owned()}),
        present_policy:policy!=0,await_state:waiting!=0,
        fallback:match fallback {0=>None,1=>Some(Fallback::Fail),_=>Some(Fallback::Forward)}})
}
fn observation_decode(b:&[u8])->Result<(Option<Observation>,bool),u32> {
    if b.len()<64 || b.len()>LIMIT || &b[..8]!=b"HBCO0001" {return Err(256)}
    let present=word(b,8);let standby=word(b,12);let cp=word(b,16);let ap=word(b,20);
    let committed=wide(b,24);let applied=wide(b,32);let cn=word(b,40);let elapsed=word(b,44);
    if present>1 || standby>1 || cp>1 || ap>1 || elapsed>1 || cn>LIMIT || b.len()!=64+cn
       || b[48..64].iter().any(|v|*v!=0) || (cp==0 && committed!=0) || (ap==0 && applied!=0)
       || (present==0 && (standby!=0 || cp!=0 || ap!=0 || cn!=0)) {return Err(256)}
    let cluster=std::str::from_utf8(&b[64..]).map_err(|_|256u32)?;
    Ok(((present!=0).then(||Observation{cluster:cluster.to_owned(),standby:standby!=0,
        committed:(cp!=0).then_some(committed),applied:(ap!=0).then_some(applied)}),elapsed!=0))
}
fn index_encode(index:Option<u64>,b:&mut [u8]) {
    b[..8].copy_from_slice(b"HBIX0001");put(b,8,usize::from(index.is_some()));put(b,12,0);
    b[16..24].copy_from_slice(&index.unwrap_or(0).to_le_bytes());
}
fn settings_error(error:String)->u32 {
    match error.as_str() {
        "invalid consistency_fallback_behavior"=>1,
        "invalid consistency_max_index_wait duration"=>2,
        "consistency_max_index_wait exceeds the bounded listener budget"=>3,
        other=>panic!("unmapped original Settings error: {other}"),
    }
}
pub fn run(operation:&str,args:&[Vec<u8>])->(u32,Vec<Vec<u8>>) {
    let mut after=args.to_vec();
    match operation {
        "settings_default"=>{
            assert_eq!(args.len(),1);
            if !(32..=LIMIT).contains(&args[0].len()){return(260,after)}
            settings_encode(Settings::default(),&mut after[0]);(0,after)
        },
        "settings_checked"=>{
            assert_eq!(args.len(),4);let q=&args[0];
            if q.len()!=16 || &q[..8]!=b"HBCQ0001" || q[8]>1 || q[9]>1 || q[10]>1
               || q[11..].iter().any(|v|*v!=0) || args[1].len()>LIMIT || args[2].len()>LIMIT
               || (q[8]==0 && !args[1].is_empty()) || (q[9]==0 && !args[2].is_empty()) {return(256,after)}
            let wait=match text(&args[1]){Ok(v)=>v,Err(c)=>return(c,after)};
            let fallback=match text(&args[2]){Ok(v)=>v,Err(c)=>return(c,after)};
            let settings=match Settings::checked((q[8]!=0).then_some(wait),
                (q[9]!=0).then_some(fallback),q[10]!=0){Ok(v)=>v,Err(e)=>return(settings_error(e),after)};
            if !(32..=LIMIT).contains(&args[3].len()){return(260,after)}
            settings_encode(settings,&mut after[3]);(0,after)
        },
        "raft_index"=>{
            assert_eq!(args.len(),2);
            if args[0].len()>LIMIT{return(256,after)}
            let value=match text(&args[0]){Ok(v)=>v,Err(c)=>return(c,after)};
            if !(24..=LIMIT).contains(&args[1].len()){return(260,after)}
            let index=IndexValue{cluster:String::new(),value:value.to_owned()}.raft_index();
            index_encode(index,&mut after[1]);(0,after)
        },
        "response_index"=>{
            assert_eq!(args.len(),3);
            if args[0].len()>LIMIT || args[1].len()>LIMIT{return(256,after)}
            let encoded=match text(&args[0]){Ok(v)=>v,Err(c)=>return(c,after)};
            let cluster=match text(&args[1]){Ok(v)=>v,Err(c)=>return(c,after)};
            if !(24..=LIMIT).contains(&args[2].len()){return(260,after)}
            let index=ResponseIndex(encoded.to_owned()).raft_index_for_cluster(cluster);
            index_encode(index,&mut after[2]);(0,after)
        },
        "decide"=>{
            assert_eq!(args.len(),4);
            let headers=match headers_decode(&args[0]){Ok(v)=>v,Err(c)=>return(c,after)};
            let (observation,elapsed)=match observation_decode(&args[1]){Ok(v)=>v,Err(c)=>return(c,after)};
            let settings=match settings_decode(&args[2]){Ok(v)=>v,Err(c)=>return(c,after)};
            if !(16..=LIMIT).contains(&args[3].len()){return(260,after)}
            let decision=headers.decide(observation.as_ref(),settings,elapsed);
            after[3][..8].copy_from_slice(b"HBCD0001");
            put(&mut after[3],8,match decision{Decision::Continue=>0,Decision::Forward=>1,
                Decision::Await=>2,Decision::Reject=>3});put(&mut after[3],12,0);(0,after)
        },
        other=>panic!("unknown operation: {other}"),
    }
}
'''

MAIN=r'''
#![forbid(unsafe_code)]
use std::io::{self,BufRead,Write};
use std::time::Duration;
use zeroize::{Zeroizing,Zeroize};
use serde::Deserialize;
mod consistency;
fn unhex(s:&str)->Vec<u8>{assert_eq!(s.len()%2,0);s.as_bytes().chunks_exact(2).map(|v|
    u8::from_str_radix(std::str::from_utf8(v).unwrap(),16).unwrap()).collect()}
fn hex(b:&[u8])->String{use std::fmt::Write;let mut out=String::new();
    for v in b{write!(&mut out,"{v:02x}").unwrap();}out}
fn main()->io::Result<()> {
    let mut out=io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines(){let line=line?;let mut parts=line.split('\t');
        let op=parts.next().unwrap();let args:Vec<_>=parts.map(unhex).collect();
        let(status,after)=consistency::run(op,&args);write!(out,"{status}")?;
        for bytes in &after{write!(out,"\t{}",hex(bytes))?;}writeln!(out)?;}out.flush()
}
'''


class ServerConsistencyDecisionRustOracle:
    def __init__(self,rustc=None,dependencies=None,json_dependencies=None,zeroize_dependencies=None):
        selected=rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        deps=dependencies or os.environ.get('HEPTABAO_CONSISTENCY_HEADERS_DEPS')
        common=json_dependencies or os.environ.get('HEPTABAO_CONSTRAINTS_RUST_DEPS')
        zeroize=zeroize_dependencies or os.environ.get('HEPTABAO_PLUGIN_MANIFEST_DEPS')
        if not selected or not deps or not common or not zeroize:
            raise RuntimeError('Set Rust and actual consistency/JSON/zeroize dependency paths')
        self.rustc=Path(selected).resolve()
        common,common_identity=verify_json_dependencies(common,self.rustc)
        deps,dependency_identity=verified_dependencies(deps,self.rustc,common)
        zeroize,zeroize_identity=verify_zeroize_dependencies(zeroize,self.rustc)
        self.temporary=tempfile.TemporaryDirectory(prefix='heptabao-consistency-decision-rust-')
        work=Path(self.temporary.name)
        try:
            original=ORIGINAL.read_bytes();duration=DURATION.read_bytes();parts={}
            for name,(begin,end) in SPANS.items():
                if original.count(begin)!=1 or original.count(end)!=1:
                    raise RuntimeError('Original consistency extraction changed: '+name)
                start,stop=original.index(begin),original.index(end)
                if stop<=start:raise RuntimeError('Original consistency extraction order changed')
                parts[name]=original[start:stop]
            for name,pattern in (
                ('index_prefix',rb'(?m)^const INDEX_PREFIX: &str = [^\r\n;]+;$'),
                ('max_index',rb'(?m)^const MAX_INDEX: usize = [^\r\n;]+;$'),
                ('duration_declaration',rb'#\[path = "http_consistency_duration\.rs"\]\nmod duration;'),
            ):
                found=re.findall(pattern,original)
                if len(found)!=1:raise RuntimeError('Original declaration changed: '+name)
                parts[name]=found[0]
            staged={'consistency.rs':IMPORTS+b'\n\n'.join(parts[name] for name in (
                'index_prefix','max_index','duration_declaration','index_complete',
                'settings_complete','headers_type','observation_decision_complete'))+ADAPTER.encode(),
                'http_consistency_duration.rs':duration,'main.rs':MAIN.encode()}
            for name,raw in staged.items():(work/name).write_bytes(raw)
            compiler_hash=sha256(self.rustc.read_bytes()).hexdigest()
            self.executable=work/'oracle'
            command=[str(self.rustc),'--edition=2024','-C','opt-level=2','-C','strip=symbols',
                     '-A','dead_code',str(work/'main.rs'),'-o',str(self.executable)]
            for name in ('serde','serde_json','base64'):
                command+=['--extern',name+'='+str(deps/artifact_name(name))]
            command+=['--extern','zeroize='+str(zeroize/'libzeroize.rlib')]
            for folder in (deps,common,zeroize):command+=['-L','dependency='+str(folder)]
            result=subprocess.run(command,capture_output=True,text=True,timeout=60)
            if result.returncode:raise RuntimeError('Original consistency decision compilation failed: '+result.stderr)
            if (original!=ORIGINAL.read_bytes() or duration!=DURATION.read_bytes()
                    or any((work/name).read_bytes()!=raw for name,raw in staged.items())
                    or sha256(self.rustc.read_bytes()).hexdigest()!=compiler_hash):
                raise RuntimeError('Original consistency source/compiler changed during build')
            self.identity={'schema':'heptabao.consistency-decision-original-rust-oracle.v1',
                'rustc':dependency_identity['rustc'],'compiler_sha256':compiler_hash,
                'source_sha256':{'http_consistency':sha256(original).hexdigest(),
                                 'http_consistency_duration':sha256(duration).hexdigest()},
                'excerpt_sha256':{name:sha256(raw).hexdigest() for name,raw in parts.items()},
                'compiled_source_sha256':{name:sha256(raw).hexdigest() for name,raw in staged.items()},
                'original_business_functions_modified':False,'original_duration_module_complete':True,
                'actual_base64_serde_json_serde_zeroize':True,
                'original_apis_called':['Settings::default','Settings::checked','IndexValue::raft_index',
                    'ResponseIndex::raft_index_for_cluster','Headers::decide'],
                'dependencies':dependency_identity,'zeroize_dependencies':zeroize_identity,
                'transport_wait_loop_included':False,'foreign_state_drop_equivalence_claimed':False,
                'executable_sha256':sha256(self.executable.read_bytes()).hexdigest()}
        except BaseException:self.close();raise

    def batch(self,cases):
        wire='\n'.join('\t'.join([name.removeprefix('server_consistency_decision_')]+
            [bytes(v).hex() for v in args]) for name,args in cases)+'\n'
        result=subprocess.run([str(self.executable)],input=wire,capture_output=True,text=True,timeout=30)
        if result.returncode:raise RuntimeError('Original consistency decision execution failed: '+result.stderr)
        rows=result.stdout.splitlines()
        if len(rows)!=len(cases):raise RuntimeError('Incomplete original consistency decision observations')
        return [(int(row[0]),[bytes.fromhex(v) for v in row[1:]]) for row in (line.split('\t') for line in rows)]

    def close(self):self.temporary.cleanup()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()

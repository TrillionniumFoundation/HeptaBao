"""Execute the unchanged primary ACL template module with real zeroize.

The complete production auth_acl_template.rs file is copied unchanged; its
cfg(test) block is simply not selected by rustc. Original valid_name,
validate_path, AuthError, err, bad and denied are copied unchanged from auth.rs.
The adapter
only admits the new byte ABI, constructs actual IdentityTemplateValues through
its original insert method, and serializes actual selector/rendering results.
It does not supply an alternate parser, renderer, Unicode property or map.
Authoritative Identity projection and service authorization remain excluded.
"""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from hia.tests.plugin_manifest_rust_oracle import verified_dependencies

ROOT=Path(__file__).resolve().parents[2]
ORIGINAL=ROOT/'crates/heptabao-server/src/auth_acl_template.rs'
AUTH_SOURCE=ROOT/'crates/heptabao-server/src/auth.rs'

PREAMBLE=r'''
mod acl_template;
const LIMIT:usize=1048576;
const ERROR:u32=0x80000000;
const NONE:u32=0x40000000;
'''

ADAPTER=r'''
fn word(data:&[u8],at:usize)->usize {
    u32::from_le_bytes(data[at..at+4].try_into().unwrap()) as usize
}
fn text(data:&[u8])->Result<&str,u32> {std::str::from_utf8(data).map_err(|_|257)}
fn values(data:&[u8])->Result<acl_template::IdentityTemplateValues,u32> {
    if data.len()<16 || data.len()>LIMIT || &data[..4]!=b"HTV1" || word(data,4)>4096
        || data[8..16].iter().any(|b|*b!=0) {return Err(256);}
    let mut out=acl_template::IdentityTemplateValues::default();
    let mut at=16;let mut previous:Option<&str>=None;
    for _ in 0..word(data,4) {
        if data.len()-at<8 {return Err(256);}
        let kn=word(data,at);let vn=word(data,at+4);at+=8;
        if kn>data.len()-at || vn>data.len()-at-kn {return Err(256);}
        let key=text(&data[at..at+kn])?;
        let value=text(&data[at+kn..at+kn+vn])?;
        if previous.is_some_and(|p|p>=key) {return Err(256);}
        out.insert(key,value);previous=Some(key);at+=kn+vn;
    }
    if at!=data.len() {return Err(256);}
    Ok(out)
}
fn code(error:AuthError)->u32 {
    match (error.status,error.message.as_str()) {
        (400,"ACL template path exceeds its bound")=>2,
        (400,"unbalanced ACL template")=>3,
        (400,"unsupported or malformed Identity ACL selector")=>4,
        (400,"too many ACL template substitutions")=>5,
        (400,"invalid ACL path")=>6,
        (400,"only whole-segment + and terminal * ACL wildcards are supported")=>7,
        (403,"permission denied")=>8,
        (400,"ACL Identity substitution contains a forbidden wildcard")=>9,
        (403,"ACL Identity substitution contains a forbidden slash")=>10,
        other=>panic!("unmapped original error: {other:?}"),
    }
}
fn copy(value:&[u8],before:&[u8])->(u32,Vec<u8>) {
    if value.len()>before.len() {return(ERROR|260,before.to_vec());}
    let mut out=before.to_vec();out[..value.len()].copy_from_slice(value);
    (value.len() as u32,out)
}
fn selector_wire(value:acl_template::IdentitySelector<'_>)->Vec<u8> {
    use acl_template::{IdentitySelector,TemplateField};
    let (kind,subject,field)=match value {
        IdentitySelector::Entity(field)=>(0,"",field),
        IdentitySelector::Alias{accessor,field}=>(1,accessor,field),
        IdentitySelector::Group{by_name,selector,field}=>(if by_name{3}else{2},selector,field),
    };
    let (field,key)=match field {TemplateField::Id=>(0,""),TemplateField::Name=>(1,""),
        TemplateField::Metadata(key)=>(2,key),TemplateField::CustomMetadata(key)=>(3,key)};
    let mut out=vec![0;16];out[..4].copy_from_slice(b"HTS1");out[4]=kind;out[5]=field;
    out[8..10].copy_from_slice(&(subject.len() as u16).to_le_bytes());
    out[10..12].copy_from_slice(&(key.len() as u16).to_le_bytes());
    out[12..16].copy_from_slice(&((16+subject.len()+key.len()) as u32).to_le_bytes());
    out.extend_from_slice(subject.as_bytes());out.extend_from_slice(key.as_bytes());out
}
pub fn apply(operation:&str,args:&[Vec<u8>])->(u32,Vec<u8>) {
    if operation=="values_validate" {
        return(values(&args[0]).map(|_|0).unwrap_or_else(|e|ERROR|e),Vec::new());
    }
    let validate=operation=="validate_policy_path";
    let rendering=operation=="render" || operation=="render_with_options";
    let before=if validate {&[][..]} else {args.last().unwrap().as_slice()};
    let reject=|error|(ERROR|error,before.to_vec());
    let flags=if operation=="render_with_options" {
        assert_eq!(args[2].len(),4);word(&args[2],0)
    } else {1};
    if args[0].len()>LIMIT || before.len()>LIMIT || rendering && (args[1].len()>LIMIT || flags>7) {
        return reject(256);
    }
    let path=match text(&args[0]) {Ok(v)=>v,Err(e)=>return reject(e)};
    if rendering {
        let values=match values(&args[1]) {Ok(v)=>v,Err(e)=>return reject(e)};
        let result=if operation=="render" {acl_template::render(path,&values)}
            else {acl_template::render_with_options(path,&values,flags&1!=0,flags&2!=0,flags&4!=0)};
        return match result {Ok(Some(v))=>copy(v.as_bytes(),before),Ok(None)=>(NONE,before.to_vec()),
            Err(error)=>reject(code(error))};
    }
    match operation {
        "parse_selector"=>match acl_template::parse_selector(path) {
            Some(value)=>copy(&selector_wire(value),before),None=>(NONE,before.to_vec())},
        "selectors"=>match acl_template::selectors(path) {
            Ok(values)=>{let mut out=b"HTQ1".to_vec();out.extend_from_slice(&(values.len() as u32).to_le_bytes());
                for value in values {out.extend_from_slice(&(value.len() as u16).to_le_bytes());out.extend_from_slice(value.as_bytes());}
                copy(&out,before)},
            Err(error)=>reject(code(error)),
        },
        "validate_policy_path"=>match acl_template::validate_policy_path(path) {Ok(())=>(0,Vec::new()),Err(error)=>reject(code(error))},
        _=>panic!("unknown template operation"),
    }
}
'''

MAIN=r'''
#![forbid(unsafe_code)]
mod auth;
use std::io::{self,BufRead,Write};
fn unhex(value:&str)->Vec<u8> {
    assert_eq!(value.len()%2,0);value.as_bytes().chunks_exact(2).map(|v|
        u8::from_str_radix(std::str::from_utf8(v).expect("hex ASCII"),16).expect("hex byte")).collect()
}
fn hex(value:&[u8])->String {
    use std::fmt::Write;let mut out=String::with_capacity(value.len()*2);
    for byte in value {write!(&mut out,"{byte:02x}").unwrap();}out
}
fn properties() {
    let mut spaces=Vec::new();let mut controls=Vec::new();
    for point in 0..0x110000u32 {if let Some(c)=char::from_u32(point) {
        if c.is_whitespace(){spaces.push(point);}if c.is_control(){controls.push(point);}
    }}
    let v=char::UNICODE_VERSION;
    println!("{{\"version\":[{},{},{}],\"whitespace\":{:?},\"control\":{:?}}}",v.0,v.1,v.2,spaces,controls);
}
fn main()->io::Result<()> {
    if std::env::args().nth(1).as_deref()==Some("--properties") {properties();return Ok(());}
    let mut output=io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line=line?;let mut parts=line.split('\t');let operation=parts.next().expect("operation");
        let args:Vec<Vec<u8>>=parts.map(unhex).collect();let(status,value)=auth::apply(operation,&args);
        writeln!(output,"{status}\t{}",hex(&value))?;
    }
    output.flush()
}
'''


class ServerPolicyTemplateRustOracle:
    def __init__(self,rustc=None,dependencies=None):
        selected=rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        selected_deps=dependencies or os.environ.get('HEPTABAO_PLUGIN_MANIFEST_DEPS')
        if not selected or not selected_deps:
            raise RuntimeError('Set HEPTABAO_RUSTC and HEPTABAO_PLUGIN_MANIFEST_DEPS for actual template/zeroize execution')
        self.rustc=Path(selected).resolve()
        deps,receipt=verified_dependencies(selected_deps,self.rustc)
        self.temporary=tempfile.TemporaryDirectory(prefix='heptabao-template-rust-',dir='/tmp')
        work=Path(self.temporary.name)
        try:
            original=ORIGINAL.read_bytes();auth=AUTH_SOURCE.read_bytes()
            begin=b'fn valid_name(';end=b'\nfn string_field'
            if auth.count(begin)!=1 or auth.count(end)!=1:
                raise RuntimeError('Original name/path extraction boundaries changed')
            original_helpers=auth[auth.index(begin):auth.index(end)]
            error_begin=b'#[derive(Clone, Debug)]\npub struct AuthError {'
            error_end=b'\nfn acl_denied()'
            if auth.count(error_begin)!=1 or auth.count(error_end)!=1:
                raise RuntimeError('Original AuthError extraction boundaries changed')
            original_errors=auth[auth.index(error_begin):auth.index(error_end)]
            (work/'auth').mkdir();(work/'auth/acl_template.rs').write_bytes(original)
            (work/'auth.rs').write_bytes(PREAMBLE.encode()+original_errors+b'\n'+original_helpers+ADAPTER.encode())
            (work/'main.rs').write_text(MAIN);self.executable=work/'oracle'
            result=subprocess.run([str(self.rustc),'--edition=2024','-C','opt-level=2','-A','dead_code',
                '--extern','zeroize='+str(deps/'libzeroize.rlib'),'-L','dependency='+str(deps),
                str(work/'main.rs'),'-o',str(self.executable)],capture_output=True,text=True,timeout=60)
            if result.returncode:raise RuntimeError('Original ACL template compilation failed: '+result.stderr)
            self.identity={'rustc':receipt['rustc'],'source_sha256':sha256(original).hexdigest(),
                'auth_source_sha256':sha256(auth).hexdigest(),'helpers_sha256':sha256(original_helpers).hexdigest(),
                'error_helpers_sha256':sha256(original_errors).hexdigest(),
                'original_business_functions_modified':False,'real_zeroize':True,'dependencies':receipt,
                'authoritative_identity_projection_included':False,'service_authorization_included':False,
                'executable_sha256':sha256(self.executable.read_bytes()).hexdigest()}
        except BaseException:self.close();raise

    def batch(self,cases):
        rows=['\t'.join([name.removeprefix('server_policy_template_')]+[
            (v.to_bytes(4,'little') if isinstance(v,int) else bytes(v)).hex() for v in args]) for name,args in cases]
        result=subprocess.run([str(self.executable)],input='\n'.join(rows)+'\n',capture_output=True,text=True,timeout=30)
        if result.returncode:raise RuntimeError('Original ACL template execution failed: '+result.stderr)
        rows=result.stdout.splitlines()
        if len(rows)!=len(cases):raise RuntimeError('Incomplete original ACL template batch')
        return [(int(code),bytes.fromhex(value)) for code,value in (line.split('\t') for line in rows)]

    def properties(self):
        result=subprocess.run([str(self.executable),'--properties'],capture_output=True,text=True,check=True,timeout=10)
        return json.loads(result.stdout)

    def close(self):self.temporary.cleanup()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()

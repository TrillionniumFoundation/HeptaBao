"""Original primary policy evaluation, including the real compiled default.

The complete decision methods, template module, ACL module, default source and
compiler, original JSON/HCL parser and control-stanza projection are copied
from current Rust sources. Serialization derives and unrelated service owners
are omitted. No alternate policy parser or authorization loop is supplied.
The byte adapter projects only the fields read by the two decision methods.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
import tomllib

from hia.tests.server_policy_constraints_oracle import run, verified_dependencies as json_dependencies
from hia.tests.plugin_manifest_rust_oracle import verified_dependencies as zeroize_dependencies
from hia.tests.server_policy_time_oracle import between

ROOT = Path(__file__).resolve().parents[2]
PINS = {
    'autocfg': ('1.5.1', 'https://github.com/cuviper/autocfg.git',
                '2799b09c24e6632f8e653c5cd8fc303e85a906ba', (), ()),
    'num_traits': ('0.2.19', 'https://github.com/rust-num/num-traits.git',
                   '7ec3d41d39b28190ec1d42db38021107b3951f3a', ('std',), ('autocfg',)),
    'chrono': ('0.4.45', 'https://github.com/chronotope/chrono.git',
               '170338250e836976a211e64728ec956e45e78a39', ('alloc', 'std'), ('num_traits',)),
}


def build_dependencies(output, sources, rustc, fetch=False):
    output, sources, rustc = Path(output).resolve(), Path(sources).resolve(), Path(rustc).resolve()
    if (platform.system(),platform.machine()) != ('Linux','x86_64'):
        raise RuntimeError('Evaluation dependency recipe is qualified for Linux x86_64')
    if output.exists() and any(output.iterdir()):
        raise ValueError('Evaluation dependency output must be new or empty')
    output.mkdir(parents=True, exist_ok=True)
    packages = {(p['name'], p['version']): p for p in tomllib.loads((ROOT/'Cargo.lock').read_text())['package']}
    receipts = {}
    for name, (version, remote, commit, features, dependencies) in PINS.items():
        source = sources/name
        if not source.exists():
            if not fetch:
                raise RuntimeError('Missing pinned source; supply --fetch explicitly: '+str(source))
            source.mkdir(parents=True)
            run(['git', 'init', '--quiet', source])
            run(['git', '-C', source, 'remote', 'add', 'origin', remote])
            run(['git', '-C', source, 'fetch', '--quiet', '--depth=1', 'origin', commit])
            run(['git', '-C', source, 'checkout', '--quiet', '--detach', 'FETCH_HEAD'])
        if run(['git', '-C', source, 'rev-parse', 'HEAD']).strip() != commit or run(['git', '-C', source, 'status', '--porcelain']):
            raise RuntimeError('Evaluation dependency pin/cleanliness mismatch: '+name)
        manifest = tomllib.loads((source/'Cargo.toml').read_text())
        package_name = name.replace('_', '-')
        if (manifest['package']['name'], manifest['package']['version']) != (package_name, version):
            raise RuntimeError('Evaluation dependency manifest mismatch: '+name)
        package = packages[(package_name, version)]
        generated = output/name
        generated.mkdir()
        env = dict(os.environ, RUSTC=str(rustc), OUT_DIR=str(generated),
                   TARGET='x86_64-unknown-linux-gnu', HOST='x86_64-unknown-linux-gnu',
                   OPT_LEVEL='2', CARGO_PKG_VERSION=version, CARGO_CFG_TARGET_ARCH='x86_64',
                   CARGO_CFG_TARGET_OS='linux', CARGO_CFG_TARGET_POINTER_WIDTH='64')
        cfg = []
        if (source/'build.rs').exists():
            command = [rustc, '--edition=2021', source/'build.rs', '-o', generated/'build-script',
                       '-L', 'dependency='+str(output)]
            if name == 'num_traits':
                command += ['--extern', 'autocfg='+str(output/'libautocfg.rlib')]
            run(command, env=env, cwd=source)
            directives = run([generated/'build-script'], env=env, cwd=source)
            (generated/'build-output.txt').write_text(directives)
            for line in directives.splitlines():
                if line.startswith('cargo:rustc-cfg='):
                    cfg += ['--cfg', line.partition('=')[2]]
                elif line.startswith('cargo:rustc-check-cfg='):
                    cfg += ['--check-cfg', line.partition('=')[2]]
        artifact = output/('lib'+name+'.rlib')
        command = [rustc, '--crate-name', name, '--edition='+str(manifest['package'].get('edition', '2015')),
                   '--crate-type=rlib', '-C', 'opt-level=2', source/'src/lib.rs', '-o', artifact,
                   '-L', 'dependency='+str(output)]
        for feature in features:
            command += ['--cfg', 'feature="'+feature+'"']
        for dependency in dependencies:
            if dependency != 'autocfg':
                command += ['--extern', dependency+'='+str(output/('lib'+dependency+'.rlib'))]
        run(command+cfg, env=env, cwd=source)
        if run(['git', '-C', source, 'status', '--porcelain']):
            raise RuntimeError('Evaluation dependency build changed upstream source')
        receipts[name] = {'version': version, 'commit': commit, 'features': list(features),
                          'source': str(source), 'cargo_lock_checksum': package['checksum'],
                          'artifact_sha256': sha256(artifact.read_bytes()).hexdigest()}
        print('Built', name, version, flush=True)
    receipt = {'schema': 'heptabao.policy-evaluation-oracle-dependencies.v1', 'test_only': True,
               'rustc': run([rustc, '--version']).strip(), 'crates': receipts}
    (output/'dependencies.json').write_text(json.dumps(receipt, indent=2, sort_keys=True)+'\n')
    return receipt


def verified_dependencies(path, rustc):
    path = Path(path).resolve()
    receipt = json.loads((path/'dependencies.json').read_text())
    if receipt.get('schema') != 'heptabao.policy-evaluation-oracle-dependencies.v1' or receipt.get('rustc') != run([rustc, '--version']).strip():
        raise RuntimeError('Evaluation dependency receipt/compiler mismatch')
    packages = {(p['name'], p['version']): p for p in tomllib.loads((ROOT/'Cargo.lock').read_text())['package']}
    for name, (version, _, commit, features, _) in PINS.items():
        item = receipt['crates'][name]
        if (item['version'], item['commit'], item['features'], item['cargo_lock_checksum']) != (
            version, commit, list(features), packages[(name.replace('_', '-'), version)]['checksum']):
            raise RuntimeError('Evaluation dependency identity mismatch: '+name)
        if sha256((path/('lib'+name+'.rlib')).read_bytes()).hexdigest() != item['artifact_sha256']:
            raise RuntimeError('Evaluation dependency artifact changed: '+name)
    return path, receipt


def unserialized(data):
    """Remove only persistence attributes, preserving business text verbatim."""
    data = re.sub(rb'(?m)^\s*#\[serde\([\s\S]*?\)\]\n', b'\n', data)
    data = data.replace(b', Serialize, Deserialize', b'').replace(b'Serialize, Deserialize, ', b'')
    return data


def source_closure(work):
    base = ROOT/'crates/heptabao-server/src'
    names = ['auth.rs', 'auth_acl.rs', 'auth_acl_template.rs', 'auth_acl_wrapping.rs',
             'auth_default_policy.rs', 'auth_policy_expiration.rs', 'auth_security_contract.rs',
             'auth_token_precision.rs', 'auth_control_groups.rs', 'auth_token_duration.rs',
             'auth_token_go_print.rs', 'engines/kv_lossless.rs']
    files = {name: (base/name).read_bytes() for name in names}
    a, p, e, c, s = (files[name] for name in ['auth.rs', 'auth_token_precision.rs',
        'auth_policy_expiration.rs', 'auth_control_groups.rs', 'auth_security_contract.rs'])
    pieces = {}
    def take(name, source, start, end):
        value = between(source, start, end)
        pieces[name] = value
        return value
    precision = (b'use std::time::Duration;\n'
        + take('precision_constants', p, b'const NANOS:', b'\n#[derive(Clone, Copy, Debug, Eq, PartialEq)]')
        + b'#[derive(Clone,Copy,Debug,Eq,PartialEq)]\n'
        + take('precision_error', p, b'pub(crate) enum PrecisionError', b'\nimpl std::fmt::Display')
        + b'#[derive(Clone,Copy,Debug,Eq,Ord,PartialEq,PartialOrd)]\n'
        + take('timestamp_type', p, b'pub(crate) struct Timestamp {', b'\n#[derive(Clone, Copy, Serialize, Deserialize)]\n#[serde(deny_unknown_fields)]\nstruct TimestampWire')
        + take('timestamp_before_render', p, b'impl Timestamp {', b'    pub(crate) fn rfc3339')
        + take('timestamp_after_render', p, b'    pub(crate) fn truncate_seconds', b'\n#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]\n#[serde(try_from = "u64"')
        + b'#[derive(Clone,Copy,Debug,Eq,Ord,PartialEq,PartialOrd)]\n'
        + take('duration', p, b'pub(crate) struct DurationNanos(u64);', b'\n/// The expiry anchor')
        + take('service_type', p, b'pub(crate) struct ServicePrecision {', b'\nimpl ServicePrecision')
        + take('batch_type', p, b'pub(crate) struct BatchPrecision {', b'\nimpl BatchPrecision')
        + b'#[derive(Clone,Copy)]\n'
        + take('authority', p, b'pub(crate) enum AuthorityTime {', b'\nimpl super::AuthState'))
    deadline = (unserialized(take('expiration_parse', e, b'use super::*;', b'\npub(super) fn prepare('))
        + take('rule_live', e, b'impl Rule {', b'\nimpl Policy {')
        + take('policy_live', e, b'impl Policy {', b'    pub(super) fn has_expiration(')+b'}\n'
        + b'pub(super) fn from_wire(seconds:i64,nanoseconds:u32,offset_seconds:i32)->Result<Deadline,&\'static str> { Deadline::try_from(DeadlineWire{seconds,nanoseconds,offset_seconds}) }\n')
    controls = (b'use super::*;\nuse super::token_precision::DurationNanos;\n'
        + take('control_constants', c, b'const MAX_FACTORS:', b'\nconst MAX_PENDING:')
        + unserialized(take('control_types', c, b'#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]\n#[serde(deny_unknown_fields)]\npub(crate) struct Factor', b'pub(crate) fn auth_mount_route('))
        + unserialized(take('control_parser', c, b'fn control_duration_nanos(', b'// Authenticate the complete saved derived representation')))
    security = (b'use super::*;use std::borrow::Cow;\n'
        + unserialized(take('security_type', s, b'#[derive(Clone, Serialize, Deserialize)]\n#[serde(deny_unknown_fields)]\npub(super) struct PolicyMetadata', b'pub(super) fn role_local_secret_ids'))
        + b'impl Policy {\n'
        + take('policy_render', s, b'    pub(super) fn render<', b'\nimpl AuthState {')
        + b'pub(super) fn from_flags(flags:u8)->Option<PolicyMetadata> { (flags&1!=0).then(|| PolicyMetadata { allow_slashes_in_identity_templates:flags&2!=0,allow_wildcards_in_identity_templates:flags&4!=0,cas_required:false,version:0,modified:Timestamp::whole(0).unwrap() }) }\n')
    auth = (b'use serde_json::Value;use serde::Deserialize;use zeroize::Zeroize;use std::collections::{BTreeMap,BTreeSet};\n'
        + b'mod acl;mod acl_template;mod acl_wrapping;mod default_policy;mod policy_expiration;mod security_contract;mod token_precision;mod control_groups;mod token_duration;mod go_print;\n'
        + b'use token_precision::{AuthorityTime,Timestamp};use acl_template::IdentityTemplateValues;\n'
        + b'mod token_policies {pub(super) use super::go_print::quote as quote_policy;}\n'
        + b'mod namespace_factory {#[derive(Clone)]pub(super) struct Origin;}\n'
        + take('max_ttl', a, b'const MAX_TTL:', b'\nconst PASSWORD_ROUNDS:')
        + take('capabilities', a, b'const CAPABILITIES:', b'\nconst MAX_CERT_ROLE_MATCH_VALUES:')
        + unserialized(take('policy_type', a, b'#[derive(Clone, Serialize, Deserialize)]\nstruct Policy {', b'fn lossless_parameter_map<'))
        + unserialized(take('rule_type', a, b'#[derive(Clone, Serialize, Deserialize)]\nstruct Rule {', b'/// Input comparison semantics'))
        + take('errors', a, b'#[derive(Clone, Debug)]\npub struct AuthError {', b'\nfn acl_denied()')
        + take('name_path', a, b'fn valid_name(', b'\nfn string_field')
        + take('field_helpers', a, b'fn duration(', b'\nfn policies(')
        + take('parser', a, b'fn path_matches(', b'\n#[path = "auth_password_policy.rs"]')
        + b'struct AuthState {policies:BTreeMap<String,BTreeMap<String,Policy>>}\n'
        + b'struct Principal {identity_policies:BTreeSet<String>,identity_templates:IdentityTemplateValues,wrap_ttl_seconds:Option<u64>}\n'
        + b'impl AuthState {\n'
        + take('policy_allows', a, b'    fn policy_allows_observed(', b'    #[cfg(test)]\n    fn authorize_for_unit_test(')+b'}\n')
    # The exact production deserializer entry delegates to the exact domain owner.
    engine = take('engine_json_deserializer', files['engines/kv_lossless.rs'],
                  b'pub(crate) fn deserialize_secret_json<', b'\npub(super) fn needs_lossless_number_format')
    (work/'auth').mkdir()
    for name, value in {'token_precision':precision, 'policy_expiration':deadline,
                        'control_groups':controls, 'security_contract':security}.items():
        (work/'auth'/f'{name}.rs').write_bytes(value)
    for name, original in {'acl':'auth_acl.rs', 'acl_template':'auth_acl_template.rs',
                          'acl_wrapping':'auth_acl_wrapping.rs', 'default_policy':'auth_default_policy.rs',
                          'token_duration':'auth_token_duration.rs','go_print':'auth_token_go_print.rs'}.items():
        (work/'auth'/f'{name}.rs').write_bytes(files[original])
    domain = (ROOT/'crates/heptabao-domain/src/json.rs').read_bytes()
    (work/'domain_json.rs').write_bytes(domain)
    (work/'engine_json.rs').write_bytes(b'use serde_json::Value;\n'+engine)
    return auth, {'source_sha256': {name:sha256(data).hexdigest() for name,data in files.items()},
                  'domain_json_sha256':sha256(domain).hexdigest(),
                  'excerpts_sha256':{name:sha256(data).hexdigest() for name,data in pieces.items()}}


ADAPTER = r'''
const LIMIT:usize=1048576;
fn word(b:&[u8],p:usize,n:usize)->u64 {
    b[p..p+n].iter().enumerate().fold(0,|v,(i,b)|v|(*b as u64)<<(8*i))
}
fn text(b:&[u8])->Result<&str,u32> {std::str::from_utf8(b).map_err(|_|257)}
fn deadline(b:&[u8],p:usize,present:bool)->Result<Option<policy_expiration::Deadline>,u32> {
    if !present {return if b[p..p+16].iter().all(|v|*v==0){Ok(None)}else{Err(256)}}
    policy_expiration::from_wire(word(b,p,8) as i64,word(b,p+8,4) as u32,word(b,p+12,4) as i32)
        .map(Some).map_err(|_|256)
}
fn snapshot(raw:&[u8])->Result<AuthState,u32> {
    if raw.len()<16 || raw.len()>LIMIT || &raw[..8]!=b"HPEV0001"
        || word(raw,8,4)>128 || word(raw,12,4)>1024 {return Err(256)}
    let mut state=AuthState{policies:BTreeMap::new()};let mut at=16;
    let mut previous:Option<(String,String)>=None;let mut total=0;
    for _ in 0..word(raw,8,4) {
        if raw.len()-at<32 {return Err(256)}
        let size=word(raw,at,4) as usize;let ns=word(raw,at+4,2) as usize;
        let name=word(raw,at+6,2) as usize;let count=word(raw,at+8,4) as usize;
        let flags=raw[at+12];
        if size<32+ns+name || size>raw.len()-at || ns>1024 || name>128 || count>1024
            || flags>31 || flags&1==0 && flags&6!=0 || raw[at+13..at+16].iter().any(|v|*v!=0) {return Err(256)}
        let expiration=deadline(raw,at+16,flags&8!=0)?;
        let namespace=text(&raw[at+32..at+32+ns])?.to_owned();
        let name=text(&raw[at+32+ns..at+32+ns+name])?.to_owned();
        let key=(namespace.clone(),name.clone());
        if previous.as_ref().is_some_and(|old|old>=&key) {return Err(256)}previous=Some(key);
        let end=at+size;let mut row=at+32+ns+name.len();let mut rules=Vec::new();
        for _ in 0..count {
            if end-row<48 {return Err(256)}
            let size=word(raw,row,4) as usize;let length=word(raw,row+4,4) as usize;
            let mask=word(raw,row+8,4) as usize;
            if size!=48+length || size>end-row || length>65535 || mask>511
                || raw[row+12]>1 || raw[row+13..row+16].iter().any(|v|*v!=0) {return Err(256)}
            let bounds=acl_wrapping::Bounds{min:word(raw,row+16,8),max:word(raw,row+24,8)};
            bounds.validate().map_err(|_|256u32)?;
            let expiration=deadline(raw,row+32,raw[row+12]!=0)?;
            let path=text(&raw[row+48..row+48+length])?.to_owned();
            let capabilities=CAPABILITIES.iter().enumerate().filter(|(i,_)|mask&(1<<i)!=0)
                .map(|(_,name)|(*name).to_owned()).collect();
            rules.push(Rule{expiration,path,capabilities,allowed_parameters:BTreeMap::new(),
                denied_parameters:BTreeMap::new(),required_parameters:BTreeSet::new(),
                min_wrapping_ttl:bounds.min,max_wrapping_ttl:bounds.max});
            row+=size;
        }
        if row!=end {return Err(256)}total+=count;if total>1024{return Err(256)}
        state.policies.entry(namespace).or_default().insert(name,Policy{namespace_factory:None,
            security:security_contract::from_flags(flags),expiration,path_compiled_at:None,
            expired_default:flags&16!=0,source:String::new(),rules,control_groups:BTreeMap::new()});
        at=end;
    }
    if at!=raw.len() || total!=word(raw,12,4) as usize {return Err(256)}
    Ok(state)
}
struct Request<'a> { operation:u8,namespace:&'a str,path:&'a str,capability:&'a str,
    token:BTreeSet<String>,identity:BTreeSet<String>,time:AuthorityTime,ttl:Option<u64> }
fn request(raw:&[u8])->Result<Request<'_>,u32> {
    if raw.len()<48 || raw.len()>LIMIT || &raw[..8]!=b"HPER0001" || ![1,2].contains(&raw[8])
        || raw[9]>1 || raw[10]>1 || raw[11]!=0 || word(raw,22,2)!=0 || word(raw,36,4)!=0 {return Err(256)}
    let (ns,pn,cn,tc,ic)=(word(raw,12,2) as usize,word(raw,14,2) as usize,word(raw,16,2) as usize,
                        word(raw,18,2) as usize,word(raw,20,2) as usize);
    if ns>1024 || pn>2048 || cn>128 || tc>128 || ic>128 || 48+ns+pn+cn>raw.len()
        || raw[9]==0 && word(raw,32,4)!=0 || raw[10]==0 && word(raw,40,8)!=0
        || raw[8]==1 && raw[10]!=0 || raw[8]==2 && cn!=0 {return Err(256)}
    let namespace=text(&raw[48..48+ns])?;let path=text(&raw[48+ns..48+ns+pn])?;
    let capability=text(&raw[48+ns+pn..48+ns+pn+cn])?;
    let mut at=48+ns+pn+cn;
    fn names(raw:&[u8],at:&mut usize,count:usize)->Result<BTreeSet<String>,u32> {
        let mut out=BTreeSet::new();let mut previous:Option<&str>=None;
        for _ in 0..count {
            if raw.len()-*at<2 {return Err(256)}let n=word(raw,*at,2) as usize;*at+=2;
            if n>128 || n>raw.len()-*at {return Err(256)}
            let name=text(&raw[*at..*at+n])?;
            if previous.is_some_and(|p|p>=name) {return Err(256)}
            out.insert(name.to_owned());previous=Some(name);*at+=n;
        }
        Ok(out)
    }
    let token=names(raw,&mut at,tc)?;let identity=names(raw,&mut at,ic)?;
    if at!=raw.len() {return Err(256)}
    let time=if raw[9]==0 {AuthorityTime::Coarse(word(raw,24,8))}
        else {AuthorityTime::Precise(Timestamp::checked(word(raw,24,8),word(raw,32,4) as u32).map_err(|_|1u32)?)};
    Ok(Request{operation:raw[8],namespace,path,capability,token,identity,time,
               ttl:(raw[10]!=0).then(||word(raw,40,8))})
}
fn values(raw:&[u8])->Result<IdentityTemplateValues,u32> {
    if raw.len()<16 || raw.len()>16384 || &raw[..4]!=b"HTV1" || word(raw,4,4)>128
        || word(raw,8,8)!=0 {return Err(256)}
    let mut out=IdentityTemplateValues::default();let mut at=16;let mut previous:Option<&str>=None;
    for _ in 0..word(raw,4,4) {
        if raw.len()-at<8 {return Err(256)}let k=word(raw,at,4) as usize;let v=word(raw,at+4,4) as usize;at+=8;
        if k>raw.len()-at || v>raw.len()-at-k {return Err(256)}
        let key=text(&raw[at..at+k])?;let value=text(&raw[at+k..at+k+v])?;
        if previous.is_some_and(|p|p>=key) {return Err(256)}
        out.insert(key,value);previous=Some(key);at+=k+v;
    }
    if at!=raw.len(){return Err(256)}Ok(out)
}
fn code(error:AuthError)->u32 {
    match (error.status,error.message.as_str()) {
        (503,"precise policy expiration clock is unavailable")=>5,
        (400,"invalid policy expiration time")=>4,
        (403,"permission denied")=>0x80000008,
        (400,"ACL Identity substitution contains a forbidden wildcard")=>0x80000009,
        (403,"ACL Identity substitution contains a forbidden slash")=>0x8000000a,
        (503,"default policy is unavailable")=>6,
        other=>panic!("unmapped original policy evaluation error: {other:?}"),
    }
}
pub fn apply(args:&[Vec<u8>])->(u32,Vec<u8>) {
    let before=&args[3];
    let state=match snapshot(&args[0]){Ok(v)=>v,Err(e)=>return(e,before.clone())};
    let q=match request(&args[1]){Ok(v)=>v,Err(e)=>return(e,before.clone())};
    let identity_templates=match values(&args[2]){Ok(v)=>v,Err(e)=>return(e,before.clone())};
    if before.len()<16 || before.len()>LIMIT {return(260,before.clone())}
    let result=if q.operation==1 {
        state.policy_allows_observed(q.namespace,q.path,q.capability,&q.token,&q.identity,&identity_templates,q.time)
    } else {
        state.wrapping_policy_allows(&Principal{identity_policies:q.identity,identity_templates,wrap_ttl_seconds:q.ttl},
            q.namespace,q.path,&q.token,q.time)
    };
    match result {
        Err(error)=>(code(error),before.clone()),
        Ok(allowed)=>{let mut out=before.clone();out[..8].copy_from_slice(b"HPEO0001");
            out[8..12].copy_from_slice(&(q.operation as u32).to_le_bytes());
            out[12..16].copy_from_slice(&u32::from(allowed).to_le_bytes());(0,out)},
    }
}
pub fn default_wire()->Vec<u8> {
    let policy=default_policy::compiled().expect("real default compiler");
    assert!(policy.security.is_none() && policy.expiration.is_none() && !policy.expired_default);
    let mut rows=Vec::new();
    for rule in &policy.rules {
        assert!(rule.expiration.is_none() && rule.allowed_parameters.is_empty()
            && rule.denied_parameters.is_empty() && rule.required_parameters.is_empty());
        let mut mask=0u32;
        for capability in &rule.capabilities {
            mask|=1<<CAPABILITIES.iter().position(|name|*name==capability).expect("original capability");
        }
        rows.extend_from_slice(&((48+rule.path.len()) as u32).to_le_bytes());
        rows.extend_from_slice(&(rule.path.len() as u32).to_le_bytes());rows.extend_from_slice(&mask.to_le_bytes());
        rows.extend_from_slice(&[0;4]);rows.extend_from_slice(&rule.min_wrapping_ttl.to_le_bytes());
        rows.extend_from_slice(&rule.max_wrapping_ttl.to_le_bytes());rows.extend_from_slice(&[0;16]);
        rows.extend_from_slice(rule.path.as_bytes());
    }
    let mut out=b"HPEV0001".to_vec();out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&(policy.rules.len() as u32).to_le_bytes());
    out.extend_from_slice(&((32+7+rows.len()) as u32).to_le_bytes());
    out.extend_from_slice(&[0,0,7,0]);out.extend_from_slice(&(policy.rules.len() as u32).to_le_bytes());
    out.extend_from_slice(&[0;20]);out.extend_from_slice(b"default");out.extend_from_slice(&rows);out
}
'''
MAIN = r'''
#![forbid(unsafe_code)]
extern crate self as heptabao_domain;
#[path="domain_json.rs"]pub mod json;
mod engine_json;
mod engines {pub(crate) use crate::engine_json::deserialize_secret_json as deserialize_lossless_json;}
mod auth;
use std::io::{self,BufRead,Write};
fn unhex(s:&str)->Vec<u8>{assert_eq!(s.len()%2,0);s.as_bytes().chunks_exact(2).map(|p|
    u8::from_str_radix(std::str::from_utf8(p).unwrap(),16).unwrap()).collect()}
fn hex(b:&[u8])->String{use std::fmt::Write;let mut out=String::new();for v in b{write!(&mut out,"{v:02x}").unwrap();}out}
fn main()->io::Result<()> {
    if std::env::args().nth(1).as_deref()==Some("--default") {println!("{}",hex(&auth::default_wire()));return Ok(())}
    let mut output=io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines(){let line=line?;let args:Vec<_>=line.split('\t').map(unhex).collect();
        let(code,data)=auth::apply(&args);writeln!(output,"{code}\t{}",hex(&data))?;}
    output.flush()
}
'''


class ServerPolicyEvaluationRustOracle:
    def __init__(self, rustc=None, dependencies=None):
        selected = rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        dependency_path = dependencies or os.environ.get('HEPTABAO_POLICY_EVALUATION_DEPS')
        if not selected or not dependency_path:
            raise RuntimeError('Set HEPTABAO_RUSTC and HEPTABAO_POLICY_EVALUATION_DEPS for actual original policy evaluation')
        self.rustc = Path(selected).resolve()
        deps, receipt = verified_dependencies(dependency_path, self.rustc)
        json_deps, json_receipt = json_dependencies(os.environ['HEPTABAO_CONSTRAINTS_RUST_DEPS'], self.rustc)
        zero_deps, zero_receipt = zeroize_dependencies(os.environ['HEPTABAO_PLUGIN_MANIFEST_DEPS'], self.rustc)
        self.temporary = tempfile.TemporaryDirectory(prefix='heptabao-evaluation-rust-', dir='/tmp')
        work = Path(self.temporary.name)
        try:
            auth, identities = source_closure(work)
            (work/'auth.rs').write_bytes(auth+ADAPTER.encode())
            (work/'main.rs').write_text(MAIN)
            self.executable = work/'oracle'
            command = [self.rustc,'--edition=2024','-C','opt-level=2','-A','dead_code',
                       '--extern','serde='+str(json_deps/'libserde_core.rlib'),
                       '--extern','serde_json='+str(json_deps/'libserde_json.rlib'),
                       '--extern','zeroize='+str(zero_deps/'libzeroize.rlib'),
                       '--extern','chrono='+str(deps/'libchrono.rlib'),
                       '-L','dependency='+str(json_deps),'-L','dependency='+str(zero_deps),
                       '-L','dependency='+str(deps),work/'main.rs','-o',self.executable]
            result = subprocess.run([str(v) for v in command],capture_output=True,text=True,timeout=60)
            if result.returncode:
                raise RuntimeError('Original complete policy closure compilation failed:\n'+result.stderr)
            self.identity = dict(identities,rustc=receipt['rustc'],dependencies=receipt,
                json_dependencies=json_receipt,zeroize_dependencies=zero_receipt,
                original_business_methods_modified=False,real_default_parser_included=True,
                principal_admission_included=False,executable_sha256=sha256(self.executable.read_bytes()).hexdigest())
        except BaseException:
            self.close()
            raise

    def default_wire(self):
        result = subprocess.run([str(self.executable),'--default'],capture_output=True,text=True,check=True,timeout=5)
        return bytes.fromhex(result.stdout.strip())

    def batch(self,cases):
        wire='\n'.join('\t'.join(bytes(data).hex() for data in args) for args in cases)+'\n'
        result=subprocess.run([str(self.executable)],input=wire,capture_output=True,text=True,timeout=30)
        if result.returncode:raise RuntimeError('Original policy evaluation execution failed: '+result.stderr)
        rows=result.stdout.splitlines()
        if len(rows)!=len(cases):raise RuntimeError('Original policy evaluation returned an incomplete batch')
        return [(int(code),bytes.fromhex(data)) for code,data in (line.split('\t') for line in rows)]

    def close(self):
        self.temporary.cleanup()

    def __enter__(self):
        return self

    def __exit__(self,*_):
        self.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',required=True)
    parser.add_argument('--sources',required=True)
    parser.add_argument('--rustc',required=True)
    parser.add_argument('--fetch',action='store_true')
    options = parser.parse_args()
    build_dependencies(options.output,options.sources,options.rustc,options.fetch)

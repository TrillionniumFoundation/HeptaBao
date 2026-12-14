"""Unchanged original time arithmetic and authorization predicates via rustc.

This extracts actual auth_token_precision.rs and auth_policy_expiration.rs
method bodies. Serialization derives and rendering/RequestClock sampling are
excluded; the original Timestamp/Duration/AuthorityTime and precision-record
fields remain. Policy and Rule holders contain only fields read by live().
No wall/monotonic clock is sampled, fabricated, or upgraded. Service/Batch
records are fixtures for the exact live predicate, not lease validation proof.
"""
from __future__ import annotations

from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]


def between(source,start,end):
    if source.count(start)!=1 or source.count(end)!=1:
        raise RuntimeError("Original time source extraction boundaries changed")
    return source[source.index(start):source.index(end)]


ADAPTER=r'''
use precision::{AuthorityTime,Timestamp,DurationNanos,PrecisionError,ServicePrecision,BatchPrecision};
#[derive(Clone,Copy)] struct AuthError(u32);
fn bad(_: &str)->AuthError { AuthError(4) }
fn err(status:u16,_:&str)->AuthError { AuthError(if status==503 {5} else {4}) }
struct Rule { expiration: Option<expiration::Deadline> }
struct Policy { expiration: Option<expiration::Deadline>, expired_default: bool }
fn word(b:&[u8],o:usize,n:usize)->u64 {
    b[o..o+n].iter().enumerate().fold(0,|v,(i,x)|v|(*x as u64)<<(8*i))
}
fn wire(q:&[u8])->bool {
    if q.len()!=80 || &q[..8]!=b"HBPTM001" || !(1..=16).contains(&q[8]) || q[10]>1
        || q[11]!=0 || word(q,72,8)!=0 { return false; }
    let (op,flags,kind)=(q[8],q[9],q[10]);
    let n=word(q,12,4); let s=word(q,16,8);
    let (left,ln,lo,right,rn,ro,arg,extra)=(word(q,24,8),word(q,32,4),word(q,36,4),
        word(q,40,8),word(q,48,4),word(q,52,4),word(q,56,8),word(q,64,8));
    if kind==0 && op!=14 && n!=0 { return false; }
    match op {
        1..=10 => flags==0 && kind==0 && n==0 && s==0 && lo==0 && ro==0 && extra==0
            && (op<=6 || left|ln==0) && ([3,6].contains(&op) || right|rn==0)
            && (op==2 || op>=7 || arg==0),
        11 => flags==0 && left|ln|lo|right|rn|ro|extra==0,
        12..=14 => {
            let allowed=match op {12=>1,13=>3,_=>5};
            flags & !allowed==0 && right|rn|ro|arg|extra==0 && (flags&1!=0 || left|ln|lo==0)
                && (op!=14 || kind==0 && (flags&4!=0 || n|s==0))
        },
        15 => flags<=7 && (flags&2==0 || flags&1!=0) && lo|ro|extra==0
            && (flags&1!=0 || left|ln==0) && (flags&3==3 || right|rn==0)
            && (flags&4!=0 || arg==0),
        16 => flags<=1 && lo|right|rn|ro==0 && (flags&1!=0 || left|ln==0),
        _=>false,
    }
}
fn precision_code(error:PrecisionError)->u32 {
    match error {PrecisionError::Timestamp=>1,PrecisionError::Duration=>2,PrecisionError::Clock=>3,PrecisionError::Lease=>6}
}
fn stamp(q:&[u8],at:usize)->Result<Timestamp,u32> {
    Timestamp::checked(word(q,at,8),word(q,at+8,4) as u32).map_err(precision_code)
}
fn record(kind:u32,tag:u32,primary:u64,nanos:u32)->Vec<u8> {
    let mut data=vec![0;32];data[..4].copy_from_slice(&kind.to_le_bytes());
    data[4..8].copy_from_slice(&tag.to_le_bytes());data[8..16].copy_from_slice(&primary.to_le_bytes());
    data[16..20].copy_from_slice(&nanos.to_le_bytes());data
}
fn boolean(value:bool)->Vec<u8> { record(1,0,u64::from(value),0) }
fn timestamp(value:Timestamp)->Vec<u8> { record(2,0,value.seconds(),value.duration_since_epoch().subsec_nanos()) }
fn execute(q:&[u8])->Result<Vec<u8>,u32> {
    let op=q[8];let flags=q[9];let argument=word(q,56,8);
    if op<=6 {
        let left=stamp(q,24)?;
        return Ok(match op {
            1=>timestamp(left),
            2=>timestamp(left.checked_add(DurationNanos::checked(argument).map_err(precision_code)?).map_err(precision_code)?),
            3=>record(3,0,left.elapsed(stamp(q,40)?).map_err(precision_code)?.nanoseconds(),0),
            4=>record(4,0,left.ceil_seconds().map_err(precision_code)?,0),
            5=>timestamp(left.round_seconds().map_err(precision_code)?),
            6=>record(5,0,left.lookup_remaining_seconds(stamp(q,40)?).map_err(precision_code)? as u64,0),
            _=>unreachable!(),
        });
    }
    if op<=10 {
        let span=if op==8 {DurationNanos::from_seconds(argument)} else {DurationNanos::checked(argument)}.map_err(precision_code)?;
        return Ok(match op {7|8=>record(3,0,span.nanoseconds(),0),9=>record(4,0,span.public_seconds(),0),
            10=>record(4,0,span.ceil_seconds(),0),_=>unreachable!()});
    }
    let seconds=word(q,16,8);let nanos=word(q,12,4) as u32;
    let now=if q[10]==1 {AuthorityTime::Precise(Timestamp::checked(seconds,nanos).map_err(precision_code)?)}
        else {AuthorityTime::Coarse(seconds)};
    let compiled=if op==14 && flags&4!=0 {Some(Timestamp::checked(seconds,nanos).map_err(precision_code)?)} else {None};
    if op==11 {
        return Ok(match now.with_seconds_floor(argument).map_err(precision_code)? {
            AuthorityTime::Coarse(s)=>record(6,0,s,0),
            AuthorityTime::Precise(t)=>record(6,1,t.seconds(),t.duration_since_epoch().subsec_nanos()),
        });
    }
    if op<=14 {
        let expiration=if flags&1!=0 {Some(expiration::from_wire(word(q,24,8) as i64,word(q,32,4) as u32,word(q,36,4) as i32).map_err(|_|4u32)?)} else {None};
        let live=match op {
            12=>Rule{expiration}.live(now),
            13=>Policy{expiration,expired_default:flags&2!=0}.live(now),
            14=>expiration::expired_at_compile(expiration,compiled),
            _=>unreachable!(),
        }.map_err(|error|error.0)?;
        return Ok(boolean(live));
    }
    if op==15 {
        let precision=if flags&1!=0 {
            let issued_at=stamp(q,24)?;
            let expires_at=if flags&2!=0 {Some(stamp(q,40)?)} else {None};
            let zero=DurationNanos::checked(0).map_err(precision_code)?;
            Some(ServicePrecision {issued_at,grant_started_at:issued_at,expires_at,last_renewed_at:None,
                previous_grant:zero,creation_grant:zero,requested_period:zero,requested_explicit_max:zero})
        } else {None};
        return Ok(boolean(now.service_live(precision.as_ref(),(flags&4!=0).then_some(argument))));
    }
    let precision=if flags&1!=0 {
        Some(BatchPrecision {granted_ttl:DurationNanos::checked(0).map_err(precision_code)?,expires_at:stamp(q,24)?})
    } else {None};
    Ok(boolean(now.batch_live(precision.as_ref(),argument,word(q,64,8))))
}
pub fn apply(q:&[u8],before:&[u8])->(u32,Vec<u8>) {
    if !wire(q) {return (256,before.to_vec());}
    if before.len()<32 {return (260,before.to_vec());}
    match execute(q) {
        Err(code)=>(code,before.to_vec()),
        Ok(data)=>{let mut after=before.to_vec();after[..32].copy_from_slice(&data);(0,after)},
    }
}
'''

MAIN=r'''
#![forbid(unsafe_code)]
mod auth;
use std::io::{self,BufRead,Write};
fn unhex(text:&str)->Vec<u8> {assert_eq!(text.len()%2,0);text.as_bytes().chunks_exact(2)
    .map(|p|u8::from_str_radix(std::str::from_utf8(p).unwrap(),16).unwrap()).collect()}
fn hex(data:&[u8])->String {use std::fmt::Write;let mut out=String::new();for byte in data {write!(&mut out,"{byte:02x}").unwrap();}out}
fn main()->io::Result<()> {
    let mut output=io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {let line=line?;let args:Vec<_>=line.split('\t').map(unhex).collect();
        let (code,data)=auth::apply(&args[0],&args[1]);writeln!(output,"{code}\t{}",hex(&data))?;}
    output.flush()
}
'''


class ServerPolicyTimeOracle:
    def __init__(self,rustc=None):
        selected=rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        if not selected:raise RuntimeError('Set HEPTABAO_RUSTC; original time differential is required')
        self.rustc=Path(selected).resolve()
        self.temporary=tempfile.TemporaryDirectory(prefix='heptabao-server-time-rust-')
        work=Path(self.temporary.name)
        try:
            precision=(ROOT/'crates/heptabao-server/src/auth_token_precision.rs').read_bytes()
            expiration=(ROOT/'crates/heptabao-server/src/auth_policy_expiration.rs').read_bytes()
            pieces={
                'precision_constants':between(precision,b'const NANOS:',b'\n#[derive(Clone, Copy, Debug, Eq, PartialEq)]'),
                'precision_error':between(precision,b'pub(crate) enum PrecisionError',b'\nimpl std::fmt::Display'),
                'timestamp_type':between(precision,b'pub(crate) struct Timestamp {',b'\n#[derive(Clone, Copy, Serialize, Deserialize)]\n#[serde(deny_unknown_fields)]\nstruct TimestampWire'),
                'timestamp_before_render':between(precision,b'impl Timestamp {',b'    pub(crate) fn rfc3339'),
                'timestamp_after_render':between(precision,b'    pub(crate) fn truncate_seconds',b'\n#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]\n#[serde(try_from = "u64"'),
                'duration':between(precision,b'pub(crate) struct DurationNanos(u64);',b'\n/// The expiry anchor'),
                'service_type':between(precision,b'pub(crate) struct ServicePrecision {',b'\nimpl ServicePrecision'),
                'batch_type':between(precision,b'pub(crate) struct BatchPrecision {',b'\nimpl BatchPrecision'),
                'authority':between(precision,b'pub(crate) enum AuthorityTime {',b'\nimpl super::AuthState'),
                'deadline_type':between(expiration,b'pub(super) struct Deadline {',b'\n#[derive(Clone, Copy, Serialize, Deserialize)]'),
                'deadline_wire':between(expiration,b'struct DeadlineWire {',b'\nimpl From<Deadline>'),
                'deadline_methods':between(expiration,b'fn invalid()',b'    pub(super) fn render(self)'),
                'expired_at_compile':between(expiration,b'pub(super) fn expired_at_compile(',b'\npub(super) fn prepare('),
                'rule_live':between(expiration,b'impl Rule {',b'\nimpl Policy {'),
                'policy_live':between(expiration,b'impl Policy {',b'    pub(super) fn has_expiration('),
            }
            # Only serialization derives and unrelated render/clock methods are omitted.
            token=(b'use std::time::Duration;\n'+pieces['precision_constants']
                +b'#[derive(Clone,Copy,Debug,Eq,PartialEq)]\n'+pieces['precision_error']
                +b'#[derive(Clone,Copy,Debug,Eq,Ord,PartialEq,PartialOrd)]\n'+pieces['timestamp_type']
                +pieces['timestamp_before_render']+pieces['timestamp_after_render']
                +b'#[derive(Clone,Copy,Debug,Eq,Ord,PartialEq,PartialOrd)]\n'+pieces['duration']
                +pieces['service_type']+pieces['batch_type']
                +b'#[derive(Clone,Copy)]\n'+pieces['authority'])
            deadline=(b'use super::*;\nconst GO_ZERO_SECONDS:i64=-62_135_596_800;\n'
                +b'#[derive(Clone,Copy)]\n'+pieces['deadline_type']+pieces['deadline_wire']
                +pieces['deadline_methods']+b'}\n'+pieces['expired_at_compile']+pieces['rule_live']
                +pieces['policy_live']+b'}\n'
                +b'pub(super) fn from_wire(seconds:i64,nanoseconds:u32,offset_seconds:i32)->Result<Deadline,&\'static str> { Deadline::try_from(DeadlineWire{seconds,nanoseconds,offset_seconds}) }\n')
            (work/'auth').mkdir()
            (work/'auth/precision.rs').write_bytes(token)
            (work/'auth/expiration.rs').write_bytes(deadline)
            (work/'auth.rs').write_bytes(b'mod precision;mod expiration;\n'+ADAPTER.encode())
            (work/'main.rs').write_text(MAIN)
            self.executable=work/'oracle'
            compiled=subprocess.run([str(self.rustc),'--edition=2024','-C','opt-level=2','-A','dead_code',str(work/'main.rs'),'-o',str(self.executable)],capture_output=True,text=True,timeout=60)
            if compiled.returncode:raise RuntimeError('Original server time oracle compilation failed: '+compiled.stderr)
            version=subprocess.run([str(self.rustc),'--version'],capture_output=True,text=True,timeout=10,check=True).stdout.strip()
            self.identity={'rustc':version,'precision_source_sha256':sha256(precision).hexdigest(),
                'expiration_source_sha256':sha256(expiration).hexdigest(),
                'original_excerpts_sha256':{name:sha256(data).hexdigest() for name,data in pieces.items()},
                'original_business_methods_modified':False,'clock_sampling_included':False,
                'policy_parser_included':False,'lease_record_validation_included':False,
                'executable_sha256':sha256(self.executable.read_bytes()).hexdigest()}
        except BaseException:self.close();raise

    def batch(self,cases):
        wire='\n'.join('\t'.join(bytes(data).hex() for data in args) for args in cases)+'\n'
        result=subprocess.run([str(self.executable)],input=wire,capture_output=True,text=True,timeout=30)
        if result.returncode:raise RuntimeError('Original server time oracle execution failed: '+result.stderr)
        rows=result.stdout.splitlines()
        if len(rows)!=len(cases):raise RuntimeError('Original server time oracle incomplete batch')
        return [(int(code),bytes.fromhex(data)) for code,data in (line.split('\t') for line in rows)]

    def close(self):self.temporary.cleanup()

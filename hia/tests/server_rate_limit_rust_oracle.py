"""Execute the exact primary HTTP RateLimiter source with Rust std only.

TOKEN_SCALE, RATE_BUCKET_IDLE_NANOS, both original structs and their complete
impl are copied byte-for-byte from http.rs. The adapter admits/serializes the
new paged byte ABI and calls original new/allow_at. Original Instant samples
are neither observed nor used for allow_at; sampling/allow/listener are not
migrated by this test. No Python token-bucket or map implementation exists.
"""
from __future__ import annotations

from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
ORIGINAL=ROOT/'crates/heptabao-server/src/http.rs'

PREAMBLE=r'''
#![forbid(unsafe_code)]
use std::collections::BTreeMap;
use std::net::{IpAddr,Ipv4Addr,Ipv6Addr};
use std::time::Instant;
use std::io::{self,BufRead,Write};
const PAGE:usize=1048576;
'''

ADAPTER=r'''
fn word(b:&[u8],at:usize,n:usize)->u128 {
    b[at..at+n].iter().enumerate().fold(0,|v,(i,b)|v|(*b as u128)<<(8*i))
}
fn put(b:&mut [u8],at:usize,n:usize,value:u128) {
    b[at..at+n].copy_from_slice(&value.to_le_bytes()[..n]);
}
fn peer(family:u8,address:&[u8])->Result<IpAddr,u32> {
    match family {
        4 if address[4..].iter().all(|b|*b==0)=>Ok(IpAddr::V4(Ipv4Addr::from(<[u8;4]>::try_from(&address[..4]).unwrap()))),
        6=>Ok(IpAddr::V6(Ipv6Addr::from(<[u8;16]>::try_from(address).unwrap()))),
        _=>Err(256),
    }
}
fn policy(rate:u128,burst:u128,max:usize)->bool {
    (1..=100000).contains(&rate) && burst>=TOKEN_SCALE && burst<=1000000*TOKEN_SCALE
        && burst%TOKEN_SCALE==0 && (64..=65536).contains(&max)
}
fn pages_fit(args:&[Vec<u8>],capacity:usize)->bool {
    (64..=65536).contains(&capacity) && (0..4).all(|page|
        args[2+page].len()==capacity.saturating_sub(page*16384).min(16384)*64)
}
fn decode(args:&[Vec<u8>])->Result<(RateLimiter,usize),u32> {
    let h=&args[1];
    if h.len()!=64 || &h[..8]!=b"HBRL0001" || word(h,20,4)!=0 || word(h,56,8)!=0 {return Err(256)}
    let capacity=word(h,8,4) as usize;let max=word(h,12,4) as usize;let count=word(h,16,4) as usize;
    let rate=word(h,24,16);let burst=word(h,40,16);
    if !pages_fit(args,capacity) || max>capacity || count>capacity || !policy(rate,burst,max) {return Err(256)}
    let mut buckets=BTreeMap::new();let mut previous=None;
    for i in 0..count {
        let offset=i*64;let page=&args[2+offset/PAGE];let row=&page[offset%PAGE..offset%PAGE+64];
        if row[1..8].iter().any(|v|*v!=0) || row[56..64].iter().any(|v|*v!=0) {return Err(256)}
        let address=peer(row[0],&row[8..24])?;
        if previous.is_some_and(|old|old>=address) {return Err(256)}previous=Some(address);
        buckets.insert(address,RateBucket{tokens:word(row,24,16),last_nanos:word(row,40,16)});
    }
    for page in 0..4 {
        let used=count.saturating_sub(page*16384).min(16384)*64;
        if args[2+page][used..].iter().any(|v|*v!=0) {return Err(256)}
    }
    Ok((RateLimiter{rate_per_second:rate,burst_tokens:burst,max_entries:max,
        started:Instant::now(),buckets},capacity))
}
fn encode(owner:&RateLimiter,capacity:usize,out:&mut [Vec<u8>]) {
    out[1].fill(0);out[1][..8].copy_from_slice(b"HBRL0001");
    put(&mut out[1],8,4,capacity as u128);put(&mut out[1],12,4,owner.max_entries as u128);
    put(&mut out[1],16,4,owner.buckets.len() as u128);put(&mut out[1],24,16,owner.rate_per_second);
    put(&mut out[1],40,16,owner.burst_tokens);
    for page in 0..4 {out[2+page].fill(0)}
    for (i,(peer,bucket)) in owner.buckets.iter().enumerate() {
        let offset=i*64;let row=&mut out[2+offset/PAGE][offset%PAGE..offset%PAGE+64];
        match peer {
            IpAddr::V4(address)=>{row[0]=4;row[8..12].copy_from_slice(&address.octets());},
            IpAddr::V6(address)=>{row[0]=6;row[8..24].copy_from_slice(&address.octets());},
        }
        put(row,24,16,bucket.tokens);put(row,40,16,bucket.last_nanos);
    }
}
fn apply(args:&[Vec<u8>])->(u32,Vec<Vec<u8>>) {
    assert_eq!(args.len(),7);let q=&args[0];let mut out=args.to_vec();
    if q.len()!=64 || &q[..8]!=b"HBRQ0001" || ![1,2].contains(&q[8]) || word(q,10,2)!=0 {
        return(256,out);
    }
    let (mut owner,capacity,allowed)=if q[8]==1 {
        if q[9]!=0 || q[32..64].iter().any(|v|*v!=0) {return(256,out)}
        let owner=match RateLimiter::new(word(q,12,4) as u32,word(q,16,4) as u32,word(q,24,8) as usize) {
            Ok(v)=>v,Err(e)=>{assert_eq!(e,"invalid bounded rate-limit policy");return(1,out)},
        };
        let capacity=word(q,20,4) as usize;
        if args[1].len()!=64 || !pages_fit(args,capacity) || capacity<owner.max_entries
            || args[6].len()<16 || args[6].len()>PAGE {return(260,out)}
        (owner,capacity,false)
    } else {
        if q[12..32].iter().any(|v|*v!=0) {return(256,out)}
        let address=match peer(q[9],&q[32..48]){Ok(v)=>v,Err(e)=>return(e,out)};
        let(mut owner,capacity)=match decode(args){Ok(v)=>v,Err(e)=>return(e,out)};
        if args[6].len()<16 || args[6].len()>PAGE {return(260,out)}
        let allowed=owner.allow_at(address,word(q,48,16));
        (owner,capacity,allowed)
    };
    encode(&owner,capacity,&mut out);
    out[6][..8].copy_from_slice(b"HBRR0001");put(&mut out[6],8,4,q[8] as u128);
    put(&mut out[6],12,4,u128::from(allowed));
    (0,out)
}
fn unhex(s:&str)->Vec<u8>{assert_eq!(s.len()%2,0);s.as_bytes().chunks_exact(2).map(|p|
    u8::from_str_radix(std::str::from_utf8(p).unwrap(),16).unwrap()).collect()}
fn hex(b:&[u8])->String{use std::fmt::Write;let mut out=String::new();for v in b{write!(&mut out,"{v:02x}").unwrap();}out}
fn main()->io::Result<()> {
    if std::env::args().nth(1).as_deref()==Some("--defaults") {
        println!("{} {} {}",default_rate_limit_per_second(),default_rate_limit_burst(),default_rate_limit_entries());return Ok(())
    }
    let mut output=io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines(){let line=line?;let args:Vec<_>=line.split('\t').map(unhex).collect();
        let(code,after)=apply(&args);write!(output,"{code}")?;
        for value in &after {write!(output,"\t{}",hex(value))?;}writeln!(output)?;}
    output.flush()
}
'''


class ServerRateLimitRustOracle:
    def __init__(self,rustc=None):
        selected=rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        if not selected:raise RuntimeError('Set HEPTABAO_RUSTC for original RateLimiter execution')
        self.rustc=Path(selected).resolve()
        self.temporary=tempfile.TemporaryDirectory(prefix='heptabao-rate-rust-')
        work=Path(self.temporary.name)
        try:
            original=ORIGINAL.read_bytes()
            boundaries=(b'const TOKEN_SCALE: u128',b'\npub fn serve(config: Config)',
                        b'fn default_rate_limit_per_second()',b'\nconst TOKEN_SCALE: u128')
            if any(original.count(value)!=1 for value in boundaries):
                raise RuntimeError('Original RateLimiter extraction boundaries changed')
            business=original[original.index(boundaries[0]):original.index(boundaries[1])]
            defaults=original[original.index(boundaries[2]):original.index(boundaries[3])]
            (work/'oracle.rs').write_bytes(PREAMBLE.encode()+defaults+business+ADAPTER.encode())
            self.executable=work/'oracle'
            result=subprocess.run([str(self.rustc),'--edition=2024','-C','opt-level=2','-A','dead_code',
                '-A','unused_mut',str(work/'oracle.rs'),'-o',str(self.executable)],capture_output=True,text=True,timeout=60)
            if result.returncode:raise RuntimeError('Original RateLimiter compilation failed: '+result.stderr)
            version=subprocess.run([str(self.rustc),'--version'],capture_output=True,text=True,check=True,timeout=10).stdout.strip()
            self.identity={'rustc':version,'source_sha256':sha256(original).hexdigest(),
                'business_excerpt_sha256':sha256(business).hexdigest(),'defaults_excerpt_sha256':sha256(defaults).hexdigest(),
                'original_business_methods_modified':False,'real_std_btreemap_ipaddr_u128':True,
                'instant_sampling_included':False,'listener_integration_included':False,
                'executable_sha256':sha256(self.executable.read_bytes()).hexdigest()}
        except BaseException:self.close();raise

    def batch(self,cases):
        wire='\n'.join('\t'.join(bytes(value).hex() for value in args) for args in cases)+'\n'
        result=subprocess.run([str(self.executable)],input=wire,capture_output=True,text=True,timeout=30)
        if result.returncode:raise RuntimeError('Original RateLimiter execution failed: '+result.stderr)
        rows=result.stdout.splitlines()
        if len(rows)!=len(cases):raise RuntimeError('Original RateLimiter returned an incomplete batch')
        return [(int(row[0]),[bytes.fromhex(v) for v in row[1:]]) for row in (line.split('\t') for line in rows)]

    def defaults(self):
        result=subprocess.run([str(self.executable),'--defaults'],capture_output=True,text=True,check=True,timeout=5)
        return tuple(map(int,result.stdout.split()))

    def close(self):self.temporary.cleanup()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()

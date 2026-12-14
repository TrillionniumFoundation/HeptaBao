"""Unchanged complete listener-duration parser, compiled with actual Rust std.

The byte adapter admits buffers and UTF-8 and observes original Duration nanos
and both exact static errors. It supplies no duration arithmetic or parser.
"""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
ORIGINAL=ROOT/'crates/heptabao-server/src/http_consistency_duration.rs'
MAIN=r'''
#![forbid(unsafe_code)]
mod original;
use std::io::{self,BufRead,Write};
fn unhex(s:&str)->Vec<u8>{assert_eq!(s.len()%2,0);s.as_bytes().chunks_exact(2).map(|p|u8::from_str_radix(std::str::from_utf8(p).unwrap(),16).unwrap()).collect()}
fn hex(bytes:&[u8])->String{use std::fmt::Write;let mut s=String::new();for b in bytes{write!(&mut s,"{b:02x}").unwrap();}s}
fn apply(args:&[Vec<u8>])->(u32,Vec<u8>,Vec<u8>){
 assert_eq!(args.len(),3);let(raw,out,work)=(&args[0],&args[1],&args[2]);
 let reject=|code|(code,out.clone(),work.clone());
 if out.len()<8{return reject(260)}if work.len()<48{return reject(256)}
 if raw.len()>1048576||out.len()>1048576||work.len()>1048576{return reject(258)}
 let text=match std::str::from_utf8(raw){Ok(s)=>s,Err(_)=>return reject(257)};
 let zero=vec![0u8;work.len()];let mut after=out.clone();
 match original::parse(text){
  Ok(value)=>{let nanos=u64::try_from(value.as_nanos()).unwrap();assert!(nanos<=60000000000);after[..8].copy_from_slice(&nanos.to_le_bytes());(0,after,zero)},
  Err("invalid consistency_max_index_wait duration")=>(1,after,zero),
  Err("consistency_max_index_wait exceeds the bounded listener budget")=>(2,after,zero),
  Err(other)=>panic!("Unmapped original error: {other}"),
 }
}
fn main()->io::Result<()>{let mut out=io::BufWriter::new(io::stdout().lock());for line in io::stdin().lock().lines(){let line=line?;let args:Vec<_>=line.split('\t').map(unhex).collect();let(code,value,work)=apply(&args);writeln!(out,"{code}\t{}\t{}",hex(&value),hex(&work))?;}out.flush()}
'''

class ServerConsistencyDurationRustOracle:
    def __init__(self,rustc=None):
        selected=rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        if not selected:raise RuntimeError('Set HEPTABAO_RUSTC for original listener-duration execution')
        self.rustc=Path(selected).resolve();self.temporary=tempfile.TemporaryDirectory(prefix='heptabao-consistency-duration-rust-');work=Path(self.temporary.name)
        try:
            original=ORIGINAL.read_bytes();(work/'original.rs').write_bytes(original);(work/'main.rs').write_text(MAIN)
            self.executable=work/'oracle';command=[str(self.rustc),'--edition=2024','-C','opt-level=2','-C','strip=symbols',str(work/'main.rs'),'-o',str(self.executable)]
            process=subprocess.run(command,capture_output=True,text=True,timeout=60)
            if process.returncode:raise RuntimeError('Original listener-duration compilation failed: '+process.stderr)
            assert original==ORIGINAL.read_bytes()==(work/'original.rs').read_bytes()
            self.identity={'source':str(ORIGINAL.relative_to(ROOT)),'source_sha256':sha256(original).hexdigest(),'complete_original_module_unchanged':True,'original_business_functions_modified':False,'rustc':subprocess.check_output([str(self.rustc),'--version'],text=True).strip(),'compiler_sha256':sha256(self.rustc.read_bytes()).hexdigest(),'adapter_sha256':sha256(MAIN.encode()).hexdigest(),'executable_sha256':sha256(self.executable.read_bytes()).hexdigest(),'listener_integration_claimed':False}
        except BaseException:self.close();raise
    def batch(self,cases):
        wire='\n'.join('\t'.join(bytes(v).hex() for v in args) for args in cases)+'\n'
        process=subprocess.run([str(self.executable)],input=wire,capture_output=True,text=True,timeout=30)
        if process.returncode:raise RuntimeError('Original listener-duration execution failed: '+process.stderr)
        lines=process.stdout.splitlines()
        if len(lines)!=len(cases):raise RuntimeError('Incomplete original listener-duration results')
        return [(int(code),bytes.fromhex(out),bytes.fromhex(work)) for code,out,work in (line.split('\t') for line in lines)]
    def close(self):self.temporary.cleanup()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()

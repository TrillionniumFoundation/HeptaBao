"""Execute six complete, unchanged auth.rs scalar admission helpers.

The actual AuthError/error helpers and MAX_TTL declaration are also extracted
unchanged. The adapter admits only the new FFI representation and serializes
the real function result, including normalize_ttl's error-side mutation.
It contains no alternate arithmetic, TTL normalization or revision policy.
JSON field parsing, mount/token authentication and persistence are excluded.
"""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
ORIGINAL = ROOT / 'crates/heptabao-server/src/auth.rs'
SPANS = {
    'checked_expiry': (b'fn checked_expiry(', b'\nfn is_zero('),
    'unlimited_zero': (b'fn unlimited_zero(', b'\nfn validate_namespace('),
    'require_auth_revision': (b'fn require_auth_revision(', b'\nfn require_absent_auth_revision('),
    'require_absent_auth_revision': (b'fn require_absent_auth_revision(', b'\nfn next_auth_revision('),
    'next_auth_revision': (b'fn next_auth_revision(', b'\nfn duration('),
    'normalize_ttl': (b'fn normalize_ttl(', b'\nfn login_token('),
    'errors': (b'#[derive(Clone, Debug)]\npub struct AuthError {', b'\nfn acl_denied()'),
}

ADAPTER = r'''
fn scalar(data:&[u8])->u64 {u64::from_le_bytes(data.try_into().expect("scalar width"))}
fn code(error:AuthError)->u32 {
    match (error.status,error.message.as_str()) {
        (400,"TTL overflows timestamp")=>1,
        (409,"stale auth mount revision; no state was changed")=>2,
        (409,"auth mount is absent; cas_revision must be zero for creation")=>3,
        (507,"auth mount revision exhausted")=>4,
        (400,"invalid token TTL limits")=>5,
        other=>panic!("unmapped original error: {other:?}"),
    }
}
fn option(present:u64,value:u64)->Result<Option<u64>,u32> {
    match (present,value) {(0,0)=>Ok(None),(1,_)=>Ok(Some(value)),_=>Err(256)}
}
pub fn apply(operation:&str,args:&[Vec<u8>])->(u32,Vec<u8>) {
    if operation=="require_auth_revision" || operation=="require_absent_auth_revision" {
        let expected=match option(scalar(&args[0]),scalar(&args[1])) {
            Ok(value)=>value,Err(status)=>return(status,Vec::new()),
        };
        let result=if operation=="require_auth_revision" {
            require_auth_revision(expected,scalar(&args[2]))
        } else {require_absent_auth_revision(expected)};
        return(result.map(|_|0).unwrap_or_else(code),Vec::new());
    }
    if operation=="normalize_ttl" {
        if args[0].len()!=16 {return(256,args[0].clone());}
        let mut ttl=scalar(&args[0][..8]);let mut maximum=scalar(&args[0][8..]);
        let result=normalize_ttl(&mut ttl,&mut maximum,scalar(&args[1]),scalar(&args[2]));
        let mut out=ttl.to_le_bytes().to_vec();out.extend_from_slice(&maximum.to_le_bytes());
        return(result.map(|_|0).unwrap_or_else(code),out);
    }
    let before=args.last().expect("output");
    let expected=if operation=="unlimited_zero" {16}else{8};
    if before.len()!=expected {return(256,before.clone());}
    if operation=="unlimited_zero" {
        let result=unlimited_zero(scalar(&args[0]));
        let mut out=u64::from(result.is_some()).to_le_bytes().to_vec();
        out.extend_from_slice(&result.unwrap_or(0).to_le_bytes());return(0,out);
    }
    let result=match operation {
        "checked_expiry"=>checked_expiry(scalar(&args[0]),scalar(&args[1])),
        "next_auth_revision"=>next_auth_revision(scalar(&args[0])),
        _=>panic!("unknown admission function"),
    };
    match result {Ok(value)=>(0,value.to_le_bytes().to_vec()),Err(error)=>(code(error),before.clone())}
}
'''

MAIN = r'''
#![forbid(unsafe_code)]
mod auth;
use std::io::{self,BufRead,Write};
fn unhex(text:&str)->Vec<u8> {
    assert_eq!(text.len()%2,0);text.as_bytes().chunks_exact(2).map(|pair|
        u8::from_str_radix(std::str::from_utf8(pair).unwrap(),16).unwrap()).collect()
}
fn hex(value:&[u8])->String {
    use std::fmt::Write;let mut out=String::new();
    for byte in value {write!(&mut out,"{byte:02x}").unwrap();}out
}
fn main()->io::Result<()> {
    let mut out=io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line=line?;let mut parts=line.split('\t');let operation=parts.next().unwrap();
        let args:Vec<Vec<u8>>=parts.map(unhex).collect();
        let(status,value)=auth::apply(operation,&args);
        writeln!(out,"{status}\t{}",hex(&value))?;
    }
    out.flush()
}
'''


class ServerAuthAdmissionRustOracle:
    def __init__(self, rustc=None):
        selected = rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        if selected is None:
            raise RuntimeError('Set HEPTABAO_RUSTC; original auth.rs execution is required')
        self.rustc = Path(selected).resolve()
        self.temporary = tempfile.TemporaryDirectory(prefix='heptabao-auth-admission-rust-', dir='/tmp')
        work = Path(self.temporary.name)
        try:
            source = ORIGINAL.read_bytes()
            excerpts = {}
            for name, (begin, end) in SPANS.items():
                if source.count(begin) != 1 or source.count(end) != 1:
                    raise RuntimeError('Original extraction boundaries changed: ' + name)
                excerpts[name] = source[source.index(begin):source.index(end)]
            constants = [line for line in source.splitlines(keepends=True)
                         if line.startswith(b'const MAX_TTL: ')]
            if len(constants) != 1:
                raise RuntimeError('Original MAX_TTL declaration changed')
            excerpts['MAX_TTL'] = constants[0]
            (work/'auth.rs').write_bytes(b'\n'.join(excerpts.values()) + ADAPTER.encode())
            (work/'main.rs').write_text(MAIN)
            self.executable = work/'oracle'
            result = subprocess.run([str(self.rustc), '--edition=2024', '-C', 'opt-level=2',
                '-A', 'dead_code', str(work/'main.rs'), '-o', str(self.executable)],
                capture_output=True, text=True, timeout=60)
            if result.returncode:
                raise RuntimeError('Original auth admission compilation failed: ' + result.stderr)
            version = subprocess.run([str(self.rustc), '--version'], capture_output=True,
                                     text=True, check=True, timeout=10).stdout.strip()
            self.identity = {'rustc': version, 'source_sha256': sha256(source).hexdigest(),
                'excerpt_sha256': {name: sha256(value).hexdigest() for name, value in excerpts.items()},
                'original_business_functions_modified': False,
                'json_field_parsing_included': False, 'service_integration_included': False,
                'executable_sha256': sha256(self.executable.read_bytes()).hexdigest()}
        except BaseException:
            self.close()
            raise

    def batch(self, cases):
        lines = ['\t'.join([name.removeprefix('server_auth_admission_')] + [
            (value.to_bytes(8, 'little') if isinstance(value, int) else bytes(value)).hex()
            for value in args]) for name, args in cases]
        result = subprocess.run([str(self.executable)], input='\n'.join(lines)+'\n',
                                capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise RuntimeError('Original auth admission execution failed: ' + result.stderr)
        rows = result.stdout.splitlines()
        if len(rows) != len(cases):
            raise RuntimeError('Incomplete auth admission Rust results')
        return [(int(status), bytes.fromhex(output))
                for status, output in (row.split('\t') for row in rows)]

    def close(self):
        self.temporary.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

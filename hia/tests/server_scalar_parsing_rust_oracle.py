"""Run the unchanged primary-server scalar parsers with the bounded byte ABI.

The complete auth_token_duration.rs and auth_token_go_print.rs files are
compiled unchanged. The quote_policy re-export is copied from its original
module, so the duration module's unused floating-point parser still compiles
against its actual quote dependency. Only signed_int is invoked here.

For wrapping TTL, the actual ParseError type, its implementations, bad(), and
the complete parse_wrap_ttl function are extracted byte-for-byte from http.rs.
The adapter checks the full original error shape and preserves Some(0). It
does not implement numeric parsing, duration arithmetic, or error priority.
The added adapter checks only output width, the signed parser's new 64-KiB
profile, mode encoding, UTF-8, and the wrapping parser's existing byte extent
before a &str exists. No Python business-logic oracle is used.
"""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
ORIGINALS = {
    "duration": ROOT / "crates/heptabao-server/src/auth_token_duration.rs",
    "go_print": ROOT / "crates/heptabao-server/src/auth_token_go_print.rs",
    "policies": ROOT / "crates/heptabao-server/src/auth_token_policies.rs",
    "http": ROOT / "crates/heptabao-server/src/http.rs",
}
SPANS = {
    "http_error_support": (b"struct ParseError {", b"\nfn outer_bad("),
    "parse_wrap_ttl": (b"fn parse_wrap_ttl(", b"\nfn merge_query_fields("),
}
ALIAS = b"pub(super) use super::go_print::quote as quote_policy;"

HTTP_ADAPTER = r'''
pub fn run(value:&str)->Result<u64,u32> {
    match parse_wrap_ttl(value) {
        Ok(Some(seconds))=>Ok(seconds),
        Ok(None)=>panic!("original present-header parser unexpectedly returned None"),
        Err(error)=> {
            assert_eq!((error.status,error.message,error.empty_errors,
                        error.health_head,error.outer_bad_request),
                       (400,"invalid or unsupported wrapping TTL",false,None,false));
            Err(3)
        },
    }
}
'''

MAIN = r'''
#![forbid(unsafe_code)]
mod token_duration;
mod go_print;
mod token_policies;
mod http;
use std::io::{self,BufRead,Write};
fn unhex(text:&str)->Vec<u8> {
    assert_eq!(text.len()%2,0);
    text.as_bytes().chunks_exact(2).map(|pair|
        u8::from_str_radix(std::str::from_utf8(pair).unwrap(),16).unwrap()).collect()
}
fn hex(bytes:&[u8])->String {
    use std::fmt::Write;let mut result=String::new();
    for byte in bytes {write!(&mut result,"{byte:02x}").unwrap();}result
}
fn apply(operation:&str,args:&[Vec<u8>])->(u32,Vec<u8>) {
    let before=args.last().expect("output");
    let reject=|status|(status,before.clone());
    if before.len()<8 {return reject(260);}
    let raw=&args[0];
    let result=match operation {
        "signed_int"=> {
            assert_eq!(args.len(),3);assert_eq!(args[1].len(),1);
            if args[1][0]>1 {return reject(256);}
            if raw.len()>65536 {return reject(258);}
            let input=match std::str::from_utf8(raw) {
                Ok(value)=>value,Err(_)=>return reject(257),
            };
            token_duration::signed_int(input,args[1][0]!=0)
                .map(|value|value as u64).map_err(|error|match error {
                    "invalid syntax"=>1,"value out of range"=>2,
                    other=>panic!("unmapped original signed error: {other}"),
                })
        },
        "wrap_ttl"=> {
            assert_eq!(args.len(),2);
            // Every representable &str invokes the actual original function,
            // including empty and overlong values. For invalid UTF-8 only,
            // preserve the HIA byte ABI's extent-before-encoding admission.
            let input=match std::str::from_utf8(raw) {
                Ok(value)=>value,
                Err(_) if raw.len()>64=>return reject(3),
                Err(_)=>return reject(257),
            };
            http::run(input)
        },
        _=>panic!("unknown scalar parser"),
    };
    match result {
        Ok(value)=> {
            let mut output=before.clone();output[..8].copy_from_slice(&value.to_le_bytes());
            (0,output)
        },
        Err(status)=>reject(status),
    }
}
fn main()->io::Result<()> {
    let mut out=io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line=line?;let mut parts=line.split('\t');let operation=parts.next().unwrap();
        let args:Vec<Vec<u8>>=parts.map(unhex).collect();
        let(status,result)=apply(operation,&args);
        writeln!(out,"{status}\t{}",hex(&result))?;
    }
    out.flush()
}
'''


class ServerScalarParsingRustOracle:
    def __init__(self, rustc=None):
        selected = rustc or os.environ.get("HEPTABAO_RUSTC") or shutil.which("rustc")
        if selected is None:
            raise RuntimeError("Set HEPTABAO_RUSTC; actual original Rust execution is required")
        self.rustc = Path(selected).resolve()
        self.temporary = tempfile.TemporaryDirectory(prefix="heptabao-scalar-rust-", dir="/tmp")
        self.work = Path(self.temporary.name)
        try:
            captured = {name: path.read_bytes() for name, path in ORIGINALS.items()}
            http = captured["http"]
            excerpts = {}
            for name, (begin, end) in SPANS.items():
                if http.count(begin) != 1 or http.count(end) != 1:
                    raise RuntimeError("Original HTTP extraction boundaries changed: " + name)
                start, stop = http.index(begin), http.index(end)
                if stop <= start:
                    raise RuntimeError("Original HTTP extraction order changed: " + name)
                excerpts[name] = http[start:stop]
            aliases = [line for line in captured["policies"].splitlines(keepends=True)
                       if line.rstrip() == ALIAS]
            if len(aliases) != 1:
                raise RuntimeError("Original quote_policy alias changed")
            excerpts["quote_policy_alias"] = aliases[0]
            staged = {
                "token_duration.rs": captured["duration"],
                "go_print.rs": captured["go_print"],
                "token_policies.rs": aliases[0],
                "http.rs": b"use std::io;\n" + excerpts["http_error_support"] + b"\n"
                           + excerpts["parse_wrap_ttl"] + HTTP_ADAPTER.encode(),
                "main.rs": MAIN.encode(),
            }
            for name, data in staged.items():
                (self.work / name).write_bytes(data)
            version = subprocess.run([str(self.rustc), "--version"], check=True,
                capture_output=True, text=True, timeout=10).stdout.strip()
            compiler_hash = sha256(self.rustc.read_bytes()).hexdigest()
            self.executable = self.work / "oracle"
            completed = subprocess.run([str(self.rustc), "--edition=2024", "-C", "opt-level=2",
                "-C", "strip=symbols", "-A", "dead_code", str(self.work / "main.rs"),
                "-o", str(self.executable)], capture_output=True, text=True, timeout=60)
            if completed.returncode:
                raise RuntimeError("Original scalar parsers failed to compile: " + completed.stderr)
            if any(path.read_bytes() != captured[name] for name, path in ORIGINALS.items()):
                raise RuntimeError("Original source changed during scalar oracle compilation")
            if any((self.work / name).read_bytes() != data for name, data in staged.items()):
                raise RuntimeError("Staged original closure changed during oracle compilation")
            if sha256(self.rustc.read_bytes()).hexdigest() != compiler_hash:
                raise RuntimeError("Oracle compiler changed during compilation")
            self.identity = {
                "rustc": version,
                "compiler_sha256": compiler_hash,
                "source_sha256": {name: sha256(data).hexdigest() for name, data in captured.items()},
                "excerpt_sha256": {name: sha256(data).hexdigest() for name, data in excerpts.items()},
                "compiled_source_sha256": {name: sha256(data).hexdigest() for name, data in staged.items()},
                "executable_sha256": sha256(self.executable.read_bytes()).hexdigest(),
                "complete_duration_module_unchanged": True,
                "complete_go_print_module_unchanged": True,
                "http_error_type_and_helper_unchanged": True,
                "original_business_functions_modified": False,
                "parse_duration_invoked": False,
                "header_absence_transport_included": False,
                "service_integration_included": False,
            }
        except BaseException:
            self.close()
            raise

    def batch(self, cases):
        lines = []
        for name, args in cases:
            operation = name.removeprefix("server_scalar_parsing_")
            values = [(value.to_bytes(1, "little") if isinstance(value, int) else bytes(value)).hex()
                      for value in args]
            lines.append("\t".join([operation] + values))
        completed = subprocess.run([str(self.executable)], input="\n".join(lines) + "\n",
            capture_output=True, text=True, timeout=30)
        if completed.returncode:
            raise RuntimeError("Original scalar parser execution failed: " + completed.stderr)
        rows = completed.stdout.splitlines()
        if len(rows) != len(cases):
            raise RuntimeError("Incomplete scalar parsing oracle response")
        return [(int(status), bytes.fromhex(output))
                for status, output in (row.split("\t") for row in rows)]

    def close(self):
        self.temporary.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

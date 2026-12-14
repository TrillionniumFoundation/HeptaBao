"""Actual complete primary-server duration module, with exact error bytes.

auth_token_duration.rs and auth_token_go_print.rs are compiled byte-for-byte;
the original quote_policy alias closes their dependency. Only a diagnostic
observer is appended after the complete duration module. The fraction probe
compiles the exact original significant/scale/fractional_nanos block, then
observes its actual binary64 bit patterns without replacing its arithmetic.

The new ABI adapter alone admits finite buffers and UTF-8, builds HBDUR001
envelopes, and clears caller workspace after admitted processing. Original
parse_duration supplies every success value and original error string.
Primitive probes use actual Rust casts and binary64 operators. There is no
Python duration parser, decimal approximation, or alternate error formatter.
"""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from hia.tests.server_scalar_parsing_rust_oracle import ALIAS, ORIGINALS, ROOT

FRACTION_BEGIN = b"        let mut significant = 0_u64;"
FRACTION_END = b"        let segment = whole"
DURATION_OBSERVER = b"\npub(super) fn observe_time_quote(raw:&str)->String { time_quote(raw) }\n"
FRACTION_PREAMBLE = b"pub fn observe(fraction:&str,unit:u64)->[u64;6] {\nlet limit=1_u64<<63;\n"
FRACTION_POSTAMBLE = b"""
    [significant,scale.to_bits(),(unit as f64 / scale).to_bits(),
     (significant as f64 * (unit as f64 / scale)).to_bits(),
     fractional_nanos,(significant as f64).to_bits()]
}
"""

MAIN = r'''
#![forbid(unsafe_code)]
mod token_duration;
mod go_print;
mod token_policies;
mod fraction;
use std::io::{self,BufRead,Write};
fn unhex(text:&str)->Vec<u8> {
    assert_eq!(text.len()%2,0);text.as_bytes().chunks_exact(2).map(|pair|
        u8::from_str_radix(std::str::from_utf8(pair).unwrap(),16).unwrap()).collect()
}
fn hex(bytes:&[u8])->String {
    use std::fmt::Write;let mut result=String::new();
    for byte in bytes {write!(&mut result,"{byte:02x}").unwrap();}result
}
fn number(bytes:&[u8])->u64 {u64::from_le_bytes(bytes.try_into().unwrap())}
fn error_code(error:&str)->u32 {
    if error=="multiplication of durations resulted in overflow, one operand may be too large" {return 1;}
    if error.starts_with("strconv.ParseInt: parsing ") {
        if error.ends_with(": invalid syntax") {return 2;}
        if error.ends_with(": value out of range") {return 3;}
    }
    if error.starts_with("time: invalid duration ") {return 4;}
    if error.starts_with("time: missing unit in duration ") {return 5;}
    if error.starts_with("time: unknown unit ") {return 6;}
    panic!("unmapped original duration error: {error}");
}
fn apply(operation:&str,args:&[Vec<u8>])->(u32,Vec<u8>,Vec<u8>) {
    if operation=="parse" {
        assert_eq!(args.len(),3);
        let(raw,before,work)=(&args[0],&args[1],&args[2]);
        let reject=|code|(code,before.clone(),work.clone());
        if before.len()<24 {return reject(260);}
        if work.len()<64 {return reject(256);}
        if raw.len()>65536 || before.len()>1048576 || work.len()>1048576 {return reject(258);}
        let text=match std::str::from_utf8(raw) {Ok(v)=>v,Err(_)=>return reject(257)};
        let(code,payload)=match token_duration::parse_duration(text) {
            Ok(value)=>(0,value.to_le_bytes().to_vec()),
            Err(error)=>(error_code(&error),error.into_bytes()),
        };
        let clear=vec![0u8;work.len()];
        if before.len()<16+payload.len() {return(260,before.clone(),clear);}
        let mut output=before.clone();output[..8].copy_from_slice(b"HBDUR001");
        output[8..12].copy_from_slice(&code.to_le_bytes());
        output[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        output[16..16+payload.len()].copy_from_slice(&payload);
        return(code,output,clear);
    }
    if operation=="fraction_probe" {
        assert_eq!(args.len(),3);
        let(raw,before)=(&args[0],&args[2]);let unit=number(&args[1]);
        let reject=|code|(code,before.clone(),Vec::new());
        if before.len()<48 {return reject(260);}
        if raw.len()>65536 {return reject(258);}
        if !matches!(unit,1|1000|1000000|1000000000|60000000000|3600000000000)
           || raw.iter().any(|byte|!byte.is_ascii_digit()) {return reject(256);}
        let values=fraction::observe(std::str::from_utf8(raw).unwrap(),unit);
        let mut output=before.clone();
        for(index,value)in values.iter().enumerate(){
            output[index*8..index*8+8].copy_from_slice(&value.to_le_bytes());
        }
        return(0,output,Vec::new());
    }
    if operation=="quote_time" || operation=="quote_go" {
        assert_eq!(args.len(),1);let text=std::str::from_utf8(&args[0]).unwrap();
        let result=if operation=="quote_time" {token_duration::observe_time_quote(text)}
                   else {go_print::quote(text)};
        return(0,result.into_bytes(),Vec::new());
    }
    let a=number(&args[0]);
    let value=match operation {
        "from_u64"=>(a as f64).to_bits(),
        "to_u64"=>f64::from_bits(a) as u64,
        "multiply"=>(f64::from_bits(a)*f64::from_bits(number(&args[1]))).to_bits(),
        "divide"=>(f64::from_bits(a)/f64::from_bits(number(&args[1]))).to_bits(),
        "non_print"=>u64::from(!go_print::is_print(char::from_u32(a as u32).unwrap())),
        _=>panic!("unknown duration oracle operation"),
    };
    (0,value.to_le_bytes().to_vec(),Vec::new())
}
fn main()->io::Result<()> {
    let mut output=io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line=line?;let mut parts=line.split('\t');let operation=parts.next().unwrap();
        let args:Vec<Vec<u8>>=parts.map(unhex).collect();
        let(code,value,work)=apply(operation,&args);
        writeln!(output,"{code}\t{}\t{}",hex(&value),hex(&work))?;
    }
    output.flush()
}
'''


class ServerDurationRustOracle:
    def __init__(self, rustc=None):
        selected = rustc or os.environ.get("HEPTABAO_RUSTC") or shutil.which("rustc")
        if selected is None:
            raise RuntimeError("Set HEPTABAO_RUSTC; complete original Rust duration execution is required")
        self.rustc = Path(selected).resolve()
        self.temporary = tempfile.TemporaryDirectory(prefix="heptabao-duration-rust-")
        self.work = Path(self.temporary.name)
        try:
            paths = {name: ORIGINALS[name] for name in ("duration", "go_print", "policies")}
            captured = {name: path.read_bytes() for name, path in paths.items()}
            aliases = [line for line in captured["policies"].splitlines(keepends=True) if line.rstrip() == ALIAS]
            if len(aliases) != 1:
                raise RuntimeError("Original quote_policy alias changed")
            duration = captured["duration"]
            if duration.count(FRACTION_BEGIN) != 1 or duration.count(FRACTION_END) != 1:
                raise RuntimeError("Original fraction observation boundaries changed")
            fraction = duration[duration.index(FRACTION_BEGIN):duration.index(FRACTION_END)]
            staged = {
                "token_duration.rs": duration + DURATION_OBSERVER,
                "go_print.rs": captured["go_print"],
                "token_policies.rs": aliases[0],
                "fraction.rs": FRACTION_PREAMBLE + fraction + FRACTION_POSTAMBLE,
                "main.rs": MAIN.encode(),
            }
            for name, data in staged.items():
                (self.work / name).write_bytes(data)
            compiler_hash = sha256(self.rustc.read_bytes()).hexdigest()
            version = subprocess.run([str(self.rustc), "--version"], check=True,
                capture_output=True, text=True, timeout=10).stdout.strip()
            self.executable = self.work / "oracle"
            completed = subprocess.run([str(self.rustc), "--edition=2024", "-C", "opt-level=2",
                "-C", "strip=symbols", "-A", "dead_code", str(self.work / "main.rs"),
                "-o", str(self.executable)], capture_output=True, text=True, timeout=60)
            if completed.returncode:
                raise RuntimeError("Original duration compilation failed: " + completed.stderr)
            if any(path.read_bytes() != captured[name] for name, path in paths.items()):
                raise RuntimeError("Original source changed during duration oracle compilation")
            if any((self.work / name).read_bytes() != data for name, data in staged.items()):
                raise RuntimeError("Staged original closure changed during duration oracle compilation")
            if sha256(self.rustc.read_bytes()).hexdigest() != compiler_hash:
                raise RuntimeError("Oracle compiler changed during compilation")
            self.identity = {
                "rustc": version, "compiler_sha256": compiler_hash,
                "source_sha256": {name: sha256(data).hexdigest() for name, data in captured.items()},
                "fraction_block_sha256": sha256(fraction).hexdigest(),
                "alias_sha256": sha256(aliases[0]).hexdigest(),
                "compiled_source_sha256": {name: sha256(data).hexdigest() for name, data in staged.items()},
                "executable_sha256": sha256(self.executable.read_bytes()).hexdigest(),
                "complete_duration_module_prefix_unchanged": True,
                "complete_go_print_module_unchanged": True,
                "fraction_arithmetic_block_unchanged": True,
                "original_business_functions_modified": False,
                "all_original_error_strings_observed": True,
                "service_integration_included": False,
            }
        except BaseException:
            self.close()
            raise

    def batch(self, cases):
        lines = []
        for name, args in cases:
            values = [(value.to_bytes(8, "little") if isinstance(value, int) else bytes(value)).hex()
                      for value in args]
            lines.append("\t".join([name] + values))
        completed = subprocess.run([str(self.executable)], input="\n".join(lines) + "\n",
            capture_output=True, text=True, timeout=30)
        if completed.returncode:
            raise RuntimeError("Original duration execution failed: " + completed.stderr)
        rows = completed.stdout.splitlines()
        if len(rows) != len(cases):
            raise RuntimeError("Incomplete duration oracle response")
        return [(int(status), bytes.fromhex(value), bytes.fromhex(work))
                for status, value, work in (row.split("\t") for row in rows)]

    def close(self):
        self.temporary.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

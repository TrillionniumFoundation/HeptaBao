"""Compile the unchanged primary dependency sdk_paths.rs as the actual oracle.

The Rust adapter admits the new ordered byte packet and serializes results.
All five original business functions are called directly from the copied,
unmodified source. No Python path validator or matcher supplies expected values.
"""
from __future__ import annotations

from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
ORIGINAL = ROOT / "crates/heptabao-plugin-contracts/src/sdk_paths.rs"

ADAPTER = r'''
#![forbid(unsafe_code)]
mod sdk_paths;
use std::io::{self, BufRead, Write};
const LIMIT: usize = 1048576;

fn word(input: &[u8], at: usize) -> usize {
    u32::from_le_bytes(input[at..at+4].try_into().unwrap()) as usize
}
fn packet(input: &[u8]) -> Result<Vec<String>, u32> {
    if input.len() < 16 || input.len() > LIMIT || &input[..4] != b"HSP1"
        || word(input,4) > 4096 || word(input,8) != 0 || word(input,12) != 0 {
        return Err(256);
    }
    let mut result = Vec::new();
    let mut at = 16;
    for _ in 0..word(input,4) {
        if input.len()-at < 4 { return Err(256); }
        let length = word(input,at);
        at += 4;
        if length > input.len()-at { return Err(256); }
        result.push(std::str::from_utf8(&input[at..at+length])
                    .map_err(|_| 257u32)?.to_owned());
        at += length;
    }
    if at != input.len() { return Err(256); }
    Ok(result)
}
fn text(input: &[u8]) -> Result<&str,u32> {
    if input.len() > LIMIT { return Err(256); }
    std::str::from_utf8(input).map_err(|_| 257)
}
fn run(operation: &str, args: &[Vec<u8>]) -> (u32, Vec<u8>) {
    if operation == "request_path" {
        let reject = |code| (0x80000000 | code, args[2].clone());
        if args[0].len() > LIMIT || args[1].len() > LIMIT { return reject(256); }
        let path = match text(&args[0]) { Ok(v) => v, Err(e) => return reject(e) };
        let method = match text(&args[1]) { Ok(v) => v, Err(e) => return reject(e) };
        let result = sdk_paths::request_path(path,method);
        if result.len() > args[2].len() { return reject(260); }
        let mut output = args[2].clone();
        output[..result.len()].copy_from_slice(result.as_bytes());
        return (result.len() as u32,output);
    }
    let values = match packet(&args[0]) { Ok(v) => v, Err(e) => return (e,Vec::new()) };
    let result = match operation {
        "valid_root" => sdk_paths::valid_root(&values),
        "valid" => sdk_paths::valid(&values),
        "root_matches" | "matches" => {
            let path = match text(&args[1]) { Ok(v) => v, Err(e) => return (e,Vec::new()) };
            if operation == "root_matches" { sdk_paths::root_matches(&values,path) }
            else { sdk_paths::matches(&values,path) }
        },
        _ => panic!("unknown SDK path operation"),
    };
    (u32::from(result),Vec::new())
}
fn unhex(input: &str) -> Vec<u8> {
    assert_eq!(input.len()%2,0);
    input.as_bytes().chunks_exact(2).map(|pair|
        u8::from_str_radix(std::str::from_utf8(pair).expect("hex ASCII"),16).expect("hex byte")
    ).collect()
}
fn hex(input: &[u8]) -> String {
    use std::fmt::Write;
    let mut output = String::with_capacity(input.len()*2);
    for byte in input { write!(&mut output,"{byte:02x}").expect("String write"); }
    output
}
fn main() -> io::Result<()> {
    let mut output = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line?;
        let mut parts = line.split('\t');
        let operation = parts.next().expect("operation");
        let args: Vec<Vec<u8>> = parts.map(unhex).collect();
        let (result,bytes) = run(operation,&args);
        writeln!(output,"{result}\t{}",hex(&bytes))?;
    }
    output.flush()
}
'''


class PluginPathsRustOracle:
    def __init__(self, rustc=None):
        selected = rustc or os.environ.get("HEPTABAO_RUSTC") or shutil.which("rustc")
        if selected is None:
            raise RuntimeError("Set HEPTABAO_RUSTC; actual SDK path Rust comparison is required")
        self.rustc = Path(selected).resolve()
        self.temporary = tempfile.TemporaryDirectory(prefix="heptabao-plugin-paths-rust-")
        work = Path(self.temporary.name)
        try:
            original = ORIGINAL.read_bytes()
            (work / "sdk_paths.rs").write_bytes(original)
            (work / "main.rs").write_text(ADAPTER)
            self.executable = work / "oracle"
            result = subprocess.run([str(self.rustc), "--edition=2024", "-C", "opt-level=2",
                                     str(work / "main.rs"), "-o", str(self.executable)],
                                    capture_output=True, text=True, timeout=60)
            if result.returncode:
                raise RuntimeError("Original SDK path compilation failed: " + result.stderr)
            version = subprocess.run([str(self.rustc), "--version"], capture_output=True,
                                     text=True, check=True, timeout=10).stdout.strip()
            self.identity = {"rustc": version, "source_sha256": sha256(original).hexdigest(),
                             "executable_sha256": sha256(self.executable.read_bytes()).hexdigest(),
                             "original_business_functions_modified": False,
                             "production_plugin_transport_included": False}
        except BaseException:
            self.close()
            raise

    def batch(self, cases):
        rows = ["\t".join([name.removeprefix("plugin_paths_")]
                          + [bytes(arg).hex() for arg in args]) for name, args in cases]
        result = subprocess.run([str(self.executable)], input="\n".join(rows)+"\n",
                                capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise RuntimeError("Original SDK path execution failed: " + result.stderr)
        lines = result.stdout.splitlines()
        if len(lines) != len(cases):
            raise RuntimeError("Original SDK path oracle returned an incomplete batch")
        return [(int(code), bytes.fromhex(output))
                for code, output in (line.split("\t") for line in lines)]

    def close(self):
        self.temporary.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

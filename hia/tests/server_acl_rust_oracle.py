"""The production server's exact pure ACL function bodies, compiled by rustc.

No Python matcher/evaluator is an oracle. Function text is extracted verbatim
from auth.rs (validate_path, path_matches, CAPABILITIES) and auth_acl.rs
(priority, Decision::consider, Decision::allowed). The surrounding Decision
holds the same three fields used by these methods; unrelated JSON parameter
maps and wrapping bounds are omitted. The adapter supplies already rendered,
live rules and a strict versioned packet. It never invokes or claims to verify
the entire AuthState, policy parser, identity/template resolution, principal
admission, expiration, parameter constraints, wrapping, or persistent routes.
"""
from __future__ import annotations

from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]

ADAPTER = r'''
fn text(raw: &[u8]) -> Result<&str, u32> {
    std::str::from_utf8(raw).map_err(|_| 257)
}
fn validation(path: &str, pattern: bool) -> u32 {
    match validate_path(path, pattern) {
        Ok(()) => 0,
        Err(error) if error.0 == "invalid ACL path" => 1,
        Err(_) => 2,
    }
}
fn word(raw: &[u8], offset: usize, width: usize) -> u64 {
    raw[offset..offset+width].iter().enumerate().fold(0, |value, (i, byte)| value | (*byte as u64) << (8*i))
}
fn table(raw: &[u8]) -> Result<Vec<(&str, u16)>, u32> {
    if raw.len() < 16 || raw.len() > 1048576 || &raw[..8] != b"HBACL001"
        || word(raw, 8, 4) > 4096 || word(raw, 12, 4) != 0 { return Err(256); }
    let mut rows = Vec::new();
    let mut offset = 16usize;
    for _ in 0..word(raw, 8, 4) {
        if raw.len()-offset < 8 { return Err(256); }
        let length = word(raw, offset, 2) as usize;
        let caps = word(raw, offset+2, 2) as u16;
        if 8+length > raw.len()-offset || caps > 511 || word(raw, offset+4, 4) != 0 { return Err(256); }
        let pattern = text(&raw[offset+8..offset+8+length]).map_err(|_| 256u32)?;
        if validate_path(pattern, true).is_err() { return Err(256); }
        rows.push((pattern, caps));
        offset += 8+length;
    }
    if offset != raw.len() { return Err(256); }
    Ok(rows)
}
fn decision(rows: &[(&str, u16)], path: &str, requested: &str) -> acl::Decision {
    let mut decision = acl::Decision::default();
    for (pattern, mask) in rows {
        decision.consider(pattern,
            CAPABILITIES.iter().enumerate().filter_map(|(index, cap)|
                (mask & (1 << index) != 0).then_some(*cap)), path, requested);
    }
    decision
}
pub fn run(operation: &str, arguments: &[Vec<u8>], scalar: u32) -> (u32, Vec<u8>) {
    let reject = |code| (code, if operation == "inspect_rules" { arguments[2].clone() } else { Vec::new() });
    match operation {
        "validate_path" => {
            if scalar > 1 { return reject(256); }
            if arguments[0].is_empty() || arguments[0].len() > 2048 { return reject(1); }
            let path = match text(&arguments[0]) { Ok(path) => path, Err(code) => return reject(code) };
            reject(validation(path, scalar == 1))
        },
        "path_matches" | "priority" => {
            if arguments.iter().any(|arg| arg.len() > 1048576) { return reject(256); }
            let left = match text(&arguments[0]) { Ok(value) => value, Err(code) => return reject(code) };
            let right = match text(&arguments[1]) { Ok(value) => value, Err(code) => return reject(code) };
            reject(if operation == "path_matches" { u32::from(path_matches(left, right)) }
                   else { match acl::priority(left, right) { std::cmp::Ordering::Equal => 0,
                       std::cmp::Ordering::Less => 1, std::cmp::Ordering::Greater => 2 } })
        },
        "validate_table" => reject(match table(&arguments[0]) { Ok(_) => 0, Err(code) => code }),
        "evaluate" => {
            if scalar > 1 { return reject(256); }
            let rows = match table(&arguments[0]) { Ok(rows) => rows, Err(code) => return reject(code) };
            if arguments[1].is_empty() || arguments[1].len() > 2048 { return reject(1); }
            let path = match text(&arguments[1]) { Ok(path) => path, Err(code) => return reject(code) };
            let valid = validation(path, false);
            if valid != 0 { return reject(valid); }
            let requested = match text(&arguments[2]) { Ok(cap) => cap, Err(_) => return reject(3) };
            if !CAPABILITIES.contains(&requested) || requested == "deny" { return reject(3); }
            if !decision(&rows, path, requested).allowed() { return reject(3); }
            if scalar == 1 && !decision(&rows, path, "sudo").allowed() { return reject(3); }
            reject(0)
        },
        "inspect_rules" => {
            let rows = match table(&arguments[0]) { Ok(rows) => rows, Err(code) => return reject(code) };
            if arguments[1].is_empty() { return reject(1); }
            if arguments[1].len() > 1048576 { return reject(257); }
            let path = match text(&arguments[1]) { Ok(path) => path, Err(code) => return reject(code) };
            let observed = decision(&rows, path, "read");
            let selected = observed.selected_pattern();
            let (raw_mask, count) = rows.iter().filter(|(pattern,_)| Some(*pattern) == selected)
                .fold((0u32,0u32), |(mask,count),(_,caps)| (mask | *caps as u32,count+1));
            let mut effective = 0u32;
            for (index, cap) in CAPABILITIES.iter().enumerate().take(8) {
                if decision(&rows, path, cap).allowed() { effective |= 1 << index; }
            }
            if effective == 0 { effective = 256; }
            let pattern = selected.unwrap_or("").as_bytes();
            if arguments[2].len() < 16+pattern.len() { return reject(260); }
            let mut output = arguments[2].clone();
            output[..4].copy_from_slice(&effective.to_le_bytes());
            output[4..8].copy_from_slice(&raw_mask.to_le_bytes());
            output[8..12].copy_from_slice(&count.to_le_bytes());
            output[12..16].copy_from_slice(&(pattern.len() as u32).to_le_bytes());
            output[16..16+pattern.len()].copy_from_slice(pattern);
            (0, output)
        },
        _ => panic!("unknown oracle operation"),
    }
}
'''

MAIN = r'''
#![forbid(unsafe_code)]
mod auth;
use std::io::{self, BufRead, Write};
fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len()%2, 0);
    text.as_bytes().chunks_exact(2).map(|pair|
        u8::from_str_radix(std::str::from_utf8(pair).expect("ASCII hex"),16).expect("hex byte")).collect()
}
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut output = String::with_capacity(bytes.len()*2);
    for byte in bytes { write!(&mut output,"{byte:02x}").expect("String write"); }
    output
}
fn main() -> io::Result<()> {
    let mut output = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line?;
        let mut parts = line.split('\t');
        let operation = parts.next().expect("operation");
        let scalar = parts.next().expect("scalar").parse().expect("u32 scalar");
        let arguments: Vec<Vec<u8>> = parts.map(unhex).collect();
        let (code, bytes) = auth::run(operation, &arguments, scalar);
        writeln!(output,"{code}\t{}",hex(&bytes))?;
    }
    output.flush()
}
'''


def excerpt(source, start, end):
    if source.count(start) != 1 or source.count(end) != 1:
        raise RuntimeError("Production ACL source boundaries changed; review extraction")
    return source[source.index(start):source.index(end)]


class ServerAclRustOracle:
    def __init__(self, rustc=None):
        selected = rustc or os.environ.get("HEPTABAO_RUSTC") or shutil.which("rustc")
        if selected is None:
            raise RuntimeError("Set HEPTABAO_RUSTC; production Rust ACL comparison is required")
        self.rustc = Path(selected).resolve()
        self.temporary = tempfile.TemporaryDirectory(prefix="heptabao-server-acl-rust-")
        work = Path(self.temporary.name)
        try:
            auth = (ROOT / "crates/heptabao-server/src/auth.rs").read_bytes()
            acl = (ROOT / "crates/heptabao-server/src/auth_acl.rs").read_bytes()
            pieces = {
                "capabilities": excerpt(auth, b"const CAPABILITIES: &[&str]", b"\nconst MAX_CERT_ROLE_MATCH_VALUES"),
                "validate_path": excerpt(auth, b"fn validate_path(path: &str, pattern: bool)", b"\nfn string_field"),
                "path_matches": excerpt(auth, b"fn path_matches(pattern: &str, path: &str)", b"\n/// Decode JSON without permitting"),
                "priority": excerpt(acl, b"pub(super) fn priority(left: &str, right: &str)", b"\npub(super) type ParameterMap"),
                "consider": excerpt(acl, b"    pub(super) fn consider<'b>(", b"\n    pub(super) fn consider_parameters"),
                "allowed": excerpt(acl, b"    pub(super) fn allowed(&self)", b"\n}\n\nfn merge_parameter_map"),
            }
            module = (b"use std::cmp::Ordering;\n#[derive(Default)]\npub(super) struct Decision {\n"
                      b"pattern: Option<String>, allowed: bool, denied: bool,\n}\n"
                      + pieces["priority"] + b"\nimpl Decision {\n" + pieces["consider"]
                      + pieces["allowed"] + b"\npub(super) fn selected_pattern(&self) -> Option<&str> "
                      b"{ self.pattern.as_deref() }\n}\n")
            complete = (b"struct AuthError(&'static str);\nfn bad(message: &'static str) -> AuthError { AuthError(message) }\n"
                        + pieces["capabilities"] + pieces["validate_path"] + pieces["path_matches"]
                        + b"\nmod acl {\n" + module + b"\n}\n" + ADAPTER.encode())
            (work / "auth.rs").write_bytes(complete)
            (work / "main.rs").write_text(MAIN)
            self.executable = work / "oracle"
            compiled = subprocess.run([str(self.rustc), "--edition=2024", "-C", "opt-level=2", "-A", "dead_code",
                str(work / "main.rs"), "-o", str(self.executable)], capture_output=True, text=True, timeout=60)
            if compiled.returncode:
                raise RuntimeError("Production server ACL oracle compilation failed: " + compiled.stderr)
            version = subprocess.run([str(self.rustc), "--version"], capture_output=True, text=True,
                                     timeout=10, check=True).stdout.strip()
            self.identity = {"rustc": version, "auth_source_sha256": sha256(auth).hexdigest(),
                "acl_source_sha256": sha256(acl).hexdigest(),
                "original_excerpts_sha256": {name: sha256(data).hexdigest() for name, data in pieces.items()},
                "executable_sha256": sha256(self.executable.read_bytes()).hexdigest(),
                "original_business_functions_modified": False,
                "server_authentication_included": False,
                "policy_parser_and_parameter_or_wrapping_decisions_included": False}
        except BaseException:
            self.close()
            raise

    def batch(self, cases):
        rows = []
        for function, arguments in cases:
            operation = function.removeprefix("server_acl_")
            scalar = arguments[-1] if operation in ("validate_path", "evaluate") else 0
            payload = arguments[:-1] if operation in ("validate_path", "evaluate") else arguments
            rows.append("\t".join([operation, str(scalar)] + [bytes(item).hex() for item in payload]))
        completed = subprocess.run([str(self.executable)], input="\n".join(rows)+"\n",
                                   capture_output=True, text=True, timeout=30)
        if completed.returncode:
            raise RuntimeError("Production server ACL oracle execution failed: " + completed.stderr)
        results = completed.stdout.splitlines()
        if len(results) != len(cases):
            raise RuntimeError("Production server ACL oracle returned an incomplete batch")
        return [(int(code), bytes.fromhex(output)) for code, output in (row.split("\t") for row in results)]

    def close(self):
        self.temporary.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

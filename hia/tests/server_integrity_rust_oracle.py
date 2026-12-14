"""Actual durable/server helper excerpts compiled with real pinned RustCrypto.

Every selected helper is copied as one unchanged contiguous source span.
Transit retains its complete original HMAC algorithm matches and EngineError;
the observer invokes only the explicitly selected sha2-256 branch. Durable
domain framing, recovery truncation/hex and snapshot sums are original code.
The new code is source composition and a test-only byte transport/observer.
"""
from __future__ import annotations

from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from hia.tests.server_integrity_dependencies import verified_dependencies, compiler_identity

ROOT = Path(__file__).resolve().parents[2]
SPANS = (
    ("durable", "crates/heptabao-durable-service/src/lib.rs", "fn recovery_reference(", "\nfn constant_time_eq("),
    ("snapshot", "crates/heptabao-server/src/snapshot_archive.rs", "fn hex(", "\npub(crate) struct HashWriter"),
    ("engine_error", "crates/heptabao-server/src/engines.rs", "#[derive(Clone, Debug)]\npub struct EngineError", "\nfn bad("),
    ("transit", "crates/heptabao-server/src/engines/transit.rs", "fn hmac_tag(", "\nfn encoded("),
)

HEADERS = {
    "durable": "use sha2::{Digest, Sha256};\n",
    "snapshot": "use sha2::{Digest, Sha256};\n",
    "transit": "use hmac::{Hmac, Mac};\nuse sha2::{Sha224,Sha256,Sha384,Sha512};\nuse sha3::{Sha3_224,Sha3_256,Sha3_384,Sha3_512};\n",
}
OBSERVERS = {
    "durable": r'''
pub(super) fn observed_digest(domain:&[u8],bytes:&[u8])->Vec<u8>{ digest32(domain,bytes).to_vec() }
pub(super) fn observed_recovery(binding:&[u8;32],generation:u64,sequence:u64)->Vec<u8>{
    recovery_reference(binding,generation,sequence).into_bytes()
}
''',
    "snapshot": r'''
pub(super) fn observed_sums(metadata:&[u8],state:&[u8;32])->Vec<u8>{ sums(metadata,state) }
''',
    "transit": r'''
pub(super) fn observed_tag(material:&[u8],input:&[u8])->Result<Vec<u8>>{
    hmac_tag("sha2-256",material,input)
}
pub(super) fn observed_verify(material:&[u8],input:&[u8],tag:&[u8])->Result<bool>{
    hmac_verify("sha2-256",material,input,tag)
}
''',
}
MAIN = r'''
use std::io::{self,BufRead,Write};
mod durable;
mod snapshot;
mod transit;
fn bytes(value:&str)->Vec<u8>{
    if value=="-" {return Vec::new();}
    assert!(value.len()%2==0);
    value.as_bytes().chunks_exact(2).map(|pair|{
        let part=std::str::from_utf8(pair).unwrap();u8::from_str_radix(part,16).unwrap()
    }).collect()
}
fn encoded(value:&[u8])->String {value.iter().map(|b|format!("{b:02x}")).collect()}
fn output(value:&[u8])->String {format!("O {}",encoded(value))}
fn main(){
    let stdin=io::stdin();let mut stdout=io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines(){
        let line=line.unwrap();let fields:Vec<_>=line.split_whitespace().collect();
        let response=match fields[0]{
            "digest"=>{assert_eq!(fields.len(),3);output(&durable::observed_digest(&bytes(fields[1]),&bytes(fields[2])))},
            "recovery"=>{assert_eq!(fields.len(),4);let binding:[u8;32]=bytes(fields[1]).try_into().unwrap();
                output(&durable::observed_recovery(&binding,fields[2].parse().unwrap(),fields[3].parse().unwrap()))},
            "sums"=>{assert_eq!(fields.len(),3);let state:[u8;32]=bytes(fields[2]).try_into().unwrap();
                output(&snapshot::observed_sums(&bytes(fields[1]),&state))},
            "tag"=>{assert_eq!(fields.len(),3);match transit::observed_tag(&bytes(fields[1]),&bytes(fields[2])){
                Ok(value)=>output(&value),Err(error)=>format!("E {} {}",error.status,encoded(error.message.as_bytes()))}},
            "verify"=>{assert_eq!(fields.len(),4);match transit::observed_verify(&bytes(fields[1]),&bytes(fields[2]),&bytes(fields[3])){
                Ok(value)=>format!("B {}",u8::from(value)),Err(error)=>format!("E {} {}",error.status,encoded(error.message.as_bytes()))}},
            _=>panic!("unsupported oracle transport operation"),
        };
        writeln!(stdout,"{response}").unwrap();
    }
}
'''


def original_spans():
    selected, identities = {}, []
    for label, relative, start, end in SPANS:
        source = (ROOT/relative).read_bytes()
        begin = source.index(start.encode())
        finish = source.index(end.encode(), begin)
        span = source[begin:finish]
        selected[label] = span
        identities.append({"label": label, "source": relative, "source_sha256": sha256(source).hexdigest(),
                           "start_byte": begin, "end_byte": finish, "span_sha256": sha256(span).hexdigest(),
                           "span_bytes": len(span), "business_bytes_modified": False})
    return selected, identities


class ServerIntegrityRustOracle:
    def __init__(self, rustc=None, dependencies=None):
        selected = rustc or os.environ.get("HEPTABAO_RUSTC") or shutil.which("rustc")
        dependencies = dependencies or os.environ.get("HEPTABAO_INTEGRITY_RUST_DEPS")
        if not selected or not dependencies:
            raise RuntimeError("Integrity oracle requires HEPTABAO_RUSTC and HEPTABAO_INTEGRITY_RUST_DEPS; use server_integrity_dependencies --fetch first")
        self.rustc = Path(selected).resolve()
        identity = compiler_identity(self.rustc)
        deps, receipt = verified_dependencies(dependencies, self.rustc)
        self.temporary = tempfile.TemporaryDirectory(prefix="heptabao-integrity-rust-")
        work = Path(self.temporary.name)
        try:
            spans, spans_identity = original_spans()
            compositions = {}
            for module in ("durable", "snapshot", "transit"):
                source = HEADERS[module].encode()
                if module == "transit":
                    source += spans["engine_error"] + b"\n"
                source += spans[module] + OBSERVERS[module].encode()
                (work/(module+".rs")).write_bytes(source)
                compositions[module] = sha256(source).hexdigest()
            (work/"main.rs").write_text(MAIN)
            self.executable = work/"oracle"
            command = [self.rustc, "--edition=2024", "-C", "opt-level=2", "-A", "dead_code", work/"main.rs",
                       "-L", "dependency=" + str(deps), "-o", self.executable]
            for name in ("sha2", "hmac", "sha3"):
                command += ["--extern", name + "=" + str(deps/("lib"+name+".rlib"))]
            self._run(command)
            if original_spans()[1] != spans_identity:
                raise RuntimeError("Integrity original source changed during compilation")
            for module, digest in compositions.items():
                if sha256((work/(module+".rs")).read_bytes()).hexdigest() != digest:
                    raise RuntimeError("Integrity source composition changed during compilation")
            self.identity = {"schema":"heptabao.server-integrity-original-rust.v1", "test_only":True,
                             "rustc":identity, "original_spans":spans_identity,
                             "source_compositions_sha256":compositions, "dependencies":receipt,
                             "business_helpers_unchanged":True, "transit_algorithm":"sha2-256",
                             "complete_original_transit_algorithm_matches_compiled":True,
                             "observer_sha256":sha256(MAIN.encode()).hexdigest(),
                             "executable_sha256":sha256(self.executable.read_bytes()).hexdigest(),
                             "constant_time_equivalence_claimed":False,
                             "provider_key_custody_or_server_dispatch_migrated":False}
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _run(command):
        result = subprocess.run([str(v) for v in command], capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise RuntimeError("Integrity original Rust compile failed: " + repr(command) + "\n" + result.stderr)
        return result.stdout

    def batch(self, cases):
        if not 1 <= len(cases) <= 4096:
            raise ValueError("Integrity oracle requires 1..4096 cases")
        lines = []
        for case in cases:
            operation, *arguments = case
            if operation not in ("digest", "recovery", "sums", "tag", "verify"):
                raise ValueError("Unknown integrity oracle operation")
            fields = [operation]
            for value in arguments:
                if type(value) is bytes:
                    fields.append(value.hex() or "-")
                elif type(value) is int and 0 <= value < 1 << 64:
                    fields.append(str(value))
                else:
                    raise ValueError("Integrity oracle arguments must be bytes or u64")
            lines.append(" ".join(fields))
        payload = "\n".join(lines) + "\n"
        if len(payload) > 32 * 1024 * 1024:
            raise ValueError("Integrity oracle batch transport is too large")
        result = subprocess.run([str(self.executable)], input=payload, capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise RuntimeError("Integrity original Rust oracle failed: " + result.stderr)
        observed = result.stdout.splitlines()
        if len(observed) != len(cases):
            raise RuntimeError("Integrity original Rust oracle returned an incomplete batch")
        outputs = []
        for line in observed:
            if line.startswith("O "):
                outputs.append(bytes.fromhex(line[2:]))
            elif line in ("B 0", "B 1"):
                outputs.append(line == "B 1")
            elif line.startswith("E "):
                _, status, message = line.split(" ")
                outputs.append((int(status), bytes.fromhex(message).decode()))
            else:
                raise RuntimeError("Integrity original Rust oracle returned an invalid observation")
        return outputs

    def close(self):
        self.temporary.cleanup()

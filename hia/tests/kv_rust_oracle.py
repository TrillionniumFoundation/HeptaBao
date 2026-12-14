"""Independent observations from the unchanged original Rust KvStore.

The complete kv-engine source is copied verbatim, then wire loading/observing
adapters are appended inside that module. Every business operation dispatches
the actual original KvStore method. The domain excerpt is copied verbatim from
MAX_ID_BYTES through SecretValue's Debug implementation. Its Drop implementation
and the unrelated JSON module are excluded to avoid a zeroize dependency. This
oracle verifies value/store behavior, not the original Rust destructor or its
zeroization. HIA buffer erasure is verified independently in test_kv.py.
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

fn wire_store(raw: &[u8]) -> Option<KvStore> {
    if raw.len() < 32 || raw.len() > 1048576 || raw[..8] != *b"HBK1\0\0\0\0" { return None; }
    let maximum = crate::word(raw, 8);
    let used = crate::word(raw, 16);
    if maximum == 0 || used < 32 || used > raw.len() as u64 { return None; }
    let used = used as usize;
    if raw[used..].iter().any(|v| *v != 0) { return None; }
    let mut store = KvStore::new(maximum as usize).ok()?;
    let mut offset = 32usize;
    let mut count = 0u64;
    let mut previous: Option<(CanonicalPath, u64)> = None;
    while offset < used {
        if used - offset < 32 { return None; }
        let plen = u16::from_le_bytes(raw[offset..offset+2].try_into().ok()?) as usize;
        let flags = raw[offset+2];
        let vlen = u32::from_le_bytes(raw[offset+4..offset+8].try_into().ok()?) as usize;
        let version = crate::word(raw, offset+8);
        let tick = crate::word(raw, offset+16);
        if ![0, 1, 3].contains(&flags) || raw[offset+3] != 0 || crate::word(raw, offset+24) != 0
            || version == 0 || plen == 0 || plen > 1024 || 32+plen+vlen > used-offset
            || (flags == 3 && vlen != 0) || (flags != 3 && (vlen == 0 || vlen > 1048576)) {
            return None;
        }
        let path = CanonicalPath::parse(std::str::from_utf8(&raw[offset+32..offset+32+plen]).ok()?).ok()?;
        if let Some((old_path, old_version)) = &previous {
            if old_path > &path || (old_path == &path && *old_version >= version) { return None; }
        }
        let value = if flags == 3 { None } else {
            Some(SecretValue::new(raw[offset+32+plen..offset+32+plen+vlen].to_vec()).ok()?)
        };
        let history = store.entries.entry(path.clone()).or_default();
        history.push(VersionRecord { metadata: KvMetadata { version, created_at: Tick::new(tick),
            deleted: flags & 1 != 0, destroyed: flags & 2 != 0 }, value });
        if history.len() > store.max_versions { return None; }
        previous = Some((path, version));
        offset += 32+plen+vlen;
        count += 1;
    }
    if count != crate::word(raw, 24) { return None; }
    Some(store)
}

fn observe_store(store: &KvStore, capacity: usize) -> Option<Vec<u8>> {
    let mut wire = vec![0u8; 32];
    wire[..8].copy_from_slice(b"HBK1\0\0\0\0");
    wire[8..16].copy_from_slice(&(store.max_versions as u64).to_le_bytes());
    let mut count = 0u64;
    for (path, history) in &store.entries {
        for record in history {
            let path = path.as_str().as_bytes();
            let value = record.value.as_ref().map_or(&[][..], |value| value.expose());
            let mut header = [0u8; 32];
            header[..2].copy_from_slice(&(path.len() as u16).to_le_bytes());
            header[2] = u8::from(record.metadata.deleted) | u8::from(record.metadata.destroyed) << 1;
            header[4..8].copy_from_slice(&(value.len() as u32).to_le_bytes());
            header[8..16].copy_from_slice(&record.metadata.version.to_le_bytes());
            header[16..24].copy_from_slice(&record.metadata.created_at.as_u64().to_le_bytes());
            wire.extend_from_slice(&header);
            wire.extend_from_slice(path);
            wire.extend_from_slice(value);
            count += 1;
        }
    }
    if wire.len() > capacity { return None; }
    let used = wire.len() as u64;
    wire[16..24].copy_from_slice(&used.to_le_bytes());
    wire[24..32].copy_from_slice(&count.to_le_bytes());
    wire.resize(capacity, 0);
    Some(wire)
}

fn response(kind: u32, primary: u64, tick: u64, flags: u64, data: &[u8]) -> Vec<u8> {
    let mut wire = vec![0u8; 32];
    wire[..4].copy_from_slice(&kind.to_le_bytes());
    wire[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
    wire[8..16].copy_from_slice(&primary.to_le_bytes());
    wire[16..24].copy_from_slice(&tick.to_le_bytes());
    wire[24..32].copy_from_slice(&flags.to_le_bytes());
    wire.extend_from_slice(data);
    wire
}
fn metadata_wire(metadata: KvMetadata) -> Vec<u8> {
    response(2, metadata.version, metadata.created_at.as_u64(),
        u64::from(metadata.deleted) | u64::from(metadata.destroyed) << 1, &[])
}

pub fn oracle_apply(before: &[u8], path: &[u8], request: &[u8], payload: &[u8],
                    initial_output: &[u8]) -> (u32, Vec<u8>, Vec<u8>) {
    let reject = |code| (code, before.to_vec(), initial_output.to_vec());
    let Some(mut store) = wire_store(before) else { return reject(256); };
    if request.len() != 32 || !(1..=7).contains(&request[0]) || request[1] > 1
        || request[2..8].iter().any(|v| *v != 0) || crate::word(request, 24) != 0 { return reject(256); }
    let Ok(path_text) = std::str::from_utf8(path) else { return reject(257); };
    let Ok(path) = CanonicalPath::parse(path_text) else { return reject(257); };
    let operation = request[0];
    let optional = request[1] == 1;
    let argument = crate::word(request, 8);
    let now = Tick::new(crate::word(request, 16));
    let value = if operation == 2 {
        let Ok(value) = SecretValue::new(payload.to_vec()) else { return reject(258); };
        Some(value)
    } else {
        if (operation == 6 && payload.len() % 8 != 0) || (operation != 6 && !payload.is_empty()) {
            return reject(256);
        }
        None
    };
    if initial_output.len() < 32 { return reject(260); }
    let result: Result<Vec<u8>, KvError> = match operation {
        1 => Ok(response(1, store.current_version(&path), 0, 0, &[])),
        2 => store.write(path, value.expect("write value admitted"), now, optional.then_some(argument))
                  .map(metadata_wire),
        3 => store.read(&path, optional.then_some(argument)).map(|read| {
            response(3, read.metadata.version, read.metadata.created_at.as_u64(),
                     u64::from(read.metadata.deleted) | u64::from(read.metadata.destroyed) << 1, read.value)
        }),
        4 => store.delete_latest(&path).map(metadata_wire),
        5 => store.undelete(&path, argument).map(metadata_wire),
        6 => {
            let versions: Vec<u64> = payload.chunks_exact(8).map(|bytes|
                u64::from_le_bytes(bytes.try_into().expect("checked version extent"))).collect();
            store.destroy(&path, &versions).map(|count| response(4, count as u64, 0, 0, &[]))
        },
        7 => {
            let paths = store.list(&path);
            let mut data = Vec::new();
            for path in &paths {
                let path = path.as_str().as_bytes();
                data.extend_from_slice(&(path.len() as u16).to_le_bytes());
                data.extend_from_slice(path);
            }
            Ok(response(5, paths.len() as u64, 0, 0, &data))
        },
        _ => unreachable!(),
    };
    let wire = match result { Ok(wire) => wire, Err(error) => return reject(error as u32 + 1) };
    if wire.len() > initial_output.len() { return reject(260); }
    let Some(after) = observe_store(&store, before.len()) else { return reject(259); };
    let mut output = initial_output.to_vec();
    output[..wire.len()].copy_from_slice(&wire);
    (0, after, output)
}
'''

MAIN = r'''
#![forbid(unsafe_code)]
extern crate self as heptabao_domain;
mod domain;
mod kv;
pub use domain::{CanonicalPath, SecretValue, Tick};
use std::io::{self, BufRead, Write};
fn word(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset+8].try_into().expect("checked wire extent"))
}
fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0);
    text.as_bytes().chunks_exact(2).map(|pair|
        u8::from_str_radix(std::str::from_utf8(pair).expect("hex ASCII"), 16).expect("hex byte")).collect()
}
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(bytes.len()*2);
    for byte in bytes { write!(&mut result, "{byte:02x}").expect("String write"); }
    result
}
fn main() -> io::Result<()> {
    let mut output = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line?;
        let fields: Vec<_> = line.split('\t').map(unhex).collect();
        assert_eq!(fields.len(), 5);
        let (status, state, result) = kv::oracle_apply(&fields[0], &fields[1], &fields[2], &fields[3], &fields[4]);
        writeln!(output, "{status}\t{}\t{}", hex(&state), hex(&result))?;
    }
    output.flush()
}
'''


class KvRustOracle:
    def __init__(self, rustc=None):
        selected = rustc or os.environ.get("HEPTABAO_RUSTC") or shutil.which("rustc")
        if selected is None:
            raise RuntimeError("Set HEPTABAO_RUSTC; original Rust KV differential verification is required")
        self.rustc = Path(selected).resolve()
        self.temporary = tempfile.TemporaryDirectory(prefix="heptabao-kv-rust-")
        work = Path(self.temporary.name)
        try:
            domain = (ROOT / "crates/heptabao-domain/src/lib.rs").read_bytes()
            kv = (ROOT / "crates/heptabao-kv-engine/src/lib.rs").read_bytes()
            excerpt = domain[domain.index(b"pub const MAX_ID_BYTES"):domain.index(b"impl Drop for SecretValue")]
            (work / "domain.rs").write_bytes(b"use std::error::Error;\nuse std::fmt;\n" + excerpt)
            (work / "kv.rs").write_bytes(kv + ADAPTER.encode())
            (work / "main.rs").write_text(MAIN)
            self.executable = work / "oracle"
            compiled = subprocess.run([str(self.rustc), "--edition=2024", "-C", "opt-level=2", "-A", "dead_code",
                str(work / "main.rs"), "-o", str(self.executable)], capture_output=True, text=True, timeout=60)
            if compiled.returncode:
                raise RuntimeError("Original Rust KvStore oracle compilation failed: " + compiled.stderr)
            version = subprocess.run([str(self.rustc), "--version"], capture_output=True, text=True,
                                     timeout=10, check=True).stdout.strip()
            self.identity = {"rustc": version, "kv_source_sha256": sha256(kv).hexdigest(),
                "domain_source_sha256": sha256(domain).hexdigest(),
                "domain_excerpt_sha256": sha256(excerpt).hexdigest(),
                "executable_sha256": sha256(self.executable.read_bytes()).hexdigest(),
                "original_kv_business_functions_modified": False,
                "domain_secret_drop_included": False, "original_zeroize_drop_verified": False}
        except BaseException:
            self.close()
            raise

    def close(self):
        self.temporary.cleanup()

    def batch(self, cases):
        wire = "\n".join("\t".join(bytes(value).hex() for value in case) for case in cases) + "\n"
        completed = subprocess.run([str(self.executable)], input=wire, capture_output=True,
                                   text=True, timeout=30)
        if completed.returncode:
            raise RuntimeError("Original Rust KV execution failed: " + completed.stderr)
        rows = completed.stdout.splitlines()
        if len(rows) != len(cases):
            raise RuntimeError("Original Rust KV oracle returned an incomplete batch")
        result = []
        for row in rows:
            code, state, output = row.split("\t")
            result.append((int(code), bytes.fromhex(state), bytes.fromhex(output)))
        return result

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

"""Compare HIA routing with the compiled, unchanged Rust MountRouter source.

The appended Rust adapter validates the bounded wire, materializes a snapshot,
calls the actual mount/route methods, and serializes the resulting Route.
It does not implement longest-prefix selection or relative-path calculation.
"""
from __future__ import annotations

from hashlib import sha256
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import tempfile
import unittest

from hia.tests.rust_oracle import RustOracle
from hia.tests.test_mount import MAX, mount_table_wire
from hia.tools.native import NativeModule

ROOT = Path(__file__).resolve().parents[2]
CORPUS_CASES = {"mount_valid": 2048, "mount_mutated": 1024}

ADAPTER = r'''

pub fn oracle_route(table: &[u8], namespace: &[u8], path: &[u8], before: &[u8]) -> (u32, Vec<u8>) {
    let Some(namespace) = std::str::from_utf8(namespace).ok().and_then(|v| Id::parse(v).ok())
        else { return (2, before.to_vec()); };
    let Some(path) = std::str::from_utf8(path).ok().and_then(|v| CanonicalPath::parse(v).ok())
        else { return (3, before.to_vec()); };
    if before.len() < 40 { return (5, before.to_vec()); }
    let decoded = (|| -> Option<(MountRouter, BTreeMap<Id, (u32, u32, u32, u32, u32)>)> {
        if table.len() > 1024 * 1024 || table.get(..4)? != b"HBM1" { return None; }
        let count = u32::from_le_bytes(table.get(4..8)?.try_into().ok()?);
        if count > 512 { return None; }
        let mut router = MountRouter::default();
        let mut ranges = BTreeMap::new();
        let mut pos = 8usize;
        let mut previous: Option<Id> = None;
        for index in 0..count {
            let header = table.get(pos..pos+16)?;
            let idlen = header[0] as usize;
            let nslen = header[1] as usize;
            let tag = header[2];
            let pluginlen = header[3] as usize;
            let enabled = header[4];
            let plen = u16::from_le_bytes(header[6..8].try_into().ok()?) as usize;
            let generation = u64::from_le_bytes(header[8..16].try_into().ok()?);
            if tag > 1 || enabled > 1 || header[5] != 0 || generation == 0 { return None; }
            let idstart = pos + 16;
            let nsstart = idstart + idlen;
            let pstart = nsstart + nslen;
            let pluginstart = pstart + plen;
            let next = pluginstart + pluginlen;
            let id = Id::parse(std::str::from_utf8(table.get(idstart..nsstart)?).ok()?).ok()?;
            let ns = Id::parse(std::str::from_utf8(table.get(nsstart..pstart)?).ok()?).ok()?;
            let prefix = CanonicalPath::parse(std::str::from_utf8(table.get(pstart..pluginstart)?).ok()?).ok()?;
            let plugin = table.get(pluginstart..next)?;
            let backend = if tag == 0 {
                if pluginlen != 0 { return None; }
                Backend::Kv
            } else {
                Backend::Plugin(Id::parse(std::str::from_utf8(plugin).ok()?).ok()?)
            };
            if previous.as_ref().is_some_and(|last| last >= &id) { return None; }
            router.mount(id.clone(), ns, prefix, backend).ok()?;
            let stored = router.mounts.get_mut(&id)?;
            stored.enabled = enabled == 1;
            stored.generation = generation;
            ranges.insert(id.clone(), (index, idstart as u32, idlen as u32,
                                       pluginstart as u32, pluginlen as u32));
            previous = Some(id);
            pos = next;
        }
        (pos == table.len()).then_some((router, ranges))
    })();
    let Some((router, ranges)) = decoded else { return (4, before.to_vec()); };
    let route = match router.route(&namespace, &path) {
        Ok(route) => route,
        Err(MountError::NoRoute) => return (1, before.to_vec()),
        Err(error) => panic!("unexpected route error {error:?}"),
    };
    let (index, idstart, idlen, pluginstart, pluginlen) = ranges[&route.mount_id];
    let backend = match route.backend { Backend::Kv => 0, Backend::Plugin(_) => 1 };
    let relative_len = route.relative_path.len() as u32;
    let relative = path.as_str().len() as u32 - relative_len;
    let mut output = before.to_vec();
    for (offset, value) in [index, idstart, idlen, backend, pluginstart, pluginlen, relative, relative_len]
        .into_iter().enumerate() {
        output[offset*4..offset*4+4].copy_from_slice(&value.to_le_bytes());
    }
    output[32..40].copy_from_slice(&route.mount_generation.to_le_bytes());
    (0, output)
}
'''

MAIN = r'''
#![forbid(unsafe_code)]
extern crate self as heptabao_domain;
mod domain;
mod mount;
pub use domain::{CanonicalPath, DomainError, Id, Tick};
use std::io::{self, BufRead, Write};
fn unhex(input: &str) -> Vec<u8> {
    input.as_bytes().chunks_exact(2).map(|v| {
        u8::from_str_radix(std::str::from_utf8(v).expect("hex ASCII"), 16).expect("hex byte")
    }).collect()
}
fn hex(input: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::new();
    for byte in input { write!(&mut result, "{byte:02x}").expect("String write"); }
    result
}
fn main() -> io::Result<()> {
    let stdin = io::stdin();
    let mut output = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line?;
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields[0], "mount");
        let (status, after) = mount::oracle_route(&unhex(fields[1]), &unhex(fields[2]),
                                                &unhex(fields[3]), &unhex(fields[4]));
        writeln!(output, "{status}\t{}", hex(&after))?;
    }
    output.flush()
}
'''


class MountRustOracle(RustOracle):
    """Reuse transport without changing the shared lease/token oracle module."""

    def __init__(self, rustc=None):
        selected = rustc or os.environ.get("HEPTABAO_RUSTC") or shutil.which("rustc")
        if selected is None:
            raise RuntimeError("Set HEPTABAO_RUSTC; actual Rust differential execution is required")
        self.rustc = Path(selected).resolve()
        self._temporary = tempfile.TemporaryDirectory(prefix="heptabao-mount-rust-")
        work = Path(self._temporary.name)
        try:
            domain = (ROOT / "crates/heptabao-domain/src/lib.rs").read_bytes()
            mount = (ROOT / "crates/heptabao-mount-router/src/lib.rs").read_bytes()
            first = domain.index(b"pub const MAX_ID_BYTES")
            last = domain.index(b"#[derive(Clone, Eq, PartialEq)]\npub struct SecretValue")
            excerpt = domain[first:last]
            (work / "domain.rs").write_bytes(b"use std::error::Error;\nuse std::fmt;\n" + excerpt)
            (work / "mount.rs").write_bytes(mount + ADAPTER.encode())
            (work / "main.rs").write_text(MAIN)
            self.executable = work / "oracle"
            version = subprocess.run([str(self.rustc), "--version"], capture_output=True,
                                     text=True, check=True, timeout=10).stdout.strip()
            compiled = subprocess.run([str(self.rustc), "--edition=2024", "-C", "opt-level=2",
                                       "-A", "dead_code", str(work / "main.rs"), "-o", str(self.executable)],
                                      capture_output=True, text=True, timeout=60)
            if compiled.returncode:
                raise RuntimeError("Original Rust mount oracle compilation failed: " + compiled.stderr)
            self.identity = {"rustc": version, "source_sha256": {"domain": sha256(domain).hexdigest(),
                             "mount": sha256(mount).hexdigest()},
                             "domain_excerpt_sha256": sha256(excerpt).hexdigest(),
                             "executable_sha256": sha256(self.executable.read_bytes()).hexdigest(),
                             "business_functions_modified": False}
        except BaseException:
            self.close()
            raise


class MountRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.oracle = MountRustOracle()
        cls.addClassCleanup(cls.oracle.close)
        cls.native = NativeModule([ROOT / "hia/src/domain.hepta", ROOT / "hia/src/mount.hepta"],
                                  exports=("mount_route",))
        cls.addClassCleanup(cls.native.close)

    def compare(self, inputs):
        reference = self.oracle.batch([("mount", *args) for args in inputs])
        for start in range(0, len(inputs), 128):
            observed = self.native.call_many([{"function": "mount_route", "arguments": args}
                                              for args in inputs[start:start+128]])
            for index, (result, expected) in enumerate(zip(observed, reference[start:start+128]), start):
                self.assertEqual(0, result["abi_status"], index)
                self.assertEqual(int(expected[0]), result["result"], (index, inputs[index]))
                self.assertEqual(bytes.fromhex(expected[1]), result["arguments"][3], (index, inputs[index]))

    def test_2048_snapshots_match_original_rust_mount_and_route(self):
        rng = random.Random(0xBA0A10A8)
        namespaces = [b"root", b"team", b"other"]
        prefixes = [b"/", b"/secret", b"/secret/app", b"/secret/application", b"/x", b"/x/y", b"/outside"]
        paths = prefixes + [b"/secret/app/key", b"/secret/application/key", b"/x/y/z", b"/xy", b"/absent"]
        inputs = []
        for case in range(CORPUS_CASES["mount_valid"]):
            pairs = [(ns, path) for ns in namespaces for path in prefixes]
            rng.shuffle(pairs)
            rows = [(f"mount{index}", ns, path, None if rng.randrange(2) else f"plugin{index}",
                     bool(rng.randrange(2)), rng.choice((1, 2, 9, MAX)))
                    for index, (ns, path) in enumerate(pairs[:rng.randrange(len(pairs) + 1)])]
            rng.shuffle(rows)
            inputs.append([mount_table_wire(rows), rng.choice(namespaces + [b"absent"]),
                           rng.choice(paths), bytes([case % 256]) * rng.choice((40, 48, 64))])
        self.compare(inputs)

    def test_1024_mutated_snapshots_and_atomic_error_precedence_match_rust(self):
        rng = random.Random(0xBA0A10A9)
        valid = mount_table_wire([("a", "root", "/", None, True, 1),
                                  ("b", "root", "/secret", "plugin", True, MAX)])
        inputs = []
        for case in range(CORPUS_CASES["mount_mutated"]):
            table, ns, path, output = bytearray(valid), b"root", b"/secret/item", b"\xA5" * 48
            mode = case % 8
            if mode == 0:
                table = table[:rng.randrange(len(table))]
            elif mode == 1:
                table[rng.randrange(len(table))] = rng.randrange(256)
            elif mode == 2:
                table.extend(bytes([rng.randrange(256)]))
            elif mode == 3:
                table[4:8] = struct.pack("<I", rng.choice((0, 1, 3, 513, (1 << 32) - 1)))
            elif mode == 4:
                ns = rng.choice((b"", b"Root", b"a" * 65, b"\xff"))
            elif mode == 5:
                path = rng.choice((b"", b"relative", b"//", b"/../x", b"/\xff"))
            elif mode == 6:
                output = b"\xA5" * rng.randrange(40)
            else:
                table = mount_table_wire([("a", "root", "/", None, True, 1),
                                          ("b", "root", "/", None, False, 2)])
            inputs.append([bytes(table), ns, path, output])
        self.compare(inputs)

    def test_42_order_boundaries_and_maximum_field_snapshots_match_original_rust(self):
        inputs = []
        namespaces = (b'a', b'aa', b'ab', b'z')
        for count in (0, 1, 2, 3, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 255, 256, 257, 511, 512):
            rows = [(f'm{i:03d}', namespaces[(count - 1 - i) % 4],
                     f'/p{(count - 1 - i) // 4:03d}', None if i % 3 else 'plugin',
                     i % 7 != 0 or count == 1, 1 + i % 11) for i in range(count)]
            table = mount_table_wire(rows)
            inputs.append([table, b'aa', b'/absent', b'\xA5' * 48])
            namespace, path = (rows[-1][1], (rows[-1][2] + '/child').encode()) if rows else (b'a', b'/')
            inputs.append([table, namespace, path, b'\xA5' * 48])
        namespace = b'n' * 64
        maximal = [((f'm{i:03d}' + 'a' * 60).encode(), namespace,
                    b'/' + b'p' * 1019 + f'{i:04d}'.encode(), b'q' * 64, True, MAX)
                   for i in range(512)]
        for path in (maximal[-1][2], b'/absent'):
            inputs.append([mount_table_wire(maximal), namespace, path, b'\xA5' * 48])
        rows = [(f'm{i}', 'team' if i % 2 else 'team-a', f'/path{i}', None, True, 1) for i in range(7)]
        for enabled in (False, True):
            duplicate = ('z', rows[1][1], rows[1][2], 'plugin', enabled, MAX)
            inputs.append([mount_table_wire(rows + [duplicate]), b'absent', b'/', b'\xA5' * 48])
        self.assertEqual(len(inputs), 42)
        self.compare(inputs)


if __name__ == "__main__":
    unittest.main()

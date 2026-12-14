"""Native HIA mount mutations versus the unchanged compiled Rust MountRouter.

The adapter restores a complete canonical snapshot using original mount calls,
then sets observed enabled/generation fields. It dispatches the original mount,
set_enabled, unmount and route methods. Wire admission, bounded capacity and
serialization are profile adapters; no Rust business method is rewritten.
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
from hia.tests.test_mount import mount_table_wire
from hia.tests.test_mount_store import (ROOT, SOURCES, MAX_U64, SENTINEL, request, store_wire, unpack_store)
from hia.tools.native import NativeModule

CORPUS_CASES = {'transitions': 2048, 'trace_steps': 2048, 'wire_admission': 1024}

ADAPTER = r'''

fn oracle_u16(input: &[u8], offset: usize) -> usize {
    u16::from_le_bytes(input[offset..offset+2].try_into().unwrap()) as usize
}
fn oracle_u32(input: &[u8], offset: usize) -> usize {
    u32::from_le_bytes(input[offset..offset+4].try_into().unwrap()) as usize
}
fn oracle_u64(input: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(input[offset..offset+8].try_into().unwrap())
}
fn oracle_zero(input: &[u8]) -> bool { input.iter().all(|v| *v == 0) }
fn oracle_ascii_probe(input: &[u8]) -> String {
    // Preserve each byte position and separator when probing raw invalid bytes
    // through the original ASCII-only domain parsers.
    input.iter().map(|v| if v.is_ascii() { *v as char } else { '\0' }).collect()
}
fn oracle_id(input: &[u8]) -> Result<Id, u32> {
    Id::parse(oracle_ascii_probe(input)).map_err(|error| 4096 | (error as u32 + 1))
}
fn oracle_path(input: &[u8]) -> Result<CanonicalPath, u32> {
    CanonicalPath::parse(oracle_ascii_probe(input)).map_err(|error| 4096 | (error as u32 + 1))
}
fn oracle_id_field(q: &[u8], start: usize, length: usize, needed: bool) -> Result<Option<Id>, u32> {
    if length > 64 || !oracle_zero(&q[start+length..start+64]) { return Err(6); }
    if needed { oracle_id(&q[start..start+length]).map(Some) }
    else if length == 0 { Ok(None) } else { Err(6) }
}
fn oracle_path_field(q: &[u8], length: usize, needed: bool) -> Result<Option<CanonicalPath>, u32> {
    if length > 1024 || !oracle_zero(&q[136+length..1160]) { return Err(6); }
    if needed { oracle_path(&q[136..136+length]).map(Some) }
    else if length == 0 { Ok(None) } else { Err(6) }
}
fn oracle_request(q: &[u8]) -> Result<(u8, Option<Id>, Option<Id>, Option<CanonicalPath>, Option<Id>, bool), u32> {
    if q.len() != 1224 || !(1..=4).contains(&q[0]) || q[3] > 1 || q[5] > 1
        || (q[0] != 1 && q[3] != 0) || (q[0] != 2 && q[5] != 0) { return Err(6); }
    let id = oracle_id_field(q, 8, q[1] as usize, q[0] <= 3)?;
    let ns = oracle_id_field(q, 72, q[2] as usize, q[0] == 1 || q[0] == 4)?;
    let path = oracle_path_field(q, oracle_u16(q, 6), q[0] == 1 || q[0] == 4)?;
    let plugin = oracle_id_field(q, 1160, q[4] as usize, q[3] == 1)?;
    Ok((q[0], id, ns, path, plugin, q[5] == 1))
}
fn oracle_restore(before: &[u8]) -> Option<(MountRouter, usize)> {
    if before.len() < 24 || &before[..4] != b"HMS1" || !oracle_zero(&before[12..16]) { return None; }
    let capacity = oracle_u32(before, 4);
    let used = oracle_u32(before, 8);
    if !(8..=1048560).contains(&capacity) || before.len() != 16+capacity || used < 8 || used > capacity
        || !oracle_zero(&before[16+used..]) { return None; }
    let table = &before[16..16+used];
    if &table[..4] != b"HBM1" { return None; }
    let count = oracle_u32(table, 4);
    if count > 512 { return None; }
    let mut router = MountRouter::default();
    let mut previous: Option<Id> = None;
    let mut pos = 8;
    for _ in 0..count {
        let header = table.get(pos..pos+16)?;
        let il = header[0] as usize;
        let nl = header[1] as usize;
        let tag = header[2];
        let pl = header[3] as usize;
        let enabled = header[4];
        let pathlen = oracle_u16(header, 6);
        let generation = oracle_u64(header, 8);
        if tag > 1 || enabled > 1 || header[5] != 0 || generation == 0 { return None; }
        pos += 16;
        let id = oracle_id(table.get(pos..pos+il)?).ok()?;
        pos += il;
        let ns = oracle_id(table.get(pos..pos+nl)?).ok()?;
        pos += nl;
        let path = oracle_path(table.get(pos..pos+pathlen)?).ok()?;
        pos += pathlen;
        let plugin = table.get(pos..pos+pl)?;
        let backend = if tag == 0 {
            if pl != 0 { return None; }
            Backend::Kv
        } else { Backend::Plugin(oracle_id(plugin).ok()?) };
        pos += pl;
        if previous.as_ref().is_some_and(|p| p >= &id) { return None; }
        router.mount(id.clone(), ns, path, backend).ok()?;
        let record = router.mounts.get_mut(&id)?;
        record.enabled = enabled == 1;
        record.generation = generation;
        previous = Some(id);
    }
    (pos == table.len()).then_some((router, capacity))
}
fn oracle_mount_bytes(value: &Mount) -> Vec<u8> {
    let id = value.id.as_str().as_bytes();
    let ns = value.namespace_id.as_str().as_bytes();
    let path = value.path.as_str().as_bytes();
    let (tag, plugin): (u8, &[u8]) = match &value.backend {
        Backend::Kv => (0, &[]), Backend::Plugin(plugin) => (1, plugin.as_str().as_bytes()),
    };
    let mut out = vec![id.len() as u8, ns.len() as u8, tag, plugin.len() as u8, u8::from(value.enabled), 0];
    out.extend_from_slice(&(path.len() as u16).to_le_bytes());
    out.extend_from_slice(&value.generation.to_le_bytes());
    for bytes in [id, ns, path, plugin] { out.extend_from_slice(bytes); }
    out
}
fn oracle_table(router: &MountRouter) -> Vec<u8> {
    let mut out = b"HBM1".to_vec();
    out.extend_from_slice(&(router.mounts.len() as u32).to_le_bytes());
    for value in router.mounts.values() { out.extend_from_slice(&oracle_mount_bytes(value)); }
    out
}
fn oracle_store(body: &[u8], capacity: usize) -> Vec<u8> {
    let mut out = b"HMS1".to_vec();
    out.extend_from_slice(&(capacity as u32).to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(body);
    out.resize(16+capacity, 0);
    out
}
fn oracle_route_bytes(value: &Route) -> Vec<u8> {
    let id = value.mount_id.as_str().as_bytes();
    let (tag, plugin): (u8, &[u8]) = match &value.backend {
        Backend::Kv => (0, &[]), Backend::Plugin(plugin) => (1, plugin.as_str().as_bytes()),
    };
    let relative = value.relative_path.as_bytes();
    let mut out = vec![id.len() as u8, plugin.len() as u8, tag, 0];
    out.extend_from_slice(&(relative.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&value.mount_generation.to_le_bytes());
    for bytes in [id, plugin, relative] { out.extend_from_slice(bytes); }
    out
}
enum OracleValue { Unit, Mount(Mount), Route(Route) }
pub fn oracle_transition(request: &[u8], before: &[u8], old_output: &[u8]) -> (u32, Vec<u8>, Vec<u8>) {
    let reject = |code| (code, before.to_vec(), old_output.to_vec());
    if old_output.len() != 1280 { return reject(6); }
    let (operation, id, namespace, path, plugin, enabled) = match oracle_request(request) {
        Ok(value) => value, Err(code) => return reject(code),
    };
    let Some((mut router, capacity)) = oracle_restore(before) else { return reject(6); };
    let result = match operation {
        1 => router.mount(id.unwrap(), namespace.unwrap(), path.unwrap(),
                          plugin.map(Backend::Plugin).unwrap_or(Backend::Kv)).map(OracleValue::Mount),
        2 => router.set_enabled(id.as_ref().unwrap(), enabled).map(|_| OracleValue::Unit),
        3 => router.unmount(id.as_ref().unwrap()).map(OracleValue::Mount),
        4 => router.route(namespace.as_ref().unwrap(), path.as_ref().unwrap()).map(OracleValue::Route),
        _ => unreachable!(),
    };
    let body = oracle_table(&router);
    let result = match result {
        Ok(value) => value,
        Err(error) => return (error as u32 + 1, oracle_store(&body, capacity), old_output.to_vec()),
    };
    // Extra capacity admission follows all errors of the unchanged operation.
    if body.len() > capacity || router.mounts.len() > 512 { return reject(7); }
    let (kind, payload) = match result {
        OracleValue::Unit => (0, Vec::new()),
        OracleValue::Mount(value) => (1, oracle_mount_bytes(&value)),
        OracleValue::Route(value) => (2, oracle_route_bytes(&value)),
    };
    let mut output = vec![0u8; 1280];
    output[0] = kind;
    output[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    output[16..16+payload.len()].copy_from_slice(&payload);
    (0, oracle_store(&body, capacity), output)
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
        assert_eq!(fields[0], "mount_store");
        let (status, after, response) = mount::oracle_transition(&unhex(fields[1]), &unhex(fields[2]), &unhex(fields[3]));
        writeln!(output, "{status}\t{}\t{}", hex(&after), hex(&response))?;
    }
    output.flush()
}
'''


class MountStoreRustOracle(RustOracle):
    def __init__(self, rustc=None):
        selected = rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        if selected is None:
            raise RuntimeError('Set HEPTABAO_RUSTC; actual Rust differential execution is required')
        self.rustc = Path(selected).resolve()
        self._temporary = tempfile.TemporaryDirectory(prefix='heptabao-mount-store-oracle-')
        work = Path(self._temporary.name)
        try:
            domain = (ROOT / 'crates/heptabao-domain/src/lib.rs').read_bytes()
            mount = (ROOT / 'crates/heptabao-mount-router/src/lib.rs').read_bytes()
            excerpt = domain[domain.index(b'pub const MAX_ID_BYTES'):
                             domain.index(b'#[derive(Clone, Eq, PartialEq)]\npub struct SecretValue')]
            (work / 'domain.rs').write_bytes(b'use std::error::Error;\nuse std::fmt;\n' + excerpt)
            (work / 'mount.rs').write_bytes(mount + ADAPTER.encode())
            (work / 'main.rs').write_text(MAIN)
            self.executable = work / 'oracle'
            version = subprocess.run([str(self.rustc), '--version'], capture_output=True,
                                     text=True, check=True, timeout=10).stdout.strip()
            compiled = subprocess.run([str(self.rustc), '--edition=2024', '-C', 'opt-level=2',
                                       '-A', 'dead_code', str(work / 'main.rs'), '-o', str(self.executable)],
                                      capture_output=True, text=True, timeout=60)
            if compiled.returncode:
                raise RuntimeError('Original mount-store Rust compilation failed: ' + compiled.stderr)
            self.identity = {'rustc': version, 'source_sha256': {'domain': sha256(domain).hexdigest(),
                             'mount': sha256(mount).hexdigest()}, 'domain_excerpt_sha256': sha256(excerpt).hexdigest(),
                             'executable_sha256': sha256(self.executable.read_bytes()).hexdigest(),
                             'business_functions_modified': False}
        except BaseException:
            self.close()
            raise


def random_request(rng, op, rows):
    ids = [row[0] for row in rows]
    namespaces = [row[1] for row in rows] + [b'root', b'other', b'missing']
    paths = [row[2] for row in rows] + [b'/', b'/secret', b'/x', b'/new']
    identifier = rng.choice(ids + [b'fresh', b'missing'])
    if op == 1:
        return request(1, identifier, rng.choice(namespaces), rng.choice(paths),
                       rng.choice((None, b'plugin_new', b'p' * 64)))
    if op == 2:
        return request(2, identifier, enabled=bool(rng.randrange(2)))
    if op == 3:
        return request(3, identifier)
    path = rng.choice(paths)
    suffix = rng.choice((b'', b'/secret', b'x/other'))
    extended = path.rstrip(b'/') + suffix
    if not extended.startswith(b'/'):
        extended = b'/' + extended
    if len(extended) > 1024:
        extended = path
    return request(4, namespace=rng.choice(namespaces), path=extended)


class MountStoreRustDifferentialTests(unittest.TestCase):
    maxDiff = 3000

    @classmethod
    def setUpClass(cls):
        cls.oracle = MountStoreRustOracle()
        cls.addClassCleanup(cls.oracle.close)
        cls.native = NativeModule(SOURCES, exports=('mount_store_transition',))
        cls.addClassCleanup(cls.native.close)

    def compare(self, triples):
        for start in range(0, len(triples), 32):
            batch = triples[start:start + 32]
            expected = self.oracle.batch([('mount_store', q, state, output) for q, state, output in batch])
            actual = self.native.call_many([{'function': 'mount_store_transition',
                                             'arguments': [q, bytearray(state), bytearray(output)]}
                                            for q, state, output in batch], timeout=15)
            for index, ((q, before, output), observed, reference) in enumerate(zip(batch, actual, expected), start):
                context = (index, q[:8].hex(), sha256(before).hexdigest())
                self.assertEqual(observed['abi_status'], 0, context)
                self.assertEqual(observed['result'], int(reference[0]), context)
                self.assertEqual(observed['arguments'][0], q, context)
                self.assertEqual(observed['arguments'][1], bytes.fromhex(reference[1]), context)
                self.assertEqual(observed['arguments'][2], bytes.fromhex(reference[2]), context)
                if observed['result']:
                    self.assertEqual(observed['arguments'][1], before, context)
                    self.assertEqual(observed['arguments'][2], output, context)

    def test_original_rust_source_and_published_hia_route_are_used(self):
        original = (ROOT / 'crates/heptabao-mount-router/src/lib.rs').read_bytes()
        self.assertEqual(self.oracle.identity['source_sha256']['mount'], sha256(original).hexdigest())
        self.assertFalse(self.oracle.identity['business_functions_modified'])
        callers = set()
        for function in self.native.program.as_dict()['functions']:
            if function['name'].startswith('mount_store_'):
                for block in function['blocks']:
                    for op in block['ops']:
                        if op['op'] == 'call' and op['attrs']['function'] == 'mount_route':
                            callers.add(function['name'])
        self.assertEqual(callers, {'mount_store_validate_table', 'mount_store_route_probe'})

    def test_maximum_field_remove_insert_route_matches_rust_with_original_call_budget(self):
        namespace, plugin = b'n' * 64, b'q' * 64
        rows = [((f'm{i:03d}' + 'a' * 60).encode(), namespace,
                 b'/' + b'p' * 1019 + f'{i:04d}'.encode(), plugin, True, MAX_U64)
                for i in range(512)]
        capacity = len(mount_table_wire(rows))
        rust_state = native_state = store_wire(rows, capacity)
        new = (b'z' * 64, namespace, b'/' + b'p' * 1019 + b'0512', plugin)
        self.assertEqual(self.native.timeout, 5.0)
        for q in (request(3, rows[0][0]), request(1, *new),
                  request(4, namespace=namespace, path=new[2])):
            expected = self.oracle.batch([('mount_store', q, rust_state, SENTINEL)])[0]
            observed = self.native.call('mount_store_transition',
                                        [q, bytearray(native_state), bytearray(SENTINEL)])
            self.assertEqual(observed['abi_status'], 0)
            self.assertEqual(observed['result'], int(expected[0]))
            self.assertEqual(observed['result'], 0)
            self.assertEqual(observed['arguments'][0], q)
            rust_state = bytes.fromhex(expected[1])
            native_state = observed['arguments'][1]
            self.assertEqual(native_state, rust_state)
            self.assertEqual(observed['arguments'][2], bytes.fromhex(expected[2]))

    def test_2048_complete_mutations_and_route_values_match_rust(self):
        rng = random.Random(0xBA0A5E01)
        pairs = [(namespace, path) for namespace in (b'root', b'team', b'other')
                 for path in (b'/', b'/secret', b'/secret/app', b'/secret/application', b'/x', b'/x/y', b'/outside')]
        fixtures = []
        for _ in range(96):
            rng.shuffle(pairs)
            rows = [(f'mount{i:02d}'.encode(), ns, path, None if rng.randrange(2) else f'plugin{i}'.encode(),
                     bool(rng.randrange(2)), rng.choice((1, 2, 9, MAX_U64 - 1, MAX_U64)))
                    for i, (ns, path) in enumerate(pairs[:rng.randrange(len(pairs) + 1)])]
            capacity = len(mount_table_wire(rows)) + rng.choice((0, 1, 64, 2048))
            fixtures.append((store_wire(rows, capacity), rows))
        triples = []
        full = store_wire([(f'm{i:03d}', 'root', f'/p{i:03d}', None, True, 1) for i in range(512)], 32768)
        for q in [request(1, 'new', 'root', '/new'), request(1, 'm000', 'root', '/new'),
                  request(1, 'new', 'root', '/p000'), request(3, 'm255'), request(2, 'm000'),
                  request(4, namespace='root', path='/p511/item')]:
            triples.append((q, full, SENTINEL))
        maximal = store_wire([('a' * 64, 'n' * 64, '/', 'p' * 64, True, MAX_U64)], 2048)
        for q in [request(4, namespace='n' * 64, path='/' + 'X' * 1023), request(2, 'a' * 64),
                  request(3, 'a' * 64), request(1, 'b' * 64, 'n' * 64, '/' + 'Y' * 1023, 'q' * 64)]:
            triples.append((q, maximal, SENTINEL))
        while len(triples) < CORPUS_CASES['transitions']:
            before, rows = rng.choice(fixtures)
            op = len(triples) % 4 + 1
            triples.append((random_request(rng, op, rows), before, SENTINEL))
        self.compare(triples)

    def test_2048_trace_steps_reuse_capacity_and_preserve_full_records(self):
        rng = random.Random(0xBA0A5E02)
        rust_states = [store_wire(capacity=(8, 64, 128, 256, 4096)[i % 5]) for i in range(32)]
        native_states = list(rust_states)
        prefix = [request(1, 'fallback', 'root', '/'), request(1, 'secret', 'root', '/secret', 'specific'),
                  request(1, 'database', 'root', '/secret/db', 'database_plugin'),
                  request(4, namespace='root', path='/secret/db/creds'), request(2, 'database'),
                  request(4, namespace='root', path='/secret/db/creds'), request(2, 'database'),
                  request(1, 'new', 'root', '/secret/db'), request(1, 'fallback', 'root', '/secret'),
                  request(3, 'database'), request(1, 'database', 'root', '/secret/db', 'new_plugin'),
                  request(4, namespace='root', path='/secret/db/creds'), request(3, 'secret'),
                  request(4, namespace='root', path='/secrets'), request(2, 'fallback'),
                  request(4, namespace='root', path='/else'), request(3, 'fallback'),
                  request(1, 'fallback', 'other', '/'), request(4, namespace='root', path='/'),
                  request(4, namespace='other', path='/'), request(2, 'missing')]
        count = 0
        for step in range(64):
            commands, cases = [], []
            for index in range(32):
                q = prefix[step] if step < len(prefix) else random_request(
                    rng, rng.randrange(1, 5), unpack_store(rust_states[index]))
                commands.append(('mount_store', q, rust_states[index], SENTINEL))
                cases.append({'function': 'mount_store_transition',
                              'arguments': [q, bytearray(native_states[index]), bytearray(SENTINEL)]})
            expected = self.oracle.batch(commands)
            actual = self.native.call_many(cases, timeout=15)
            for index, (value, reference) in enumerate(zip(actual, expected)):
                self.assertEqual(value['abi_status'], 0)
                self.assertEqual(value['result'], int(reference[0]), (step, index))
                self.assertEqual(value['arguments'][2], bytes.fromhex(reference[2]), (step, index))
                rust_states[index] = bytes.fromhex(reference[1])
                native_states[index] = value['arguments'][1]
                self.assertEqual(native_states[index], rust_states[index], (step, index))
                count += 1
        self.assertEqual(count, CORPUS_CASES['trace_steps'])

    def test_1024_wire_cases_compare_full_state_and_output_atomicity(self):
        rng = random.Random(0xBA0A5E03)
        rows = [(b'a', b'root', b'/', None, True, 1), (b'b', b'root', b'/secret', b'plugin', False, MAX_U64),
                (b'c', b'other', b'/secret', b'other_plugin', True, 9)]
        state = store_wire(rows)
        good = request(2, 'a')
        triples = []
        for size in [0, 1, 7, 8, 15, 16, 135, 136, 1160, 1223, 1224, 1225, 1250]:
            triples.append(((good + bytes(1250))[:size], state, SENTINEL))
        for size in [0, 1, 7, 8, 15, 16, 23, 24, len(state) - 1, len(state), len(state) + 1]:
            triples.append((good, (state + b'\x00')[:size], SENTINEL))
        for size in [0, 1, 16, 1279, 1280, 1281]:
            triples.append((good, state, (SENTINEL + b'\x00')[:size]))
        for byte in range(256):
            triples.append((request(3, bytes([byte])), state, SENTINEL))
            triples.append((request(4, namespace='root', path=b'/' + bytes([byte])), state, SENTINEL))
        while len(triples) < CORPUS_CASES['wire_admission']:
            q = bytearray(random_request(rng, rng.randrange(1, 5), rows))
            before = bytearray(state)
            target = q if rng.randrange(2) else before
            for _ in range(rng.randrange(1, 4)):
                target[rng.randrange(len(target))] = rng.randrange(256)
            triples.append((bytes(q), bytes(before), SENTINEL))
        self.compare(triples)


if __name__ == '__main__':
    unittest.main()

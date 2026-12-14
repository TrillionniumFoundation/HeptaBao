"""Bounded HIA NamespaceStore versus the unchanged compiled Rust source.

The Rust adapter restores canonical snapshots, dispatches the original eight
methods, and serializes all metadata and sorted IDs. Original business function
bodies are copied byte-for-byte. The explicit capacity and byte-wire admission
checks belong to this bounded profile, not the unbounded original crate.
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
from hia.tests.test_namespace import (ROOT, SOURCES, SENTINEL, MAX_U64, SLOT_SIZE,
                                      request, slot, empty_store, packed_store, unpack_store)
from hia.tools.native import NativeModule

CORPUS_CASES = {'transitions': 2048, 'trace_steps': 2048, 'wire_admission': 1024}

ADAPTER = r'''

const ORACLE_SLOT: usize = 1168;
fn oracle_u16(input: &[u8], offset: usize) -> usize {
    u16::from_le_bytes(input[offset..offset+2].try_into().unwrap()) as usize
}
fn oracle_u64(input: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(input[offset..offset+8].try_into().unwrap())
}
fn oracle_put_u16(output: &mut [u8], offset: usize, value: usize) {
    output[offset..offset+2].copy_from_slice(&(value as u16).to_le_bytes());
}
fn oracle_zero(input: &[u8]) -> bool { input.iter().all(|v| *v == 0) }
// Id and CanonicalPath accept only ASCII. Replace each non-ASCII byte by an
// equally long forbidden ASCII byte before calling the actual Rust parsers;
// this preserves byte counts, separators, boundaries, and validation order.
fn oracle_ascii_probe(input: &[u8]) -> String {
    input.iter().map(|v| if v.is_ascii() { *v as char } else { '\0' }).collect()
}
fn oracle_id(input: &[u8]) -> Result<Id, u32> {
    Id::parse(oracle_ascii_probe(input)).map_err(|error| 4096 | (error as u32 + 1))
}
fn oracle_path(input: &[u8]) -> Result<CanonicalPath, u32> {
    CanonicalPath::parse(oracle_ascii_probe(input)).map_err(|error| 4096 | (error as u32 + 1))
}
fn oracle_id_field(q: &[u8], start: usize, length: usize, needed: bool) -> Result<Option<Id>, u32> {
    if length > 64 || !oracle_zero(&q[start+length..start+64]) { return Err(12); }
    if needed { oracle_id(&q[start..start+length]).map(Some) }
    else if length == 0 { Ok(None) } else { Err(12) }
}
fn oracle_path_field(q: &[u8], length: usize, needed: bool) -> Result<Option<CanonicalPath>, u32> {
    if length > 1024 || !oracle_zero(&q[136+length..1160]) { return Err(12); }
    if needed { oracle_path(&q[136..136+length]).map(Some) }
    else if length == 0 { Ok(None) } else { Err(12) }
}
fn oracle_request(q: &[u8]) -> Result<(u8, Option<Id>, Option<Id>, Option<CanonicalPath>), u32> {
    if q.len() != 1160 || !(1..=8).contains(&q[0]) || q[3] != 0 || !oracle_zero(&q[6..8]) {
        return Err(12);
    }
    let id = oracle_id_field(q, 8, q[1] as usize, q[0] <= 5 || q[0] == 8)?;
    let parent = oracle_id_field(q, 72, q[2] as usize, q[0] == 2)?;
    let path = oracle_path_field(q, oracle_u16(q, 4), q[0] >= 6)?;
    Ok((q[0], id, parent, path))
}
fn oracle_restore(before: &[u8]) -> Option<(NamespaceStore, Vec<Id>, usize)> {
    if before.len() < 16 || &before[..4] != b"HBN1" || !oracle_zero(&before[8..16]) { return None; }
    let capacity = oracle_u16(before, 4);
    let count = oracle_u16(before, 6);
    if !(1..=32).contains(&capacity) || count > capacity || before.len() != 16 + ORACLE_SLOT * capacity
        || !oracle_zero(&before[16+ORACLE_SLOT*count..]) { return None; }
    let mut store = NamespaceStore::default();
    let mut order: Vec<Id> = Vec::new();
    for index in 0..count {
        let wire = &before[16+index*ORACLE_SLOT..16+(index+1)*ORACLE_SLOT];
        let il = wire[0] as usize;
        let pl = wire[1] as usize;
        let parent_index = wire[3] as usize;
        let path_len = oracle_u16(wire, 4);
        let generation = oracle_u64(wire, 8);
        if il > 64 || pl > 64 || path_len > 1024 || wire[2] > 1 || generation == 0
            || !oracle_zero(&wire[6..8]) || !oracle_zero(&wire[16+il..80])
            || !oracle_zero(&wire[80+pl..144]) || !oracle_zero(&wire[144+path_len..]) { return None; }
        let id = oracle_id(&wire[16..16+il]).ok()?;
        let path = oracle_path(&wire[144..144+path_len]).ok()?;
        if store.namespaces.contains_key(&id) { return None; }
        let parent = if index == 0 {
            if pl != 0 || wire[2] != 0 || parent_index != 0 || path.as_str() != "/" { return None; }
            None
        } else {
            if parent_index >= index { return None; }
            let parent_id = oracle_id(&wire[80..80+pl]).ok()?;
            if parent_id != order[parent_index] { return None; }
            if store.namespaces.get(&parent_id)?.path.child(&id).ok()? != path { return None; }
            Some(parent_id)
        };
        let namespace = Namespace { id: id.clone(), parent_id: parent, path: path.clone(),
            state: if wire[2] == 0 { NamespaceState::Active } else { NamespaceState::Disabled }, generation };
        store.path_index.insert(path, id.clone());
        store.namespaces.insert(id.clone(), namespace);
        order.push(id);
    }
    Some((store, order, capacity))
}
fn oracle_slot(value: &Namespace, order: &[Id]) -> Vec<u8> {
    let mut output = vec![0u8; ORACLE_SLOT];
    let id = value.id.as_str().as_bytes();
    let parent = value.parent_id.as_ref().map(|p| p.as_str().as_bytes()).unwrap_or(&[]);
    let path = value.path.as_str().as_bytes();
    output[0] = id.len() as u8;
    output[1] = parent.len() as u8;
    output[2] = u8::from(value.state == NamespaceState::Disabled);
    if let Some(parent) = &value.parent_id {
        output[3] = order.iter().position(|id| id == parent).expect("restored parent") as u8;
    }
    oracle_put_u16(&mut output, 4, path.len());
    output[8..16].copy_from_slice(&value.generation.to_le_bytes());
    output[16..16+id.len()].copy_from_slice(id);
    output[80..80+parent.len()].copy_from_slice(parent);
    output[144..144+path.len()].copy_from_slice(path);
    output
}
fn oracle_store(store: &NamespaceStore, order: &[Id], capacity: usize) -> Vec<u8> {
    let mut output = vec![0u8; 16+capacity*ORACLE_SLOT];
    output[..4].copy_from_slice(b"HBN1");
    oracle_put_u16(&mut output, 4, capacity);
    oracle_put_u16(&mut output, 6, order.len());
    for (index, id) in order.iter().enumerate() {
        let value = store.namespaces.get(id).expect("snapshot ID remains present");
        output[16+index*ORACLE_SLOT..16+(index+1)*ORACLE_SLOT].copy_from_slice(&oracle_slot(value, order));
    }
    output
}
fn oracle_error(error: NamespaceError) -> u32 {
    match error {
        NamespaceError::RootAlreadyExists => 1, NamespaceError::DuplicateNamespace => 2,
        NamespaceError::DuplicatePath => 3, NamespaceError::MissingNamespace => 4,
        NamespaceError::MissingParent => 5, NamespaceError::ParentDisabled => 6,
        NamespaceError::NamespaceDisabled => 7, NamespaceError::CannotDisableRoot => 8,
        NamespaceError::AlreadyDisabled => 9, NamespaceError::InvalidResourcePath => 10,
        NamespaceError::Domain(error) => 4096 | (error as u32 + 1),
    }
}
enum OracleValue { Unit, Namespace(Namespace), Path(CanonicalPath), Ids(Vec<Id>) }
pub fn oracle_transition(request: &[u8], before: &[u8], old_output: &[u8]) -> (u32, Vec<u8>, Vec<u8>) {
    let rejected = |code| (code, before.to_vec(), old_output.to_vec());
    if old_output.len() != 4096 { return rejected(12); }
    let (operation, id, parent, path) = match oracle_request(request) {
        Ok(value) => value, Err(code) => return rejected(code),
    };
    let Some((mut store, mut order, capacity)) = oracle_restore(before) else { return rejected(12); };
    let value = match operation {
        1 => store.bootstrap_root(id.clone().unwrap()).map(|_| OracleValue::Unit),
        2 => store.create(id.clone().unwrap(), parent.as_ref().unwrap()).map(OracleValue::Namespace),
        3 => store.get(id.as_ref().unwrap()).cloned().map(OracleValue::Namespace),
        4 => store.disable(id.as_ref().unwrap()).map(|_| OracleValue::Unit),
        5 => store.seal_subtree(id.as_ref().unwrap()).map(OracleValue::Ids),
        6 => store.resolve(path.as_ref().unwrap()).cloned().map(OracleValue::Namespace),
        7 => store.resolve_strict(path.as_ref().unwrap()).cloned().map(OracleValue::Namespace),
        8 => store.qualify(id.as_ref().unwrap(), path.as_ref().unwrap()).map(OracleValue::Path),
        _ => unreachable!(),
    };
    let value = match value {
        Ok(value) => value,
        Err(error) => return (oracle_error(error), oracle_store(&store, &order, capacity), old_output.to_vec()),
    };
    if operation <= 2 {
        // Capacity is tested after the original operation's complete error priority.
        if order.len() == capacity { return rejected(13); }
        order.push(id.unwrap());
    }
    let mut output = vec![0u8; 4096];
    match value {
        OracleValue::Unit => {},
        OracleValue::Namespace(namespace) => {
            output[0] = 1;
            oracle_put_u16(&mut output, 2, 1);
            oracle_put_u16(&mut output, 4, ORACLE_SLOT);
            output[8..8+ORACLE_SLOT].copy_from_slice(&oracle_slot(&namespace, &order));
        },
        OracleValue::Path(path) => {
            output[0] = 2;
            oracle_put_u16(&mut output, 2, 1);
            oracle_put_u16(&mut output, 4, path.as_str().len());
            output[8..8+path.as_str().len()].copy_from_slice(path.as_str().as_bytes());
        },
        OracleValue::Ids(ids) => {
            output[0] = 3;
            oracle_put_u16(&mut output, 2, ids.len());
            oracle_put_u16(&mut output, 4, ids.len()*65);
            for (index, id) in ids.iter().enumerate() {
                output[8+index*65] = id.as_str().len() as u8;
                output[9+index*65..9+index*65+id.as_str().len()].copy_from_slice(id.as_str().as_bytes());
            }
        },
    }
    (0, oracle_store(&store, &order, capacity), output)
}
'''

MAIN = r'''
#![forbid(unsafe_code)]
extern crate self as heptabao_domain;
mod domain;
mod namespace;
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
        assert_eq!(fields[0], "namespace");
        let (status, after, response) = namespace::oracle_transition(&unhex(fields[1]), &unhex(fields[2]), &unhex(fields[3]));
        writeln!(output, "{status}\t{}\t{}", hex(&after), hex(&response))?;
    }
    output.flush()
}
'''


class NamespaceRustOracle(RustOracle):
    def __init__(self, rustc=None):
        selected = rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        if selected is None:
            raise RuntimeError('Set HEPTABAO_RUSTC; actual Rust differential execution is required')
        self.rustc = Path(selected).resolve()
        self._temporary = tempfile.TemporaryDirectory(prefix='heptabao-namespace-oracle-')
        work = Path(self._temporary.name)
        try:
            sources = {name: (ROOT / 'crates' / f'heptabao-{name}' / 'src/lib.rs').read_bytes()
                       for name in ('domain', 'namespace')}
            domain = sources['domain']
            excerpt = domain[domain.index(b'pub const MAX_ID_BYTES'):
                             domain.index(b'#[derive(Clone, Eq, PartialEq)]\npub struct SecretValue')]
            (work / 'domain.rs').write_bytes(b'use std::error::Error;\nuse std::fmt;\n' + excerpt)
            (work / 'namespace.rs').write_bytes(sources['namespace'] + ADAPTER.encode())
            (work / 'main.rs').write_text(MAIN)
            self.executable = work / 'oracle'
            version = subprocess.run([str(self.rustc), '--version'], capture_output=True,
                                     text=True, check=True, timeout=10).stdout.strip()
            compiled = subprocess.run([str(self.rustc), '--edition=2024', '-C', 'opt-level=2',
                                       '-A', 'dead_code', str(work / 'main.rs'), '-o', str(self.executable)],
                                      capture_output=True, text=True, timeout=60)
            if compiled.returncode:
                raise RuntimeError('Original namespace Rust compilation failed: ' + compiled.stderr)
            self.identity = {'rustc': version, 'source_sha256': {name: sha256(value).hexdigest()
                             for name, value in sources.items()}, 'domain_excerpt_sha256': sha256(excerpt).hexdigest(),
                             'executable_sha256': sha256(self.executable.read_bytes()).hexdigest(),
                             'business_functions_modified': False}
        except BaseException:
            self.close()
            raise


def fixture_tree(rng, capacity, count):
    rows = []
    for index in range(count):
        identifier = b'root' if index == 0 else f'n{count-index:02d}'.encode()
        if index and index % 7 == 0:
            identifier += b'x' * (64 - len(identifier))
        parent = 0 if index == 0 else rng.randrange(index)
        path = b'/' if index == 0 else rows[parent]['path'].rstrip(b'/') + b'/' + identifier
        if len(path) > 1024:
            parent, path = 0, b'/' + identifier
        rows.append({'id': identifier, 'parent': None if index == 0 else rows[parent]['id'],
                     'parent_index': parent, 'path': path, 'disabled': bool(index and rng.randrange(3) == 0),
                     'generation': rng.choice((1, 2, MAX_U64 - 1, MAX_U64, rng.randrange(1, MAX_U64)))})
    records = [slot(row['id'], row['parent'] or b'', row['parent_index'], row['path'],
                    row['disabled'], row['generation']) for row in rows]
    return packed_store(records, capacity), rows


def random_request(rng, operation, rows):
    ids = [row['id'] for row in rows]
    identifier = rng.choice(ids + [b'missing', b'fresh'])
    if operation == 1:
        return request(1, identifier)
    if operation == 2:
        return request(2, identifier, rng.choice(ids + [b'missing']))
    if operation in (3, 4, 5):
        return request(operation, identifier)
    if operation in (6, 7):
        prefix = rng.choice([row['path'] for row in rows] + [b'/unknown'])
        suffix = rng.choice((b'', b'/secret', b'x/other'))
        path = (prefix.rstrip(b'/') + suffix) or b'/'
        if not path.startswith(b'/'):
            path = b'/' + path
        if len(path) > 1024:
            path = prefix
        return request(operation, path=path)
    return request(8, identifier, path=rng.choice((b'/', b'/resource/Item:1', b'/' + b'p' * 1023)))


class NamespaceRustDifferentialTests(unittest.TestCase):
    maxDiff = 3000

    @classmethod
    def setUpClass(cls):
        cls.oracle = NamespaceRustOracle()
        cls.addClassCleanup(cls.oracle.close)
        cls.native = NativeModule(SOURCES, exports=('namespace_transition',), maximum_bytes=65536)
        cls.addClassCleanup(cls.native.close)

    def compare(self, triples):
        all_expected = []
        for start in range(0, len(triples), 32):
            batch = triples[start:start + 32]
            expected = self.oracle.batch([('namespace', q, state, output) for q, state, output in batch])
            actual = self.native.call_many([{'function': 'namespace_transition',
                                             'arguments': [q, bytearray(state), bytearray(output)]}
                                            for q, state, output in batch], timeout=15)
            for offset, ((q, before, output), value, reference) in enumerate(zip(batch, actual, expected)):
                context = (start + offset, q[:8].hex(), sha256(before).hexdigest())
                self.assertEqual(value['abi_status'], 0, context)
                self.assertEqual(value['result'], int(reference[0]), context)
                self.assertEqual(value['arguments'][0], q, context)
                self.assertEqual(value['arguments'][1], bytes.fromhex(reference[1]), context)
                self.assertEqual(value['arguments'][2], bytes.fromhex(reference[2]), context)
                if value['result']:
                    self.assertEqual(value['arguments'][1], before, context)
                    self.assertEqual(value['arguments'][2], output, context)
            all_expected.extend(expected)
        return all_expected

    def test_oracle_binds_unchanged_actual_namespace_source(self):
        source = (ROOT / 'crates/heptabao-namespace/src/lib.rs').read_bytes()
        self.assertEqual(self.oracle.identity['source_sha256']['namespace'], sha256(source).hexdigest())
        self.assertFalse(self.oracle.identity['business_functions_modified'])

    def test_2048_complete_store_transitions_match_actual_rust(self):
        rng = random.Random(0xBA0A5001)
        fixtures = [fixture_tree(rng, cap, rng.randrange(cap + 1))
                    for cap in [1, 2, 4, 8, 16, 32] * 20]
        triples = []
        deep = [slot('root')]
        parent, path = b'root', b'/'
        for index in range(15):
            identifier = bytes([97 + index]) * 64
            path = path.rstrip(b'/') + b'/' + identifier
            deep.append(slot(identifier, parent, index, path))
            parent = identifier
        before = packed_store(deep, 32)
        triples.extend([(request(2, 'z' * 64, parent), before, SENTINEL),
                        (request(2, 'q' * 48, parent), before, SENTINEL)])
        deep.append(slot('q' * 48, parent, 15, path + b'/' + b'q' * 48, generation=MAX_U64))
        before = packed_store(deep, 17)
        triples.extend([(request(2, 'x', 'q' * 48), before, SENTINEL),
                        (request(8, 'q' * 48, path='/x'), before, SENTINEL),
                        (request(8, 'q' * 48, path='/'), before, SENTINEL),
                        (request(5, 'a' * 64), before, SENTINEL)])
        while len(triples) < CORPUS_CASES['transitions']:
            before, rows = rng.choice(fixtures)
            operation = len(triples) % 8 + 1
            triples.append((random_request(rng, operation, rows), before, SENTINEL))
        self.compare(triples)

    def test_2048_stateful_trace_steps_match_original_store(self):
        rng = random.Random(0xBA0A5002)
        rust_states = [empty_store((2, 4, 8, 16, 32)[i % 5]) for i in range(32)]
        native_states = list(rust_states)
        initial = [request(1, 'root'), request(2, 'z', 'root'), request(2, 'b', 'z'),
                   request(2, 'a', 'b'), request(2, 'x', 'root'), request(3, 'b'),
                   request(4, 'z'), request(6, path='/z/b/a/secret'), request(7, path='/z/b/a/secret'),
                   request(8, 'b', path='/secret'), request(5, 'z'), request(2, 'c', 'b'),
                   request(5, 'b'), request(7, path='/x/secret')]
        count = 0
        for step in range(64):
            commands, cases = [], []
            for index in range(32):
                q = initial[step] if step < len(initial) else random_request(
                    rng, rng.randrange(1, 9), unpack_store(rust_states[index]))
                commands.append(('namespace', q, rust_states[index], SENTINEL))
                cases.append({'function': 'namespace_transition',
                              'arguments': [q, bytearray(native_states[index]), bytearray(SENTINEL)]})
            expected = self.oracle.batch(commands)
            actual = self.native.call_many(cases, timeout=15)
            for index, (value, reference) in enumerate(zip(actual, expected)):
                self.assertEqual(value['result'], int(reference[0]), (step, index))
                self.assertEqual(value['arguments'][2], bytes.fromhex(reference[2]), (step, index))
                rust_states[index] = bytes.fromhex(reference[1])
                native_states[index] = value['arguments'][1]
                self.assertEqual(native_states[index], rust_states[index], (step, index))
                self.assertEqual(value['abi_status'], 0)
                count += 1
        self.assertEqual(count, CORPUS_CASES['trace_steps'])

    def test_1024_wire_cases_match_admission_and_failure_atomicity(self):
        rng = random.Random(0xBA0A5003)
        state = packed_store([slot('root'), slot('z', 'root', 0, '/z'),
                              slot('b', 'z', 1, '/z/b'), slot('a', 'b', 2, '/z/b/a')])
        good = request(3, 'z')
        triples = []
        for size in [0, 1, 7, 8, 15, 16, 32, 135, 136, 1024, 1159, 1160, 1161, 1200]:
            triples.append(((good + bytes(1200))[:size], state, SENTINEL))
        for size in [0, 1, 7, 8, 15, 16, 1170, len(state)-1, len(state), len(state)+1]:
            triples.append((good, (state + b'\x00')[:size], SENTINEL))
        for size in [0, 1, 8, 4095, 4096, 4097]:
            triples.append((good, state, (SENTINEL + b'\x00')[:size]))
        for byte in range(256):
            triples.append((request(3, bytes([byte])), state, SENTINEL))
            triples.append((request(7, path=b'/' + bytes([byte])), state, SENTINEL))
        while len(triples) < CORPUS_CASES['wire_admission']:
            q = bytearray(random_request(rng, rng.randrange(1, 9), unpack_store(state)))
            before = bytearray(state)
            target = q if rng.randrange(2) else before
            for _ in range(rng.randrange(1, 4)):
                target[rng.randrange(len(target))] = rng.randrange(256)
            triples.append((bytes(q), bytes(before), SENTINEL))
        self.compare(triples)


if __name__ == '__main__':
    unittest.main()
